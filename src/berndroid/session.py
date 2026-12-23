"""Niveaux privilégiés GOD et GOD + ULTRA (décision B-6).

Les modes changent le « comment », jamais le « qui » : GOD est lié à UN appareil enrôlé
`lab` ou `owned` ; ULTRA ne fait qu'élever ce même appareil, pour une durée plus courte.

Fichiers (droits 0600) dans le dossier d'état :
  secrets.json  empreintes argon2id des mots de passe, compteur d'erreurs, blocages
  session.json  session GOD / ULTRA en cours

Limite connue : un utilisateur local peut modifier ces fichiers. Les verrous protègent contre
l'erreur et laissent une trace d'audit ; ils ne protègent pas le poste contre son propriétaire.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .audit import AuditLog, state_dir
from .levels import Level
from .registry import Kind, Registry

GOD_MAX_DAYS = 7
ULTRA_MAX_HOURS = 8
MAX_FAILURES = 5
LOCKOUT = timedelta(hours=1)
MIN_PASSWORD = 6
MIN_REASON = 8


class SessionError(PermissionError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_private(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, path)


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


class Privileges:
    def __init__(self, base: Path | None = None, audit: AuditLog | None = None,
                 hasher: PasswordHasher | None = None):
        base = base or state_dir()
        self.secrets_path = base / "secrets.json"
        self.session_path = base / "session.json"
        self.audit = audit
        self.ph = hasher or PasswordHasher()  # argon2id par défaut

    # ---------- utilitaires ----------
    def _log(self, event: str, data: dict) -> None:
        if self.audit is not None:
            self.audit.append(event, data)

    def _secrets(self) -> dict:
        return _read(self.secrets_path)

    def _verify(self, which: str, password: str, now: datetime, ignore_emergency: bool = False) -> None:
        s = self._secrets()
        locked = s.get("locked_until")
        if locked and now < datetime.fromisoformat(locked):
            self._log("priv_refused", {"which": which, "reason": "bloqué"})
            raise SessionError(f"bloqué jusqu'à {locked} après {MAX_FAILURES} erreurs")
        if s.get("emergency_lock") and not ignore_emergency:
            self._log("priv_refused", {"which": which, "reason": "verrouillage d'urgence"})
            raise SessionError("verrouillage d'urgence actif : « berndroid god unlock »")
        h = s.get(f"{which}_hash")
        if not h:
            raise SessionError(f"mot de passe {which.upper()} non configuré")
        try:
            self.ph.verify(h, password)
        except (VerificationError, InvalidHashError):
            s["failures"] = s.get("failures", 0) + 1
            if s["failures"] >= MAX_FAILURES:
                s["locked_until"] = (now + LOCKOUT).isoformat(timespec="seconds")
                s["failures"] = 0
                self.end(reason="blocage après erreurs", now=now, quiet=True)
            _write_private(self.secrets_path, s)
            self._log("priv_bad_password", {"which": which})
            raise SessionError("mot de passe incorrect") from None
        if s.get("failures"):
            s["failures"] = 0
            _write_private(self.secrets_path, s)

    def precheck(self, which: str, now: datetime | None = None) -> None:
        """Refuse tout de suite (avant de demander un mot de passe) si l'activation est impossible."""
        now = now or _now()
        s = self._secrets()
        if s.get("emergency_lock"):
            raise SessionError("verrouillage d'urgence actif : lance d'abord « berndroid god unlock »")
        locked = s.get("locked_until")
        if locked and now < datetime.fromisoformat(locked):
            raise SessionError(f"bloqué jusqu'à {locked} après {MAX_FAILURES} erreurs")
        if not s.get(f"{which}_hash"):
            cmd = "god setup" if which == "god" else "god ultra-setup"
            raise SessionError(f"mot de passe {which.upper()} non configuré : « berndroid {cmd} »")

    # ---------- configuration ----------
    def configured(self, which: str) -> bool:
        return bool(self._secrets().get(f"{which}_hash"))

    def setup(self, which: str, new_password: str, old_password: str | None = None,
              now: datetime | None = None) -> None:
        assert which in ("god", "ultra")
        now = now or _now()
        if len(new_password) < MIN_PASSWORD:
            raise SessionError(f"au moins {MIN_PASSWORD} caractères")
        s = self._secrets()
        if s.get(f"{which}_hash"):
            if old_password is None:
                raise SessionError("ancien mot de passe requis pour le changer")
            self._verify(which, old_password, now)
            s = self._secrets()
        other = "ultra" if which == "god" else "god"
        if which == "ultra" and not s.get("god_hash"):
            raise SessionError("configure d'abord le mot de passe GOD")
        if s.get(f"{other}_hash"):
            try:
                self.ph.verify(s[f"{other}_hash"], new_password)
                raise SessionError("GOD et ULTRA doivent avoir des mots de passe différents")
            except (VerificationError, InvalidHashError):
                pass
        s[f"{which}_hash"] = self.ph.hash(new_password)
        _write_private(self.secrets_path, s)
        self._log("priv_setup", {"which": which})

    # ---------- état ----------
    def state(self, now: datetime | None = None) -> dict:
        """Session valide (les parties expirées sont ignorées)."""
        now = now or _now()
        sess = _read(self.session_path)
        out = {}
        god = sess.get("god")
        if god and now < datetime.fromisoformat(god["until"]):
            out["god"] = god
            ultra = sess.get("ultra")
            if ultra and ultra["serial"] == god["serial"] and now < datetime.fromisoformat(ultra["until"]):
                out["ultra"] = ultra
        return out

    def level_for(self, serial: str | None, now: datetime | None = None) -> Level:
        st = self.state(now)
        if serial and "god" in st and st["god"]["serial"] == serial:
            return Level.ULTRA if "ultra" in st else Level.GOD
        return Level.NORMAL

    # ---------- activation ----------
    def god_on(self, serial: str, password: str, registry: Registry,
               identity: dict | None, days: int = 1, now: datetime | None = None) -> dict:
        now = now or _now()
        self._verify("god", password, now)
        if not 1 <= days <= GOD_MAX_DAYS:
            raise SessionError(f"durée GOD : 1 à {GOD_MAX_DAYS} jours")
        entry, why = registry.check(serial, identity, now.date())
        if why:
            self._log("priv_refused", {"which": "god", "serial": serial, "reason": why})
            raise SessionError(f"GOD refusé : {why}")
        if entry.kind not in (Kind.LAB, Kind.OWNED):
            self._log("priv_refused", {"which": "god", "serial": serial, "reason": f"type {entry.kind}"})
            raise SessionError("GOD seulement sur un appareil « lab » ou « owned »")
        until = now + timedelta(days=days)
        if entry.until:
            until = min(until, datetime.fromisoformat(entry.until + "T23:59:59+00:00"))
        god = {"serial": serial, "since": now.isoformat(timespec="seconds"),
               "until": until.isoformat(timespec="seconds")}
        _write_private(self.session_path, {"god": god})
        self._log("god_on", god)
        return god

    def ultra_on(self, password: str, reason: str, hours: float = 1,
                 now: datetime | None = None) -> dict:
        now = now or _now()
        st = self.state(now)
        if "god" not in st:
            self._log("priv_refused", {"which": "ultra", "reason": "GOD inactif"})
            raise SessionError("ULTRA exige une session GOD active")
        self._verify("ultra", password, now)
        if len(reason.strip()) < MIN_REASON:
            raise SessionError(f"motif écrit obligatoire ({MIN_REASON} caractères au moins)")
        if not 0 < hours <= ULTRA_MAX_HOURS:
            raise SessionError(f"durée ULTRA : au plus {ULTRA_MAX_HOURS} h")
        god = st["god"]
        until = min(now + timedelta(hours=hours), datetime.fromisoformat(god["until"]))
        ultra = {"serial": god["serial"], "since": now.isoformat(timespec="seconds"),
                 "until": until.isoformat(timespec="seconds"), "reason": reason.strip()}
        _write_private(self.session_path, {"god": god, "ultra": ultra})
        self._log("ultra_on", ultra)
        return ultra

    def end(self, reason: str = "fin demandée", now: datetime | None = None, quiet: bool = False) -> None:
        had = bool(self.state(now))
        if self.session_path.exists():
            self.session_path.unlink()
        if had or not quiet:
            self._log("priv_off", {"reason": reason})

    def emergency_lock(self) -> None:
        self.end(reason="verrouillage d'urgence")
        s = self._secrets()
        s["emergency_lock"] = True
        _write_private(self.secrets_path, s)
        self._log("emergency_lock", {})

    def unlock(self, god_password: str, now: datetime | None = None) -> None:
        now = now or _now()
        if not self._secrets().get("emergency_lock"):
            return
        self._verify("god", god_password, now, ignore_emergency=True)
        s = self._secrets()
        s.pop("emergency_lock", None)
        _write_private(self.secrets_path, s)
        self._log("emergency_unlock", {})
