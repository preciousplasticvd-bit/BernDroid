"""Connexion à l'interface web (D5) : mot de passe argon2id dédié, sessions courtes, blocage après erreurs.

Le mot de passe web est distinct de GOD et ULTRA (il ne suffit jamais à les activer).
Fichier : <état>/web_auth.json (0600). Les sessions vivent en mémoire du serveur : un redémarrage déconnecte.
"""

from __future__ import annotations

import hmac
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from ..audit import AuditLog, state_dir
from ..session import LOCKOUT, MAX_FAILURES, MIN_PASSWORD, _read, _write_private

SESSION_MAX = timedelta(hours=8)
IDLE_MAX = timedelta(minutes=30)


class AuthError(PermissionError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


class WebAuth:
    def __init__(self, base: Path | None = None, audit: AuditLog | None = None,
                 hasher: PasswordHasher | None = None):
        self.path = (base or state_dir()) / "web_auth.json"
        self.audit = audit
        self.ph = hasher or PasswordHasher()
        self.sessions: dict[str, dict] = {}

    def _log(self, event: str, data: dict) -> None:
        if self.audit is not None:
            self.audit.append(event, data)

    def configured(self) -> bool:
        return bool(_read(self.path).get("hash"))

    def setup(self, user: str, new_password: str, old_password: str | None = None) -> None:
        if len(new_password) < MIN_PASSWORD:
            raise AuthError(f"au moins {MIN_PASSWORD} caractères")
        if not user.strip() or not user.replace("-", "").replace("_", "").isalnum():
            raise AuthError("nom de connexion : lettres, chiffres, - et _")
        s = _read(self.path)
        if s.get("hash"):
            if old_password is None:
                raise AuthError("ancien mot de passe requis pour le changer")
            self._check(old_password, _now())
            s = _read(self.path)
        priv = _read(state_dir() / "secrets.json") if self.path.parent == state_dir() else {}
        for k in ("god_hash", "ultra_hash"):     # distinct de GOD et ULTRA
            if priv.get(k):
                try:
                    self.ph.verify(priv[k], new_password)
                    raise AuthError("le mot de passe web doit différer de GOD et ULTRA")
                except (VerificationError, InvalidHashError):
                    pass
        s.update({"user": user.strip(), "hash": self.ph.hash(new_password), "failures": 0})
        _write_private(self.path, s)
        self._log("web_setup", {"user": s["user"]})

    def _check(self, password: str, now: datetime) -> str:
        s = _read(self.path)
        locked = s.get("locked_until")
        if locked and now < datetime.fromisoformat(locked):
            raise AuthError(f"bloqué jusqu'à {locked} après {MAX_FAILURES} erreurs")
        if not s.get("hash"):
            raise AuthError("mot de passe web non configuré : « berndroid web setup »")
        try:
            self.ph.verify(s["hash"], password)
        except (VerificationError, InvalidHashError):
            s["failures"] = s.get("failures", 0) + 1
            if s["failures"] >= MAX_FAILURES:
                s["locked_until"] = (now + LOCKOUT).isoformat(timespec="seconds")
                s["failures"] = 0
                self.sessions.clear()
            _write_private(self.path, s)
            self._log("web_bad_password", {})
            raise AuthError("mot de passe incorrect") from None
        if s.get("failures"):
            s["failures"] = 0
            _write_private(self.path, s)
        return s["user"]

    def login(self, user: str, password: str, now: datetime | None = None) -> str:
        now = now or _now()
        stored = _read(self.path).get("user")
        if stored and not hmac.compare_digest(user.strip(), stored):
            self._check("\0mauvais-utilisateur", now)     # compte comme une erreur, même message
        name = self._check(password, now)
        token = secrets.token_urlsafe(32)
        self.sessions[token] = {"user": name, "created": now, "last": now, "csrf": secrets.token_urlsafe(24)}
        self._log("web_login", {"user": name})
        return token

    def session(self, token: str | None, now: datetime | None = None) -> dict | None:
        if not token:
            return None
        now = now or _now()
        s = self.sessions.get(token)
        if s is None:
            return None
        if now - s["created"] > SESSION_MAX or now - s["last"] > IDLE_MAX:
            self.sessions.pop(token, None)
            self._log("web_session_expired", {"user": s["user"]})
            return None
        s["last"] = now
        return s

    def logout(self, token: str | None) -> None:
        s = self.sessions.pop(token or "", None)
        if s:
            self._log("web_logout", {"user": s["user"]})
