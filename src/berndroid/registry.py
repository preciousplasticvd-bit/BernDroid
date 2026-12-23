"""Registre des appareils enrôlés (décision B-5 : le « qui »).

Un appareil non enrôlé, expiré, ou dont l'identité a changé n'a droit qu'à l'identification,
quel que soit le niveau. Fichier : <état>/registry.json (droits 0600).
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta, timezone
from enum import StrEnum
from pathlib import Path

from .audit import state_dir

CLIENT_MAX_DAYS = 30
IDENTITY_KEYS = ("manufacturer", "model", "codename", "sku")


class Kind(StrEnum):
    LAB = "lab"        # appareil de test, sacrifiable
    OWNED = "owned"    # à user, à préserver
    CLIENT = "client"  # autorisation écrite, durée limitée


class EnrollmentError(ValueError):
    pass


@dataclass
class Entry:
    serial: str
    kind: Kind
    owner: str
    identity: dict[str, str | None]
    enrolled_at: str
    note: str = ""
    until: str | None = None  # AAAA-MM-JJ inclus
    extra: dict = field(default_factory=dict)

    def expired(self, today: date) -> bool:
        return self.until is not None and today > date.fromisoformat(self.until)


def _norm(v: str | None) -> str | None:
    return v.strip().lower() if isinstance(v, str) and v.strip() else None


def identity_mismatch(stored: dict, current: dict | None) -> list[str]:
    """Champs connus des deux côtés et différents."""
    if current is None:
        return ["identité inconnue"]
    out = []
    for k in IDENTITY_KEYS:
        a, b = _norm(stored.get(k)), _norm(current.get(k))
        if a and b and a != b:
            out.append(f"{k} : {stored.get(k)!r} enregistré, {current.get(k)!r} vu")
    return out


class Registry:
    def __init__(self, path: Path | None = None):
        self.path = path or state_dir() / "registry.json"
        self.entries: dict[str, Entry] = {}
        if self.path.exists():
            for d in json.loads(self.path.read_text(encoding="utf-8")).get("devices", []):
                d["kind"] = Kind(d["kind"])
                self.entries[d["serial"]] = Entry(**d)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {"devices": [asdict(e) for e in self.entries.values()]}
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    def enroll(self, serial: str, identity: dict, kind: Kind | str, owner: str,
               note: str = "", until: str | None = None, today: date | None = None) -> Entry:
        kind = Kind(kind)
        today = today or date.today()
        if not owner.strip():
            raise EnrollmentError("propriétaire obligatoire (--owner)")
        if not any(_norm(identity.get(k)) for k in IDENTITY_KEYS):
            raise EnrollmentError("identité de l'appareil inconnue : autorise d'abord le débogage USB "
                                  "ou passe en fastboot")
        if until is not None:
            try:
                end = date.fromisoformat(until)
            except ValueError:
                raise EnrollmentError(f"date invalide : {until!r} (format AAAA-MM-JJ)") from None
            if end < today:
                raise EnrollmentError("date de fin déjà passée")
        if kind is Kind.CLIENT:
            if until is None or not note.strip():
                raise EnrollmentError("client : --until et --note (référence de l'autorisation écrite) obligatoires")
            if date.fromisoformat(until) > today + timedelta(days=CLIENT_MAX_DAYS):
                raise EnrollmentError(f"client : {CLIENT_MAX_DAYS} jours au plus")
        entry = Entry(serial=serial, kind=kind, owner=owner.strip(), note=note.strip(), until=until,
                      identity={k: identity.get(k) for k in IDENTITY_KEYS},
                      enrolled_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        self.entries[serial] = entry
        self.save()
        return entry

    def unenroll(self, serial: str) -> bool:
        found = self.entries.pop(serial, None) is not None
        if found:
            self.save()
        return found

    def get(self, serial: str | None) -> Entry | None:
        return self.entries.get(serial) if serial else None

    def check(self, serial: str | None, identity: dict | None, today: date | None = None) -> tuple[Entry | None, str | None]:
        """(entrée, None) si l'appareil peut recevoir des opérations ; (entrée|None, raison) sinon."""
        entry = self.get(serial)
        if entry is None:
            return None, "appareil non enrôlé"
        if entry.expired(today or date.today()):
            return entry, f"enrôlement expiré le {entry.until}"
        diff = identity_mismatch(entry.identity, identity)
        if diff:
            return entry, "identité différente de l'enrôlement (" + "; ".join(diff) + ")"
        return entry, None
