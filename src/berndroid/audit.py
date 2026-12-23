"""Journal d'audit JSONL chaîné par SHA-256 (décision B-9).

Chaque ligne porte le hachage de la précédente ; toute modification casse la chaîne.
Emplacement : $BERNDROID_STATE/audit.jsonl, sinon $XDG_STATE_HOME/berndroid/, sinon
~/.local/state/berndroid/.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def state_dir() -> Path:
    if os.environ.get("BERNDROID_STATE"):
        return Path(os.environ["BERNDROID_STATE"])
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "berndroid"


def _digest(prev: str, body: dict) -> str:
    canon = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((prev + canon).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path | None = None):
        self.path = path or state_dir() / "audit.jsonl"

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def append(self, event: str, data: dict) -> dict:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        prev = self._last_hash()
        body = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "event": event, "data": data, "prev": prev}
        record = {**body, "hash": _digest(prev, body)}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    def verify(self) -> tuple[bool, int, str]:
        """(valide, nombre de lignes, message)."""
        if not self.path.exists():
            return True, 0, "journal vide"
        prev, n = GENESIS, 0
        with self.path.open(encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                rec = json.loads(line)
                body = {k: rec[k] for k in ("ts", "event", "data", "prev")}
                if rec["prev"] != prev or _digest(prev, body) != rec["hash"]:
                    return False, n, f"chaîne rompue à la ligne {n}"
                prev = rec["hash"]
        return True, n, "chaîne intacte"
