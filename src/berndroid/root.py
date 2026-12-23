"""Root (décision B-8) : détection par « su -c id » et usage de su par les opérations de fichiers.

- Détection : `su.id` (le premier appel fait apparaître une demande Magisk sur l'écran du téléphone).
  Résultat gardé dans <état>/root.json par appareil ; `refresh=True` pour redemander.
- `adb root` n'est jamais lancé : on signale seulement qu'il serait possible (`ro.debuggable=1`).
- su n'est utilisé qu'en GOD (lecture) ou GOD + ULTRA (écriture), sur un appareil `lab` / `owned` ;
  le moteur le vérifie aussi (opérations `su.*` : niveau GOD/ULTRA, jamais sur client).
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from .audit import state_dir
from .levels import Level
from .registry import Kind

MAGISK_HINT = ("si une fenêtre Magisk (ou KernelSU) s'affiche sur le téléphone, choisis « Autoriser » "
               "(idéalement « pour toujours » pour le shell)")


def _path():
    return state_dir() / "root.json"


def _load() -> dict:
    p = _path()
    return json.loads(p.read_text()) if p.exists() else {}


def _save(data: dict) -> None:
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p.with_suffix(".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2)
    os.replace(p.with_suffix(".tmp"), p)


def classify(rc: int, out: str, err: str) -> tuple[bool, str]:
    text = f"{out}\n{err}"
    if rc == 0 and "uid=0" in out:
        return True, "oui (su)"
    if rc == -1 and "délai" in err:
        return False, "pas de réponse de su : demande Magisk non acceptée à temps ? " + MAGISK_HINT
    if "not found" in text or "inaccessible" in text or "No such file" in text:
        return False, "non (su absent)"
    if "denied" in text.lower() or "refus" in text.lower() or rc == 13:
        # Magisk refuse aussi tout seul si personne ne répond à sa fenêtre (10 s par défaut)
        return False, ("refusé sur le téléphone : demande Magisk refusée ou restée sans réponse ; "
                       "relance avec --refresh et " + MAGISK_HINT)
    return False, f"non (code {rc})"


def detect(t, refresh: bool = False) -> dict:
    data = _load()
    if not refresh and t.serial in data:
        return data[t.serial]
    res = t.run("su.id")
    ok, detail = classify(res.returncode, res.stdout, res.stderr)
    entry = {"su": ok, "detail": detail, "checked": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "adb_root_possible": t.device.raw.get("ro.debuggable") == "1"}
    data[t.serial] = entry
    _save(data)
    return entry


def label(entry: dict | None) -> str:
    if not entry:
        return "inconnu (« berndroid root-status SÉRIE »)"
    s = entry["detail"]
    if not entry["su"] and entry.get("adb_root_possible"):
        s += " ; « adb root » possible (build débogable : option « root adb » dans les options pour développeurs)"
    return s


def cached(serial: str) -> dict | None:
    return _load().get(serial)


def usable(t, write: bool = False) -> bool:
    """su utilisable pour cette cible : GOD (lecture) / ULTRA (écriture), lab ou owned, root détecté."""
    if t.privileges is None:
        return False
    eff = t.privileges.level_for(t.serial)
    if eff < (Level.ULTRA if write else Level.GOD):
        return False
    entry, why = t.registry.check(t.serial, t.device.identity())
    if why or entry is None or entry.kind not in (Kind.LAB, Kind.OWNED):
        return False
    return bool(detect(t).get("su"))
