"""D5 : écran (MASTER_BRIEF §3.7) — capture, miroir, contrôle, enregistrement via scrcpy.

scrcpy est lancé par le moteur (opérations `scrcpy.*`), avec l'adb de BernDroid (variable ADB).
Une session par appareil ; l'état est dans <état>/screens.json, l'arrêt est audité avec la durée.
"""

from __future__ import annotations

import json
import os
import re
import signal
import time
from datetime import datetime, timezone
from pathlib import Path

from . import tools
from .audit import state_dir
from .target import Target, TargetError

MODES = {"mirror": "scrcpy.mirror", "control": "scrcpy.control", "record": "scrcpy.record"}
NEEDS_CONTROL = ("turn_screen_off", "stay_awake")   # options refusées par scrcpy avec --no-control
MIN_SCRCPY = (2, 0)          # --video-bit-rate et --no-playback arrivent avec scrcpy 2.0


def _safe(serial: str) -> str:
    return "".join(c for c in serial if c.isalnum()) or "inconnu"


def _sessions_path() -> Path:
    return state_dir() / "screens.json"


def _load() -> dict:
    p = _sessions_path()
    return json.loads(p.read_text()) if p.exists() else {}


def _save(data: dict) -> None:
    p = _sessions_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p.with_suffix(".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2)
    os.replace(p.with_suffix(".tmp"), p)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    try:
        if Path(f"/proc/{pid}/stat").read_text().split(")", 1)[1].split()[0] == "Z":
            os.waitpid(pid, os.WNOHANG) if _is_child(pid) else None
            return False                                   # zombie : terminé
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return True
    return b"scrcpy" in cmd or b"fake" in cmd


def _is_child(pid: int) -> bool:
    try:
        return int(Path(f"/proc/{pid}/stat").read_text().split(")", 1)[1].split()[1]) == os.getpid()
    except (OSError, ValueError, IndexError):
        return False


def sessions() -> dict:
    """Sessions encore vivantes (les autres sont retirées)."""
    data = _load()
    live = {s: v for s, v in data.items() if _alive(v["pid"])}
    if live != data:
        _save(live)
    return live


def scrcpy_version() -> tuple[int, ...] | None:
    m = re.search(r"scrcpy (\d+(?:\.\d+)*)", tools.version("scrcpy"))
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def screenshot(t: Target) -> Path:
    res = t.run("adb.screenshot")
    if not res.ok or not res.stdout.startswith(b"\x89PNG"):
        raise TargetError("capture d'écran impossible" + (f" : {res.stderr.strip()[:120]}" if res.stderr else ""))
    d = state_dir() / "screenshots" / _safe(t.serial)
    d.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path, n = d / f"{stamp}.png", 1
    while path.exists():                      # deux captures dans la même seconde
        n += 1
        path = d / f"{stamp}-{n}.png"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(res.stdout)
    return path


def start(t: Target, mode: str, opts: dict | None = None) -> dict:
    if mode not in MODES:
        raise TargetError(f"mode inconnu : {mode} ({', '.join(MODES)})")
    if t.serial in sessions():
        raise TargetError(f"une session écran est déjà ouverte sur {t.serial} : « berndroid screen stop »")
    v = scrcpy_version()
    if v is None or v < MIN_SCRCPY:
        raise TargetError(f"scrcpy {'.'.join(map(str, MIN_SCRCPY))} ou plus récent requis "
                          f"(trouvé : {tools.version('scrcpy')})")
    needs_control = sorted(k for k in NEEDS_CONTROL if (opts or {}).get(k))
    if mode != "control" and needs_control:   # scrcpy refuse sinon : « … if control is disabled »
        raise TargetError(f"{', '.join(needs_control)} : seulement en mode « control » "
                          "(scrcpy les refuse quand le contrôle est désactivé)")
    params = {"opts": opts or {}}
    record = None
    if mode == "record":
        d = state_dir() / "recordings" / _safe(t.serial)
        d.mkdir(parents=True, exist_ok=True)
        record = str(d / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".mp4"))
        params["rec"] = record
    proc = t.run(MODES[mode], params=params)
    time.sleep(0.3)
    if proc.poll() is not None:
        raise TargetError(f"scrcpy s'est arrêté tout de suite (code {proc.returncode}) : voir "
                          f"{state_dir() / 'screens' / (_safe(t.serial) + '.log')}")
    data = _load()
    data[t.serial] = {"pid": proc.pid, "mode": mode, "record": record,
                      "started": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    _save(data)
    return data[t.serial]


def stop(serial: str, audit=None, actor: dict | None = None) -> dict | None:
    data = _load()
    s = data.pop(serial, None)
    if s is None:
        return None
    if _alive(s["pid"]):
        try:
            os.killpg(s["pid"], signal.SIGTERM)
        except ProcessLookupError:
            pass
        for _ in range(30):
            if not _alive(s["pid"]):
                break
            time.sleep(0.1)
    _save(data)
    duration = round((datetime.now(timezone.utc) - datetime.fromisoformat(s["started"])).total_seconds())
    if audit is not None:
        audit.append("screen_stop", {"serial": serial, "mode": s["mode"], "duration_s": duration,
                                     "record": s.get("record"), **(actor or {})})
    s["duration_s"] = duration
    return s


