"""Localisation et exécution des outils externes (adb, fastboot).

Jamais de shell : les arguments sont toujours une liste. Chaque appel a un délai maximal.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass

ENV_OVERRIDE = {"adb": "BERNDROID_ADB", "fastboot": "BERNDROID_FASTBOOT", "apksigner": "BERNDROID_APKSIGNER",
                "scrcpy": "BERNDROID_SCRCPY"}
DEFAULT_TIMEOUT = 20.0


class ToolMissing(RuntimeError):
    pass


@dataclass(frozen=True)
class Result:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def find_tool(name: str) -> str:
    override = os.environ.get(ENV_OVERRIDE.get(name, ""), "")
    if override:
        if os.path.isfile(override) and os.access(override, os.X_OK):
            return override
        raise ToolMissing(f"{name}: {ENV_OVERRIDE[name]}={override!r} n'est pas un exécutable")
    path = shutil.which(name)
    if not path and name == "scrcpy":
        path = _scrcpy_home()
    if not path:
        if name == "scrcpy":
            raise ToolMissing("scrcpy introuvable : binaire officiel (github.com/Genymobile/scrcpy) dans "
                              "~/scrcpy-linux-x86_64-vX.Y/, ou $BERNDROID_SCRCPY")
        raise ToolMissing(f"{name} introuvable (paquet Debian : apt install {name})")
    return path


def _scrcpy_home() -> str | None:
    """Le plus récent des ~/scrcpy-linux-x86_64-v*/scrcpy (binaire officiel, absent de Debian 13)."""
    import glob
    import re

    def key(p: str):
        m = re.search(r"-v(\d+(?:\.\d+)*)/scrcpy$", p)
        return tuple(int(x) for x in m.group(1).split(".")) if m else ()
    found = [p for p in glob.glob(os.path.expanduser("~/scrcpy-linux-x86_64-v*/scrcpy")) if os.access(p, os.X_OK)]
    return max(found, key=key) if found else None


def tool_env(tool: str) -> dict | None:
    """scrcpy utilise toujours l'adb de BernDroid (Debian, B-3), jamais l'adb embarqué : variable ADB."""
    if tool != "scrcpy":
        return None
    env = dict(os.environ)
    env["ADB"] = find_tool("adb")
    return env


def run(tool: str, args: list[str], timeout: float = DEFAULT_TIMEOUT, binary: bool = False) -> Result:
    """binary=True : stdout en octets (ex. capture d'écran PNG)."""
    import time

    argv = [find_tool(tool), *args]
    start = time.monotonic()
    try:
        if binary:
            proc = subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                                  env=tool_env(tool))
            return Result(tuple(argv), proc.returncode, proc.stdout,
                          proc.stderr.decode("utf-8", "replace"), time.monotonic() - start)
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL, errors="replace", env=tool_env(tool),
        )
        rc, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        rc = -1
        out = exc.stdout if isinstance(exc.stdout, str) else ""
        err = f"délai dépassé ({timeout:.0f} s)"
    return Result(tuple(argv), rc, out, err, time.monotonic() - start)


def spawn(tool: str, args: list[str], log_path: str) -> subprocess.Popen:
    """Programme de longue durée (scrcpy) : pas de shell, sortie dans un fichier journal local."""
    argv = [find_tool(tool), *args]
    log = open(log_path, "ab")
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                            env=tool_env(tool), start_new_session=True)


def version(tool: str) -> str:
    """Première ligne de version, ou un message d'absence."""
    try:
        res = run(tool, ["--version"], timeout=5)
    except ToolMissing as exc:
        return f"absent ({exc})"
    text = (res.stdout or res.stderr).strip().splitlines()
    return text[0] if text else "version inconnue"
