import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))
FIX = ROOT / "fixtures"


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """Installe un faux adb et un faux fastboot ; renvoie le dossier des sorties."""
    d = tmp_path / "fake"
    d.mkdir()
    for tool in ("adb", "fastboot", "apksigner", "scrcpy"):
        exe = d / tool
        exe.write_text(f"#!{sys.executable}\n" + (FIX / "fake_tool.py").read_text())
        exe.chmod(0o755)
        monkeypatch.setenv(f"BERNDROID_{tool.upper()}", str(exe))
    monkeypatch.setenv("BERNDROID_FAKE_DIR", str(d))
    monkeypatch.setenv("BERNDROID_STATE", str(tmp_path / "state"))
    shutil.copy(FIX / "adb-devices.txt", d / "adb-devices.txt")
    shutil.copy(FIX / "adb-getprop-samsung.txt", d / "adb-getprop.txt")
    shutil.copy(FIX / "fastboot-devices.txt", d / "fastboot-devices.txt")
    shutil.copy(FIX / "fastboot-getvar-tundra.txt", d / "fastboot-getvar.txt")
    shutil.copytree(FIX / "g84", d / "g84")
    shutil.copytree(FIX / "d4", d / "d4")
    shutil.copytree(FIX / "d65", d / "d65")
    shutil.copytree(FIX / "d5", d / "d5")
    shutil.copytree(FIX / "idle", d / "idle")
    shutil.copytree(FIX / "net", d / "net")
    return d
