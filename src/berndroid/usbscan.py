"""Appareils Android vus en USB mais absents d'adb et de fastboot (D3).

Lecture de /sys/bus/usb/devices uniquement : aucune commande n'est envoyée à l'appareil.
"""

from __future__ import annotations

import os
from pathlib import Path

ANDROID_VENDORS = {
    "18d1": "Google", "04e8": "Samsung", "22b8": "Motorola", "2717": "Xiaomi", "12d1": "Huawei",
    "2a70": "OnePlus", "0bb4": "HTC", "1004": "LG", "0fce": "Sony", "2ae5": "Fairphone",
    "19d2": "ZTE", "0e8d": "MediaTek", "05c6": "Qualcomm", "17ef": "Lenovo", "1949": "Amazon",
    "2d95": "vivo", "22d9": "OPPO", "1bbb": "TCL/Alcatel", "0b05": "ASUS", "29a9": "Nothing",
}
# Interfaces typiques d'un téléphone : MTP/PTP (06), ou adb/fastboot (ff/42).
PHONE_IFACES = {("06", None), ("ff", "42")}


def _read(p: Path) -> str | None:
    try:
        return p.read_text().strip()
    except OSError:
        return None


def scan(root: Path | None = None) -> list[dict]:
    root = root or Path(os.environ.get("BERNDROID_SYSFS", "/sys")) / "bus" / "usb" / "devices"
    found = []
    if not root.exists():
        return found
    for dev in sorted(root.iterdir()):
        vendor = _read(dev / "idVendor")
        if not vendor or vendor.lower() not in ANDROID_VENDORS:
            continue
        ifaces = set()
        for iface in dev.glob(f"{dev.name}:*"):
            cls, sub = _read(iface / "bInterfaceClass"), _read(iface / "bInterfaceSubClass")
            if cls:
                ifaces.add((cls.lower(), (sub or "").lower()))
        phone = any(c == "06" for c, _ in ifaces) or ("ff", "42") in ifaces
        if not phone:
            continue
        found.append({"path": dev.name, "vendor": ANDROID_VENDORS[vendor.lower()],
                      "product": _read(dev / "product"), "serial": _read(dev / "serial"),
                      "mtp": any(c == "06" for c, _ in ifaces), "adb_iface": ("ff", "42") in ifaces})
    return found


def debug_off(known_serials: set[str], root: Path | None = None) -> list[dict]:
    """Appareils Android en USB dont le numéro de série n'est connu ni d'adb ni de fastboot."""
    return [d for d in scan(root) if not d["serial"] or d["serial"] not in known_serials]
