"""Identité d'un appareil et matrice de capacités (MASTER_BRIEF §3.1, §4.5).

La matrice ne suppose rien : une capacité inconnue vaut None, pas False.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from . import redact


@dataclass
class Device:
    serial: str
    transport: str                     # "adb" ou "fastboot"
    state: str                         # device, unauthorized, offline, recovery, sideload, fastboot…
    manufacturer: str | None = None
    brand: str | None = None
    model: str | None = None
    codename: str | None = None
    sku: str | None = None
    android_version: str | None = None
    fingerprint_android: str | None = None   # version annoncée par l'empreinte (peut être celle d'origine)
    rom: str | None = None                   # None : aucune ROM custom détectée
    rom_version: str | None = None
    rom_release_type: str | None = None
    rom_certain: bool | None = None          # False : marqueur à confirmer ou simple indice
    rom_evidence: str | None = None
    sdk: str | None = None
    build_id: str | None = None
    fingerprint: str | None = None
    security_patch: str | None = None
    bootloader_version: str | None = None
    bootloader_locked: bool | None = None
    verified_boot: str | None = None    # green, yellow, orange, red (ro.boot.verifiedbootstate)
    secure_boot: bool | None = None
    frp: str | None = None
    current_slot: str | None = None
    slot_count: int | None = None
    usb: str | None = None
    raw: dict[str, str] = field(default_factory=dict)
    capabilities: dict[str, bool | None] = field(default_factory=dict)

    def to_dict(self, *, redacted: bool = True, include_raw: bool = False) -> dict:
        d = asdict(self)
        if not include_raw:
            d.pop("raw")
        elif redacted:
            d["raw"] = redact.redact_mapping(self.raw)
        if redacted:
            d["serial"] = redact.mask_serial(self.serial)
        return d

    def identity(self) -> dict[str, str | None]:
        """Champs comparés à l'enrôlement (registry.IDENTITY_KEYS)."""
        # en fastboot, « product » est le nom de code, pas le modèle commercial vu sous Android
        return {"manufacturer": self.manufacturer, "model": None if self.transport == "fastboot" else self.model,
                "codename": self.codename, "sku": self.sku}

    def system_label(self) -> str:
        """« LineageOS 23.2 NIGHTLY (Android 16) », « Android 16 », ou « Android 15 ? (empreinte) »."""
        if self.android_version:
            android = f"Android {self.android_version}"
        elif self.fingerprint_android:
            android = f"Android {self.fingerprint_android} ? (empreinte)"
        else:
            android = "Android ?"
        if not self.rom:
            return android
        name = " ".join(x for x in (self.rom, self.rom_version, self.rom_release_type) if x)
        if not self.rom_certain:
            name += " (à confirmer)"
        return f"{name} ({android})"

    def label(self) -> str:
        name = " ".join(x for x in (self.manufacturer, self.model) if x) or "appareil inconnu"
        return f"{name} ({self.codename})" if self.codename and self.codename != self.model else name


def fingerprint_android(fingerprint: str | None) -> str | None:
    """fabricant/produit/appareil:VERSION/BUILD/... → VERSION."""
    if fingerprint and fingerprint.count(":") >= 2:
        return fingerprint.split(":", 1)[1].split("/", 1)[0] or None
    return None


# ROM custom : (nom, propriétés de version, propriété du type de build, marqueur confirmé sur appareil réel).
# Les ROM dérivées de LineageOS (/e/OS, crDroid) ont aussi ro.lineage.* : elles passent avant.
_ROM_MARKERS = (
    ("/e/OS", ("ro.elineage.version", "ro.e.version"), None, False),
    ("crDroid", ("ro.crdroid.version", "ro.crdroid.build.version"), None, False),
    ("CalyxOS", ("ro.calyxos.version",), None, False),
    ("LineageOS", ("ro.lineage.build.version", "ro.lineage.version", "ro.cm.version"),
     "ro.lineage.releasetype", True),     # vérifié sur le moto g84 (2026-12-15)
)


def detect_rom(props: dict[str, str] | None) -> dict | None:
    """ROM custom d'après les propriétés. None si aucun marqueur ni indice.

    Renvoie {rom, version, release_type, certain, evidence}. `certain` vaut False pour un
    marqueur pas encore vérifié sur un appareil réel, ou pour un simple indice (userdebug).
    """
    p = props or {}
    for name, version_keys, type_key, certain in _ROM_MARKERS:
        for key in version_keys:
            if p.get(key):
                return {"rom": name, "version": p[key],
                        "release_type": p.get(type_key) if type_key else None,
                        "certain": certain, "evidence": f"{key} = {p[key]}"}
    # GrapheneOS n'a aucune propriété à son nom (vérifié sur un Pixel 7, 2026-12-15). Marqueurs retenus :
    # Pixel Google, bootloader verrouillé avec la clé de GrapheneOS (verifiedbootstate « yellow »,
    # le stock Google est « green ») et numéro de version AAAAMMJJNN dans ro.build.display.id
    # (le stock Google y met l'identifiant du build, ex. CP2A.260705.006).
    display = p.get("ro.build.display.id", "")
    if (p.get("ro.product.brand", "").lower() == "google" and p.get("ro.boot.verifiedbootstate") == "yellow"
            and re.fullmatch(r"20\d{8}", display)):
        return {"rom": "GrapheneOS", "version": display, "release_type": None, "certain": True,
                "evidence": f"ro.build.display.id = {display}, ro.boot.verifiedbootstate = yellow"}
    if p.get("ro.boot.verifiedbootstate") == "yellow":
        return {"rom": "ROM custom probable", "version": None, "release_type": None, "certain": False,
                "evidence": "ro.boot.verifiedbootstate = yellow (verrouillé avec une clé personnelle)"}
    for key in ("ro.build.type", "ro.build.flavor"):
        v = p.get(key, "")
        if v == "userdebug" or v.endswith("-userdebug") or v == "eng" or v.endswith("-eng"):
            return {"rom": "ROM custom probable", "version": None, "release_type": None,
                    "certain": False, "evidence": f"{key} = {v}"}
    return None


def _apply_rom(dev: "Device", props: dict[str, str] | None) -> None:
    r = detect_rom(props)
    if r:
        dev.rom, dev.rom_version, dev.rom_release_type = r["rom"], r["version"], r["release_type"]
        dev.rom_certain, dev.rom_evidence = r["certain"], r["evidence"]


def _yes(value: str | None) -> bool | None:
    if value is None or value == "":
        return None
    return value.strip().lower() in ("yes", "1", "true")


def from_adb(serial: str, state: str, attrs: dict[str, str], props: dict[str, str] | None) -> Device:
    p = props or {}
    dev = Device(
        serial=serial, transport="adb", state=state,
        manufacturer=p.get("ro.product.manufacturer"), brand=p.get("ro.product.brand"),
        model=p.get("ro.product.model") or attrs.get("model"),
        codename=p.get("ro.product.device") or attrs.get("device"),
        android_version=p.get("ro.build.version.release"), sdk=p.get("ro.build.version.sdk"),
        build_id=p.get("ro.build.id"), fingerprint=p.get("ro.build.fingerprint"),
        fingerprint_android=fingerprint_android(p.get("ro.build.fingerprint")),
        security_patch=p.get("ro.build.version.security_patch"),
        bootloader_version=p.get("ro.bootloader"),
        current_slot=(p.get("ro.boot.slot_suffix") or "").lstrip("_") or None,
        usb=attrs.get("usb"), raw=dict(p),
    )
    vbstate = p.get("ro.boot.vbmeta.device_state") or p.get("ro.boot.flash.locked")
    dev.verified_boot = p.get("ro.boot.verifiedbootstate") or None
    if vbstate in ("locked", "1"):
        dev.bootloader_locked = True
    elif vbstate in ("unlocked", "0"):
        dev.bootloader_locked = False
    elif dev.verified_boot in ("green", "yellow"):   # yellow : verrouillé avec une clé personnelle
        dev.bootloader_locked = True
    elif dev.verified_boot == "orange":              # orange : déverrouillé
        dev.bootloader_locked = False
    _apply_rom(dev, p)
    dev.capabilities = capabilities(dev)
    return dev


def from_fastboot(serial: str, attrs: dict[str, str], getvar: dict[str, str] | None) -> Device:
    g = getvar or {}
    locked = None
    secstate = g.get("securestate") or ""
    if g.get("unlocked") in ("yes", "no"):
        locked = g["unlocked"] == "no"
    elif secstate.startswith("flashing_"):
        locked = secstate == "flashing_locked"
    fingerprint = g.get("ro.build.fingerprint")
    # En fastboot, seule l'empreinte donne une version ; une ROM custom peut garder celle d'origine
    # (LineageOS 23.2 / Android 16 sur le g84 annonce « 15 ») : jamais présentée comme certaine.
    slot_count = g.get("slot-count")
    dev = Device(
        serial=serial, transport="fastboot", state="fastboot",
        manufacturer=g.get("manufacturer") or _guess_manufacturer(g),
        model=g.get("product"), codename=g.get("product"), sku=g.get("sku"),
        android_version=None, fingerprint_android=fingerprint_android(fingerprint), fingerprint=fingerprint,
        bootloader_version=g.get("version-bootloader"),
        bootloader_locked=locked, secure_boot=_yes(g.get("secure")),
        frp=g.get("frp-state"), current_slot=g.get("current-slot") or None,
        slot_count=int(slot_count) if slot_count and slot_count.isdigit() else None,
        usb=attrs.get("usb"), raw=dict(g),
    )
    dev.capabilities = capabilities(dev)
    return dev


def _guess_manufacturer(g: dict[str, str]) -> str | None:
    fp = (g.get("ro.build.fingerprint") or "").lower()
    if fp.startswith("motorola/") or g.get("version-bootloader", "").startswith("MBM-"):
        return "motorola"
    return fp.split("/", 1)[0] or None if fp else None


def capabilities(dev: Device) -> dict[str, bool | None]:
    adb_ready = dev.transport == "adb" and dev.state == "device"
    in_fastboot = dev.transport == "fastboot"
    ab = None
    if dev.slot_count is not None:
        ab = dev.slot_count >= 2
    elif dev.raw.get("ro.boot.slot_suffix") or dev.raw.get("ro.build.ab_update"):
        ab = True
    elif dev.transport == "adb" and dev.raw:
        ab = False
    return {
        "adb_shell": adb_ready,
        "adb_needs_authorization": dev.transport == "adb" and dev.state == "unauthorized",
        "fastboot_getvar": in_fastboot,
        "ab_slots": ab,
        "bootloader_unlocked": None if dev.bootloader_locked is None else not dev.bootloader_locked,
        "frp_active": None if dev.frp is None else not dev.frp.startswith("no protection"),
        "root": None,  # pas détecté en D1 (B-8)
    }
