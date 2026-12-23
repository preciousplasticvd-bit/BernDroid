"""Masquage des identifiants sensibles dans les sorties exportées (MASTER_BRIEF §10)."""

from __future__ import annotations

import re

# Clés getprop / getvar dont la valeur n'est jamais exportée en clair.
SENSITIVE_KEYS = {
    "imei", "imei2", "meid", "iccid", "uid", "cid", "serialno", "battid", "pcb-part-no",
    "ro.serialno", "ro.boot.serialno", "ril.serialnumber", "persist.radio.imei",
    "persist.radio.imei1", "persist.radio.imei2", "ro.ril.oem.imei", "ro.boot.hardware.sku_serial",
}
SENSITIVE_HINTS = ("imei", "meid", "iccid", "serialno", "serial_no", "msisdn", "imsi", "macaddr", "mac_addr", "wifimac", "bt.mac")
_IMEI_RE = re.compile(r"(?<!\d)\d{14,16}(?!\d)")


def mask_serial(serial: str | None) -> str | None:
    if not serial:
        return serial
    if len(serial) <= 4:
        return "*" * len(serial)
    return f"{serial[:2]}…{serial[-2:]}"


def is_sensitive(key: str) -> bool:
    k = key.lower()
    return k in SENSITIVE_KEYS or any(h in k for h in SENSITIVE_HINTS)


def redact_value(value: str) -> str:
    return _IMEI_RE.sub("[masqué]", value)


def redact_mapping(data: dict[str, str]) -> dict[str, str]:
    out = {}
    for key, value in data.items():
        if is_sensitive(key):
            out[key] = "[masqué]" if value else value
        else:
            out[key] = redact_value(value) if isinstance(value, str) else value
    return out
