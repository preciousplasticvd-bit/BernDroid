"""Découverte et identification des appareils (adb + fastboot), lecture seule."""

from __future__ import annotations

from . import ops, tools
from .audit import AuditLog
from .device import Device, from_adb, from_fastboot
from .engines import adb as adb_engine
from .engines import fastboot as fb_engine


def list_raw(audit: AuditLog | None = None) -> tuple[list[dict], list[str]]:
    """[{serial, state, attrs, transport}], [avertissements]."""
    found, warnings = [], []
    for transport, op, parser in (("adb", "adb.devices", adb_engine.parse_devices),
                                  ("fastboot", "fastboot.devices", fb_engine.parse_devices)):
        try:
            res = ops.execute(op, audit=audit)
        except tools.ToolMissing as exc:
            warnings.append(str(exc))
            continue
        if not res.ok and not res.stdout:
            warnings.append(f"{transport} : {res.stderr.strip() or 'échec'}")
            continue
        for d in parser(res.stdout):
            found.append({**d, "transport": transport})
    return found, warnings


def identify(entry: dict, audit: AuditLog | None = None) -> Device:
    serial, transport = entry["serial"], entry["transport"]
    if transport == "fastboot":
        res = ops.execute("fastboot.getvar_all", serial, audit=audit)
        return from_fastboot(serial, entry["attrs"], fb_engine.parse_getvar(res.stderr + res.stdout))
    props = None
    if entry["state"] == "device":
        res = ops.execute("adb.getprop", serial, audit=audit)
        if res.ok:
            props = adb_engine.parse_getprop(res.stdout)
    return from_adb(serial, entry["state"], entry["attrs"], props)


def discover(audit: AuditLog | None = None) -> tuple[list[Device], list[str]]:
    raw, warnings = list_raw(audit)
    return [identify(e, audit) for e in raw], warnings
