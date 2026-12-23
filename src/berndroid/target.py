"""Appareil cible d'une commande D4 : identification, puis opérations via le moteur (`ops.execute`)."""

from __future__ import annotations

from . import discovery, ops, tools
from . import params as P
from .audit import AuditLog
from .levels import Level
from .registry import Registry


class TargetError(RuntimeError):
    pass


class Target:
    def __init__(self, serial: str, *, level: Level = Level.NORMAL, registry: Registry | None = None,
                 privileges=None, audit: AuditLog | None = None, actor: dict | None = None):
        raw, _ = discovery.list_raw(audit)
        entry = next((e for e in raw if e["serial"] == serial), None)
        if entry is None:
            raise TargetError(f"appareil {serial} non détecté")
        if entry["transport"] != "adb" or entry["state"] != "device":
            raise TargetError(f"{serial} : possible seulement en adb autorisé (état : {entry['state']})")
        self.serial = serial
        self.device = discovery.identify(entry, audit)
        self.level, self.privileges, self.audit = level, privileges, audit
        self.actor = actor          # origine notée dans l'audit, ex. {"via": "web", "user": "user"}
        self.registry = registry or Registry()

    def run(self, op: str, *, params: dict | None = None, confirm=None,
            level: Level | None = None) -> tools.Result:
        """confirm : le nom tapé, ou une fonction (nom attendu, opération) → nom tapé."""
        if callable(confirm):
            confirm = confirm(self.expected_confirm(op, params), op)
        return ops.execute(op, self.serial, level=self.level if level is None else level,
                           registry=self.registry, identity=self.device.identity(),
                           privileges=self.privileges, audit=self.audit, params=params, confirm=confirm,
                           actor=self.actor)

    def text(self, op: str, **kw) -> str:
        res = self.run(op, **kw)
        if not res.ok:
            raise OpFailed(op, res)
        return res.stdout

    @staticmethod
    def expected_confirm(op: str, params: dict | None) -> str | None:
        o = ops.REGISTRY.get(op)
        if o is None or not o.confirm:
            return None
        raw = (params or {}).get(o.confirm)
        try:
            try:
                value = P.VALIDATORS[o.confirm](raw)
            except P.OutsideZone:     # hors zone : le moteur décidera selon GOD / ULTRA
                value = P.remote_path(raw, write=o.confirm == "wpath", anywhere=True)
            return P.confirm_name(o.confirm, value)
        except P.InvalidParam:
            return None          # le moteur refusera le paramètre


class OpFailed(RuntimeError):
    def __init__(self, op: str, res: tools.Result):
        msg = (res.stderr or res.stdout).strip().splitlines()
        super().__init__(f"{op} : code {res.returncode}" + (f", {msg[-1][:200]}" if msg else ""))
        self.result = res
