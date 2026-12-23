"""Diagnostic d'un appareil (D3) : mesures en lecture seule, recommandations appuyées sur les mesures."""

from __future__ import annotations

from datetime import datetime, timezone

from . import __version__, discovery, ops, tools
from .audit import AuditLog
from .engines import diag
from .levels import Level
from .registry import Registry

STORAGE_PATHS = tuple(a for a in ops.REGISTRY["adb.storage"].args if a.startswith("/"))
QUICK = ("battery", "thermal", "storage", "memory", "uptime")
FULL = QUICK + ("cpu", "packages", "top")


class DiagnosticError(RuntimeError):
    pass


def _measure(name: str, run) -> tuple[object | None, str | None]:
    """run(op) -> texte. Renvoie (mesure, raison d'indisponibilité)."""
    try:
        if name == "battery":
            v = diag.parse_battery(run("adb.battery"))
        elif name == "thermal":
            v = diag.parse_thermal(run("adb.thermal"))
        elif name == "storage":
            v = diag.parse_df(run("adb.storage"), STORAGE_PATHS)
        elif name == "memory":
            v = diag.parse_meminfo(run("adb.memory"))
        elif name == "uptime":
            v = diag.parse_uptime(run("adb.uptime"))
        elif name == "cpu":
            v = diag.parse_cpuinfo(run("adb.cpu"))
        elif name == "packages":
            v = {"total": diag.count_packages(run("adb.packages_all")),
                 "system": diag.count_packages(run("adb.packages_system")),
                 "user": diag.count_packages(run("adb.packages_user"))}
        elif name == "top":
            v = diag.parse_top(run("adb.top"))
        elif name == "crashes":
            v = diag.parse_crashes(run("adb.crashes"))
        else:
            raise ValueError(name)
    except ops.OperationRefused as exc:
        return None, str(exc)
    except _ToolFailed as exc:
        return None, str(exc)
    if not v:
        return None, "sortie vide ou format non reconnu"
    return v, None


class _ToolFailed(RuntimeError):
    pass


def run(serial: str, *, full: bool = False, level: Level = Level.NORMAL,
        registry: Registry | None = None, privileges=None, audit: AuditLog | None = None,
        actor: dict | None = None) -> dict:
    raw, _ = discovery.list_raw(audit)
    entry = next((e for e in raw if e["serial"] == serial), None)
    if entry is None:
        raise DiagnosticError(f"appareil {serial} non détecté")
    if entry["transport"] != "adb" or entry["state"] != "device":
        raise DiagnosticError(f"{serial} : diagnostic possible seulement en adb autorisé (état : {entry['state']})")
    dev = discovery.identify(entry, audit)
    registry = registry or Registry()
    # refus immédiat et audité si l'appareil n'est pas enrôlé
    ops.authorize("adb.battery", serial, level=level, registry=registry, identity=dev.identity(),
                  privileges=privileges, audit=audit)

    def run_op(name: str) -> str:
        res = ops.execute(name, serial, level=level, registry=registry, identity=dev.identity(),
                          privileges=privileges, audit=audit, actor=actor)
        if not res.ok:
            raise _ToolFailed(f"{name} : code {res.returncode} {res.stderr.strip()[:120]}")
        return res.stdout

    names = FULL if full else QUICK
    if full and level >= Level.ADVANCED:
        names = names + ("crashes",)
    measures, unavailable = {}, {}
    for name in names:
        value, why = _measure(name, run_op)
        if why:
            unavailable[name] = why
        else:
            measures[name] = value
    if full and level < Level.ADVANCED:
        unavailable["crashes"] = "demande --advanced (journaux pouvant contenir des données personnelles)"
    if full:
        soc = diag.soc_from_props(dev.raw)
        if soc:
            measures.setdefault("cpu", {}).update(soc)
            unavailable.pop("cpu", None)
        if (label := diag.soc_label(measures.get("cpu", {}))):
            measures["cpu"]["soc"] = label
    report = {
        "schema": "berndroid.diagnostic/1",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "kind": "full" if full else "quick",
        "level": level.name,
        "tools": {"berndroid": __version__, "adb": tools.version("adb")},
        "device": {"serial": serial, **dev.identity(), "android": dev.android_version,
                   "system": dev.system_label(), "rom": dev.rom, "rom_version": dev.rom_version,
                   "rom_release_type": dev.rom_release_type, "rom_certain": dev.rom_certain,
                   "rom_evidence": dev.rom_evidence, "fingerprint_android": dev.fingerprint_android,
                   "sdk": dev.sdk, "build": dev.build_id, "security_patch": dev.security_patch,
                   "verified_boot": dev.verified_boot},
        "measures": measures,
        "unavailable": unavailable,
    }
    report["recommendations"] = recommend(report)
    if audit is not None:
        audit.append("diagnostic", {"serial": serial, "kind": report["kind"],
                                    "measures": sorted(measures), "unavailable": sorted(unavailable),
                                    **(actor or {})})
    return report


def recommend(report: dict) -> list[dict]:
    """Constats simples, chacun appuyé sur une mesure (« evidence »)."""
    m = report.get("measures", {})
    out: list[dict] = []

    def add(severity: str, text: str, evidence: str) -> None:
        out.append({"severity": severity, "text": text, "evidence": evidence})

    b = m.get("battery", {})
    if b.get("health") and b["health"] != "bonne":
        add("attention", "Santé de la batterie signalée comme non bonne.", f"health = {b['health']}")
    if (c := b.get("capacity_pct")) is not None and c < 80:
        add("attention", "Batterie usée : capacité réelle nettement sous l'origine.", f"{c} % de la capacité d'origine")
    if (t := b.get("temperature_c")) is not None and t >= 45:
        add("attention", "Batterie chaude.", f"température batterie = {t} °C")
    for s in m.get("thermal", []):
        if s["type"] in ("surface", "batterie") and s["celsius"] >= 45:
            add("attention", f"Capteur {s['name']} chaud.", f"{s['celsius']} °C")
        if s["throttling"] > 0:
            add("info", f"Limitation thermique active ({s['name']}).", f"mStatus = {s['throttling']}")
    for d in m.get("storage", []):
        if d.get("used_pct") is not None and d["used_pct"] >= 90:
            add("attention", f"Stockage presque plein ({d['mount']}).", f"{d['used_pct']} % utilisés, {d['free_mb']} Mo libres")
        elif d.get("used_pct") is not None and d["used_pct"] >= 80:
            add("info", f"Stockage chargé ({d['mount']}).", f"{d['used_pct']} % utilisés")
    mem = m.get("memory", {})
    if (a := mem.get("available_pct")) is not None and a < 10:
        add("info", "Peu de mémoire disponible au moment de la mesure.", f"{a} % disponibles")
    up = m.get("uptime", {})
    if (d := up.get("days")) is not None and d >= 30:
        add("info", "Appareil allumé depuis longtemps ; un redémarrage peut aider.", f"{d} jours")
    c = m.get("crashes", {})
    if c.get("java_crashes") or c.get("native_crashes"):
        add("info", "Plantages récents dans le journal.",
            f"{c.get('java_crashes', 0)} Java, {c.get('native_crashes', 0)} natifs")
    dev = report.get("device", {})
    if dev.get("verified_boot") == "orange":
        add("info", "Bootloader déverrouillé.", "ro.boot.verifiedbootstate = orange")
    if dev.get("rom"):
        sure = "" if dev.get("rom_certain") else " (à confirmer)"
        add("info", f"ROM custom : {dev.get('system') or dev['rom']}{sure}.", dev.get("rom_evidence") or dev["rom"])
    fa, real = dev.get("fingerprint_android"), dev.get("android")
    if fa and real and fa != real:
        add("info", f"Empreinte d'origine conservée : elle annonce Android {fa}, le système est Android {real}.",
            f"ro.build.fingerprint (:{fa}/) ≠ ro.build.version.release ({real})")
    return out
