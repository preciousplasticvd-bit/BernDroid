"""Rapports de diagnostic : enregistrement, historique, comparaison, export (D3).

Stockage local, non masqué : <état>/reports/<série>/<date>.json (droits 0600).
Exports (texte, JSON, CSV) : numéro de série masqué.
"""

from __future__ import annotations

import copy
import csv
import io
import json
import os
from pathlib import Path

from . import redact
from .audit import state_dir


def reports_dir(serial: str) -> Path:
    safe = "".join(c for c in serial if c.isalnum() or c in "-_.") or "inconnu"
    return state_dir() / "reports" / safe


def save(report: dict) -> Path:
    d = reports_dir(report["device"]["serial"])
    d.mkdir(parents=True, exist_ok=True)
    name = report["generated_at"].replace(":", "").replace("+0000", "Z")
    path = d / f"{name}-{report['kind']}.json"
    n = 1
    while path.exists():
        path = d / f"{name}-{report['kind']}-{n}.json"
        n += 1
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    return path


def history(serial: str) -> list[Path]:
    d = reports_dir(serial)
    return sorted(d.glob("*.json")) if d.exists() else []


# Rapports antérieurs au 2026-12-15 : /data était nommé d'après le point de montage affiché par df.
_OLD_DATA_MOUNTS = ("/storage/emulated/0/Android/obb",)


def load(path: Path) -> dict:
    r = json.loads(path.read_text(encoding="utf-8"))
    for d in r.get("measures", {}).get("storage", []):
        if "mounted_on" not in d and d.get("mount") in _OLD_DATA_MOUNTS:
            d["mounted_on"], d["mount"] = d["mount"], "/data"
    return r


def redacted(report: dict) -> dict:
    r = copy.deepcopy(report)
    r["device"]["serial"] = redact.mask_serial(r["device"]["serial"])
    return r


def flatten(report: dict) -> dict[str, object]:
    """Mesures à plat : « battery.level_pct » → 78, « storage./data.used_pct » → 22…"""
    out: dict[str, object] = {}
    m = report.get("measures", {})
    for k, v in m.get("battery", {}).items():
        out[f"battery.{k}"] = ", ".join(v) if isinstance(v, list) else v
    for s in m.get("thermal", []):
        out[f"thermal.{s['name']}"] = s["celsius"]
    for d in m.get("storage", []):
        for k in ("used_pct", "free_mb", "total_mb"):
            out[f"storage.{d['mount']}.{k}"] = d[k]
    for sec in ("memory", "uptime", "cpu", "packages", "crashes"):
        for k, v in m.get(sec, {}).items():
            if not isinstance(v, (dict, list)):
                out[f"{sec}.{k}"] = v
    return out


COMPARED = ("battery.level_pct", "battery.health", "battery.temperature_c", "battery.cycle_count",
            "battery.charge_counter_mah", "memory.available_pct", "uptime.days",
            "packages.total", "packages.user", "crashes.java_crashes")


def compare(before: dict, after: dict) -> list[dict]:
    a, b = flatten(before), flatten(after)
    keys = [k for k in COMPARED if k in a or k in b]
    keys += sorted(k for k in set(a) | set(b) if k.startswith(("storage.", "thermal.")) and k not in keys)
    rows = []
    for k in keys:
        x, y = a.get(k), b.get(k)
        delta = round(y - x, 1) if isinstance(x, (int, float)) and isinstance(y, (int, float)) else None
        if x != y:
            rows.append({"metric": k, "before": x, "after": y, "delta": delta})
    return rows


def to_json(report: dict) -> str:
    return json.dumps(redacted(report), ensure_ascii=False, indent=2)


def to_csv(report: dict) -> str:
    r = redacted(report)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["metric", "value"])
    for k in ("generated_at", "kind", "level"):
        w.writerow([k, r[k]])
    for k, v in r["device"].items():
        w.writerow([f"device.{k}", v])
    for k, v in flatten(r).items():
        w.writerow([k, v])
    for k, v in r.get("unavailable", {}).items():
        w.writerow([f"unavailable.{k}", v])
    return buf.getvalue()


def to_text(report: dict) -> str:
    r = redacted(report)
    d, m = r["device"], r["measures"]
    L = [f"Diagnostic {'complet' if r['kind'] == 'full' else 'rapide'} — {r['generated_at']}",
         f"Appareil : {d.get('manufacturer') or '?'} {d.get('model') or '?'} ({d.get('codename') or '?'}), "
         f"série {d['serial']}, {d.get('system') or 'Android ' + (d.get('android') or '?')}, "
         f"correctif {d.get('security_patch') or '?'}",
         f"Outils : BernDroid {r['tools']['berndroid']}, {r['tools']['adb']}", ""]
    if b := m.get("battery"):
        L.append(f"Batterie   : {b.get('level_pct', '?')} %, {b.get('status', '?')}, santé {b.get('health', '?')}, "
                 f"{b.get('temperature_c', '?')} °C, {b.get('voltage_mv', '?')} mV"
                 + (f", {b['cycle_count']} cycles" if "cycle_count" in b else "")
                 + (f", capacité {b['capacity_pct']} % de l'origine ({b['full_capacity_mah']}/{b['design_capacity_mah']} mAh)"
                    if "capacity_pct" in b else ""))
    if t := m.get("thermal"):
        hot = sorted(t, key=lambda s: -s["celsius"])[:5]
        L.append("Températures : " + ", ".join(f"{s['name']} {s['celsius']} °C" for s in hot))
    for s in m.get("storage", []):
        L.append(f"Stockage   : {s['mount']} {s['used_pct']} % utilisés, {s['free_mb']} Mo libres sur {s['total_mb']} Mo")
    if mem := m.get("memory"):
        L.append(f"Mémoire    : {mem.get('available_mb', '?')} Mo disponibles sur {mem.get('total_mb', '?')} Mo "
                 f"({mem.get('available_pct', '?')} %)")
    if up := m.get("uptime"):
        L.append(f"Allumé depuis : {up['days']} jours")
    if cpu := m.get("cpu"):
        L.append("Processeur : " + ", ".join(x for x in (
            cpu.get("soc"), f"{cpu['cores']} cœurs" if cpu.get("cores") else None) if x))
    if p := m.get("packages"):
        L.append(f"Applications : {p['total']} au total, {p['system']} système, {p['user']} installées")
    if top := m.get("top"):
        L.append("Processus : " + "; ".join(f"{x['command'].split()[0] if x['command'] else x['pid']} {x['cpu_pct']} %" for x in top[:5]))
    if c := m.get("crashes"):
        L.append(f"Plantages : {c['java_crashes']} Java, {c['native_crashes']} natifs")
    if r.get("unavailable"):
        L.append("")
        L.append("Non mesuré :")
        L += [f"  - {k} : {v}" for k, v in r["unavailable"].items()]
    L.append("")
    if r.get("recommendations"):
        L.append("Constats :")
        L += [f"  [{x['severity']}] {x['text']} ({x['evidence']})" for x in r["recommendations"]]
    else:
        L.append("Constats : rien à signaler d'après les mesures.")
    return "\n".join(L)
