"""Analyse des sorties de diagnostic Android (lecture seule).

Chaque analyseur tolère les champs absents : ce qui manque est simplement omis.
"""

from __future__ import annotations

import re

BATTERY_HEALTH = {1: "inconnue", 2: "bonne", 3: "surchauffe", 4: "morte", 5: "surtension",
                  6: "défaillance", 7: "froide"}
BATTERY_STATUS = {1: "inconnu", 2: "en charge", 3: "en décharge", 4: "pas en charge", 5: "pleine"}
THERMAL_TYPE = {-1: "inconnu", 0: "cpu", 1: "gpu", 2: "batterie", 3: "surface", 4: "port_usb",
                5: "alimentation", 6: "bcl_tension", 7: "bcl_courant", 8: "bcl_pourcentage",
                9: "npu", 10: "tpu", 11: "écran", 12: "modem", 13: "soc"}

_KV = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 _/()-]*?)\s*:\s*(.*?)\s*$")
_TEMP = re.compile(r"Temperature\{mValue=(?P<v>-?[\d.]+|NaN), mType=(?P<t>-?\d+), "
                   r"mName=(?P<n>[^,]+), mStatus=(?P<s>-?\d+)\}")


def _int(v: str | None) -> int | None:
    try:
        return int(v) if v is not None else None
    except ValueError:
        return None


def parse_battery(text: str) -> dict:
    kv = {}
    for line in text.splitlines():
        m = _KV.match(line)
        if m and m.group(2) != "":
            kv[m.group(1).strip().lower()] = m.group(2)
    out: dict = {}
    level, scale = _int(kv.get("level")), _int(kv.get("scale")) or 100
    if level is not None:
        out["level_pct"] = round(100 * level / scale)
    if (t := _int(kv.get("temperature"))) is not None:
        out["temperature_c"] = t / 10
    if (v := _int(kv.get("voltage"))) is not None:
        out["voltage_mv"] = v
    if (h := _int(kv.get("health"))) is not None:
        out["health"] = BATTERY_HEALTH.get(h, f"code {h}")
    if (s := _int(kv.get("status"))) is not None:
        out["status"] = BATTERY_STATUS.get(s, f"code {s}")
    sources = [name for key, name in (("ac powered", "secteur"), ("usb powered", "usb"),
                                      ("wireless powered", "sans fil"), ("dock powered", "station"))
               if kv.get(key) == "true"]
    if any(k in kv for k in ("ac powered", "usb powered")):
        out["plugged"] = sources or ["aucune"]
    if "technology" in kv:
        out["technology"] = kv["technology"]
    if (c := _int(kv.get("charge counter"))) is not None and c > 0:
        out["charge_counter_mah"] = round(c / 1000)
    design, full = _int(kv.get("design capacity")), _int(kv.get("maximum capacity"))
    if design and design > 0:
        out["design_capacity_mah"] = round(design / 1000)
        if full and full > 0:
            out["full_capacity_mah"] = round(full / 1000)
            out["capacity_pct"] = round(100 * full / design)
    for key in ("cycle count", "cycle_count"):
        if (c := _int(kv.get(key))) is not None:
            out["cycle_count"] = c
    return out


# Types 6, 7, 8 (BCL : tension, courant, pourcentage de batterie) ne sont pas des températures.
NOT_TEMPERATURE = {6, 7, 8}


def parse_thermal(text: str) -> list[dict]:
    """Températures « Current temperatures from HAL » (à défaut : toutes, sans doublon)."""
    section = text
    m = re.search(r"Current temperatures from HAL:(.*?)(?:\n\S|\Z)", text, re.S)
    if m and _TEMP.search(m.group(1)):
        section = m.group(1)
    seen, out = set(), []
    for t in _TEMP.finditer(section):
        if t["n"] in seen or t["v"] == "NaN" or int(t["t"]) in NOT_TEMPERATURE:
            continue
        seen.add(t["n"])
        out.append({"name": t["n"], "type": THERMAL_TYPE.get(int(t["t"]), t["t"]),
                    "celsius": round(float(t["v"]), 1), "throttling": int(t["s"])})
    return out


def parse_df(text: str, requested: tuple[str, ...] = ()) -> list[dict]:
    """Une ligne par système de fichiers distinct (Android montre souvent le même deux fois).

    `df` répond dans l'ordre des chemins demandés : quand il y a autant de lignes que de chemins,
    « mount » est le chemin demandé (/data), et « mounted_on » le point de montage affiché par df
    (sur Android 16, /data apparaît sous /storage/emulated/0/Android/obb).
    """
    rows = [p for p in (line.split() for line in text.splitlines()[1:]) if len(p) >= 6 and p[1].isdigit()]
    names = requested if len(requested) == len(rows) else tuple(p[5] for p in rows)
    out, seen = [], set()
    for p, name in zip(rows, names):
        if (p[1], p[2]) in seen:
            continue
        seen.add((p[1], p[2]))
        total, used, avail = int(p[1]), int(p[2]), int(p[3])
        out.append({"mount": name, "mounted_on": p[5], "total_mb": total // 1024, "used_mb": used // 1024,
                    "free_mb": avail // 1024,
                    "used_pct": round(100 * used / total) if total else None})
    return out


def parse_meminfo(text: str) -> dict:
    kv = {}
    for line in text.splitlines():
        p = line.replace(":", " ").split()
        if len(p) >= 2 and p[1].isdigit():
            kv[p[0]] = int(p[1])
    out = {}
    if "MemTotal" in kv:
        out["total_mb"] = kv["MemTotal"] // 1024
    if "MemAvailable" in kv:
        out["available_mb"] = kv["MemAvailable"] // 1024
        if kv.get("MemTotal"):
            out["available_pct"] = round(100 * kv["MemAvailable"] / kv["MemTotal"])
    if "SwapTotal" in kv:
        out["swap_total_mb"] = kv["SwapTotal"] // 1024
        out["swap_free_mb"] = kv.get("SwapFree", 0) // 1024
    return out


def parse_uptime(text: str) -> dict:
    p = text.split()
    try:
        s = float(p[0])
    except (IndexError, ValueError):
        return {}
    return {"seconds": int(s), "days": round(s / 86400, 1)}


def parse_cpuinfo(text: str) -> dict:
    cores = sum(1 for line in text.splitlines() if re.match(r"^processor\s*:", line))
    out: dict = {"cores": cores} if cores else {}
    for line in text.splitlines():
        if line.lower().startswith("hardware") and ":" in line:
            out["hardware"] = line.split(":", 1)[1].strip()
    return out


def soc_from_props(props: dict[str, str]) -> dict[str, str]:
    """Nom du SoC d'après les propriétés (le cpuinfo des noyaux arm64 récents n'a plus « Hardware »)."""
    keys = (("soc_manufacturer", "ro.soc.manufacturer"), ("soc_model", "ro.soc.model"),
            ("platform", "ro.board.platform"), ("hardware_prop", "ro.hardware"))
    return {k: props[p] for k, p in keys if props.get(p)}


def soc_label(cpu: dict) -> str | None:
    """« QTI SM7375 » ou « QTI holi (qcom) » : le plus précis disponible."""
    parts = [cpu.get("soc_manufacturer"), cpu.get("soc_model") or cpu.get("platform") or cpu.get("hardware")]
    label = " ".join(x for x in parts if x)
    hw = cpu.get("hardware_prop")
    if hw and hw not in label:
        label = f"{label} ({hw})" if label else hw
    return label or None


def count_packages(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.startswith("package:"))


def parse_top(text: str, limit: int = 10) -> list[dict]:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if "PID" in line and "ARGS" in line:
            cols = line.replace("S[%CPU]", "S %CPU").split()
            break
    else:
        return []
    out = []
    for line in lines[i + 1:]:
        parts = line.split(None, len(cols) - 1)
        if len(parts) != len(cols) or not parts[0].isdigit():
            continue
        row = dict(zip(cols, parts))
        if row.get("ARGS", "").startswith("top -b"):
            continue  # la mesure elle-même
        try:
            out.append({"pid": int(row["PID"]), "user": row.get("USER"),
                        "cpu_pct": float(row.get("%CPU", "0")), "mem_pct": float(row.get("%MEM", "0")),
                        "command": row.get("ARGS", "")[:80]})
        except ValueError:
            continue
        if len(out) >= limit:
            break
    return out


def parse_crashes(text: str) -> dict:
    procs = re.findall(r"^.*Process: ([\w.:-]+)", text, re.M)
    fatal = len(re.findall(r"FATAL EXCEPTION", text))
    native = sum(1 for line in text.splitlines() if "*** *** ***" in line)
    out = {"java_crashes": fatal, "native_crashes": native}
    if procs:
        counts: dict[str, int] = {}
        for p in procs:
            counts[p] = counts.get(p, 0) + 1
        out["by_process"] = dict(sorted(counts.items(), key=lambda kv: -kv[1])[:10])
    return out
