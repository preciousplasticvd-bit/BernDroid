"""Surveillance au repos (demande de user, 2026-12-17) : que fait le téléphone quand personne ne s'en sert ?

Lecture seule, deux relevés :
1. `idle start` (branché) : compteurs par app (batterystats -c, netstats detail), état Doze, horloge, uptime ;
2. le téléphone est débranché, écran éteint (une nuit, idéalement) ;
3. `idle stop` (rebranché) : second relevé et différence par app : données réseau en arrière-plan,
   réveils par alarme, tâches de fond, wakelocks, CPU, services de premier plan.

Branché en USB, le téléphone se charge et n'entre pas en Doze : seule la période débranchée compte.
Sans root, on voit combien chaque app envoie, pas vers où (destinations : relevé root, plus tard).
Toutes les commandes passent par le moteur ; noms de comptes (e-mail) masqués avant d'écrire.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .audit import state_dir
from .engines import idle as parse
from .target import OpFailed, Target, TargetError

SCHEMA = "berndroid.idle-watch/1"
SNAP_SCHEMA = "berndroid.idle-snapshot/1"
USER_UID = 10000


class IdleError(RuntimeError):
    pass


def _dir(serial: str) -> Path:
    return state_dir() / "idle" / "".join(c for c in serial if c.isalnum())


def _write(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".idle-", suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def snapshot(t: Target) -> dict:
    """Un relevé (lecture seule). Une source en échec est notée, pas cachée."""
    snap: dict = {"schema": SNAP_SCHEMA, "serial": t.serial, "taken": datetime.now(timezone.utc).isoformat(
        timespec="seconds"), "coverage": {}}

    def read(op: str, key: str):
        try:
            out = t.text(op)
            snap["coverage"][key] = "lu"
            return out
        except (OpFailed, TargetError) as exc:
            snap["coverage"][key] = f"échec : {exc}"
            return None

    out = read("adb.idle_batterystats", "batterystats")
    bs = parse.parse_batterystats(out) if out is not None else {"battery": {}, "uids": {}}
    snap["battery"] = bs["battery"]
    snap["uids"] = {str(k): v for k, v in bs["uids"].items()}
    out = read("adb.idle_netstats", "netstats")
    snap["net"] = {str(k): v for k, v in parse.parse_netstats(out).items()} if out is not None else {}
    out = read("adb.idle_deviceidle", "deviceidle")
    snap["doze"] = parse.parse_deviceidle(out) if out is not None else {}
    out = read("adb.uptime", "uptime")
    snap["uptime_s"] = float(out.split()[0]) if out and out.split() else None
    out = read("adb.device_time", "device_time")
    snap["device_epoch"] = int(out.strip()) if out and out.strip().isdigit() else None
    return snap


def start(t: Target) -> dict:
    snap = snapshot(t)
    if snap["coverage"].get("batterystats") != "lu" and snap["coverage"].get("netstats") != "lu":
        raise IdleError("ni batterystats ni netstats lisibles : rien à comparer plus tard")
    _write(_dir(t.serial) / "start.json", snap)
    if t.audit is not None:
        t.audit.append("idle_start", {"serial": t.serial, "coverage": snap["coverage"]})
    return snap


def pending(serial: str) -> dict | None:
    p = _dir(serial) / "start.json"
    try:
        return json.loads(p.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def _sub(b: int, a: int, reset: bool) -> int:
    return b if reset else max(0, b - a)


def _top(d: dict, n: int = 5) -> list:
    return sorted(d.items(), key=lambda kv: -(kv[1][1] if isinstance(kv[1], list) else kv[1]))[:n]


def diff(a: dict, b: dict) -> dict:
    """Différence par app entre deux relevés → rapport berndroid.idle-watch/1."""
    notes: list[str] = []
    ba, bb = a.get("battery") or {}, b.get("battery") or {}
    bs_reset = bool(ba and bb and (ba.get("start_clock_ms") != bb.get("start_clock_ms")
                                   or bb.get("on_battery_ms", 0) < ba.get("on_battery_ms", 0)))
    if bs_reset:
        notes.append("Statistiques batterie remises à zéro pendant la période (charge complète, ou débranché "
                     "plein) : valeurs batterie = depuis la remise à zéro.")
    net_reset = bool(a.get("uptime_s") and b.get("uptime_s") is not None and b["uptime_s"] < a["uptime_s"])
    if net_reset:
        notes.append("Le téléphone a redémarré pendant la période : réseau = depuis le redémarrage.")
    on_batt = _sub(bb.get("on_battery_ms", 0), ba.get("on_battery_ms", 0), bs_reset)
    off = _sub(bb.get("screen_off_on_battery_ms", 0), ba.get("screen_off_on_battery_ms", 0), bs_reset)
    span = (b["device_epoch"] - a["device_epoch"]) if a.get("device_epoch") and b.get("device_epoch") else None
    if on_batt < 15 * 60 * 1000:
        notes.append("Moins de 15 minutes sur batterie pendant la période : le téléphone est resté branché, "
                     "il n'est pas entré en veille (Doze). Résultats peu parlants.")
    screen_on = max(0, on_batt - off)
    if screen_on > 5 * 60 * 1000:
        notes.append(f"Écran allumé {screen_on // 60000} min sur batterie : une partie de l'activité vient "
                     "de l'utilisation du téléphone.")

    apps = []
    for uid in sorted({*b.get("uids", {}), *b.get("net", {})}, key=int):
        ua, ub = (a.get("uids") or {}).get(uid, {}), (b.get("uids") or {}).get(uid, {})
        na, nb = (a.get("net") or {}).get(uid, {}), (b.get("net") or {}).get(uid, {})
        net = {k: _sub(nb.get(k, 0), na.get(k, 0), net_reset) for k in nb}
        alarms = {k: _sub(v, (ua.get("alarms") or {}).get(k, 0), bs_reset) for k, v in (ub.get("alarms") or {}).items()}
        jobs = {k: [_sub(v[0], (ua.get("jobs") or {}).get(k, [0, 0])[0], bs_reset),
                    _sub(v[1], (ua.get("jobs") or {}).get(k, [0, 0])[1], bs_reset)]
                for k, v in (ub.get("jobs") or {}).items()}
        wls = {k: [_sub(v[0], (ua.get("wakelocks") or {}).get(k, [0, 0])[0], bs_reset),
                   _sub(v[1], (ua.get("wakelocks") or {}).get(k, [0, 0])[1], bs_reset)]
               for k, v in (ub.get("wakelocks") or {}).items()}
        row = {"uid": int(uid), "packages": ub.get("packages") or ua.get("packages") or [],
               "net_bg_rx": net.get("bg_rx", 0), "net_bg_tx": net.get("bg_tx", 0),
               "net_fg_rx": net.get("fg_rx", 0), "net_fg_tx": net.get("fg_tx", 0),
               "net_mobile": net.get("mobile_rx", 0) + net.get("mobile_tx", 0),
               "net_wifi": net.get("wifi_rx", 0) + net.get("wifi_tx", 0),
               "cpu_ms": _sub(ub.get("cpu_ms", 0), ua.get("cpu_ms", 0), bs_reset),
               "alarms": sum(alarms.values()), "top_alarms": [[k, v] for k, v in _top(alarms) if v],
               "jobs": sum(v[1] for v in jobs.values()), "jobs_ms": sum(v[0] for v in jobs.values()),
               "top_jobs": [[k, *v] for k, v in _top(jobs) if v[1]],
               "wakelock_ms": sum(v[0] for v in wls.values()), "wakelocks": sum(v[1] for v in wls.values()),
               "top_wakelocks": [[k, *v] for k, v in _top(wls) if v[1]],
               "fgs_ms": _sub(ub.get("fgs_ms", 0), ua.get("fgs_ms", 0), bs_reset)}
        if any(row[k] for k in ("net_bg_rx", "net_bg_tx", "net_fg_rx", "net_fg_tx", "cpu_ms", "alarms", "jobs",
                                "wakelocks", "fgs_ms")):
            apps.append(row)
    apps.sort(key=lambda r: -(r["net_bg_tx"] + r["net_bg_rx"] + 100_000 * r["alarms"]))
    return {"schema": SCHEMA, "serial": b.get("serial"), "start": a.get("taken"), "stop": b.get("taken"),
            "device_span_s": span, "on_battery_ms": on_batt, "screen_off_ms": off, "screen_on_ms": screen_on,
            "doze_at_start": a.get("doze"), "doze_at_stop": b.get("doze"),
            "batterystats_reset": bs_reset, "reboot": net_reset,
            "coverage": {"start": a.get("coverage"), "stop": b.get("coverage")},
            "apps": apps, "notes": notes,
            "limits": ["Réseau : octets par app, sans les destinations (il faut le root pour les voir).",
                       "Réseau : historique d'Android par tranches de 2 h, sommé depuis le démarrage ; "
                       "différence exacte entre les deux relevés.",
                       "Apps système partageant un même uid (ex. 1000) comptées ensemble.",
                       "Contenu des envois : jamais lu (chiffré TLS dans la plupart des cas)."]}


def stop(t: Target) -> dict:
    a = pending(t.serial)
    if a is None:
        raise IdleError(f"aucun relevé de départ pour {t.serial} : lance d'abord `berndroid idle start {t.serial}`")
    b = snapshot(t)
    rep = diff(a, b)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = _dir(t.serial) / f"idle-{stamp}.json"
    _write(path, rep)
    (_dir(t.serial) / "start.json").rename(_dir(t.serial) / f"start-{stamp}.json")
    if t.audit is not None:
        t.audit.append("idle_stop", {"serial": t.serial, "report": str(path), "apps": len(rep["apps"]),
                                     "on_battery_ms": rep["on_battery_ms"]})
    rep["path"] = str(path)
    return rep


def latest(serial: str) -> Path | None:
    d = _dir(serial)
    files = sorted(d.glob("idle-*.json")) if d.exists() else []
    return files[-1] if files else None


MAX_AGE_DAYS = 7


def attach_latest(report: dict, serial: str, *, now: datetime | None = None) -> dict | None:
    """`scan --idle` : joint la dernière surveillance au repos de l'appareil, si elle a moins de 7 jours."""
    p = latest(serial)
    if p is None:
        report["coverage"]["idle_watch"] = f"non lu : aucune surveillance au repos (berndroid idle start {serial})"
        return None
    try:
        rep = json.loads(p.read_text())
        stop = datetime.fromisoformat(rep["stop"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        report["coverage"]["idle_watch"] = f"échec : {p.name} illisible ({exc})"
        return None
    age = ((now or datetime.now(timezone.utc)) - stop).days
    if age > MAX_AGE_DAYS:
        report["coverage"]["idle_watch"] = f"non lu : dernière surveillance au repos trop ancienne ({age} j)"
        return None
    attach(report, rep)
    return rep


def attach(report: dict, idle_rep: dict) -> dict:
    """Ajoute à la collecte anti-virus (av-collect) l'activité au repos de chaque app (champ apps[].idle)."""
    keys = ("net_bg_rx", "net_bg_tx", "net_mobile", "net_wifi", "cpu_ms", "alarms", "jobs", "wakelock_ms",
            "wakelocks", "fgs_ms", "top_alarms")
    by_uid, by_pkg = {}, {}
    for r in idle_rep.get("apps", []):
        if r["uid"] % 100000 < USER_UID:
            continue                 # uid système partagé : pas d'attribution fiable à une app
        data = {k: r[k] for k in keys} | {"on_battery_ms": idle_rep.get("on_battery_ms", 0)}
        by_uid[r["uid"]] = (data, r["packages"])
        for p in r["packages"]:
            by_pkg[p] = (data, r["packages"])
    per_uid: dict[int, int] = {}
    for a in report["apps"]:
        if isinstance(a.get("uid"), int):
            per_uid[a["uid"]] = per_uid.get(a["uid"], 0) + 1
    n = 0
    for a in report["apps"]:
        hit = by_uid.get(a.get("uid")) if isinstance(a.get("uid"), int) else None
        hit = hit or by_pkg.get(a["package"])
        if hit:
            data, pkgs = hit
            a["idle"] = dict(data, shared_uid=len(pkgs) > 1 or per_uid.get(a.get("uid"), 1) > 1)
            n += 1
    report["idle_watch"] = {k: idle_rep.get(k) for k in ("schema", "start", "stop", "on_battery_ms",
                                                          "screen_on_ms", "batterystats_reset", "reboot", "notes")}
    report["coverage"]["idle_watch"] = f"{n} apps avec activité au repos (période {idle_rep.get('start')} → " \
                                       f"{idle_rep.get('stop')}, {idle_rep.get('on_battery_ms', 0) // 60000} min sur batterie)"
    return report
