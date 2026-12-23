"""Destinations par app (demande de user, 2026-12-17) : vers quelles adresses chaque app se connecte.

Lecture seule, par root : les tables de connexions du noyau (/proc/net/…) sont relevées plusieurs fois
pendant une période, chaque connexion est rattachée à son app par l'uid. GOD exigé (lecture par su),
jamais sur un appareil client (le moteur refuse les opérations su sur « client »).

Ce relevé donne des adresses IP et des ports, pas de noms de domaine ni de contenu. Les noms viennent
d'une capture réseau (DNS, SNI) croisée par `berndroid net-lab`. Une connexion très courte, ouverte et
fermée entre deux relevés, n'est pas vue : la capture réseau la verra.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from .audit import state_dir
from .engines import apps as aparse
from .engines import net
from .levels import Level
from .ops import OperationRefused
from .target import OpFailed, Target, TargetError

SCHEMA = "berndroid.net-dest/1"
MAX_DURATION_S = 3 * 3600
MIN_INTERVAL_S = 1.0
WELL_KNOWN = {53: "DNS", 80: "HTTP", 443: "HTTPS / QUIC", 853: "DNS chiffré (DoT)", 123: "heure (NTP)",
              5228: "notifications Google (FCM)", 5222: "messagerie (XMPP)", 8883: "MQTT chiffré",
              1883: "MQTT", 3478: "appels (STUN/TURN)", 19302: "appels (STUN Google)"}


class NetDestError(RuntimeError):
    pass


def _dir(serial: str) -> Path:
    return state_dir() / "netdest" / "".join(c for c in serial if c.isalnum())


def _write(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".nd-", suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def uid_map(t: Target) -> dict[int, list[str]]:
    by_uid: dict[int, list[str]] = {}
    for a in aparse.parse_pm_list(t.text("adb.apps_list")):
        if isinstance(a.get("uid"), int):
            by_uid.setdefault(a["uid"], []).append(a["package"])
    return by_uid


def label_uid(uid: int, by_uid: dict[int, list[str]]) -> list[str]:
    app = uid % 100000
    if uid in by_uid:
        return by_uid[uid]
    if app in by_uid:
        return by_uid[app]
    return {0: ["root"], 1000: ["système (uid 1000)"], 1001: ["téléphonie (radio)"], 1051: ["DNS (netd)"],
            1073: ["pile réseau (networkstack)"], 9999: ["nobody"]}.get(app, [f"uid {uid}"])


def sample(t: Target, *, duration: float = 60, interval: float = 5, sleep=time.sleep, clock=time.monotonic) -> dict:
    """Relève les connexions toutes les `interval` s pendant `duration` s, regroupées par app."""
    if not (MIN_INTERVAL_S <= interval <= 600) or not (0 <= duration <= MAX_DURATION_S):
        raise NetDestError(f"durée 0 à {MAX_DURATION_S} s, intervalle {MIN_INTERVAL_S:g} à 600 s")
    eff = max(t.level, t.privileges.level_for(t.serial) if t.privileges is not None else Level.NORMAL)
    if eff < Level.GOD:
        raise NetDestError("GOD requis : les connexions de toutes les apps se lisent par root (su)")
    by_uid = uid_map(t)
    started, t0 = _now(), clock()
    dest: dict[tuple, dict] = {}
    samples, errors = 0, []
    while True:
        try:
            rows = net.parse_sockets(t.text("su.net_sockets"))
            samples += 1
        except OperationRefused:
            raise
        except (OpFailed, TargetError) as exc:
            errors.append(str(exc)[:200])
            if samples == 0 and len(errors) >= 2:
                raise NetDestError(f"lecture des connexions impossible (root refusé à « Shell » ?) : {errors[-1]}")
            rows = []
        stamp = _now()
        for r in rows:
            key = (r["uid"], r["proto"], r["remote"], r["rport"])
            d = dest.setdefault(key, {"uid": r["uid"], "proto": r["proto"], "remote": r["remote"], "rport": r["rport"],
                                      "scope": net.scope(r["remote"]), "first": stamp, "last": stamp, "seen": 0,
                                      "states": []})
            d["last"] = stamp
            d["seen"] += 1
            if r["state"] not in d["states"]:
                d["states"].append(r["state"])
        if clock() - t0 + interval > duration:
            break
        sleep(interval)
    apps: dict[int, dict] = {}
    for d in dest.values():
        if d["scope"] == "machine":
            continue                    # boucle locale : échanges internes au téléphone
        a = apps.setdefault(d["uid"], {"uid": d["uid"], "packages": label_uid(d["uid"], by_uid), "destinations": []})
        a["destinations"].append({k: d[k] for k in ("proto", "remote", "rport", "scope", "first", "last", "seen",
                                                    "states")} | {"service": WELL_KNOWN.get(d["rport"])})
    rows = sorted(apps.values(), key=lambda a: (-sum(x["scope"] == "internet" for x in a["destinations"]), a["uid"]))
    for a in rows:
        a["destinations"].sort(key=lambda x: (x["scope"] != "internet", -x["seen"], x["remote"]))
    return {"schema": SCHEMA, "serial": t.serial, "started": started, "stopped": _now(), "samples": samples,
            "interval_s": interval, "sample_errors": errors, "apps": rows,
            "limits": ["Adresses IP et ports seulement : les noms de domaine viennent d'une capture réseau "
                       "(berndroid net-lab).",
                       f"Relevé toutes les {interval:g} s : une connexion plus courte peut passer inaperçue.",
                       "Contenu jamais lu (chiffré TLS dans la plupart des cas).",
                       "Une adresse IP de CDN ou de cloud peut servir plusieurs sites."]}


def run(t: Target, **kw) -> dict:
    rep = sample(t, **kw)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = _dir(t.serial) / f"dest-{stamp}.json"
    _write(path, rep)
    if t.audit is not None:
        t.audit.append("net_dest", {"serial": t.serial, "report": str(path), "samples": rep["samples"],
                                    "apps": len(rep["apps"])})
    rep["path"] = str(path)
    return rep


def latest(serial: str) -> Path | None:
    d = _dir(serial)
    files = sorted(d.glob("dest-*.json")) if d.exists() else []
    return files[-1] if files else None
