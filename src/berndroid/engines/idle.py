"""Analyseurs de la surveillance au repos : `dumpsys batterystats -c` (format checkin, sans effet de bord,
contrairement à `--checkin` qui peut effacer le fichier de checkin du téléphone) et `dumpsys netstats detail`.

Compteurs cumulés depuis la dernière charge (batterystats) ou depuis le démarrage (netstats) :
la différence entre deux relevés donne l'activité de la période.
"""

from __future__ import annotations

import csv
import re

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")


def _int(x: str) -> int:
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


def clean_name(name: str) -> str:
    """Nom de wakelock / alarme / tâche, sans adresse e-mail (comptes de synchronisation)."""
    return _EMAIL.sub("[e-mail]", name)[:200]


def parse_batterystats(text: str) -> dict:
    """→ {battery: {...}, uids: {uid: {packages, cpu_ms, alarms{nom: n}, jobs{nom: [ms, n]},
    wakelocks{nom: [ms, n]}, fgs_ms}}}."""
    battery: dict = {}
    uids: dict[int, dict] = {}

    def u(uid: int) -> dict:
        return uids.setdefault(uid, {"packages": [], "cpu_ms": 0, "alarms": {}, "jobs": {}, "wakelocks": {},
                                     "fgs_ms": 0, "fgs_count": 0})

    for row in csv.reader(l for l in text.splitlines() if l and not l.startswith("# ")):
        if len(row) < 4 or row[0] != "9":
            continue
        uid, kind, tag, f = _int(row[1]), row[2], row[3], row[4:]
        if kind == "i" and tag == "uid" and len(f) >= 2:
            if f[1] not in u(_int(f[0]))["packages"]:
                u(_int(f[0]))["packages"].append(f[1])
        if kind != "l":
            continue
        if tag == "bt" and len(f) >= 8:
            battery = {"start_count": _int(f[0]), "on_battery_ms": _int(f[1]), "total_ms": _int(f[3]),
                       "start_clock_ms": _int(f[5]), "screen_off_on_battery_ms": _int(f[6])}
        elif tag == "cpu" and len(f) >= 2:
            u(uid)["cpu_ms"] = _int(f[0]) + _int(f[1])
        elif tag == "wua" and len(f) >= 2:
            name = clean_name(",".join(f[:-1]))
            u(uid)["alarms"][name] = u(uid)["alarms"].get(name, 0) + _int(f[-1])
        elif tag == "jb" and len(f) >= 3:
            u(uid)["jobs"][clean_name(f[0])] = [_int(f[1]), _int(f[2])]
        elif tag == "wl" and "p" in f:
            i = f.index("p")
            name = clean_name(",".join(f[:max(0, f.index("f") - 1)])) if "f" in f else clean_name(f[0])
            u(uid)["wakelocks"][name] = [_int(f[i - 1]), _int(f[i + 1]) if i + 1 < len(f) else 0]
        elif tag == "fgs" and len(f) >= 2:
            u(uid)["fgs_ms"], u(uid)["fgs_count"] = _int(f[0]), _int(f[1])
    return {"battery": battery, "uids": uids}


_IDENT = re.compile(r"ident=\[(.*?)\]\s+uid=(-?\d+)\s+set=(\w+)\s+tag=(0x[0-9a-f]+)")
_BUCKET = re.compile(r"st=(\d+)\s+rb=(\d+)\s+rp=\d+\s+tb=(\d+)")


def parse_netstats(text: str) -> dict[int, dict]:
    """Section « UID stats: » de `dumpsys netstats detail`, tag 0x0 seulement (sinon double compte) →
    {uid: {"bg_rx", "bg_tx", "fg_rx", "fg_tx", "mobile_rx", "mobile_tx", "wifi_rx", "wifi_tx"}} en octets."""
    out: dict[int, dict] = {}
    in_uid = False
    cur = None
    for line in text.splitlines():
        if not line.startswith(" "):
            in_uid = line.strip() == "UID stats:"
            cur = None
            continue
        if not in_uid:
            continue
        m = _IDENT.search(line)
        if m:
            uid, setname, tag = int(m.group(2)), m.group(3), m.group(4)
            if tag != "0x0":
                cur = None
                continue
            net = "wifi" if re.search(r"type=1\b", m.group(1)) else "mobile" if re.search(r"type=0\b", m.group(1)) \
                else "other"
            cur = (out.setdefault(uid, {k: 0 for k in ("bg_rx", "bg_tx", "fg_rx", "fg_tx", "mobile_rx",
                                                         "mobile_tx", "wifi_rx", "wifi_tx")}),
                   "fg" if setname == "FOREGROUND" else "bg", net)
            continue
        b = _BUCKET.search(line)
        if b and cur:
            rec, s, net = cur
            rx, tx = int(b.group(2)), int(b.group(3))
            rec[f"{s}_rx"] += rx
            rec[f"{s}_tx"] += tx
            if net in ("wifi", "mobile"):
                rec[f"{net}_rx"] += rx
                rec[f"{net}_tx"] += tx
    return out


def parse_deviceidle(text: str) -> dict:
    out = {}
    for key in ("mState", "mLightState", "mCharging", "mScreenOn"):
        m = re.search(rf"\b{key}=(\S+)", text)
        if m:
            out[key] = m.group(1)
    return out
