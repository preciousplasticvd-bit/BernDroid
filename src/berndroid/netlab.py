"""Labo réseau (validé par user le 2026-12-17) : quelle app parle à quel serveur, et combien.

Croise, sur le PC, trois sources que l'on fournit sous forme de fichiers :
- une capture réseau (pcap / pcapng : WiFi Pineapple, Wireshark, tcpdump) → noms de domaine (DNS, SNI, Host)
  et volumes par adresse distante ;
- un relevé `berndroid net-dest` (root, GOD) → quelle app a ouvert une connexion vers quelle adresse ;
- en option, un export HAR de mitmproxy (interception TLS, faite à part sur un téléphone lab / owned rooté) →
  requêtes vues en clair. On n'en garde que l'hôte, la méthode, le chemin sans paramètres, le code de réponse
  et les tailles : ni en-têtes, ni cookies, ni corps.

Lecture seule, aucun appareil, rien n'est envoyé. Les captures d'appareils clients ne sont pas à faire sans
autorisation écrite du client (le relevé par root, lui, est refusé par le moteur sur « client »).
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import pcap
from .audit import state_dir

SCHEMA = "berndroid.net-lab/1"
MAX_HAR_BYTES = 512 * 1024 * 1024


class NetLabError(RuntimeError):
    pass


def load_dest(path: str) -> dict:
    try:
        d = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise NetLabError(f"relevé illisible : {path} ({exc})") from exc
    if d.get("schema") != "berndroid.net-dest/1":
        raise NetLabError(f"{path} n'est pas un relevé berndroid net-dest")
    return d


def load_har(path: str) -> list[dict]:
    """Export HAR (mitmproxy « save HAR », navigateurs) → requêtes réduites, sans données sensibles."""
    p = Path(path)
    try:
        if p.stat().st_size > MAX_HAR_BYTES:
            raise NetLabError(f"HAR trop gros (plus de {MAX_HAR_BYTES // 2**20} Mo)")
        har = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        raise NetLabError(f"HAR illisible : {path} ({exc})") from exc
    out = []
    for e in (har.get("log") or {}).get("entries") or []:
        req, resp = e.get("request") or {}, e.get("response") or {}
        u = urlsplit(str(req.get("url", "")))
        if not u.hostname:
            continue
        size = (resp.get("content") or {}).get("size")
        out.append({"host": u.hostname.lower(), "ip": (e.get("serverIPAddress") or "").strip("[]") or None,
                    "method": str(req.get("method", ""))[:10], "path": (u.path or "/")[:200],
                    "query": bool(u.query), "status": resp.get("status"),
                    "sent": max(0, int(req.get("bodySize") or 0)),
                    "received": max(0, int(size if isinstance(size, int) else resp.get("bodySize") or 0)),
                    "time": e.get("startedDateTime")})
    return out


def cross(cap: dict | None, dests: list[dict], har: list[dict] | None = None) -> dict:
    names = (cap or {}).get("names", {})
    by_ip: dict[str, list[dict]] = {}
    for f in (cap or {}).get("flows", []):
        by_ip.setdefault(f["remote"], []).append(f)
    ip_apps: dict[str, list[str]] = {}
    apps: dict[tuple, dict] = {}
    for d in dests:
        for a in d.get("apps", []):
            key = (d.get("serial"), a["uid"])
            row = apps.setdefault(key, {"serial": d.get("serial"), "uid": a["uid"], "packages": a["packages"],
                                        "servers": {}, "sent": 0, "received": 0})
            for x in a["destinations"]:
                ip = x["remote"]
                ip_apps.setdefault(ip, [])
                if a["packages"][0] not in ip_apps[ip]:
                    ip_apps[ip].append(a["packages"][0])
                s = row["servers"].setdefault(ip, {"ip": ip, "ports": [], "scope": x["scope"], "names": [],
                                                   "sent": 0, "received": 0, "seen": 0})
                s["seen"] += x["seen"]
                if x["rport"] not in s["ports"]:
                    s["ports"].append(x["rport"])
    for row in apps.values():
        for ip, s in row["servers"].items():
            n = names.get(ip, {})
            s["names"] = sorted({*n.get("sni", []), *n.get("http", []), *n.get("dns", [])})
            for f in by_ip.get(ip, []):
                if f["rport"] in s["ports"]:
                    s["sent"] += f["sent"]
                    s["received"] += f["received"]
            s["shared_with"] = [p for p in ip_apps.get(ip, []) if p != row["packages"][0]]
            row["sent"] += s["sent"]
            row["received"] += s["received"]
        row["servers"] = sorted(row["servers"].values(), key=lambda s: (s["scope"] != "internet",
                                                                       -(s["sent"] + s["received"]), -s["seen"]))
        row["names"] = sorted({n for s in row["servers"] for n in s["names"]})
    unattributed = []
    for ip, fl in by_ip.items():
        if ip in ip_apps:
            continue
        n = names.get(ip, {})
        unattributed.append({"ip": ip, "names": sorted({*n.get("sni", []), *n.get("http", []), *n.get("dns", [])}),
                             "ports": sorted({f["rport"] for f in fl}), "sent": sum(f["sent"] for f in fl),
                             "received": sum(f["received"] for f in fl)})
    unattributed.sort(key=lambda u: -(u["sent"] + u["received"]))
    requests = []
    if har:
        host_ips: dict[str, set] = {}
        for ip, n in names.items():
            for h in {*n.get("sni", []), *n.get("http", []), *n.get("dns", [])}:
                host_ips.setdefault(h, set()).add(ip)
        for r in har:
            ips = {r["ip"]} if r["ip"] else host_ips.get(r["host"], set())
            cand = sorted({p for ip in ips for p in ip_apps.get(ip, [])})
            requests.append({**r, "apps": cand})
    rows = sorted(apps.values(), key=lambda r: -(r["sent"] + r["received"] + 1000 * len(r["servers"])))
    limits = ["Rattachement app ↔ serveur par adresse IP : une IP de CDN peut servir plusieurs apps "
              "(champ « aussi vue par »).",
              "Noms de domaine : réponses DNS et SNI vus dans la capture ; DNS chiffré (DoT, DoH) et QUIC les cachent.",
              "Contenu : chiffré, sauf les requêtes d'un export mitmproxy (HAR), réduites à l'hôte et au chemin."]
    if not dests:
        limits.insert(0, "Sans relevé net-dest : volumes et noms par serveur seulement, sans l'app responsable.")
    return {"schema": SCHEMA, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "capture": {k: (cap or {}).get(k) for k in ("packets", "skipped", "first", "last", "links", "devices")}
            if cap else None,
            "dest_reports": [{"serial": d.get("serial"), "started": d.get("started"), "stopped": d.get("stopped"),
                              "samples": d.get("samples")} for d in dests],
            "apps": rows, "unattributed": unattributed[:500], "queries": (cap or {}).get("queries", [])[:2000],
            "requests": requests[:5000], "limits": limits}


def run(*, pcap_path: str | None, dest_paths: list[str], har_path: str | None = None,
        phone_ips: list[str] | None = None, audit=None) -> dict:
    if not pcap_path and not har_path:
        raise NetLabError("donne au moins une capture (--pcap) ou un export mitmproxy (--har)")
    try:
        cap = pcap.analyze(pcap_path, phone_ips=phone_ips) if pcap_path else None
    except pcap.PcapError as exc:
        raise NetLabError(f"capture illisible : {exc}") from exc
    dests = [load_dest(p) for p in dest_paths]
    har = load_har(har_path) if har_path else None
    rep = cross(cap, dests, har)
    d = state_dir() / "netlab"
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"netlab-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".nl-", suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(rep, fh, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    if audit is not None:
        audit.append("net_lab", {"pcap": pcap_path, "dest": dest_paths, "har": har_path, "report": str(path),
                                 "apps": len(rep["apps"])})
    rep["path"] = str(path)
    return rep
