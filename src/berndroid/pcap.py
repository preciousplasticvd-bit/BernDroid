"""Lecture d'une capture réseau (pcap ou pcapng : Wireshark, tcpdump, WiFi Pineapple), sans dépendance.

On en tire, pour chaque adresse distante : les noms de domaine vus (réponses DNS, SNI du TLS, Host d'HTTP
en clair) et les volumes envoyés / reçus par l'appareil observé. Le contenu chiffré n'est pas lu.
Lecture seule, sur le PC ; rien n'est envoyé nulle part.

Limites : le QUIC (HTTP/3) cache son SNI (non décodé ici) ; le DNS chiffré (DoT 853, DoH) cache les noms ;
une capture Wi-Fi en mode moniteur (802.11 chiffré, radiotap) n'est pas déchiffrée : capturer côté
routeur / Pineapple en mode « passerelle » (paquets IP en clair) ou avec tcpdump.
"""

from __future__ import annotations

import ipaddress
import struct
from collections import defaultdict
from datetime import datetime, timezone

MAX_PACKETS = 5_000_000
LINK_NAMES = {0: "loopback", 1: "Ethernet", 12: "IP brut", 101: "IP brut", 113: "Linux (SLL)", 228: "IPv4",
              229: "IPv6", 276: "Linux (SLL2)", 105: "802.11", 127: "802.11 radiotap"}


class PcapError(ValueError):
    pass


# ---------- conteneurs ----------

def _pcap_records(fh, head: bytes):
    magic = head[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise PcapError("pas un fichier pcap")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    rest = fh.read(20)
    if len(rest) < 20:
        raise PcapError("en-tête pcap tronqué")
    link = struct.unpack(e + "I", rest[16:20])[0] & 0xFFFF
    while True:
        h = fh.read(16)
        if len(h) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(e + "IIII", h)
        data = fh.read(incl)
        if len(data) < incl:
            return
        yield link, sec + frac / (1e9 if nano else 1e6), data


def _pcapng_records(fh, head: bytes):
    e = "<"
    ifaces: list[tuple[int, float]] = []
    buf = head
    while True:
        if len(buf) < 8:
            buf += fh.read(8 - len(buf))
            if len(buf) < 8:
                return
        btype = struct.unpack(e + "I", buf[:4])[0]
        if btype == 0x0A0D0D0A:                       # section : l'ordre des octets est donné par la suite
            more = fh.read(4)
            bom = more
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else None
            if e is None:
                raise PcapError("pcapng : ordre des octets illisible")
            total = struct.unpack(e + "I", buf[4:8])[0]
            fh.read(total - 12)
            ifaces = []
            buf = b""
            continue
        total = struct.unpack(e + "I", buf[4:8])[0]
        if total < 12 or total > 64 * 1024 * 1024:
            raise PcapError("pcapng : bloc invalide")
        body = fh.read(total - 8)
        if len(body) < total - 8:
            return
        body = body[:-4]
        buf = b""
        if btype == 1 and len(body) >= 8:                # description d'interface
            link = struct.unpack(e + "H", body[:2])[0]
            res = 1e-6
            i = 8
            while i + 4 <= len(body):
                code, ln = struct.unpack(e + "HH", body[i:i + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = body[i + 4]
                    res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                i += 4 + ((ln + 3) & ~3)
            ifaces.append((link, res))
        elif btype == 6 and len(body) >= 20:             # paquet (enhanced)
            iid, hi, lo, cap, _orig = struct.unpack(e + "IIIII", body[:20])
            if iid < len(ifaces):
                link, res = ifaces[iid]
                yield link, ((hi << 32) | lo) * res, body[20:20 + cap]
        elif btype == 3 and len(body) >= 4 and ifaces:   # paquet (simple)
            yield ifaces[0][0], 0.0, body[4:]


def records(path: str):
    fh = open(path, "rb")
    with fh:
        head = fh.read(4)
        if head == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng_records(fh, head)
        else:
            yield from _pcap_records(fh, head)


# ---------- couches ----------

def _l3(link: int, data: bytes) -> tuple[int, bytes] | None:
    """→ (version IP, paquet IP) ou None."""
    if link == 1:
        if len(data) < 14:
            return None
        et, off = struct.unpack("!H", data[12:14])[0], 14
        while et in (0x8100, 0x88A8) and len(data) >= off + 4:
            et, off = struct.unpack("!H", data[off + 2:off + 4])[0], off + 4
        pkt = data[off:]
    elif link == 113:
        if len(data) < 16:
            return None
        et, pkt = struct.unpack("!H", data[14:16])[0], data[16:]
    elif link == 276:
        if len(data) < 20:
            return None
        et, pkt = struct.unpack("!H", data[0:2])[0], data[20:]
    elif link == 0:
        pkt = data[4:]
        et = 0
    elif link in (12, 101, 228, 229):
        pkt, et = data, 0
    else:
        return None
    if not pkt:
        return None
    v = pkt[0] >> 4
    if et == 0x0800 or (et == 0 and v == 4):
        return 4, pkt
    if et == 0x86DD or (et == 0 and v == 6):
        return 6, pkt
    return None


def _l4(ver: int, pkt: bytes):
    """→ (src, dst, proto, longueur IP, charge L4 ou None si fragment suivant) ou None."""
    if ver == 4:
        if len(pkt) < 20:
            return None
        ihl = (pkt[0] & 0x0F) * 4
        total = struct.unpack("!H", pkt[2:4])[0] or len(pkt)
        frag = struct.unpack("!H", pkt[6:8])[0] & 0x1FFF
        proto = pkt[9]
        src, dst = str(ipaddress.IPv4Address(pkt[12:16])), str(ipaddress.IPv4Address(pkt[16:20]))
        return src, dst, proto, total, (pkt[ihl:total] if frag == 0 else None)
    if len(pkt) < 40:
        return None
    plen = struct.unpack("!H", pkt[4:6])[0]
    nh, off = pkt[6], 40
    src, dst = str(ipaddress.IPv6Address(pkt[8:24])), str(ipaddress.IPv6Address(pkt[24:40]))
    first = True
    while nh in (0, 43, 60, 44) and len(pkt) >= off + 8:
        if nh == 44:
            first = (struct.unpack("!H", pkt[off + 2:off + 4])[0] >> 3) == 0
            nh, off = pkt[off], off + 8
        else:
            nh, off = pkt[off], off + (pkt[off + 1] + 1) * 8
    return src, dst, nh, 40 + plen, (pkt[off:40 + plen] if first else None)


def _dns_name(msg: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels, jumped, end = [], False, off
    for _ in range(128):
        if off >= len(msg):
            raise ValueError("nom DNS tronqué")
        ln = msg[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if depth > 10 or off + 1 >= len(msg):
                raise ValueError("pointeur DNS")
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            name, _ = _dns_name(msg, ptr, depth + 1)
            labels.append(name)
            break
        labels.append(msg[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(x for x in labels if x).lower(), (end if jumped else off)


def parse_dns(msg: bytes) -> dict:
    """→ {response, questions:[nom], answers:[(nom, type, valeur)]}."""
    if len(msg) < 12:
        raise ValueError("DNS trop court")
    flags, qd, an = struct.unpack("!HHH", msg[2:8])
    off, qs, ans = 12, [], []
    for _ in range(min(qd, 16)):
        name, off = _dns_name(msg, off)
        off += 4
        qs.append(name)
    for _ in range(min(an, 64)):
        name, off = _dns_name(msg, off)
        if off + 10 > len(msg):
            break
        typ, _cls, _ttl, rdl = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        rd = msg[off:off + rdl]
        if typ == 1 and rdl == 4:
            ans.append((name, "A", str(ipaddress.IPv4Address(rd))))
        elif typ == 28 and rdl == 16:
            ans.append((name, "AAAA", str(ipaddress.IPv6Address(rd))))
        elif typ == 5:
            ans.append((name, "CNAME", _dns_name(msg, off)[0]))
        off += rdl
    return {"response": bool(flags & 0x8000), "questions": qs, "answers": ans}


def parse_sni(payload: bytes) -> str | None:
    """SNI d'un ClientHello TLS entier dans un segment, sinon None."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
            return None
        p = 9 + 2 + 32
        p += 1 + payload[p]
        p += 2 + struct.unpack("!H", payload[p:p + 2])[0]
        p += 1 + payload[p]
        end = p + 2 + struct.unpack("!H", payload[p:p + 2])[0]
        p += 2
        while p + 4 <= min(end, len(payload)):
            typ, ln = struct.unpack("!HH", payload[p:p + 4])
            if typ == 0:
                q = p + 4 + 2
                if payload[q] == 0:
                    nl = struct.unpack("!H", payload[q + 1:q + 3])[0]
                    return payload[q + 3:q + 3 + nl].decode("ascii", "replace").lower()
            p += 4 + ln
    except (IndexError, struct.error):
        return None
    return None


def parse_http_host(payload: bytes) -> str | None:
    if not payload[:8].split(b" ")[0] in (b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"PATCH", b"OPTIONS"):
        return None
    for line in payload[:4096].split(b"\r\n")[1:]:
        if not line:
            break
        if line[:5].lower() == b"host:":
            return line[5:].strip().split(b":")[0].decode("ascii", "replace").lower()
    return None


# ---------- analyse ----------

def _is_local(ip: str, phone: set[str] | None) -> bool:
    if phone:
        return ip in phone
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_link_local


def analyze(path: str, *, phone_ips: list[str] | None = None) -> dict:
    phone = set(phone_ips) if phone_ips else None
    flows: dict[tuple, dict] = {}
    names: dict[str, dict[str, set]] = defaultdict(lambda: {"dns": set(), "sni": set(), "http": set()})
    queries: dict[tuple, int] = defaultdict(int)
    links: dict[int, int] = defaultdict(int)
    n = skipped = 0
    first = last = None
    try:
        for link, ts, data in records(path):
            n += 1
            links[link] += 1
            if n > MAX_PACKETS:
                break
            l3 = _l3(link, data)
            l4 = _l4(*l3) if l3 else None
            if l4 is None:
                skipped += 1
                continue
            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)
            src, dst, proto, size, pl = l4
            sport = dport = 0
            payload = b""
            if proto in (6, 17) and pl is not None and len(pl) >= (20 if proto == 6 else 8):
                sport, dport = struct.unpack("!HH", pl[:4])
                payload = pl[(pl[12] >> 4) * 4:] if proto == 6 else pl[8:]
            pname = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp"}.get(proto, str(proto))
            if _is_local(src, phone) and not (phone is None and _is_local(dst, phone)):
                local, remote, rport, up = src, dst, dport, True
            elif _is_local(dst, phone):
                local, remote, rport, up = dst, src, sport, False
            else:
                skipped += 1
                continue
            f = flows.setdefault((local, remote, pname, rport), {"device": local, "remote": remote, "proto": pname,
                                                                  "rport": rport, "sent": 0, "received": 0,
                                                                  "packets": 0, "first": ts, "last": ts})
            f["sent" if up else "received"] += size
            f["packets"] += 1
            f["last"] = max(f["last"], ts)
            if not payload:
                continue
            if proto == 17 and 53 in (sport, dport):
                try:
                    msg = parse_dns(payload)
                except (ValueError, IndexError, struct.error):
                    continue
                if not msg["response"]:
                    for q in msg["questions"]:
                        queries[(local, q)] += 1
                    continue
                cname_of: dict[str, str] = {}
                for owner, typ, val in msg["answers"]:
                    if typ == "CNAME":
                        cname_of[val] = cname_of.get(owner, owner)
                for owner, typ, val in msg["answers"]:
                    if typ in ("A", "AAAA"):
                        names[val]["dns"].add(cname_of.get(owner, owner))
                        for q in msg["questions"]:
                            names[val]["dns"].add(q)
            elif proto == 6 and up:
                sni = parse_sni(payload)
                if sni:
                    names[remote]["sni"].add(sni)
                host = parse_http_host(payload) if sni is None else None
                if host:
                    names[remote]["http"].add(host)
    except OSError as exc:
        raise PcapError(f"lecture impossible : {exc}") from exc

    def iso(ts):
        return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds") if ts else None

    out_flows = sorted(flows.values(), key=lambda f: -(f["sent"] + f["received"]))
    for f in out_flows:
        f["first"], f["last"] = iso(f["first"]), iso(f["last"])
    return {"packets": n, "skipped": skipped, "first": iso(first), "last": iso(last),
            "links": {LINK_NAMES.get(k, str(k)): v for k, v in links.items()},
            "devices": sorted({f["device"] for f in out_flows}),
            "flows": out_flows,
            "names": {ip: {k: sorted(v) for k, v in d.items() if v} for ip, d in names.items()},
            "queries": [{"device": d, "name": q, "count": c} for (d, q), c in sorted(queries.items())]}
