"""Tables de connexions du noyau (/proc/net/tcp, tcp6, udp, udp6), lues par root.

Sortie attendue : `grep -H . /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6`, une ligne par socket
préfixée du fichier. Chaque socket porte l'uid de l'app propriétaire : c'est ce qui permet de dire quelle app
parle à quelle adresse. Pas de nom de domaine ici : le noyau ne connaît que des adresses IP.
"""

from __future__ import annotations

import ipaddress
import re

TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
              "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN",
              "0B": "CLOSING"}
_LINE = re.compile(r"^/proc/net/(tcp6?|udp6?):\s*\d+:\s+([0-9A-Fa-f]+):([0-9A-Fa-f]{4})\s+([0-9A-Fa-f]+):"
                   r"([0-9A-Fa-f]{4})\s+([0-9A-Fa-f]{2})\s+\S+\s+\S+\s+\S+\s+(\d+)")


def decode_addr(hexaddr: str) -> str:
    """Adresse du noyau (mots de 32 bits en ordre hôte, petit-boutiste) → texte. ::ffff:a.b.c.d → a.b.c.d."""
    raw = bytes.fromhex(hexaddr)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    ip = ipaddress.ip_address(raw)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def scope(ip: str) -> str:
    """internet / local (réseau privé, lien local) / machine (boucle locale) / aucune (adresse nulle)."""
    a = ipaddress.ip_address(ip)
    if a.is_unspecified:
        return "aucune"
    if a.is_loopback:
        return "machine"
    if a.is_private or a.is_link_local or a.is_multicast:
        return "local"
    return "internet"


def parse_sockets(text: str) -> list[dict]:
    """→ [{proto, local, lport, remote, rport, state, uid}] ; sockets en écoute et non connectés ignorés."""
    out = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        proto, lhex, lport, rhex, rport, st, uid = m.groups()
        try:
            remote, local = decode_addr(rhex), decode_addr(lhex)
        except ValueError:
            continue
        rp = int(rport, 16)
        if rp == 0 or scope(remote) == "aucune":
            continue                     # écoute, ou UDP non connecté : pas de destination
        tcp = proto.startswith("tcp")
        state = TCP_STATES.get(st.upper(), st) if tcp else "UDP"
        if state == "LISTEN":
            continue
        out.append({"proto": "tcp" if tcp else "udp", "local": local, "lport": int(lport, 16), "remote": remote,
                    "rport": rp, "state": state, "uid": int(uid)})
    return out
