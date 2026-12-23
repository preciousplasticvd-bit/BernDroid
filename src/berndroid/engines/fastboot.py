"""Analyse des sorties fastboot (lecture seule).

`fastboot getvar all` écrit sur stderr, une variable par ligne « (bootloader) clé: valeur ».
Les valeurs longues sont coupées en « clé[0] », « clé[1] »… et sont recollées ici.
Certaines clés contiennent « : » (ex. « slot-successful:_a »), d'où le découpage sur « : ».
"""

from __future__ import annotations

import re

_INDEXED = re.compile(r"^(?P<base>.+)\[(?P<idx>\d+)\]$")
_PREFIX = "(bootloader) "


def parse_devices(text: str) -> list[dict]:
    """`fastboot devices -l` → [{serial, state, attrs}]."""
    devices = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "fastboot":
            attrs = dict(p.split(":", 1) for p in parts[2:] if ":" in p)
            devices.append({"serial": parts[0], "state": "fastboot", "attrs": attrs})
        elif devices and line[:1].isspace() and parts:
            # fastboot 34 (Debian) écrit parfois « usb:1-5 » sur une ligne à part
            devices[-1]["attrs"].update(p.split(":", 1) for p in parts if ":" in p)
    return devices


def parse_getvar(text: str) -> dict[str, str]:
    pieces: dict[str, dict[int, str]] = {}
    plain: dict[str, str] = {}
    for line in text.splitlines():
        if not line.startswith(_PREFIX):
            continue
        body = line[len(_PREFIX):]
        if ": " in body:
            key, value = body.split(": ", 1)
        elif body.endswith(":"):
            key, value = body[:-1], ""
        else:
            continue
        m = _INDEXED.match(key)
        if m:
            pieces.setdefault(m["base"], {})[int(m["idx"])] = value  # espaces conservés
        else:
            plain[key] = value.strip()
    for base, parts in pieces.items():
        plain[base] = "".join(parts[i] for i in sorted(parts)).strip()
    return plain
