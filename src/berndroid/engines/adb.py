"""Analyse des sorties adb (lecture seule)."""

from __future__ import annotations

import re

_ATTR_RE = re.compile(r"^[a-z_]+:\S+$")
_PROP_RE = re.compile(r"^\[(?P<key>[^\]]+)\]: \[(?P<value>.*)\]$")


def parse_devices(text: str) -> list[dict]:
    """`adb devices -l` → [{serial, state, attrs}]."""
    devices = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("*") or line.startswith("List of devices"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state, rest = parts[0], parts[1], parts[2:]
        # « no permissions (…) » : l'état tient sur plusieurs mots
        if state == "no" and rest[:1] == ["permissions"]:
            state = "no permissions"
        attrs = dict(p.split(":", 1) for p in rest if _ATTR_RE.match(p))
        devices.append({"serial": serial, "state": state, "attrs": attrs})
    return devices


def parse_getprop(text: str) -> dict[str, str]:
    """`adb shell getprop` → {clé: valeur}. Les valeurs multilignes sont recollées."""
    props: dict[str, str] = {}
    open_key: str | None = None  # clé dont la valeur continue sur les lignes suivantes
    for raw in text.splitlines():
        m = _PROP_RE.match(raw)
        if m:
            props[m["key"]] = m["value"]
            open_key = None
        elif raw.startswith("[") and "]: [" in raw:
            key, _, value = raw[1:].partition("]: [")
            props[key] = value
            open_key = key
        elif open_key is not None:
            if raw.endswith("]"):
                props[open_key] += "\n" + raw[:-1]
                open_key = None
            else:
                props[open_key] += "\n" + raw
    return props
