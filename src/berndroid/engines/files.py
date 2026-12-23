"""Analyseurs D4 : fichiers (ls -la, stat, du, sha256sum de toybox)."""

from __future__ import annotations

import re

_LS_RE = re.compile(
    r"^(?P<mode>[-dlcbps][-rwxsStT]{9})\S*\s+\d+\s+(?P<owner>\S+)\s+(?P<group>\S+)\s+"
    r"(?:(?P<size>\d+)|\d+,\s*\d+)\s+(?P<date>\d{4}-\d\d-\d\d)\s+(?P<time>\d\d:\d\d)\s+(?P<name>.+)$")
_TYPES = {"-": "fichier", "d": "dossier", "l": "lien", "c": "périphérique", "b": "périphérique",
          "p": "tube", "s": "socket"}


def parse_ls(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = _LS_RE.match(line.rstrip())
        if not m:
            continue
        name, target = m["name"], None
        if m["mode"][0] == "l" and " -> " in name:
            name, target = name.split(" -> ", 1)
        if name in (".", ".."):
            continue
        item = {"name": name, "type": _TYPES.get(m["mode"][0], "?"), "mode": m["mode"],
                "owner": m["owner"], "group": m["group"],
                "size": int(m["size"]) if m["size"] else None, "modified": f"{m['date']} {m['time']}"}
        if target:
            item["target"] = target
        out.append(item)
    return out


def parse_stat(text: str) -> dict | None:
    """Format « %n|%s|%Y|%F » → {path, size, mtime, type} ; None si absent."""
    for line in text.splitlines():
        p = line.strip().rsplit("|", 3)          # le nom peut contenir « | »
        if len(p) == 4 and p[1].isdigit() and p[2].isdigit():
            kind = "dossier" if "directory" in p[3] else ("fichier" if "regular" in p[3] else p[3])
            return {"path": p[0], "size": int(p[1]), "mtime": int(p[2]), "type": kind}
    return None


def parse_du(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        p = line.split(None, 1)
        if len(p) == 2 and p[0].isdigit():
            out.append({"path": p[1].strip(), "kb": int(p[0])})
    return sorted(out, key=lambda d: -d["kb"])


def parse_sha256(text: str) -> str | None:
    for line in text.splitlines():
        m = re.match(r"^([0-9a-f]{64})\s", line.strip() + " ")
        if m:
            return m.group(1)
    return None


def denied(stderr: str, stdout: str = "") -> str | None:
    """Raison d'un refus d'accès, rapportée telle quelle (jamais transformée en « vide »)."""
    text = (stderr + "\n" + stdout)
    for pat, why in (("Permission denied", "accès refusé : données protégées (droits de l'utilisateur shell)"),
                     ("No such file", "absent sur l'appareil"),
                     ("Read-only file system", "système de fichiers en lecture seule")):
        if pat in text:
            return why
    return None
