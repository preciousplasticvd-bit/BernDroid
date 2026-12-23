"""Analyseurs D6.5 (anti-virus manuel) : sorties de settings, dumpsys device_policy, dumpsys role,
cmd appops query-op. Lecture seule ; tolèrent les champs absents (Android 13, LineageOS, GrapheneOS)."""

from __future__ import annotations

import re

_PKG = r"[A-Za-z][\w.]*"


def parse_component_list(text: str) -> list[dict]:
    """« pkg/cls:pkg2/cls2 » (settings secure) → [{package, component}]. « null » ou vide → []."""
    raw = "".join(l for l in text.splitlines() if not l.startswith("# ")).strip()
    if not raw or raw == "null":
        return []
    out = []
    for comp in raw.split(":"):
        comp = comp.strip()
        if "/" in comp and re.match(_PKG + "/", comp):
            out.append({"package": comp.split("/", 1)[0], "component": comp})
    return out


def parse_setting_package(text: str) -> str | None:
    raw = "".join(l for l in text.splitlines() if not l.startswith("# ")).strip()
    return None if raw in ("", "null") or not re.fullmatch(_PKG, raw) else raw


def parse_appops_packages(text: str) -> list[str]:
    """Sortie de `cmd appops query-op OP allow` : un paquet par ligne, ou « No operations. »."""
    return sorted({l.strip() for l in text.splitlines()
                   if not l.startswith("# ") and re.fullmatch(_PKG, l.strip())})


_ADMIN = re.compile(rf"^\s+({_PKG})/([\w.$]+):\s*$")
_OWNER_ADMIN = re.compile(rf"admin=ComponentInfo\{{({_PKG})/([^}}]+)\}}")


def parse_device_policy(text: str) -> dict:
    """`dumpsys device_policy` → {admins: [{package, component}], owners: [{package, component, kind}]}.
    kind : « appareil » (Device Owner) ou « profil » (Profile Owner)."""
    admins, owners = [], []
    in_admins = False
    owner_kind = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Enabled Device Admins"):
            in_admins, owner_kind = True, None
            continue
        if s.startswith("Device Owner"):
            owner_kind, in_admins = "appareil", False
        elif s.startswith("Profile Owner"):
            owner_kind, in_admins = "profil", False
        m = _OWNER_ADMIN.search(s)
        if m and owner_kind:
            owners.append({"package": m.group(1), "component": f"{m.group(1)}/{m.group(2)}", "kind": owner_kind})
            continue
        if in_admins:
            m = _ADMIN.match(line)
            if m:
                admins.append({"package": m.group(1), "component": f"{m.group(1)}/{m.group(2)}"})
            elif s and not line.startswith("    "):     # nouvelle section au même niveau
                in_admins = False
    return {"admins": admins, "owners": owners}


def parse_roles(text: str) -> dict[str, list[str]]:
    """`dumpsys role` → {« android.app.role.SMS »: [paquets]} (rôles sans titulaire omis)."""
    out: dict[str, list[str]] = {}
    name = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("name="):
            name = s[len("name="):]
        elif s.startswith("holders=") and name:
            holders = [h.strip() for h in s[len("holders="):].split(",") if re.fullmatch(_PKG, h.strip())]
            if holders:
                out[name] = holders
        elif s == "}":
            name = None
    return out


MAGISK_POLICY = {"0": "à demander", "1": "refusé", "2": "accordé"}


def parse_magisk_policies(text: str) -> list[dict]:
    """`magisk --sqlite "SELECT uid,policy,until FROM policies"` : une ligne « uid=…|policy=…|until=… »
    par app → [{uid, policy, until}]. until = 0 : pour toujours ; sinon date limite (secondes)."""
    out = []
    for line in text.splitlines():
        if line.startswith("# ") or "uid=" not in line:
            continue
        kv = dict(p.split("=", 1) for p in line.strip().split("|") if "=" in p)
        if not kv.get("uid", "").isdigit():
            continue
        out.append({"uid": int(kv["uid"]), "policy": MAGISK_POLICY.get(kv.get("policy", ""), kv.get("policy")),
                    "until": int(kv["until"]) if kv.get("until", "").isdigit() else None})
    return out
