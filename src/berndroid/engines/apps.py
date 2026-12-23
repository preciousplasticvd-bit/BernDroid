"""Analyseurs D4 : applications (pm, dumpsys package, apksigner, résultats d'installation)."""

from __future__ import annotations

import re

_KV_RE = re.compile(r"([A-Za-z][A-Za-z0-9_]*)[=:](\S+)")


def parse_diskstats(text: str) -> dict[str, dict]:
    """« dumpsys diskstats » → {paquet: {apk, data, cache, total}} en octets.

    Android donne « App Data Sizes » cache compris (StorageStats.getDataBytes) : data = données hors cache,
    total = APK + données + cache. Constaté sur un g84 : cache ≤ données pour les 248 apps mesurées."""
    import json
    arrays = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key.strip() in ("Package Names", "App Sizes", "App Data Sizes", "Cache Sizes") and value.strip().startswith("["):
            try:
                arrays[key.strip()] = json.loads(value)
            except ValueError:
                return {}
    names = arrays.get("Package Names") or []
    code, data, cache = (arrays.get(k) or [] for k in ("App Sizes", "App Data Sizes", "Cache Sizes"))
    if not names or not (len(names) == len(code) == len(data) == len(cache)):
        return {}
    out = {}
    for n, c, dt, ca in zip(names, code, data, cache):
        c, dt, ca = int(c), int(dt), int(ca)
        out[n] = {"apk": c, "data": max(dt - ca, 0), "cache": ca, "total": c + max(dt, ca)}
    return out


def parse_pm_list(text: str) -> list[dict]:
    """« package:NOM versionCode:N installer=X uid:U » → [{package, version_code, installer, uid}]."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        first, _, rest = line.partition(" ")
        item: dict = {"package": first[len("package:"):]}
        for k, v in _KV_RE.findall(rest):
            if k == "versionCode":
                item["version_code"] = int(v) if v.isdigit() else v
            elif k == "installer":
                item["installer"] = None if v == "null" else v
            elif k == "uid":
                item["uid"] = int(v) if v.isdigit() else v
        out.append(item)
    return out


_PKG_HEADER = re.compile(r"^\s{2}Package \[([^\]]+)\]")
_FIELDS = {"versionCode": "version_code", "versionName": "version_name", "minSdk": "min_sdk",
           "targetSdk": "target_sdk", "firstInstallTime": "first_install", "lastUpdateTime": "last_update",
           "timeStamp": "timestamp", "installerPackageName": "installer", "codePath": "code_path",
           "userId": "uid", "enabled": "enabled_state", "installed": "installed"}
_DATE_FIELDS = ("firstInstallTime", "lastUpdateTime", "timeStamp")
_ENABLED = {"0": "par défaut", "1": "activée", "2": "désactivée", "3": "désactivée par l'utilisateur",
            "4": "désactivée jusqu'à utilisation"}


def parse_dumpsys_packages(text: str) -> dict[str, dict]:
    """Blocs « Package [nom] » de `dumpsys package` → {nom: fiche}. Tolère l'ordre et les champs absents."""
    out: dict[str, dict] = {}
    cur: dict | None = None
    section, section_indent = None, 0
    in_packages = False
    for line in text.splitlines():
        if line.startswith("Packages:"):
            in_packages, cur = True, None
            continue
        if in_packages and line and not line.startswith(" "):
            in_packages, cur = False, None      # fin de la section « Packages: »
        if not in_packages:
            continue
        m = _PKG_HEADER.match(line)
        if m:
            cur = out.setdefault(m.group(1), {"package": m.group(1), "requested_permissions": [],
                                              "install_permissions": {}, "runtime_permissions": {}})
            section = None
            continue
        if cur is None or not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        header = stripped.rstrip(":").lower()
        if stripped.endswith(":") and header in ("requested permissions", "install permissions",
                                                  "runtime permissions"):
            section, section_indent = header.replace(" ", "_"), indent
            continue
        if section and indent > section_indent:
            name = re.split(r"[:,\s]", stripped, maxsplit=1)[0]
            if section == "requested_permissions":
                cur[section].append(name)
            else:
                g = re.search(r"granted=(true|false)", stripped)
                if g:
                    cur[section][name] = g.group(1) == "true"
            continue
        section = None
        if stripped.startswith("pkgFlags=[") and "system" not in cur:
            cur["system"] = "SYSTEM" in stripped[len("pkgFlags=["):].split()
            continue
        if stripped.startswith("signatures="):
            sm = re.search(r"signatures:\[([^\]]*)\]", stripped)
            if sm:
                cur["signatures"] = [x.strip() for x in sm.group(1).split(",") if x.strip()]
            continue
        for key in _DATE_FIELDS:
            dm = re.match(rf"^{key}=(\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d)", stripped)
            if dm and _FIELDS[key] not in cur:
                cur[_FIELDS[key]] = dm.group(1)
        for k, v in re.findall(r"(?:^|\s)([A-Za-z]+)=(\S+)", stripped):
            if k in _DATE_FIELDS or k not in _FIELDS:
                continue
            field = _FIELDS[k]
            if field == "enabled_state":
                cur[field] = _ENABLED.get(v, v)
            elif field == "installed":
                cur[field] = v == "true"
            elif field not in cur:
                numeric = field in ("version_code", "min_sdk", "target_sdk", "uid")
                cur[field] = int(v) if numeric and v.isdigit() else v
    return out


def parse_pm_path(text: str) -> list[str]:
    return [l.strip()[len("package:"):] for l in text.splitlines() if l.strip().startswith("package:")]


def parse_apksigner(text: str) -> dict:
    """Sortie de `apksigner verify --print-certs --verbose`."""
    out: dict = {"verified": False, "schemes": {}, "signers": []}
    for line in text.splitlines():
        line = line.strip()
        if line == "Verifies":
            out["verified"] = True
        m = re.match(r"^Verified using (v[\d.]+) scheme.*?:\s*(true|false)$", line)
        if m:
            out["schemes"][m.group(1)] = m.group(2) == "true"
        m = re.match(r"^Signer #(\d+) certificate (DN|SHA-256 digest|SHA-1 digest): (.+)$", line)
        if m:
            i = int(m.group(1)) - 1
            while len(out["signers"]) <= i:
                out["signers"].append({})
            key = {"DN": "dn", "SHA-256 digest": "sha256", "SHA-1 digest": "sha1"}[m.group(2)]
            out["signers"][i][key] = m.group(3)
        if line.startswith("WARNING:"):
            out.setdefault("warnings", []).append(line[len("WARNING:"):].strip())
        if line.startswith("ERROR:") or line.startswith("DOES NOT VERIFY"):
            out.setdefault("errors", []).append(line)
    return out


def install_result(stdout: str, stderr: str = "") -> tuple[bool, str]:
    """(succès, message) d'après « Success » / « Failure [CODE] »."""
    text = (stdout + "\n" + stderr).strip()
    m = re.search(r"Failure \[([^\]]+)\]", text)
    if m:
        return False, m.group(1)
    if re.search(r"^Success\s*$", text, re.M) or re.search(r"new state: \S+", text):
        return True, (re.search(r"new state: \S+", text) or re.search(r"Success", text)).group(0)
    if "installed for user" in text:
        return True, text.splitlines()[-1]
    return False, text.splitlines()[-1] if text else "aucune réponse"
