"""D6.5, étape 3 : listes locales d'empreintes connues (SHA-256 d'APK, certificats, noms de paquet).

Deux listes : celle livrée avec BernDroid (`data/av-known.json`, sources vérifiables seulement) et la
liste de l'atelier (`<état>/av/known.json`), que user complète avec `berndroid av-known add`.
Chaque entrée cite sa source ; chaque source a sa date de mise à jour, et l'âge est affiché.
Une entrée invalide est refusée et signalée, jamais ignorée en silence. Une correspondance est un
fait (« cette empreinte est dans telle liste »), le classement final est fait à l'étape 4.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path

from .audit import AuditLog, state_dir

SCHEMA = "berndroid.av-known/1"
BUILTIN = Path(__file__).with_name("data") / "av-known.json"
TYPES = ("apk_sha256", "cert_sha256", "package")
CLASSES = ("confirmed", "high_confidence", "suspicious", "pua", "info")
SCOPES = ("all", "user_apps")
LOCAL_SOURCE = {"id": "atelier", "name": "Liste de l'atelier", "provider": "BernDroid, saisie manuelle",
                "url": None, "type": "mixte", "license": "privée", "integrity": "fichier local"}
STALE_DAYS = 180
_SHA = re.compile(r"[0-9a-f]{64}")
_PKG = re.compile(r"[A-Za-z][\w]*(\.[A-Za-z_][\w]*)+")


class ListError(ValueError):
    pass


def user_path() -> Path:
    return state_dir() / "av" / "known.json"


def check_entry(e: dict, sources: set[str]) -> dict:
    """Entrée normalisée, ou ListError avec la raison."""
    if not isinstance(e, dict):
        raise ListError("entrée qui n'est pas un objet")
    kind, value = e.get("type"), str(e.get("value", "")).strip()
    if kind not in TYPES:
        raise ListError(f"type inconnu : {kind!r} (attendu : {', '.join(TYPES)})")
    if kind in ("apk_sha256", "cert_sha256"):
        value = value.lower().replace(":", "")
        if not _SHA.fullmatch(value):
            raise ListError(f"SHA-256 invalide : {e.get('value')!r}")
    elif not _PKG.fullmatch(value):
        raise ListError(f"nom de paquet invalide : {value!r}")
    cls = e.get("classification")
    if cls not in CLASSES:
        raise ListError(f"classement inconnu : {cls!r} (attendu : {', '.join(CLASSES)})")
    if e.get("source") not in sources:
        raise ListError(f"source inconnue : {e.get('source')!r}")
    if not str(e.get("label", "")).strip():
        raise ListError("libellé manquant")
    scope = e.get("scope", "all")
    if scope not in SCOPES:
        raise ListError(f"portée inconnue : {scope!r}")
    out = {"type": kind, "value": value, "label": str(e["label"]).strip(), "classification": cls,
           "scope": scope, "source": e["source"]}
    for k in ("note", "added"):
        if e.get(k):
            out[k] = str(e[k])
    return out


def _read(path: Path, origin: str) -> tuple[list[dict], list[dict], list[str]]:
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return [], [], [f"{origin} : illisible ({exc})"]
    if data.get("schema") != SCHEMA:
        return [], [], [f"{origin} : schéma {data.get('schema')!r} au lieu de {SCHEMA}"]
    sources = [dict(s, origin=origin) for s in data.get("sources", []) if isinstance(s, dict) and s.get("id")]
    ids = {s["id"] for s in sources}
    entries, errors = [], []
    for i, e in enumerate(data.get("entries", [])):
        try:
            entries.append(check_entry(e, ids))
        except ListError as exc:
            errors.append(f"{origin}, entrée {i + 1} : {exc}")
    return sources, entries, errors


def load(*, builtin: Path | None = None, user: Path | None = None, today: date | None = None) -> dict:
    """{sources, entries, errors} : liste livrée, liste de l'atelier, liste MalwareBazaar téléchargée. Les sources portent leur âge en jours."""
    today = today or datetime.now(timezone.utc).date()
    sources, entries, errors = [], [], []
    feed = state_dir() / "av" / "malwarebazaar-apk.json"     # écrit par `av-known sync-mb`
    for path, origin in ((builtin or BUILTIN, "livrée"), (user or user_path(), "atelier"),
                         (feed, "MalwareBazaar")):
        if origin != "livrée" and not path.exists():
            continue
        s, e, err = _read(path, origin)
        sources += s
        entries += e
        errors += err
    for s in sources:
        try:
            s["age_days"] = (today - date.fromisoformat(str(s.get("updated")))).days
        except ValueError:
            s["age_days"] = None
        s["stale"] = s["age_days"] is None or s["age_days"] > STALE_DAYS
    return {"sources": sources, "entries": entries, "errors": errors}


def add(entry: dict, *, user: Path | None = None, audit: AuditLog | None = None) -> dict:
    """Ajoute une entrée à la liste de l'atelier (écriture atomique, l'ancienne gardée en .bak)."""
    path = user or user_path()
    if path.exists():
        data = json.loads(path.read_text())
        if data.get("schema") != SCHEMA:
            raise ListError(f"{path} : schéma inattendu, rien modifié")
    else:
        data = {"schema": SCHEMA, "sources": [], "entries": []}
    today = datetime.now(timezone.utc).date().isoformat()
    src = next((s for s in data["sources"] if s.get("id") == "atelier"), None)
    if src is None:
        src = dict(LOCAL_SOURCE)
        data["sources"].append(src)
    entry = dict(entry, source="atelier", added=today)
    clean = check_entry(entry, {s["id"] for s in data["sources"]})
    if any(e.get("type") == clean["type"] and str(e.get("value", "")).lower() == clean["value"]
           for e in data["entries"]):
        raise ListError(f"déjà dans la liste : {clean['type']} {clean['value']}")
    data["entries"].append(clean)
    src["updated"] = today
    src["revision"] = str(len(data["entries"]))
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        (path.with_suffix(".json.bak")).write_text(path.read_text())
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".known-", suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    if audit is not None:
        audit.append("av_known_add", {k: clean[k] for k in ("type", "value", "classification", "label")})
    return clean


def match(report: dict, known: dict) -> dict:
    """Ajoute app["known_matches"] et report["known_lists"]. Comparaisons exactes seulement."""
    by_key: dict[tuple[str, str], list[dict]] = {}
    for e in known["entries"]:
        by_key.setdefault((e["type"], e["value"]), []).append(e)
    names = {s["id"]: s.get("name", s["id"]) for s in known["sources"]}
    seen = {"apk_sha256": 0, "cert_sha256": 0, "package": 0}
    hits = 0
    for a in report["apps"]:
        keys = [("package", a["package"])]
        keys += [("apk_sha256", x["sha256"]) for x in a.get("apks", []) if x.get("sha256")]
        keys += [("cert_sha256", s["sha256"].lower()) for s in (a.get("certificate") or {}).get("signers", [])
                 if s.get("sha256")]
        found = []
        for k in keys:
            seen[k[0]] += 1
            for e in by_key.get(k, []):
                if e["scope"] == "user_apps" and (a.get("system") or a.get("preinstalled")):
                    continue
                found.append({**{x: e[x] for x in ("type", "value", "label", "classification", "source")},
                              "source_name": names.get(e["source"], e["source"])})
        if found:
            a["known_matches"] = found
            hits += 1
    report["known_lists"] = [{k: s.get(k) for k in ("id", "name", "origin", "updated", "age_days", "stale",
                                                     "revision", "url", "license")}
                             | {"entries": sum(1 for e in known["entries"] if e["source"] == s["id"])}
                             for s in known["sources"]]
    report["known_list_errors"] = known["errors"]
    compared = f"{seen['package']} noms de paquet, {seen['apk_sha256']} SHA-256 d'APK, {seen['cert_sha256']} certificats"
    report["coverage"]["known_list"] = (f"{len(known['entries'])} entrées, {len(known['sources'])} sources ; "
                                        f"comparés : {compared} ; {hits} apps trouvées"
                                        + (f" ; {len(known['errors'])} entrées refusées" if known["errors"] else ""))
    return report
