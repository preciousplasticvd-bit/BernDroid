"""Pont vers BernScan (contrat ~/IA/BernScan/docs/BERNDROID_INTEGRATION.md).

Aucun import de BernScan : BernDroid lance la commande `bernscan` comme programme séparé, avec un délai
limite, et lit les fichiers qu'elle écrit. BernDroid fonctionne sans BernScan : `find()` renvoie None et
l'interface affiche « BernScan non installé ».

Rapports : <état>/bernscan/ (~/.local/state/berndroid/bernscan/ par défaut).
Où trouver `bernscan` : $BERNDROID_BERNSCAN, sinon le PATH, sinon ~/IA/BernScan/.venv/bin/bernscan.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .audit import state_dir

TIMEOUT = 900
LANGS = ("fr", "en")
INSTALL_HINT = ("cd ~/IA/BernScan && python3 -m venv .venv && .venv/bin/pip install -e . "
                "(ou indiquer le chemin dans BERNDROID_BERNSCAN)")
REPORT_RE = re.compile(r"^android-report-[0-9TZ]+-[0-9a-f]{8}(?:-\d+)?\.(json|html)$")
# opération suggérée par BernScan → action de la page de confirmation de BernDroid
ACTIONS = {"app-disable": "disable", "uninstall": "uninstall", "app-remove-user": "remove_user"}
_PKG_RE = re.compile(r"^[A-Za-z][\w.]*$", re.ASCII)


class BernScanError(RuntimeError):
    pass


def find() -> str | None:
    env = os.environ.get("BERNDROID_BERNSCAN")
    if env:
        return env if os.access(env, os.X_OK) else None
    found = shutil.which("bernscan")
    if found:
        return found
    default = Path.home() / "IA" / "BernScan" / ".venv" / "bin" / "bernscan"
    return str(default) if os.access(default, os.X_OK) else None


def reports_dir() -> Path:
    return state_dir() / "bernscan"


def _private_dir(parent: Path) -> Path:
    d = parent / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + secrets.token_hex(4))
    d.mkdir(parents=True, mode=0o700)
    return d


def work_dir() -> Path:
    """Dossier privé pour les fichiers d'entrée d'une analyse (noms générés, jamais le nom envoyé)."""
    return _private_dir(reports_dir() / "inputs")


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def write_collect(report: dict) -> Path:
    p = work_dir() / "collect.json"
    p.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
    os.chmod(p, 0o600)
    return p


def pulled_apks(report: dict) -> list[str]:
    """APK copiés sur le PC par `scan --certs` (champ apps[].apks[].local), s'ils existent encore."""
    out = []
    for a in report.get("apps", []):
        for apk in a.get("apks") or []:
            local = apk.get("local") if isinstance(apk, dict) else None
            if local and os.path.isfile(local):
                out.append(local)
    return out


def droidwatch_status(binary: str | None = None, timeout: int = 30) -> dict:
    """État du connecteur Droidwatch de BernScan ; jamais d'exception : {"ready": False, "missing": […]}."""
    exe = binary or find()
    if not exe:
        return {"ready": False, "missing": ["bernscan"]}
    try:
        proc = subprocess.run([exe, "droidwatch-status"], capture_output=True, text=True, timeout=timeout)
        st = json.loads(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"ready": False, "missing": ["bernscan-status"]}
    return st if isinstance(st, dict) and "ready" in st else {"ready": False, "missing": ["bernscan-status"]}


def run(collect: str | Path, *, apks: list[str] | None = None, apk_map: str | Path | None = None,
        lang: str = "fr", timeout: int = TIMEOUT, binary: str | None = None,
        droidwatch_confirm: list[str] | None = None, device_kind: str = "client",
        client_consent: str | None = None, droidwatch_import: list[str] | None = None) -> dict:
    """Lance `bernscan android-report`. Renvoie {json, html, verdict, report}. Les erreurs ne sont jamais cachées."""
    if lang not in LANGS:
        raise BernScanError(f"langue inconnue : {lang!r}")
    exe = binary or find()
    if not exe:
        raise BernScanError("BernScan non installé : " + INSTALL_HINT)
    out = reports_dir()
    out.mkdir(parents=True, exist_ok=True)
    cmd = [exe, "android-report", "--in", str(collect), "--out", str(out), "--lang", lang]
    if apks:
        cmd += ["--apk", *map(str, apks)]
    if apk_map:
        cmd += ["--apk-map", str(apk_map)]
    for rp in droidwatch_import or []:
        cmd += ["--droidwatch-import", str(rp)]
    for sha in droidwatch_confirm or []:
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise BernScanError("SHA-256 de confirmation invalide")
        cmd += ["--droidwatch-confirm", sha]
    if droidwatch_confirm:
        if device_kind not in ("client", "owned", "lab"):
            raise BernScanError("type d'appareil inconnu")
        cmd += ["--device-kind", device_kind]
        if client_consent:
            cmd += ["--client-consent", client_consent[:200]]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise BernScanError(f"BernScan arrêté après {timeout} s") from None
    except OSError as exc:
        raise BernScanError(f"BernScan n'a pas pu être lancé : {exc}") from None
    if proc.returncode != 0:
        raise BernScanError(f"BernScan a refusé (code {proc.returncode}) : {(proc.stderr or proc.stdout).strip()[:800]}")
    lines = proc.stdout.strip().splitlines()
    if len(lines) < 2:
        raise BernScanError(f"sortie de BernScan inattendue : {proc.stdout.strip()[:300]!r}")
    pj, ph = Path(lines[0]), Path(lines[1])
    for p in (pj, ph):
        if p.parent.resolve() != out.resolve() or not REPORT_RE.match(p.name) or not p.is_file():
            raise BernScanError(f"rapport BernScan introuvable ou hors du dossier attendu : {p}")
    return {"json": pj, "html": ph, "verdict": lines[2] if len(lines) > 2 else "", "report": load(pj.name)}


def report_path(name: str) -> Path | None:
    if not REPORT_RE.match(name or ""):
        return None
    d = reports_dir().resolve()
    p = (d / name).resolve()
    return p if p.parent == d and p.is_file() else None


def load(name: str) -> dict:
    p = report_path(name)
    if p is None or not name.endswith(".json"):
        raise BernScanError("rapport introuvable")
    rep = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(rep, dict) or rep.get("schema") != "bernscan.android-report/1":
        raise BernScanError("ce fichier n'est pas un rapport bernscan.android-report/1")
    return rep


def history(limit: int = 20) -> list[str]:
    d = reports_dir()
    if not d.is_dir():
        return []
    names = [p.name for p in d.glob("android-report-*.json") if REPORT_RE.match(p.name)]
    return sorted(names, reverse=True)[:limit]


def save_meta(name: str, meta: dict) -> None:
    p = reports_dir() / (name[:-5] + ".meta.json")
    p.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    os.chmod(p, 0o600)


def load_meta(name: str) -> dict:
    p = reports_dir() / (name[:-5] + ".meta.json")
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def action_link(finding: dict, serial: str | None) -> str | None:
    """Lien vers la page de confirmation de BernDroid (jamais une suppression en un clic)."""
    act = ACTIONS.get(finding.get("berndroid_action") or "")
    pkg = finding.get("target") or ""
    if not act or not serial or not _PKG_RE.match(pkg):
        return None
    from urllib.parse import quote, urlencode
    return f"/device/{quote(serial, safe='')}/confirm?" + urlencode({"action": act, "pkg": pkg})
