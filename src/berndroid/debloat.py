"""Bloatware : listes communautaires android-debloat-list (A, MuntashirAkon, AGPL-3.0) et
UIBloatwareRegistry (B, PixelCode01, MIT), fusionnées par nom de paquet, niveau le plus prudent gardé.

La liste n'est pas livrée avec BernDroid : « berndroid debloat-update » la télécharge (ou l'importe d'un
clone local) dans <état>/debloat/, avec son commit source et sa licence. Rien n'est envoyé au téléphone
pour la mise à jour.

Retrait en lot : « pm uninstall --user 0 » (réversible par « cmd package install-existing » ; sans « -k »,
refusé par certaines versions d'Android pour les apps système) ou
« pm disable-user --user 0 ». Niveau exigé par le MOTEUR selon le classement de la liste :
sûr / remplacer → ADVANCED, prudence → GOD, dangereux → GOD + ULTRA. Client : sûr / remplacer seulement.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import apps, ops
from . import params as P
from .audit import state_dir
from .target import OpFailed, Target, TargetError

REPO = "https://github.com/MuntashirAkon/android-debloat-list.git"
LICENSE = "AGPL-3.0 (GNU Affero General Public License v3), © MuntashirAkon et contributeurs"
REPO_B = "https://github.com/PixelCode01/UIBloatwareRegistry.git"
LICENSE_B = "MIT, © 2023 Anant Mishra"
B_RISK = {"safe": "delete", "caution": "caution", "dangerous": "unsafe"}
PRUDENCE = {"delete": 0, "replace": 1, "caution": 2, "unsafe": 3}
LISTS = {"google": "Google", "oem": "fabricant", "carrier": "opérateur", "aosp": "AOSP", "misc": "divers"}
LEVELS = {"delete": "sûr", "replace": "remplacer", "caution": "prudence", "unsafe": "dangereux"}
LEVEL_ALIASES = {"safe": "delete", "sur": "delete", "sûr": "delete", "remplacer": "replace",
                 "prudence": "caution", "dangereux": "unsafe"}
# jamais retirés en lot, même cochés (en plus des paquets critiques du moteur, du lanceur et du clavier actifs)
NEVER = frozenset(P.CRITICAL_PACKAGES | {
    "com.android.providers.telephony", "com.android.server.telecom", "com.android.networkstack",
    "com.google.android.gms", "com.google.android.gsf", "com.android.bluetooth", "com.android.nfc",
    "com.android.se", "com.android.providers.media", "com.android.providers.downloads",
    "com.android.externalstorage", "com.android.inputdevices", "com.android.location.fused",
    "com.android.wifi.resources", "com.google.android.webview", "com.android.webview",
})
OP = {("remove", "delete"): "adb.debloat_remove_safe", ("remove", "replace"): "adb.debloat_remove_safe",
      ("remove", "caution"): "adb.debloat_remove_caution", ("remove", "unsafe"): "adb.debloat_remove_unsafe",
      ("disable", "delete"): "adb.debloat_disable_safe", ("disable", "replace"): "adb.debloat_disable_safe",
      ("disable", "caution"): "adb.debloat_disable_caution", ("disable", "unsafe"): "adb.debloat_disable_unsafe"}


class DebloatError(TargetError):
    pass


def data_dir() -> Path:
    return state_dir() / "debloat"


# ---------- liste ----------
def _validate(name: str, data) -> list[dict]:
    if not isinstance(data, list):
        raise DebloatError(f"{name}.json : liste attendue")
    out = []
    for x in data:
        if not isinstance(x, dict) or not isinstance(x.get("id"), str) or x.get("removal") not in LEVELS:
            continue
        if not P.PKG_RE.match(x["id"]) and x["id"] != "android":
            continue
        out.append({k: x[k] for k in ("id", "label", "description", "removal", "warning", "dependencies",
                                       "required_by", "web") if k in x})
    if not out:
        raise DebloatError(f"{name}.json : aucune entrée valide")
    return out


def _fetch(url: str, source: str | None, tmp: Path, name: str) -> tuple[Path, str | None, str | None]:
    if source is None:
        repo = tmp / name
        r = subprocess.run(["git", "clone", "--depth", "1", "-q", url, str(repo)], capture_output=True,
                           text=True, timeout=180, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            raise DebloatError(f"téléchargement impossible ({url}) : {(r.stderr or r.stdout).strip()[:200]}")
    else:
        repo = Path(source)
    commit = date = None
    if (repo / ".git").exists():
        r = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%H %cs"], capture_output=True,
                           text=True, timeout=20, stdin=subprocess.DEVNULL)
        if r.returncode == 0 and r.stdout.strip():
            commit, date = r.stdout.split()[:2]
    return repo, commit, date


def _validate_b(data) -> list[dict]:
    """UIBloatwareRegistry : brands → categories → packages {name, description, risk}."""
    out, seen = [], set()
    brands = data.get("brands") if isinstance(data, dict) else None
    if not isinstance(brands, dict):
        raise DebloatError("packages_registry.json : « brands » attendu")
    for brand, bv in brands.items():
        for cat in (bv.get("categories") or {}).values() if isinstance(bv, dict) else ():
            for p in cat.get("packages") or [] if isinstance(cat, dict) else ():
                if not isinstance(p, dict) or p.get("risk") not in B_RISK or not isinstance(p.get("name"), str):
                    continue
                if not P.PKG_RE.match(p["name"]) or p["name"] in seen:
                    continue
                seen.add(p["name"])
                out.append({"id": p["name"], "description": str(p.get("description") or "")[:500],
                            "removal": B_RISK[p["risk"]], "brand": str(brand)[:40]})
    if not out:
        raise DebloatError("packages_registry.json : aucune entrée valide")
    return out


def update(source: str | None = None, source_b: str | None = None, with_b: bool = True) -> dict:
    """Télécharge les listes (git clone --depth 1) ou les importe de dossiers locaux ; garde JSON + licences.
    La liste B est facultative : si elle échoue, la liste A reste utilisable (erreur notée)."""
    tmp = Path(tempfile.mkdtemp(prefix="berndroid-debloat-"))
    try:
        repo, commit, date = _fetch(REPO, source, tmp, "a")
        lists = {}
        for name in LISTS:
            f = repo / f"{name}.json"
            if not f.is_file():
                raise DebloatError(f"{name}.json absent de {repo}")
            lists[name] = _validate(name, json.loads(f.read_text(encoding="utf-8")))
        dest = data_dir()
        dest.mkdir(parents=True, exist_ok=True)
        for name, rows in lists.items():
            (dest / f"{name}.json").write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
        if (repo / "COPYING").is_file():
            shutil.copy(repo / "COPYING", dest / "COPYING")
        meta = {"source": REPO if source is None else str(source), "commit": commit, "commit_date": date,
                "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "license": LICENSE,
                "counts": {k: len(v) for k, v in lists.items()}}
        if with_b:
            try:
                rb, cb, db = _fetch(REPO_B, source_b, tmp, "b")
                rows_b = _validate_b(json.loads((rb / "packages_registry.json").read_text(encoding="utf-8")))
                (dest / "registry-b.json").write_text(json.dumps(rows_b, ensure_ascii=False), encoding="utf-8")
                if (rb / "LICENSE").is_file():
                    shutil.copy(rb / "LICENSE", dest / "LICENSE-B")
                meta["b"] = {"source": REPO_B if source_b is None else str(source_b), "commit": cb,
                             "commit_date": db, "license": LICENSE_B, "count": len(rows_b)}
            except (DebloatError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
                meta["b"] = {"error": str(exc)[:300]}
        (dest / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
        return meta
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def meta() -> dict | None:
    try:
        return json.loads((data_dir() / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load() -> dict[str, dict]:
    if meta() is None:
        raise DebloatError("liste de bloatware absente : lance « berndroid debloat-update » (téléchargement "
                           "depuis github.com/MuntashirAkon/android-debloat-list)")
    out = {}
    for name in LISTS:
        try:
            rows = json.loads((data_dir() / f"{name}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for x in rows:
            out.setdefault(x["id"], {**x, "list": name, "sources": ["A"]})
    try:
        rows_b = json.loads((data_dir() / "registry-b.json").read_text(encoding="utf-8")) \
            if (meta() or {}).get("b", {}).get("count") else []
    except (OSError, ValueError):
        rows_b = []
    for x in rows_b:
        e = out.get(x["id"])
        if e is None:
            out[x["id"]] = {"id": x["id"], "description": "", "description_b": x["description"],
                            "removal": x["removal"], "list": "google" if x["brand"] == "google" else "oem",
                            "sources": ["B"]}
            continue
        e["sources"] = ["A", "B"]
        e["description_b"] = x["description"]
        if PRUDENCE[x["removal"]] > PRUDENCE[e["removal"]]:      # désaccord : le plus prudent l'emporte
            e["removal_a"], e["removal"] = e["removal"], x["removal"]
    return out


# ---------- correspondance avec l'appareil ----------
def _state(a: dict | None, removed: bool) -> str:
    if a is None:
        return "retirée" if removed else "absente"
    st = str(a.get("enabled_state") or "")
    return "désactivée" if "désactivée" in st or "disabled" in st.lower() else "installée"


def _active_defaults(t: Target) -> set[str]:
    out = set()
    for name in ("adb.default_home", "adb.default_ime"):
        try:
            lines = [l.strip() for l in t.text(name).splitlines() if "/" in l]
        except (OpFailed, ops.OperationRefused):
            continue
        if lines:
            out.add(lines[-1].split("/", 1)[0])
    return out


def scan(t: Target) -> list[dict]:
    """Apps de l'appareil reconnues par la liste (installées, désactivées ou retirées pour l'utilisateur 0)."""
    table = load()
    rows = {a["package"]: a for a in apps.inventory(t, "all")}
    try:
        everywhere = {l[8:].strip() for l in t.text("adb.packages_uninstalled").splitlines() if l.startswith("package:")}
    except OpFailed:
        everywhere = set()
    removed = everywhere - set(rows)
    apps.attach_sizes(list(rows.values()), apps.sizes(t))
    protected = NEVER | _active_defaults(t)
    out = []
    for pkg in sorted((set(rows) | removed) & set(table)):
        e, a = table[pkg], rows.get(pkg)
        out.append({"package": pkg, "list": e["list"], "list_label": LISTS[e["list"]], "removal": e["removal"],
                    "level": LEVELS[e["removal"]], "description": (e.get("description") or e.get("description_b") or "").strip(),
                    "warning": (e.get("warning") or "").strip(), "dependencies": e.get("dependencies") or [],
                    "description_b": (e.get("description_b") or "").strip(), "sources": e.get("sources", ["A"]),
                    "level_a": LEVELS[e["removal_a"]] if e.get("removal_a") else None,
                    "required_by": e.get("required_by") or [], "state": _state(a, pkg in removed),
                    "needed_by": [p for p in e.get("required_by") or [] if p in rows],
                    "total_bytes": (a or {}).get("total_bytes"), "protected": pkg in protected})
    order = {k: i for i, k in enumerate(LEVELS)}
    return sorted(out, key=lambda r: (list(LISTS).index(r["list"]), order[r["removal"]], r["package"]))


# ---------- sélection ----------
def norm_levels(levels) -> set[str]:
    out = set()
    for l in levels or ():
        l = LEVEL_ALIASES.get(l, l)
        if l not in LEVELS:
            raise DebloatError(f"niveau inconnu : {l} (safe, replace, caution, unsafe)")
        out.add(l)
    return out


def read_selection(path: str) -> list[str]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
        pkgs = data if isinstance(data, list) else data.get("packages", [])
    except ValueError:
        pkgs = [l.split("#")[0].strip() for l in text.splitlines()]
    return [p for p in pkgs if isinstance(p, str) and p]


def select(rows: list[dict], *, levels=None, lists=None, keep=(), only=None, kind: str | None = None,
           method: str = "remove"):
    """(à retirer, gardées avec la raison). only : liste explicite (cases cochées, --only, --from)."""
    levels, lists, keep = norm_levels(levels), set(lists or ()), set(keep or ())
    take, kept = [], []
    for r in rows:
        pkg = r["package"]
        if only is not None and pkg not in only:
            continue
        if only is None and ((levels and r["removal"] not in levels) or (lists and r["list"] not in lists)):
            continue
        why = None
        if pkg in keep:
            why = "gardée (choix)"
        elif r["protected"]:
            why = "protégée : paquet critique, lanceur ou clavier actif (jamais retiré en lot)"
        elif r["state"] == "retirée" or (method == "disable" and r["state"] == "désactivée"):
            why = f"déjà {r['state']}"         # une app désactivée peut être retirée (Android l'accepte)
        elif kind == "client" and r["removal"] in ("caution", "unsafe"):
            why = "appareil client : seulement les apps « sûr » et « remplacer »"
        (kept if why else take).append({**r, "reason": why} if why else r)
    return take, kept


def dependents(take: list[dict], rows: list[dict]) -> list[str]:
    """Avertissements : apps sélectionnées dont d'autres apps installées dépendent."""
    chosen = {r["package"] for r in take}
    out = []
    for r in take:
        need = [p for p in r.get("needed_by", []) if p not in chosen]
        if need:
            out.append(f"{r['package']} est utilisée par {', '.join(need)}")
    return out


# ---------- retrait, journal, restauration ----------
def _journal_path(serial: str) -> Path:
    return data_dir() / f"retraits-{serial}.json"


def journal(serial: str) -> dict:
    try:
        return json.loads(_journal_path(serial).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_journal(serial: str, data: dict) -> None:
    p = _journal_path(serial)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.chmod(p, 0o600)


def remove(t: Target, take: list[dict], confirm: str | None, method: str = "remove") -> dict:
    """Retire (ou désactive) la sélection. confirm : le NOMBRE d'apps, tapé par la personne.
    S'arrête au premier échec ; rapport : fait, échec, restant."""
    if method not in ("remove", "disable"):
        raise DebloatError("méthode : remove ou disable")
    if not take:
        raise DebloatError("rien à retirer")
    if str(confirm or "").strip() != str(len(take)):
        raise ops.OperationRefused(f"confirmation absente ou différente (taper exactement « {len(take)} », "
                                   "le nombre d'apps)")
    for r in take:                       # niveau et type d'appareil vérifiés pour tout le lot avant de commencer
        ops.authorize(OP[(method, r["removal"])], t.serial, level=t.level, registry=t.registry,
                      identity=t.device.identity(), privileges=t.privileges, audit=t.audit, actor=t.actor)
    done, failed = [], None
    data = journal(t.serial)
    for i, r in enumerate(take):
        pkg = r["package"]
        try:
            res = t.run(OP[(method, r["removal"])], params={"pkg": pkg}, confirm=pkg)
            ok, msg = apps.parse.install_result(res.stdout, res.stderr)
            if method == "disable":
                ok, msg = ("disabled" in res.stdout, (res.stdout + res.stderr).strip()[:200])
            if not ok:
                raise TargetError(msg or f"code {res.returncode}")
        except (TargetError, ops.OperationRefused) as exc:
            failed = {"package": pkg, "error": str(exc)}
            remaining = [x["package"] for x in take[i + 1:]]
            break
        done.append(pkg)
        data[pkg] = {"method": method, "list": r["list"], "removal": r["removal"],
                     "was_disabled": r.get("state") == "désactivée",
                     "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        _save_journal(t.serial, data)
    else:
        remaining = []
    if t.audit is not None:
        t.audit.append("debloat", {"serial": t.serial, "method": method, "done": done, "failed": failed,
                                   "remaining": remaining, **(t.actor or {})})
    return {"done": done, "failed": failed, "remaining": remaining}


def restore(t: Target, packages: list[str] | None = None) -> dict:
    """Rétablit les apps du journal (toutes si packages est None)."""
    data = journal(t.serial)
    todo = list(data) if packages is None else packages
    done, failed, redisabled = [], [], []
    for pkg in todo:
        how = (data.get(pkg) or {}).get("method", "remove")
        try:
            if how == "disable":
                apps.set_enabled(t, pkg, True)
            else:
                apps.restore_for_user(t, pkg)       # install-existing : l'app revient activée
                if (data.get(pkg) or {}).get("was_disabled"):
                    apps.set_enabled(t, pkg, False, confirm=pkg)    # état d'origine : désactivée
                    redisabled.append(pkg)
        except (TargetError, ops.OperationRefused) as exc:
            failed.append({"package": pkg, "error": str(exc)})
            continue
        done.append(pkg)
        data.pop(pkg, None)
    _save_journal(t.serial, data)
    return {"done": done, "failed": failed, "redisabled": redisabled}


# ---------- retrait groupé depuis la liste des apps (cases cochées, session GOD) ----------
GOD_OP = "adb.apps_remove_user_god"


def god_selection(t: Target, packages) -> tuple[list[dict], list[dict]]:
    """(à retirer, gardées avec la raison) pour des paquets cochés dans la liste des apps.
    Toute app présente pour l'utilisateur 0 peut être cochée, listée ou non comme bloatware."""
    wanted = []
    for p in packages or ():
        p = str(p).strip()
        if p and p not in wanted:
            wanted.append(p)
    rows = {a["package"]: a for a in apps.inventory(t, "all")}
    system_pkgs = {l[8:].split()[0] for l in t.text("adb.apps_list_system").splitlines() if l.startswith("package:")}
    protected = NEVER | _active_defaults(t)
    take, kept = [], []
    for pkg in wanted:
        a = rows.get(pkg)
        why = None
        if not P.PKG_RE.match(pkg):
            why = "nom de paquet invalide"
        elif a is None:
            why = "absente pour l'utilisateur 0 (déjà retirée ?)"
        elif pkg in protected:
            why = "protégée : paquet critique, lanceur ou clavier actif (jamais retiré en lot)"
        if why:
            kept.append({"package": pkg, "reason": why})
            continue
        system = pkg in system_pkgs or bool(a.get("system") or a.get("preinstalled"))
        take.append({"package": pkg, "system": system, "total_bytes": a.get("total_bytes"),
                     "state": _state(a, False)})
    return take, kept


def god_remove(t: Target, take: list[dict], confirm: str | None) -> dict:
    """Retire les apps cochées (pm uninstall --user 0). confirm : le NOMBRE d'apps, tapé par la personne.
    Niveau GOD exigé par le moteur pour chaque app avant de commencer ; s'arrête au premier échec.
    Les apps système sont notées au journal : la page Bloatware (ou « debloat --restore ») les rétablit."""
    if not take:
        raise DebloatError("rien à retirer")
    if str(confirm or "").strip() != str(len(take)):
        raise ops.OperationRefused(f"confirmation absente ou différente (taper exactement « {len(take)} », "
                                   "le nombre d'apps)")
    for r in take:
        ops.authorize(GOD_OP, t.serial, level=t.level, registry=t.registry, identity=t.device.identity(),
                      privileges=t.privileges, audit=t.audit, actor=t.actor)
    done, failed, remaining = [], None, []
    data = journal(t.serial)
    for i, r in enumerate(take):
        pkg = r["package"]
        try:
            res = t.run(GOD_OP, params={"pkg": pkg}, confirm=pkg)
            ok, msg = apps.parse.install_result(res.stdout, res.stderr)
            if not ok:
                raise TargetError(msg or f"code {res.returncode}")
        except (TargetError, ops.OperationRefused) as exc:
            failed = {"package": pkg, "error": str(exc)}
            remaining = [x["package"] for x in take[i + 1:]]
            break
        done.append(pkg)
        if r.get("system"):
            data[pkg] = {"method": "remove", "list": "manuel", "removal": "god", "via": "apps",
                         "was_disabled": r.get("state") == "désactivée",
                         "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
            _save_journal(t.serial, data)
    if t.audit is not None:
        t.audit.append("apps_remove_god", {"serial": t.serial, "done": done, "failed": failed,
                                           "remaining": remaining, **(t.actor or {})})
    return {"done": done, "failed": failed, "remaining": remaining}
