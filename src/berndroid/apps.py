"""D4 : gestion des applications (MASTER_BRIEF §3.5). Toutes les commandes passent par le moteur."""

from __future__ import annotations

import hashlib
import os
import posixpath

from . import ops
from .audit import AuditLog
from .engines import apps as parse
from .engines import axml
from .engines import files as fparse
from .target import OpFailed, Target, TargetError


class IntegrityError(RuntimeError):
    pass


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# Installateurs connus (installerPackageName). Absent : adb, appli d'usine ou inconnu.
STORES = {"com.android.vending": "Play Store", "org.fdroid.fdroid": "F-Droid",
          "org.fdroid.basic": "F-Droid", "com.aurora.store": "Aurora Store",
          "com.sec.android.app.samsungapps": "Galaxy Store", "com.amazon.venezia": "Amazon Appstore",
          "com.huawei.appmarket": "AppGallery", "com.motorola.ccc.ota": "Motorola"}
MANUAL = {"com.google.android.packageinstaller": "APK installé à la main",
          "com.android.packageinstaller": "APK installé à la main"}
FACTORY_BEFORE = "2010-01-01"     # Android date les apps d'usine au 2009-01-01 UTC (ou 1970)
CLOCK_TOLERANCE = 24 * 3600


def source(a: dict) -> str:
    inst = a.get("installer")
    if inst in STORES:
        return STORES[inst]
    if inst in MANUAL:
        return MANUAL[inst]
    if inst:
        return inst
    return "d'usine" if a.get("system") else "adb ou inconnu"


def annotate(a: dict) -> dict:
    """Ajoute system, factory (date d'usine), source et outside_store (app utilisateur hors magasin connu)."""
    if a.get("system") is None and a.get("code_path"):
        a["system"] = not a["code_path"].startswith("/data/")
    a["factory"] = bool(a.get("first_install")) and a["first_install"] < FACTORY_BEFORE
    # ex. /product/preinstall/facebook : posée par le fabricant, sans drapeau SYSTEM
    a["preinstalled"] = bool(a.get("code_path")) and not a["code_path"].startswith("/data/") and not a.get("system")
    a["source"] = "préinstallée (fabricant)" if a["preinstalled"] and not a.get("installer") else source(a)
    a["outside_store"] = not a.get("system") and not a["preinstalled"] and a.get("installer") not in STORES
    a["source_kind"] = source_kind(a)
    return a


# filtre et tri par source : d'abord ce qui ne vient pas d'un magasin connu
SOURCE_KINDS = {"apk": "APK installé à la main", "adb": "adb ou sans installateur", "unknown": "autre installateur",
                "store": "autre magasin", "fdroid": "F-Droid", "play": "Play Store (ou Aurora)",
                "preinstall": "préinstallée (fabricant)", "factory": "système / d'usine"}
SOURCE_ORDER = {k: i for i, k in enumerate(SOURCE_KINDS)}


def source_kind(a: dict) -> str:
    inst = a.get("installer")
    if a.get("preinstalled") and not inst:
        return "preinstall"
    if inst in ("com.android.vending", "com.aurora.store"):
        return "play"
    if inst in ("org.fdroid.fdroid", "org.fdroid.basic"):
        return "fdroid"
    if inst in STORES:
        return "store"
    if inst in MANUAL:
        return "apk"
    if inst:
        return "unknown"
    return "factory" if a.get("system") else "adb"


def source_counts(rows: list[dict]) -> dict[str, int]:
    counts = {k: 0 for k in SOURCE_KINDS}
    for a in rows:
        counts[a.get("source_kind", "unknown")] += 1
    return counts


def filter_sources(rows: list[dict], kinds) -> list[dict]:
    kinds = set(kinds or ())
    return [a for a in rows if a.get("source_kind") in kinds] if kinds else rows


SORTS = ("installed", "updated", "name", "size", "source")
MB = 1024 * 1024
SIZE_SOURCE = "Android (dumpsys diskstats, recalculé environ une fois par jour)"


def sizes(t: Target) -> dict[str, dict]:
    """Tailles de toutes les apps mesurées par Android, en une lecture (vide si indisponible)."""
    try:
        return parse.parse_diskstats(t.text("adb.diskstats"))
    except OpFailed:
        return {}


def sizes_age(t: Target) -> str | None:
    """Date du dernier calcul d'Android (fichier /data/system/diskstats_cache.json) : root en GOD seulement."""
    from . import files, root
    if not root.usable(t):
        return None
    try:
        st = files.stat(t, "/data/system/diskstats_cache.json")
    except (TargetError, OpFailed, ops.OperationRefused):
        return None
    if not st:
        return None
    from datetime import datetime, timezone
    return datetime.fromtimestamp(st["mtime"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC (horloge du téléphone)")


def attach_sizes(rows: list[dict], table: dict[str, dict]) -> list[dict]:
    for a in rows:
        s = table.get(a["package"])
        if s:
            a.update({"apk_bytes": s["apk"], "data_bytes": s["data"], "cache_bytes": s["cache"],
                      "total_bytes": s["total"], "size_source": "diskstats"})
    return rows


def size_of(t: Target, pkg: str, table: dict | None = None) -> dict:
    """Taille d'une app : diskstats ; sinon APK (pm path + stat) ; en GOD avec root, données par du."""
    table = sizes(t) if table is None else table
    if pkg in table:
        return {**table[pkg], "source": SIZE_SOURCE}
    out = {"apk": 0, "data": None, "cache": None, "total": None, "source": "APK seulement (pm path + stat)"}
    try:
        paths = apk_paths(t, pkg)
    except (TargetError, OpFailed):
        paths = []
    for p in paths:
        try:
            out["apk"] += int(t.text("adb.apk_size", params={"apk": p}).strip())
        except (OpFailed, ValueError, ops.OperationRefused):
            pass
    from . import files, root
    if root.usable(t):
        try:
            rows = files.du(t, f"/data/data/{pkg}")
            if rows and rows[-1]["path"].rstrip("/") == f"/data/data/{pkg}":
                out["data"] = rows[-1]["kb"] * 1024
                out["source"] = "APK (pm path + stat) et données par du en root"
        except (TargetError, OpFailed, ops.OperationRefused):
            pass
    out["total"] = out["apk"] + (out["data"] or 0)
    return out


def mb(n) -> str:
    return "" if n is None else f"{n / MB:.1f}"


def sort_apps(rows: list[dict], key: str = "name", since: str | None = None) -> list[dict]:
    """installed / updated : plus récentes d'abord, dates d'usine à la fin. since : AAAA-MM-JJ,
    garde les apps installées OU mises à jour depuis ce jour (dates de l'horloge du téléphone)."""
    if since:
        rows = [a for a in rows if not a.get("factory") and
                max(a.get("first_install") or "", a.get("last_update") or "") >= since]
    if key == "name":
        return sorted(rows, key=lambda a: a["package"])
    if key == "source":           # hors magasin d'abord ; dans chaque source, installées récemment d'abord
        rows = sorted(rows, key=lambda a: (not a.get("factory") and bool(a.get("first_install")),
                                           a.get("first_install") or ""), reverse=True)
        return sorted(rows, key=lambda a: SOURCE_ORDER.get(a.get("source_kind"), 99))
    if key == "size":
        return sorted(rows, key=lambda a: (a.get("total_bytes") is not None, a.get("total_bytes") or 0, a["package"]),
                      reverse=True)
    field = "first_install" if key == "installed" else "last_update"
    return sorted(rows, key=lambda a: (not a.get("factory") and bool(a.get(field)), a.get(field) or "", a["package"]),
                  reverse=True)


def clock(t: Target) -> dict:
    """Écart entre l'horloge du téléphone et celle du PC (les dates d'installation en dépendent)."""
    import time
    out = t.text("adb.device_time").strip()
    if not out.isdigit():
        raise TargetError(f"heure de l'appareil illisible : {out[:40]!r}")
    skew = int(out) - int(time.time())
    return {"device_epoch": int(out), "skew_s": skew, "wrong": abs(skew) > CLOCK_TOLERANCE}


def clock_warning(c: dict | None) -> str | None:
    if not c or not c["wrong"]:
        return None
    from datetime import datetime, timezone
    d = datetime.fromtimestamp(c["device_epoch"], timezone.utc).strftime("%Y-%m-%d")
    days = abs(c["skew_s"]) // 86400
    return (f"horloge du téléphone fausse : {d}, {days} jours {'en retard' if c['skew_s'] < 0 else 'en avance'} "
            "sur le PC ; les dates d'installation récentes suivent cette horloge.")


def inventory(t: Target, which: str = "all", *, permissions: bool = False) -> list[dict]:
    """permissions : garde aussi les permissions demandées / accordées et l'empreinte de signature (D6.5)."""
    op = {"all": "adb.apps_list", "system": "adb.apps_list_system", "user": "adb.apps_list_user"}[which]
    apps = parse.parse_pm_list(t.text(op))
    try:
        details = parse.parse_dumpsys_packages(t.text("adb.apps_dump"))
    except OpFailed:
        details = {}
    for a in apps:
        d = details.get(a["package"], {})
        keys = ("version_name", "first_install", "last_update", "enabled_state", "system", "code_path")
        if permissions:
            keys += ("requested_permissions", "install_permissions", "runtime_permissions", "signatures")
        for k in keys:
            if d.get(k) is not None:
                a[k] = d[k]
        if which != "all":
            a["system"] = which == "system"
        if a.get("installer") is None and d.get("installer") not in (None, "null"):
            a["installer"] = d["installer"]
        annotate(a)
    return sorted(apps, key=lambda a: a["package"])


def info(t: Target, pkg: str) -> dict:
    found = parse.parse_dumpsys_packages(t.text("adb.app_info", params={"pkg": pkg}))
    if pkg not in found:
        raise TargetError(f"{pkg} n'est pas installé")
    return found[pkg]


def apk_paths(t: Target, pkg: str) -> list[str]:
    paths = parse.parse_pm_path(t.text("adb.app_path", params={"pkg": pkg}))
    if not paths:
        raise TargetError(f"{pkg} n'est pas installé")
    return paths


def apk_pull(t: Target, pkg: str, outdir: str) -> list[dict]:
    """Copie les APK (base + scindés) dans outdir/pkg/, vérifiés par SHA-256 des deux côtés."""
    dest_dir = os.path.join(os.path.abspath(outdir), pkg)
    os.makedirs(dest_dir, exist_ok=True)
    out = []
    for remote in apk_paths(t, pkg):
        local = os.path.join(dest_dir, posixpath.basename(remote))
        t.text("adb.apk_pull", params={"apk": remote, "dest": local})
        remote_hash = fparse.parse_sha256(t.text("adb.apk_sha256", params={"apk": remote}))
        local_hash = sha256_file(local)
        if remote_hash != local_hash:
            _mismatch(t.audit, t.serial, remote, local, remote_hash, local_hash)
        out.append({"remote": remote, "local": local, "size": os.path.getsize(local), "sha256": local_hash})
    return out


def signature(path: str, audit: AuditLog | None = None) -> dict:
    res = ops.execute("local.apk_signature", params={"local": path}, audit=audit)
    sig = parse.parse_apksigner(res.stdout + "\n" + res.stderr)
    sig["sha256_file"] = sha256_file(os.path.abspath(path))
    try:
        sig["manifest"] = axml.apk_manifest(os.path.abspath(path))
    except axml.AxmlError as exc:
        sig["manifest"] = {"error": str(exc)}
    return sig


def install(t: Target, files: list[str], *, replace: bool = False, downgrade: bool = False) -> str:
    op = "adb.install_downgrade" if downgrade else ("adb.install_replace" if replace else "adb.install")
    res = t.run(op, params={"files": files})
    ok, msg = parse.install_result(res.stdout, res.stderr)
    if not ok:
        raise TargetError(f"installation refusée par Android : {msg}")
    return msg


def uninstall(t: Target, pkg: str, *, keep_data: bool = False, confirm: str | None = None) -> str:
    res = t.run("adb.uninstall_keep" if keep_data else "adb.uninstall", params={"pkg": pkg},
                confirm=None if keep_data else confirm)
    ok, msg = parse.install_result(res.stdout, res.stderr)
    if not ok:
        hint = (" — app système (partition system) : utilise « Retirer pour l'utilisateur » "
                "(pm uninstall --user 0, rétablie par install-existing)") if "DELETE_FAILED" in msg else ""
        raise TargetError(f"désinstallation refusée par Android : {msg}{hint}")
    return msg


def set_enabled(t: Target, pkg: str, enabled: bool, confirm: str | None = None) -> str:
    res = t.run("adb.app_enable" if enabled else "adb.app_disable", params={"pkg": pkg},
                confirm=None if enabled else confirm)
    ok, msg = parse.install_result(res.stdout, res.stderr)
    if not ok:
        raise TargetError(msg)
    return msg


def remove_for_user(t: Target, pkg: str, confirm: str | None = None) -> str:
    res = t.run("adb.app_remove_for_user", params={"pkg": pkg}, confirm=confirm)
    ok, msg = parse.install_result(res.stdout, res.stderr)
    if not ok:
        raise TargetError(msg)
    return msg


def restore_for_user(t: Target, pkg: str) -> str:
    res = t.run("adb.app_restore_for_user", params={"pkg": pkg})
    ok, msg = parse.install_result(res.stdout, res.stderr)
    if not ok:
        raise TargetError(msg)
    return msg


def _mismatch(audit, serial, remote, local, a, b) -> None:
    if audit is not None:
        audit.append("integrity_mismatch", {"serial": serial, "remote": remote, "local": local,
                                            "remote_sha256": a, "local_sha256": b})
    raise IntegrityError(f"SHA-256 différent : appareil {a or 'inconnu'}, PC {b} ({local} gardé pour examen)")



# ---------- cache d'une app (données personnelles gardées) ----------
CACHE_WARNING = ("l'app sera fermée ; seul son cache est vidé (fichiers temporaires que l'app recrée), "
                 "aucune donnée personnelle ni réglage effacé")


def cache_only_supported(t: Target) -> bool:
    """« pm clear --cache-only » existe (Android 16) ? Sans elle, « pm clear » effacerait aussi les données."""
    try:
        return "--cache-only" in t.text("adb.pm_help")
    except OpFailed:
        return False


def _cache_kb(t: Target, dirs: list[str]) -> int | None:
    from . import files
    total, seen = 0, False
    for d in dirs:
        try:
            rows = files.du(t, d)
        except (TargetError, OpFailed, ops.OperationRefused):
            continue
        row = next((r for r in rows if r["path"].rstrip("/") == d), None)
        if row:
            total, seen = total + row["kb"], True
    return total if seen else None


def _pm_state() -> "Path":
    from .audit import state_dir
    return state_dir() / "pm-cache-only.json"


def _pm_cache_only_works(t: Target) -> bool:
    import json
    p = _pm_state()
    try:
        if json.loads(p.read_text()).get(t.serial) is False:
            return False
    except (OSError, ValueError):
        pass
    return cache_only_supported(t)


def _remember_pm_broken(serial: str) -> None:
    import json
    p = _pm_state()
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError):
        data = {}
    data[serial] = False
    p.write_text(json.dumps(data))
    os.chmod(p, 0o600)


def _find_errors(res, notes: list) -> None:
    bad = [l for l in (res.stderr + res.stdout).splitlines() if l.strip() and "No such file" not in l]
    if not res.ok and bad:
        notes.append("une partie n'a pas pu être effacée : " + bad[0][:160])


def clear_cache(t: Target, pkg: str, confirm: str | None = None) -> dict:
    """Vide le cache d'UNE app. Méthode : pm clear --cache-only si Android l'offre ; sinon su (GOD, lab/owned) ;
    sinon le cache externe seulement. Jamais « pm clear » sans --cache-only (il effacerait les données)."""
    from . import root
    from .params import cache_dirs
    if pkg == "android":
        raise TargetError("« android » est le système lui-même : son cache n'est pas vidé")
    info(t, pkg)                                         # refus clair si le paquet n'existe pas
    use_root = root.usable(t)
    measured = cache_dirs(pkg) if use_root else cache_dirs(pkg, external_only=True)
    before = _cache_kb(t, measured)
    t.run("adb.app_force_stop", params={"pkg": pkg}, confirm=confirm)
    notes = []
    method = None
    if use_root:
        res = t.run("su.app_clear_cache", params={"cache_all": pkg}, confirm=confirm)
        _find_errors(res, notes)
        method = "root (su) : cache, code_cache, cache user_de et cache externe"
    elif _pm_cache_only_works(t):
        res = t.run("adb.app_clear_cache", params={"pkg": pkg}, confirm=confirm)
        if res.ok and "Success" in res.stdout:
            method = "Android (pm clear --cache-only) : caches interne et externe"
        elif res.returncode == -1:
            # constaté sur un g84 LineageOS (Android 16) : « Calling uid 2000 does not have
            # android.permission.INTERNAL_DELETE_CACHE_FILES, silently ignoring » ; pm attend sans fin
            _remember_pm_broken(t.serial)
            notes.append("Android ignore « pm clear --cache-only » venant d'adb (permission "
                         "INTERNAL_DELETE_CACHE_FILES réservée au système) : rien n'a été vidé par ce moyen")
        else:
            raise TargetError("Android n'a pas confirmé le vidage (« Success » attendu) : "
                              + ((res.stdout + res.stderr).strip()[:200] or f"code {res.returncode}, aucune sortie"))
    if method is None:
        res = t.run("adb.app_clear_ext_cache", params={"cache_ext": pkg}, confirm=confirm)
        _find_errors(res, notes)
        method = "cache externe seulement (/sdcard/Android/data/PAQUET/cache)"
        notes.append("le cache interne reste : il faut le root en GOD (lab / owned ; accepter la demande Magisk "
                     "pour le shell) ; sans root, « berndroid trim-caches » réduit les caches de toutes les apps")
    after = _cache_kb(t, measured)
    if before is None:
        s = sizes(t).get(pkg)
        last = f"dernier calcul d'Android : {mb(s['cache'])} Mo de cache ; " if s else ""
        notes.append(last + "Android recalcule cette taille environ une fois par jour : la liste ne bougera "
                     "pas tout de suite (mesure immédiate : root en GOD)")
    return {"package": pkg, "method": method, "measured": measured, "before_kb": before, "after_kb": after,
            "notes": notes}


def trim_caches(t: Target, free_bytes: int, confirm: str | None = None) -> str:
    """Toutes les apps : Android réduit les caches jusqu'à ce que free_bytes soient libres."""
    res = t.run("adb.trim_caches", params={"free": str(int(free_bytes))}, confirm=confirm)
    return (res.stdout + res.stderr).strip() or "fait"
