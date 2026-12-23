"""D6.5 : anti-virus manuel. Étape 1, collecte en lecture seule.

Rassemble, pour l'utilisateur 0, ce qu'une app malveillante cherche d'habitude à obtenir :
permissions dangereuses accordées, accès spéciaux (accessibilité, administrateur de l'appareil,
lecture des notifications, superposition, installation d'APK…), rôles par défaut (SMS, téléphone…)
et source d'installation. Aucun classement ici : ce sont des faits, avec la couverture de la collecte
(chaque source lue, ou en échec, est notée). Toutes les commandes passent par le moteur.
"""

from __future__ import annotations

from datetime import datetime, timezone

from . import apps
from .engines import scan as parse
from .levels import Level
from .ops import OperationRefused
from .target import OpFailed, Target, TargetError

SCHEMA = "berndroid.av-collect/1"

# Permissions d'exécution sensibles (Android 13) : nom court → libellé.
DANGEROUS = {
    "READ_SMS": "lire les SMS", "RECEIVE_SMS": "recevoir les SMS", "SEND_SMS": "envoyer des SMS",
    "RECEIVE_MMS": "recevoir les MMS", "RECEIVE_WAP_PUSH": "recevoir les WAP push",
    "READ_CALL_LOG": "lire le journal d'appels", "WRITE_CALL_LOG": "modifier le journal d'appels",
    "PROCESS_OUTGOING_CALLS": "voir les appels sortants", "CALL_PHONE": "appeler",
    "ANSWER_PHONE_CALLS": "répondre aux appels", "READ_PHONE_STATE": "état du téléphone",
    "READ_PHONE_NUMBERS": "numéros de téléphone",
    "READ_CONTACTS": "lire les contacts", "WRITE_CONTACTS": "modifier les contacts", "GET_ACCOUNTS": "comptes",
    "ACCESS_FINE_LOCATION": "position précise", "ACCESS_COARSE_LOCATION": "position approximative",
    "ACCESS_BACKGROUND_LOCATION": "position en arrière-plan",
    "CAMERA": "caméra", "RECORD_AUDIO": "micro", "BODY_SENSORS": "capteurs corporels",
    "BODY_SENSORS_BACKGROUND": "capteurs corporels en arrière-plan",
    "READ_EXTERNAL_STORAGE": "lire le stockage", "WRITE_EXTERNAL_STORAGE": "écrire le stockage",
    "READ_MEDIA_IMAGES": "photos", "READ_MEDIA_VIDEO": "vidéos", "READ_MEDIA_AUDIO": "audio",
    "ACTIVITY_RECOGNITION": "activité physique", "READ_CALENDAR": "lire l'agenda",
    "WRITE_CALENDAR": "modifier l'agenda",
}

# Accès spéciaux lus par appops (« allow » explicite seulement).
APPOPS = {"overlay": ("adb.sec_overlay", "superposition à l'écran"),
          "install_unknown": ("adb.sec_install_unknown", "installer des APK"),
          "usage_stats": ("adb.sec_usage_stats", "voir l'utilisation des apps"),
          "all_files": ("adb.sec_all_files", "accès à tous les fichiers"),
          "write_settings": ("adb.sec_write_settings", "modifier les paramètres système")}

ROLES = {"android.app.role.SMS": "SMS par défaut", "android.app.role.DIALER": "téléphone par défaut",
         "android.app.role.ASSISTANT": "assistant par défaut", "android.app.role.HOME": "lanceur par défaut",
         "android.app.role.BROWSER": "navigateur par défaut", "android.app.role.CALL_SCREENING": "filtrage d'appels",
         "android.app.role.DEVICE_POLICY_MANAGEMENT": "gestion de l'appareil"}

LIMITS = (
    "Utilisateur principal (0) seulement : profils de travail et autres utilisateurs non lus.",
    "Accès spéciaux : seules les autorisations explicites (« allow ») sont vues ; un accès accordé "
    "par défaut à une app système peut manquer.",
    "VPN : seul le VPN permanent est lu, pas un VPN lancé à la main.",
    "Aucun fichier n'est analysé à cette étape (empreintes et signatures : étape suivante).",
)


def _short(perm: str) -> str:
    return perm.rsplit(".", 1)[-1]


def _read(t: Target, op: str, coverage: dict, name: str) -> str | None:
    try:
        out = t.text(op)
    except (OpFailed, TargetError) as exc:
        coverage[name] = f"échec : {exc}"
        return None
    coverage[name] = "lu"
    return out


def _magisk(t: Target, rows: list[dict], coverage: dict) -> list[dict]:
    """Apps connues de Magisk (accordé, refusé, à demander). Lecture par su : GOD, lab / owned, root."""
    eff = max(t.level, t.privileges.level_for(t.serial) if t.privileges is not None else Level.NORMAL)
    if eff < Level.GOD:
        coverage["root_magisk"] = "non lu : GOD requis (base de Magisk lue par su)"
        return []
    try:
        out = t.text("su.magisk_policies")
    except OperationRefused as exc:
        coverage["root_magisk"] = f"non lu : {exc}"
        return []
    except (OpFailed, TargetError) as exc:
        coverage["root_magisk"] = f"échec (pas de Magisk, ou root refusé à « Shell ») : {exc}"
        return []
    coverage["root_magisk"] = "lu"
    by_uid: dict[int, list[str]] = {}
    for r in rows:
        if isinstance(r.get("uid"), int):
            by_uid.setdefault(r["uid"] % 100000, []).append(r["package"])
    res = []
    for p in parse.parse_magisk_policies(out):
        pkgs = by_uid.get(p["uid"] % 100000) or [f"uid {p['uid']}"]
        for pkg in pkgs:
            res.append({"package": pkg, **p, **({"user": p["uid"] // 100000} if p["uid"] >= 100000 else {})})
    return res


def collect(t: Target) -> dict:
    """Faits bruts d'un appareil enrôlé. Ne modifie rien."""
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    coverage: dict[str, str] = {}
    try:
        rows = apps.inventory(t, permissions=True)
        coverage["apps"] = "lu"
    except (OpFailed, TargetError) as exc:
        rows, coverage["apps"] = [], f"échec : {exc}"
    if rows and not any(r.get("runtime_permissions") or r.get("install_permissions") for r in rows):
        coverage["apps"] = "lu, sans détail des permissions (dumpsys package illisible)"

    special: dict[str, list[dict]] = {}
    out = _read(t, "adb.sec_accessibility", coverage, "accessibility")
    if out is not None:
        special["accessibility"] = parse.parse_component_list(out)
    out = _read(t, "adb.sec_notif_listeners", coverage, "notification_listeners")
    if out is not None:
        special["notification_listeners"] = parse.parse_component_list(out)
    out = _read(t, "adb.sec_device_policy", coverage, "device_policy")
    if out is not None:
        dp = parse.parse_device_policy(out)
        special["device_admins"], special["owners"] = dp["admins"], dp["owners"]
    out = _read(t, "adb.sec_vpn_always_on", coverage, "vpn_always_on")
    if out is not None:
        pkg = parse.parse_setting_package(out)
        special["vpn_always_on"] = [{"package": pkg}] if pkg else []
    for key, (op, _label) in APPOPS.items():
        out = _read(t, op, coverage, key)
        if out is not None:
            special[key] = [{"package": p} for p in parse.parse_appops_packages(out)]
    roles: dict[str, list[str]] = {}
    out = _read(t, "adb.sec_roles", coverage, "roles")
    if out is not None:
        roles = {r: h for r, h in parse.parse_roles(out).items() if r in ROLES}
    root_policies = _magisk(t, rows, coverage)
    if coverage["root_magisk"] == "lu":     # sinon : inconnu, pas « aucune app »
        special["root_granted"] = [p for p in root_policies if p["policy"] == "accordé"]

    by_pkg = {r["package"]: r for r in rows}
    result = []
    for r in rows:
        granted = {**r.get("install_permissions", {}), **r.get("runtime_permissions", {})}
        dangerous = sorted({_short(p) for p, g in granted.items() if g and _short(p) in DANGEROUS})
        result.append({k: r.get(k) for k in ("package", "uid", "version_name", "source", "installer", "system",
                                             "preinstalled", "outside_store", "first_install", "last_update",
                                             "factory", "enabled_state", "signatures")}
                      | {"dangerous_granted": dangerous, "special": [], "roles": []})
    index = {a["package"]: a for a in result}

    def entry(pkg: str) -> dict:
        if pkg not in index:          # app vue par un service mais absente de l'inventaire
            index[pkg] = {"package": pkg, "source": "inconnue", "dangerous_granted": [], "special": [],
                          "roles": [], "not_in_inventory": True}
            result.append(index[pkg])
        return index[pkg]

    for key, items in special.items():
        for it in items:
            label = key if key != "owners" else f"propriétaire ({it['kind']})"
            e = entry(it["package"])
            if label not in e["special"]:
                e["special"].append(label)
    for role, holders in roles.items():
        for pkg in holders:
            entry(pkg)["roles"].append(role)

    return {"schema": SCHEMA, "serial": t.serial, "device": t.device.identity(), "system": t.device.system_label(), "started": started,
            "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "coverage": coverage, "special": special, "roles": roles, "root_policies": root_policies,
            "apps": sorted(result, key=lambda a: a["package"]), "apps_total": len(by_pkg), "limits": list(LIMITS)}


SPECIAL_LABELS = {"accessibility": "accessibilité", "notification_listeners": "lit les notifications",
                  "device_admins": "administrateur de l'appareil", "owners": "propriétaire (gestion MDM)",
                  "root_granted": "root accordé (Magisk)",
                  "vpn_always_on": "VPN permanent",
                  **{k: v[1] for k, v in APPOPS.items()}}


def notable(report: dict) -> list[dict]:
    """Apps qui ont au moins un accès spécial, un rôle ou une permission dangereuse."""
    return [a for a in report["apps"] if a["special"] or a["roles"] or a["dangerous_granted"]]


# ---------- Étape 2 : empreintes et signatures ----------

def watch_list(report: dict) -> list[str]:
    """Apps dont on calcule les empreintes : installées par l'utilisateur (hors préinstallées),
    ou ayant un accès spécial."""
    return [a["package"] for a in report["apps"]
            if not a.get("not_in_inventory") and
            ((not a.get("system") and not a.get("preinstalled")) or a["special"])]


def fingerprints(t: Target, report: dict, *, certs: bool = False, outdir: str | None = None,
                 packages: list[str] | None = None) -> dict:
    """Ajoute à report["apps"][i]["apks"] le SHA-256 de chaque APK, calculé sur l'appareil (lecture,
    NORMAL). certs=True : copie aussi les APK sur le PC (ADVANCED, SHA-256 vérifié des deux côtés) et lit
    le certificat avec apksigner, sans jamais exécuter l'APK. Les échecs sont notés, pas cachés."""
    from .audit import state_dir
    from .engines import files as fparse
    index = {a["package"]: a for a in report["apps"]}
    todo = packages if packages is not None else watch_list(report)
    if certs:
        # un dossier par passage : jamais d'écrasement d'un APK déjà copié (gardé pour examen)
        outdir = outdir or str(state_dir() / "av-apks" / "".join(c for c in t.serial if c.isalnum())
                               / datetime.now().strftime("%Y%m%d-%H%M%S"))
    done = failed = skipped = 0
    for pkg in todo:
        a = index.get(pkg)
        if a is None:
            continue
        paths = None
        try:
            paths = apps.apk_paths(t, pkg)
            if not all(p.startswith("/data/app/") for p in paths):
                a["fingerprint_skipped"] = "APK hors de /data/app (app système ou d'usine) : non haché"
                skipped += 1
                continue
            if certs:
                pulled = apps.apk_pull(t, pkg, outdir)
                a["apks"] = [{"path": p["remote"], "sha256": p["sha256"], "size": p["size"], "local": p["local"]}
                             for p in pulled]
                base = next((p for p in pulled if p["remote"].endswith("/base.apk")), pulled[0])
                sig = apps.signature(base["local"], t.audit)
                a["certificate"] = {"verified": sig["verified"], "schemes": sig["schemes"],
                                    "signers": sig["signers"], "errors": sig.get("errors", []),
                                    "warnings": sig.get("warnings", [])}
            else:
                a["apks"] = [{"path": p, "sha256": fparse.parse_sha256(
                    t.text("adb.apk_sha256", params={"apk": p})) or None} for p in apps.apk_paths(t, pkg)]
            done += 1
        except (OpFailed, TargetError, apps.IntegrityError) as exc:
            a["fingerprint_error"] = str(exc)
            failed += 1
    report["coverage"]["fingerprints"] = (f"{done} apps sur {len(todo)}" + (f", {failed} en échec" if failed else "")
                                          + (f", {skipped} apps système non hachées" if skipped else "")
                                          + (" (certificats lus)" if certs else " (SHA-256 sur l'appareil)"))
    report["signer_groups"] = signer_groups(report)
    if report["limits"] and report["limits"][-1].startswith("Aucun fichier"):
        report["limits"][-1] = ("Seuls les APK des apps surveillées sont hachés ; aucune analyse du contenu "
                                "(code, ressources) à cette étape.")
    return report


def signer_groups(report: dict) -> list[dict]:
    """Apps installées qui partagent un même signataire : certificat SHA-256 si lu, sinon l'identifiant court de
    dumpsys (hashCode de la signature, collisions possibles : indice seulement)."""
    groups: dict[tuple[str, str], list[str]] = {}
    for a in report["apps"]:
        if a.get("system") or a.get("preinstalled"):     # les apps d'usine partagent la clé du fabricant
            continue
        cert = (a.get("certificate") or {}).get("signers") or []
        if cert and cert[0].get("sha256"):
            key = ("certificat", cert[0]["sha256"])
        elif a.get("signatures"):
            key = ("identifiant court", a["signatures"][0])
        else:
            continue
        groups.setdefault(key, []).append(a["package"])
    return [{"kind": k[0], "signer": k[1], "packages": sorted(v)}
            for k, v in sorted(groups.items()) if len(v) > 1]
