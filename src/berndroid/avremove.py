"""D6.5, étape 5 : retrait guidé d'une app suspecte, avec les opérations D4 du moteur.

Déroulé (`berndroid av-remove SÉRIE PAQUET`) :
1. lecture : état de l'app (accès spéciaux, rôles, root, administrateur, source) ;
2. preuve : copie des APK sur le PC avec leur SHA-256 (lecture seule sur le téléphone), pour BernScan ;
3. si l'app est administrateur de l'appareil : Android refuse sa désinstallation. L'utilisateur la désactive
   lui-même sur le téléphone, BernDroid vérifie ensuite (aucune commande ne le fait à sa place) ;
4. fermeture forcée, puis désinstallation (app installée) ou retrait pour l'utilisateur (app système,
   rétablissable) ; une seule confirmation : retaper le nom du paquet ;
5. vérification : l'app n'est plus dans la liste ; ce qui reste à faire à la main (app SMS par défaut,
   entrée Magisk) est dit.

Rien d'autre n'est effacé : pas de réinitialisation, pas de fichiers. Sur un appareil client, seul le retrait
de l'app est permis (décision du 2026-12-16), le moteur le vérifie. Un propriétaire de l'appareil ou du
profil (gestion MDM) ne se retire pas ainsi : refus, avec l'explication.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import antivirus, apps
from .audit import state_dir
from .engines import apps as aparse
from .engines import scan as sparse
from .ops import OperationRefused
from .target import OpFailed, Target, TargetError

SCHEMA = "berndroid.av-remove/1"


class RemoveError(RuntimeError):
    pass


def _safe(serial: str) -> str:
    return "".join(c for c in serial if c.isalnum())


def inspect(t: Target, pkg: str) -> dict:
    """Lecture seule : l'app dans la collecte anti-virus, et le plan de retrait."""
    r = antivirus.collect(t)
    app = next((a for a in r["apps"] if a["package"] == pkg), None)
    if app is None or app.get("not_in_inventory"):
        raise RemoveError(f"{pkg} n'est pas installé sur {t.serial}"
                          + (" (vu par un service, mais absent de la liste des apps : profil de travail ?)"
                             if app else ""))
    system = bool(app.get("system") or app.get("preinstalled"))
    blockers, todo, steps = [], [], []
    owners = [s for s in app["special"] if s.startswith("propriétaire")]
    if owners:
        blockers.append(f"{pkg} est {owners[0]} : une gestion MDM ne se retire pas par adb. Il faut la "
                        "retirer depuis l'organisation qui gère le téléphone, ou réinitialiser le téléphone "
                        "(non fait par BernDroid ici).")
    steps.append("Copier les APK sur le PC avec leur SHA-256 (preuve pour BernScan ; lecture seule).")
    if "device_admins" in app["special"]:
        steps.append("Sur le téléphone : Paramètres › Sécurité › Applis d'administration de l'appareil : "
                     f"désactiver {pkg}. BernDroid vérifie ensuite.")
    steps.append(f"Fermer {pkg} (fermeture forcée).")
    steps.append(f"Retirer {pkg} pour l'utilisateur (app système : rétablissable avec app-restore-user)." if system
                 else f"Désinstaller {pkg} avec ses données (non récupérable).")
    steps.append("Vérifier qu'elle n'est plus dans la liste des apps.")
    if "android.app.role.SMS" in app["roles"]:
        todo.append("C'était l'app SMS par défaut : choisir une autre app SMS sur le téléphone.")
    for role in app["roles"]:
        if role != "android.app.role.SMS":
            todo.append(f"Rôle {antivirus.ROLES.get(role, role)} libéré : Android en choisit un autre ou le demande.")
    if "root_granted" in app["special"]:
        todo.append("Elle avait le root : ouvrir Magisk › Superutilisateur et vérifier qu'aucune autre app "
                    "n'a le root sans raison (l'entrée de l'uid peut rester).")
    gone = [antivirus.SPECIAL_LABELS.get(s, s) for s in app["special"] if s not in ("device_admins", "root_granted")
            and not s.startswith("propriétaire")]
    return {"package": pkg, "app": app, "system": system, "blockers": blockers, "steps": steps,
            "after": todo, "removed_with_app": gone, "coverage": r["coverage"]}


def _admins(t: Target) -> list[str]:
    return [a["package"] for a in sparse.parse_device_policy(t.text("adb.sec_device_policy"))["admins"]]


def _write(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".avr-", suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def run(t: Target, pkg: str, *, confirm: str | None, evidence: bool = True, wait=None, plan: dict | None = None,
        findings: list[dict] | None = None) -> dict:
    """Retrait guidé. `wait(message)` : attend que l'utilisateur ait agi sur le téléphone (renvoie False pour
    abandonner). Renvoie le compte rendu, enregistré et audité, que le retrait ait abouti ou non."""
    plan = plan or inspect(t, pkg)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rep = {"schema": SCHEMA, "serial": t.serial, "package": pkg, "started": datetime.now(timezone.utc).isoformat(
        timespec="seconds"), "system": plan["system"], "special": plan["app"]["special"],
           "roles": plan["app"]["roles"], "source": plan["app"].get("source"), "findings": findings or [],
           "evidence": [], "done": [], "status": None, "after": plan["after"]}

    def finish(status: str, detail: str | None = None) -> dict:
        rep["status"], rep["detail"] = status, detail
        rep["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        path = state_dir() / "av-remove" / _safe(t.serial) / f"remove-{stamp}.json"
        _write(path, rep)
        if t.audit is not None:
            t.audit.append("av_remove", {"serial": t.serial, "package": pkg, "status": status, "detail": detail,
                                         "evidence": [e["sha256"] for e in rep["evidence"]], "report": str(path)})
        rep["path"] = str(path)
        return rep

    if plan["blockers"]:
        return finish("refusé", plan["blockers"][0])
    if confirm != pkg:
        return finish("annulé", "confirmation absente ou différente du nom du paquet : rien n'a été modifié")
    if evidence:
        out = state_dir() / "av-evidence" / _safe(t.serial) / stamp
        try:
            rep["evidence"] = [{"file": f["local"], "sha256": f["sha256"], "size": f["size"]}
                               for f in apps.apk_pull(t, pkg, str(out))]
            rep["done"].append("APK copiés sur le PC")
        except (OpFailed, TargetError) as exc:
            rep["evidence_error"] = str(exc)[:300]
    if "device_admins" in plan["app"]["special"]:
        while pkg in _admins(t):
            msg = (f"{pkg} est administrateur de l'appareil. Sur le téléphone : Paramètres › Sécurité › "
                   f"Applis d'administration de l'appareil, désactive {pkg}.")
            if wait is None or not wait(msg):
                return finish("bloqué", f"{pkg} est toujours administrateur de l'appareil : Android refuserait "
                                        "la désinstallation ; rien n'a été modifié")
        rep["done"].append("administrateur désactivé par l'utilisateur (vérifié)")
    try:
        t.run("adb.app_force_stop", params={"pkg": pkg}, confirm=confirm)
        rep["done"].append("app fermée")
        if plan["system"]:
            apps.remove_for_user(t, pkg, confirm=confirm)
            rep["done"].append("retirée pour l'utilisateur (rétablissable : app-restore-user)")
        else:
            apps.uninstall(t, pkg, confirm=confirm)
            rep["done"].append("désinstallée")
    except OperationRefused as exc:
        return finish("refusé", str(exc)[:300])
    except (OpFailed, TargetError) as exc:
        return finish("échec", str(exc)[:300])
    left = [a["package"] for a in aparse.parse_pm_list(t.text("adb.apps_list"))]
    if pkg in left:
        return finish("échec", f"{pkg} est encore dans la liste des apps après le retrait")
    rep["done"].append("vérifié : absente de la liste des apps")
    return finish("retirée")


def bernscan_findings(path: str, pkg: str) -> list[dict]:
    """Constats d'un rapport BernScan (bernscan.android-report/1) pour ce paquet, à afficher avant le retrait."""
    try:
        rep = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise RemoveError(f"rapport BernScan illisible : {exc}") from exc
    if rep.get("schema") != "bernscan.android-report/1":
        raise RemoveError(f"{path} n'est pas un rapport BernScan Android")
    out = []
    for f in rep.get("findings", []):
        if isinstance(f, dict) and f.get("target") == pkg:
            out.append({k: f.get(k) for k in ("classification", "rule_id", "source", "confidence",
                                              "recommendation", "berndroid_action")})
    return out
