"""D6 : firmware officiel (Motorola flashfile.xml) et réinitialisation par le recovery officiel.

B-7, non désactivable, même en GOD + ULTRA : aucun contournement de FRP, d'antivol ou de verrouillage ;
flash et effacement seulement sur un appareil lab / owned enrôlé, images et modèle vérifiés ; jamais de
reverrouillage du bootloader (aucune opération « flashing lock » / « oem lock » n'existe au registre ;
un firmware qui en contient est refusé).

Les firmwares sont rangés à la main par user : <état>/firmware/<dossier>/…/flashfile.xml, ou
var/firmware/ du projet, ou $BERNDROID_FIRMWARE (un ou plusieurs dossiers séparés par « : »).
"""

from __future__ import annotations

import hashlib
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from . import discovery, ops
from .audit import AuditLog, state_dir
from .levels import Level
from .registry import Registry
from .target import OpFailed, TargetError

ALLOWED_OEM = frozenset({"fb_mode_set", "fb_mode_clear"})
# partitions jamais écrites ni effacées par BernDroid : protection de réinitialisation (FRP), état de
# déverrouillage, données persistantes de l'antivol et du fabricant
FORBIDDEN_PARTITIONS = frozenset({"frp", "persistent", "persist", "config", "devinfo", "misc",
                                  "steadfast", "efs", "modemst1", "modemst2", "fsg", "fsc"})
PART_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,120}$")
BATTERY_MIN_PERCENT = 50
BATTERY_MIN_MV = 3800           # en fastboot, seule la tension est lue : ~50 % pour une batterie Li-ion


class FirmwareError(TargetError):
    pass


def roots() -> list[Path]:
    env = os.environ.get("BERNDROID_FIRMWARE")
    if env:
        return [Path(p) for p in env.split(":") if p]
    out = [state_dir() / "firmware"]
    proj = Path(__file__).resolve().parents[2] / "var" / "firmware"
    if proj.is_dir():
        out.append(proj)
    return out


# ---------- flashfile.xml ----------
@dataclass
class Step:
    operation: str
    partition: str | None = None
    filename: str | None = None
    var: str | None = None
    md5: str | None = None
    sha1: str | None = None


@dataclass
class Firmware:
    path: Path                      # dossier contenant flashfile.xml
    model: str
    version: str
    steps: list[Step]
    problems: list[str] = field(default_factory=list)
    service_steps: list[Step] | None = None     # servicefile.xml : mêmes étapes sans effacer les données

    @property
    def name(self) -> str:
        return self.path.parent.name if self.path.name == "Firmware" else self.path.name

    @property
    def build(self) -> str | None:
        parts = self.version.split()
        return parts[2] if len(parts) >= 3 else None

    def to_dict(self) -> dict:
        return {"name": self.name, "path": str(self.path), "model": self.model, "version": self.version,
                "build": self.build, "steps": len(self.steps), "problems": self.problems,
                "erases": [s.partition for s in self.steps if s.operation == "erase"],
                "keep_data_possible": self.service_steps is not None}


def _steps(root: ET.Element, problems: list[str], where: str) -> list[Step]:
    out = []
    for s in root.iter("step"):
        a = {k.lower(): v for k, v in s.attrib.items()}
        st = Step(operation=a.get("operation", ""), partition=a.get("partition"), filename=a.get("filename"),
                  var=a.get("var"), md5=(a.get("md5") or "").lower() or None, sha1=(a.get("sha1") or "").lower() or None)
        if st.operation == "getvar":
            if not st.var or not PART_RE.match(st.var.replace("-", "_")):
                problems.append(f"{where} : getvar invalide")
        elif st.operation == "oem":
            if "lock" in (st.var or "").lower():
                problems.append(f"{where} : « oem {st.var} » refusé (reverrouillage interdit, B-7)")
            elif st.var not in ALLOWED_OEM:
                problems.append(f"{where} : commande « oem {st.var} » inconnue de BernDroid")
        elif st.operation in ("flash", "erase"):
            if not st.partition or not PART_RE.match(st.partition):
                problems.append(f"{where} : partition invalide {st.partition!r}")
            elif st.partition in FORBIDDEN_PARTITIONS:
                problems.append(f"{where} : partition « {st.partition} » protégée (FRP / verrouillage, B-7)")
            if st.operation == "flash":
                if not st.filename or not NAME_RE.match(st.filename):
                    problems.append(f"{where} : nom de fichier invalide {st.filename!r}")
                elif not st.md5 and not st.sha1:
                    problems.append(f"{where} : {st.filename} sans empreinte")
        elif "lock" in st.operation.lower():
            problems.append(f"{where} : « {st.operation} » refusé (reverrouillage interdit, B-7)")
        else:
            problems.append(f"{where} : opération « {st.operation} » inconnue de BernDroid")
        out.append(st)
    return out


def parse(flashfile: Path) -> Firmware:
    problems: list[str] = []
    try:
        root = ET.parse(flashfile).getroot()
    except (ET.ParseError, OSError) as exc:
        raise FirmwareError(f"{flashfile} illisible : {exc}") from None
    model = (root.find("header/phone_model").get("model") if root.find("header/phone_model") is not None else "") or ""
    version = (root.find("header/software_version").get("version")
               if root.find("header/software_version") is not None else "") or ""
    steps = _steps(root, problems, "flashfile.xml")
    if not model:
        problems.append("modèle absent de flashfile.xml")
    if not any(s.operation == "flash" for s in steps):
        problems.append("aucune image à flasher")
    service = None
    sf = flashfile.parent / "servicefile.xml"
    if sf.is_file():
        try:
            sp: list[str] = []
            service = _steps(ET.parse(sf).getroot(), sp, "servicefile.xml")
            if sp or any(s.operation == "erase" and s.partition in ("userdata", "metadata") for s in service):
                service = None
        except ET.ParseError:
            service = None
    return Firmware(path=flashfile.parent, model=model, version=version, steps=steps, problems=problems,
                    service_steps=service)


def find() -> list[Firmware]:
    out = []
    for r in roots():
        if not r.is_dir():
            continue
        for f in sorted(r.glob("*/flashfile.xml")) + sorted(r.glob("*/*/flashfile.xml")):
            try:
                out.append(parse(f))
            except FirmwareError:
                continue
    return out


def get(name: str) -> Firmware:
    for fw in find():
        if name in (fw.name, str(fw.path)):
            return fw
    raise FirmwareError(f"firmware « {name} » introuvable (berndroid firmware list)")


# ---------- empreintes ----------
def _hash(p: Path) -> tuple[str, str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(p, "rb") as fh:
        while chunk := fh.read(1 << 22):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def verify(fw: Firmware, steps: list[Step] | None = None) -> dict:
    """Recalcule les empreintes de chaque image (rien n'est gardé en cache : vérification à chaque flash)."""
    bad, ok, sha = [], 0, {}
    for s in steps if steps is not None else fw.steps:
        if s.operation != "flash" or not s.filename:
            continue
        p = fw.path / s.filename
        if not p.is_file() or p.is_symlink() or p.resolve().parent != fw.path.resolve():
            bad.append(f"{s.filename} : absent du dossier du firmware")
            continue
        md5, sha1, sha256 = _hash(p)
        if (s.md5 and md5 != s.md5) or (s.sha1 and sha1 != s.sha1):
            bad.append(f"{s.filename} : empreinte différente de flashfile.xml")
        else:
            ok += 1
            sha[s.filename] = sha256
    return {"ok": ok, "bad": bad, "sha256": sha}


# ---------- appareil en fastboot ----------
class FbTarget:
    """Appareil en mode fastboot, enrôlé ; toutes les commandes passent par le moteur."""

    def __init__(self, serial: str, *, privileges=None, audit: AuditLog | None = None, actor: dict | None = None,
                 registry: Registry | None = None):
        raw, _ = discovery.list_raw(audit)
        entry = next((e for e in raw if e["serial"] == serial), None)
        if entry is None or entry["transport"] != "fastboot":
            raise FirmwareError(f"{serial} : mets le téléphone en mode fastboot (berndroid reboot-bootloader "
                                "SÉRIE, ou Marche + Volume bas)")
        self.serial, self.audit, self.actor, self.privileges = serial, audit, actor, privileges
        self.registry = registry or Registry()
        self.device = discovery.identify(entry, audit)
        self.others = [e["serial"] for e in raw if e["transport"] == "fastboot" and e["serial"] != serial]

    def run(self, op: str, params: dict | None = None, confirm: str | None = None):
        return ops.execute(op, self.serial, level=Level.ADVANCED, registry=self.registry,
                           identity=self.device.identity(), privileges=self.privileges, audit=self.audit,
                           params=params, confirm=confirm, actor=self.actor)


def model_matches(fw: Firmware, dev) -> bool:
    """« tundra_g » (flashfile) ↔ produit « tundra » et empreinte « motorola/tundra_g/tundra:… »."""
    m = fw.model.lower()
    code = (dev.codename or "").lower()
    fp = (dev.fingerprint or "").lower().split("/")
    return bool(m and code) and (m == code or m.split("_")[0] == code or (len(fp) > 1 and fp[1] == m))


def device_build(dev) -> str | None:
    fp = (dev.fingerprint or "").split("/")
    return fp[3].split(":")[0] if len(fp) > 3 else None


def preflight(t: FbTarget, fw: Firmware, keep_data: bool = False) -> dict:
    """Vérifications sans rien écrire. Renvoie {problems, warnings, steps, phrase}."""
    problems, warnings = list(fw.problems), []
    entry, why = t.registry.check(t.serial, t.device.identity())
    if why:
        problems.append(why)
    elif entry.kind.value == "client":
        problems.append("flash interdit sur un appareil client")
    if t.others:
        problems.append(f"{len(t.others)} autre(s) appareil(s) en fastboot : débranche-les")
    if not model_matches(fw, t.device):
        problems.append(f"modèle différent : firmware « {fw.model} », appareil « {t.device.codename} »")
    mv = (t.device.raw or {}).get("battery-voltage", "")
    if not mv.isdigit():
        problems.append("tension de batterie illisible en fastboot : charge le téléphone au-delà de 50 % "
                        "(vérifié par « berndroid info » sous Android) et réessaie")
    elif int(mv) < BATTERY_MIN_MV:
        problems.append(f"batterie trop basse ({int(mv) / 1000:.2f} V < {BATTERY_MIN_MV / 1000:.2f} V, ~50 %)")
    if (t.device.frp or "").startswith("protected") or (t.device.capabilities or {}).get("frp_active"):
        warnings.append("protection FRP active : après le flash, le téléphone demandera le compte Google "
                        "d'origine (normal, BernDroid ne la contourne pas)")
    b = device_build(t.device)
    if b and fw.build and b != fw.build:
        warnings.append(f"version différente : appareil {b}, firmware {fw.build} ; un retour en arrière peut "
                        "être refusé par le bootloader (anti-retour) ou rendre le téléphone inutilisable")
    if t.device.bootloader_locked:
        warnings.append("bootloader verrouillé : seules des images officielles signées seront acceptées "
                        "(c'est voulu)")
    steps = fw.service_steps if keep_data else fw.steps
    if keep_data and steps is None:
        problems.append("pas de servicefile.xml utilisable : impossible de garder les données")
        steps = []
    code = (t.device.codename or "?").upper()
    phrase = f"{'FLASHER' if keep_data else 'EFFACER ET FLASHER'} {code}"
    return {"problems": problems, "warnings": warnings, "steps": steps, "phrase": phrase,
            "erases": [s.partition for s in steps if s.operation == "erase"]}


def _op_for(s: Step) -> tuple[str, dict]:
    if s.operation == "getvar":
        return "fastboot.getvar", {"fbvar": s.var}
    if s.operation == "oem":
        return "fastboot.oem_fb_mode", {"oemvar": s.var}
    if s.operation == "erase":
        return "fastboot.erase", {"partition": s.partition}
    return "fastboot.flash", {"partition": s.partition, "image": None}


def flash(t: FbTarget, fw: Firmware, *, confirm_serial: str | None, confirm_phrase: str | None,
          keep_data: bool = False, other_version: bool = False, progress=None) -> dict:
    """Flash du firmware officiel, étape par étape (flashfile.xml), puis redémarrage. Jamais de reverrouillage."""
    pre = preflight(t, fw, keep_data)
    if pre["problems"]:
        raise FirmwareError("refusé : " + " ; ".join(pre["problems"]))
    if any(w.startswith("version différente") for w in pre["warnings"]) and not other_version:
        raise FirmwareError("version différente de celle de l'appareil : ajoute --other-version si c'est voulu")
    if (confirm_serial or "").strip() != t.serial[-4:] or (confirm_phrase or "").strip() != pre["phrase"]:
        raise ops.OperationRefused(f"confirmation : les 4 derniers caractères de la série ({t.serial[-4:]}) et la "
                                   f"phrase exacte « {pre['phrase']} »")
    ops.authorize("fastboot.flash", t.serial, level=Level.ADVANCED, registry=t.registry,
                  identity=t.device.identity(), privileges=t.privileges, audit=t.audit, actor=t.actor)
    v = verify(fw, pre["steps"])
    if v["bad"]:
        raise FirmwareError("empreintes : " + " ; ".join(v["bad"]))
    log = {"serial": t.serial, "firmware": fw.name, "version": fw.version, "keep_data": keep_data,
           "images_sha256": v["sha256"], **(t.actor or {})}
    if t.audit is not None:
        t.audit.append("flash_start", log)
    done, warnings = [], []
    for i, s in enumerate(pre["steps"]):
        op, params = _op_for(s)
        if op == "fastboot.flash":
            params["image"] = str(fw.path / s.filename)
        label = f"{s.operation} {s.partition or s.var or ''} {s.filename or ''}".strip()
        if progress:
            progress(i + 1, len(pre["steps"]), label)
        res = t.run(op, params, confirm=params.get("partition"))
        if not res.ok:
            msg = (res.stderr or res.stdout).strip().splitlines()[-1:] or [f"code {res.returncode}"]
            if s.operation in ("erase", "oem", "getvar"):           # comme flash-tundra.sh : on continue
                warnings.append(f"{label} : {msg[0][:160]}")
                continue
            if t.audit is not None:
                t.audit.append("flash_failed", {"serial": t.serial, "step": label, "done": len(done),
                                                "error": msg[0][:200]})
            raise FirmwareError(f"arrêt à l'étape {i + 1} ({label}) : {msg[0][:200]} ; le téléphone reste en "
                                "fastboot, ne le redémarre pas : relance le flash")
        done.append(label)
    t.run("fastboot.reboot")
    if t.audit is not None:
        t.audit.append("flash_done", {"serial": t.serial, "firmware": fw.name, "steps": len(done),
                                      "warnings": warnings})
    return {"done": done, "warnings": warnings, "preflight_warnings": pre["warnings"]}


# ---------- réinitialisation par le recovery officiel ----------
RECOVERY_STEPS = [
    "Le téléphone redémarre en recovery. S'il affiche « No command » (robot couché) : maintiens Marche, "
    "appuie une fois sur Volume haut, relâche les deux.",
    "Avec les touches de volume, choisis « Wipe data/factory reset », valide avec Marche.",
    "Confirme « Factory data reset » (ou « Yes »). L'effacement prend une à quelques minutes.",
    "Choisis « Reboot system now ». Le premier démarrage est plus long que d'habitude.",
]

GOOGLE_GUIDE = [
    "Après la réinitialisation, le téléphone démarre sur l'assistant de configuration : choisis la langue, "
    "puis connecte-toi au Wi-Fi (la vérification du compte Google a besoin d'Internet).",
    "Si un compte Google était présent avant, Android affiche « Vérifier votre compte » (protection FRP) : "
    "saisis l'adresse et le mot de passe du compte qui était sur ce téléphone, ou le code PIN / schéma de "
    "l'ancien écran de verrouillage si c'est proposé.",
    "Compte oublié : récupère-le sur un autre appareil via accounts.google.com/signin/recovery. Après un "
    "changement de mot de passe, Google peut bloquer la connexion sur ce téléphone 24 à 72 heures : attends.",
    "Téléphone d'un client qui n'a plus accès à son compte : seule la procédure du fabricant ou de Google "
    "avec preuve d'achat est permise. BernDroid ne contourne jamais FRP (B-7).",
    "Une fois connecté : Réglages > Comptes pour vérifier la synchronisation, puis Réglages > Google > "
    "Sauvegarde pour restaurer les données si une sauvegarde existe.",
    "Pour éviter FRP la prochaine fois : retire le compte Google dans Réglages > Comptes AVANT de réinitialiser.",
]


def google_accounts(t) -> int | None:
    """Nombre de comptes Google sur l'appareil (le nom des comptes n'est ni affiché ni gardé)."""
    try:
        text = t.text("adb.accounts")
    except (OpFailed, ops.OperationRefused):
        return None
    return len(re.findall(r"Account \{name=[^,]*, type=com\.google\}", text))


def battery_percent(t) -> int | None:
    try:
        m = re.search(r"^\s*level:\s*(\d+)", t.text("adb.battery"), re.M)
    except (OpFailed, ops.OperationRefused):
        return None
    return int(m.group(1)) if m else None


def reset_phrase(t) -> str:
    return f"EFFACER {(t.device.codename or '?').upper()}"


def reset_preflight(t) -> dict:
    problems, warnings = [], []
    entry, why = t.registry.check(t.serial, t.device.identity())
    if why:
        problems.append(why)
    elif entry.kind.value == "client":
        problems.append("réinitialisation interdite sur un appareil client")
    pct = battery_percent(t)
    if pct is None:
        problems.append("niveau de batterie illisible")
    elif pct <= BATTERY_MIN_PERCENT:
        problems.append(f"batterie à {pct} % : il faut plus de {BATTERY_MIN_PERCENT} %")
    n = google_accounts(t)
    if n:
        warnings.append(f"{n} compte(s) Google sur le téléphone : après l'effacement, Android demandera ce compte "
                        "(FRP). Retire-le avant dans Réglages > Comptes si son propriétaire ne pourra pas le "
                        "saisir.")
    return {"problems": problems, "warnings": warnings, "phrase": reset_phrase(t), "battery": pct,
            "google_accounts": n}


def reset_via_recovery(t, *, confirm_serial: str | None, confirm_phrase: str | None) -> dict:
    """Redémarre en recovery officiel ; l'effacement se fait sur le téléphone, par son propriétaire."""
    pre = reset_preflight(t)
    if pre["problems"]:
        raise FirmwareError("refusé : " + " ; ".join(pre["problems"]))
    if (confirm_serial or "").strip() != t.serial[-4:] or (confirm_phrase or "").strip() != pre["phrase"]:
        raise ops.OperationRefused(f"confirmation : les 4 derniers caractères de la série ({t.serial[-4:]}) et la "
                                   f"phrase exacte « {pre['phrase']} »")
    res = t.run("adb.reboot_recovery", confirm="recovery")
    if not res.ok:
        raise FirmwareError(f"redémarrage en recovery refusé : {(res.stderr or res.stdout).strip()[:200]}")
    if t.audit is not None:
        t.audit.append("factory_reset_recovery", {"serial": t.serial, "battery": pre["battery"],
                                                  "google_accounts": pre["google_accounts"], **(t.actor or {})})
    return {"steps": RECOVERY_STEPS, "google": GOOGLE_GUIDE, "warnings": pre["warnings"]}


def guide_text(device_label: str) -> str:
    lines = [f"# Après réinitialisation : reconnexion au compte Google ({device_label})", ""]
    lines += [f"{i}. {s}" for i, s in enumerate(GOOGLE_GUIDE, 1)]
    return "\n".join(lines) + "\n"


def save_guide(serial: str, device_label: str) -> Path:
    d = state_dir() / "reports" / serial
    d.mkdir(parents=True, exist_ok=True)
    p = d / "guide-compte-google.md"
    p.write_text(guide_text(device_label), encoding="utf-8")
    os.chmod(p, 0o600)
    return p

