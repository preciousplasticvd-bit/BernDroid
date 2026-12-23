"""Paramètres typés des opérations (D4), validés par le moteur avant toute commande.

Un paramètre invalide fait refuser l'opération (refus audité par `ops.execute`). Les chemins passés à
`adb shell` sont mis entre guillemets (le shell de l'appareil les interprète) et placés après `--`.
"""

from __future__ import annotations

import os
import posixpath
from pathlib import Path
import re
import shlex

PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SDCARD_EXT_RE = re.compile(r"^/storage/[0-9A-F]{4}-[0-9A-F]{4}(/|$)")
APK_PATH_RE = re.compile(r"^/data/app/[^/\x00-\x1f]+(/[^/\x00-\x1f]+)*\.apk$")

# Lecture : stockage partagé et zone temporaire d'adb. Écriture : strictement sous ces dossiers.
READ_ZONES = ("/sdcard", "/storage/emulated/0", "/storage/self/primary", "/data/local/tmp")
WRITE_ZONES = ("/sdcard", "/storage/emulated/0", "/data/local/tmp")

# Paquets jamais désactivés ni retirés (un appareil sans interface ni adb est perdu).
CRITICAL_PACKAGES = frozenset({
    "android", "com.android.systemui", "com.android.settings", "com.android.phone",
    "com.android.shell", "com.android.providers.settings", "com.android.packageinstaller",
    "com.google.android.packageinstaller", "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
})


class InvalidParam(ValueError):
    pass


def _in(path: str, zones: tuple[str, ...], strict: bool) -> bool:
    for z in zones:
        if path == z and not strict:
            return True
        if path.startswith(z + "/"):
            return True
    return False


def in_zone(path: str, write: bool = False) -> bool:
    if write:
        return _in(path, WRITE_ZONES, strict=True)
    return _in(path, READ_ZONES, strict=False) or bool(_SDCARD_EXT_RE.match(path))


class OutsideZone(InvalidParam):
    """Chemin bien formé mais hors des zones : admis seulement en GOD (lecture) ou ULTRA (écriture)."""


def remote_path(value: object, *, write: bool = False, anywhere: bool = False) -> str:
    """anywhere : zones levées (GOD / ULTRA) ; « . », « .. », caractères de contrôle et chemins non
    normalisés restent refusés : c'est une protection contre l'injection, pas une limite de droits."""
    if not isinstance(value, str) or not value:
        raise InvalidParam("chemin vide")
    if _CTRL_RE.search(value):
        raise InvalidParam("caractère de contrôle dans le chemin")
    if not value.startswith("/"):
        raise InvalidParam("chemin absolu obligatoire (ex. /sdcard/Download)")
    if any(part in ("..", ".") for part in value.split("/")):
        raise InvalidParam("« . » et « .. » interdits dans le chemin")
    path = value.rstrip("/") or "/"
    if posixpath.normpath(path) != path:
        raise InvalidParam("chemin non normalisé")
    if anywhere:
        if write and path.count("/") < 2:
            raise InvalidParam("écriture refusée à la racine ou sur un dossier de premier niveau (/system, /data…)")
        return path
    if write:
        if not in_zone(path, write=True):
            raise OutsideZone(f"écriture hors zone autorisée ({', '.join(z + '/…' for z in WRITE_ZONES)}) ; "
                              "hors zone : GOD + ULTRA sur un appareil lab ou owned")
    elif not in_zone(path):
        raise OutsideZone(f"lecture hors zone autorisée ({', '.join(READ_ZONES)}, /storage/XXXX-XXXX) ; "
                          "hors zone : niveau GOD sur un appareil lab ou owned")
    return path


def apk_path(value: object) -> str:
    if not isinstance(value, str) or not APK_PATH_RE.match(value) or "/../" in value:
        raise InvalidParam("chemin d'APK attendu sous /data/app/…/*.apk")
    return value


def package(value: object) -> str:
    if not isinstance(value, str) or not PKG_RE.match(value) or len(value) > 255:
        raise InvalidParam(f"nom de paquet invalide : {value!r}")
    return value


def local_file(value: object) -> str:
    if not isinstance(value, str) or not value or _CTRL_RE.search(value):
        raise InvalidParam("fichier local invalide")
    path = os.path.abspath(value)
    if not os.path.isfile(path):
        raise InvalidParam(f"fichier local introuvable : {value}")
    return path


def local_dest(value: object) -> str:
    if not isinstance(value, str) or not value or _CTRL_RE.search(value):
        raise InvalidParam("destination locale invalide")
    path = os.path.abspath(value)
    if not os.path.isdir(os.path.dirname(path)):
        raise InvalidParam(f"dossier de destination introuvable : {os.path.dirname(path)}")
    if os.path.exists(path) and not os.path.isdir(path):
        raise InvalidParam(f"le fichier local existe déjà : {value}")
    return path


# scrcpy : options bornées (D5). Clé → (option, minimum, maximum) ; booléens à part.
SCRCPY_INT = {"max_size": ("--max-size", 480, 2560), "bit_rate": ("--video-bit-rate", 1, 32),
              "max_fps": ("--max-fps", 10, 60)}
SCRCPY_BOOL = {"turn_screen_off": "--turn-screen-off", "stay_awake": "--stay-awake"}


def scrcpy_opts(value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, dict):
        raise InvalidParam("options scrcpy : dictionnaire attendu")
    out = []
    for k, v in value.items():
        if k in SCRCPY_INT:
            opt, lo, hi = SCRCPY_INT[k]
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise InvalidParam(f"{k} hors bornes ({lo} à {hi})")
            out.append(f"{opt}={v}M" if k == "bit_rate" else f"{opt}={v}")
        elif k in SCRCPY_BOOL:
            if not isinstance(v, bool):
                raise InvalidParam(f"{k} : oui ou non")
            if v:
                out.append(SCRCPY_BOOL[k])
        else:
            raise InvalidParam(f"option scrcpy inconnue : {k}")
    return out


def recording(value: object) -> str:
    path = local_dest(value)
    if not path.endswith((".mp4", ".mkv")):
        raise InvalidParam("enregistrement : fichier .mp4 ou .mkv")
    return "--record=" + path


def shell_command(value: object) -> str:
    """Shell libre (D5) : non vérifié par le moteur au-delà de la forme. Voir D5-PLAN."""
    if not isinstance(value, str) or not value.strip():
        raise InvalidParam("commande vide")
    if len(value) > 4000 or re.search(r"[\x00\r\n]", value):
        raise InvalidParam("commande sur une seule ligne, 4000 caractères au plus")
    return value.strip()


STAGE_RE = re.compile(r"^/data/local/tmp/berndroid-stage-[0-9a-f]{16}$")


def staging(value: object) -> str:
    if not isinstance(value, str) or not STAGE_RE.match(value):
        raise InvalidParam("fichier temporaire de BernDroid attendu (/data/local/tmp/berndroid-stage-…)")
    return value


def cache_dirs(pkg: object, external_only: bool = False) -> list[str]:
    """Dossiers de cache d'une app (contenu vidé, dossiers gardés). Chemins fixes : seul le paquet varie."""
    pkg = package(pkg)
    ext = [f"/sdcard/Android/data/{pkg}/cache"]
    return ext if external_only else [f"/data/data/{pkg}/cache", f"/data/data/{pkg}/code_cache",
                                      f"/data/user_de/0/{pkg}/cache"] + ext


def cache_pkg(dirs: list[str]) -> str:
    return dirs[0].split("/")[4 if dirs[0].startswith("/sdcard/") else 3]


def free_bytes(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"\d{1,15}", value):
        raise InvalidParam(f"taille invalide : {value!r}")
    return value


def fb_partition(value: object) -> str:
    from .firmware import FORBIDDEN_PARTITIONS, PART_RE
    if not isinstance(value, str) or not PART_RE.match(value):
        raise InvalidParam(f"partition invalide : {value!r}")
    if value in FORBIDDEN_PARTITIONS:
        raise InvalidParam(f"partition « {value} » protégée (FRP / verrouillage, B-7)")
    return value


def fb_image(value: object) -> str:
    from .firmware import roots
    if not isinstance(value, str) or not value.startswith("/") or _CTRL_RE.search(value):
        raise InvalidParam("image : chemin absolu attendu")
    p = Path(value).resolve()
    if not p.is_file() or not any(r.resolve() in p.parents for r in roots()):
        raise InvalidParam("image hors des dossiers de firmware (berndroid firmware list)")
    return str(p)


def fb_var(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,40}", value):
        raise InvalidParam(f"variable fastboot invalide : {value!r}")
    return value


def oem_var(value: object) -> str:
    from .firmware import ALLOWED_OEM
    if value not in ALLOWED_OEM:
        raise InvalidParam(f"commande oem non permise : {value!r} (seulement {', '.join(sorted(ALLOWED_OEM))})")
    return value


VALIDATORS = {
    "stage": staging,
    "partition": fb_partition,
    "image": fb_image,
    "fbvar": fb_var,
    "oemvar": oem_var,
    "cache_all": cache_dirs,
    "cache_ext": lambda v: cache_dirs(v, external_only=True),
    "free": free_bytes,
    "pkg": package,
    "path": remote_path,
    "wpath": lambda v: remote_path(v, write=True),
    "apk": apk_path,
    "local": local_file,
    "dest": local_dest,
    "opts": scrcpy_opts,
    "rec": recording,
    "cmd": shell_command,
}


def confirm_name(kind: str, value: str) -> str:
    """Nom à taper pour confirmer : le paquet, ou le dernier élément du chemin."""
    if kind == "pkg":
        return value
    if kind == "free":                   # caches de toutes les apps : un mot exprès
        return "TOUTES"
    if kind in ("cache_all", "cache_ext"):  # cache : le nom exact du paquet
        return cache_pkg(value)
    if kind == "cmd":                    # shell libre : le nom du programme lancé
        return value.split()[0]
    if kind == "wpath" and not in_zone(value, write=True):
        return value                     # écriture hors zone : le chemin complet
    return posixpath.basename(value.rstrip("/"))


def render(arg: str, values: dict[str, str], shell: bool) -> list[str]:
    """Remplace « {nom} » par la valeur validée ; « {files} » s'étend en plusieurs arguments."""
    if arg in ("{files}", "{opts}", "{cache_all}", "{cache_ext}"):
        return list(values[arg[1:-1]])
    m = re.fullmatch(r"\{(\w+)\}", arg)
    if not m:
        return [arg]
    v = values[m.group(1)]
    if m.group(1) in ("cmd", "rec"):     # commande libre telle quelle ; « --record=… » argument unique
        return [v]
    return [shlex.quote(v) if shell else v]
