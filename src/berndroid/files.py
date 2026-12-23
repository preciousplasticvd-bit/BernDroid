"""D4 : fichiers (MASTER_BRIEF §3.6). Stockage partagé et /data/local/tmp seulement (params.py).

Les données privées des apps (/data/data, Android/data) et les données chiffrées ne sont pas
accessibles avec les droits de l'utilisateur shell : un refus est rapporté tel quel.
"""

from __future__ import annotations

import os
import posixpath
import secrets

from . import root
from .apps import IntegrityError, _mismatch, sha256_file
from .engines import files as parse
from .target import OpFailed, Target, TargetError


def _refused(res) -> bool:
    return "Permission denied" in f"{res.stderr}\n{res.stdout if isinstance(res.stdout, str) else ''}"


def _run_read(t: Target, op: str, path: str):
    """Lecture par l'utilisateur shell ; si Android refuse et que le root est utilisable (GOD, lab /
    owned, su détecté), même lecture par su."""
    res = t.run(op, params={"path": path})
    if not res.ok and _refused(res) and root.usable(t):
        res = t.run("su." + op.split(".", 1)[1], params={"path": path})
        if not res.ok and res.returncode == -1:
            raise TargetError(f"{path} : su ne répond pas ; {root.MAGISK_HINT}")
    return res


def _text(t: Target, op: str, path_key: str, path: str) -> str:
    res = _run_read(t, op, path) if path_key == "path" else t.run(op, params={path_key: path})
    if not res.ok:
        why = parse.denied(res.stderr, res.stdout)
        raise TargetError(f"{path} : {why}" if why else str(OpFailed(op, res)))
    return res.stdout


def ls(t: Target, path: str = "/sdcard") -> list[dict]:
    return parse.parse_ls(_text(t, "adb.ls", "path", path))


def stat(t: Target, path: str) -> dict | None:
    res = _run_read(t, "adb.stat", path)
    if not res.ok:
        why = parse.denied(res.stderr, res.stdout)
        if why == "absent sur l'appareil":
            return None
        raise TargetError(f"{path} : {why}" if why else str(OpFailed("adb.stat", res)))
    return parse.parse_stat(res.stdout)


class DuRows(list):
    """Résultat de du ; partial : certains sous-dossiers illisibles (Android a refusé l'accès)."""
    partial = False
    reason: str | None = None


def du(t: Target, path: str = "/sdcard") -> DuRows:
    """Sous-dossiers du plus gros au plus petit, puis le total du dossier demandé.
    Si Android refuse une partie (fréquent hors zone sans root), les dossiers lisibles sont gardés."""
    res = _run_read(t, "adb.du", path)
    rows = parse.parse_du(res.stdout)
    if not res.ok and not rows:
        why = parse.denied(res.stderr, res.stdout)
        raise TargetError(f"{path} : {why}" if why else str(OpFailed("adb.du", res)))
    base = path.rstrip("/")
    out = DuRows([r for r in rows if r["path"].rstrip("/") != base] + [r for r in rows if r["path"].rstrip("/") == base])
    if not res.ok:
        out.partial, out.reason = True, parse.denied(res.stderr, res.stdout) or f"code {res.returncode}"
    return out


def remote_sha256(t: Target, path: str) -> str:
    h = parse.parse_sha256(_text(t, "adb.sha256", "path", path))
    if not h:
        raise TargetError(f"{path} : SHA-256 illisible")
    return h


def pull(t: Target, path: str, local: str) -> dict:
    st = stat(t, path)
    if st is None:
        raise TargetError(f"{path} : absent sur l'appareil")
    if st["type"] != "fichier":
        raise TargetError(f"{path} : seuls les fichiers sont copiés (type : {st['type']})")
    if os.path.isdir(local):
        local = os.path.join(local, posixpath.basename(path))
    res = t.run("adb.pull", params={"path": path, "dest": local})
    via_su = False
    if not res.ok and _refused(res) and root.usable(t):
        data = t.run("su.cat", params={"path": path})
        if not data.ok or not isinstance(data.stdout, bytes):
            raise TargetError(f"{path} : copie par su impossible ({(data.stderr or '').strip()[:120]})")
        fd = os.open(local, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data.stdout)
        via_su = True
    elif not res.ok:
        raise OpFailed("adb.pull", res)
    a, b = remote_sha256(t, path), sha256_file(local)
    if a != b:
        _mismatch(t.audit, t.serial, path, local, a, b)
    return {"remote": path, "local": os.path.abspath(local), "size": os.path.getsize(local), "sha256": b,
            "via_su": via_su}


def push(t: Target, local: str, remote: str, *, overwrite: bool = False, confirm: str | None = None) -> dict:
    st = stat(t, remote)
    if st is not None and st["type"] == "dossier":
        remote = posixpath.join(remote.rstrip("/"), os.path.basename(local))
        st = stat(t, remote)
    if st is not None:
        if st["type"] != "fichier":
            raise TargetError(f"{remote} existe et n'est pas un fichier")
        if not overwrite:
            raise TargetError(f"{remote} existe déjà : --overwrite pour l'écraser (confirmation demandée)")
        res = t.run("adb.push_overwrite", params={"local": local, "wpath": remote}, confirm=confirm)
    else:
        res = t.run("adb.push", params={"local": local, "wpath": remote})
    if not res.ok and _refused(res) and root.usable(t, write=True):
        # GOD + ULTRA : dépôt dans /data/local/tmp, copie par su, puis nettoyage
        stage = f"/data/local/tmp/berndroid-stage-{secrets.token_hex(8)}"
        t.text("adb.push", params={"local": local, "wpath": stage})
        try:
            t.text("su.cp", params={"path": stage, "wpath": remote})
        finally:
            t.run("adb.rm_staging", params={"stage": stage})
    elif not res.ok:
        why = parse.denied(res.stderr, res.stdout)
        raise TargetError(f"{remote} : {why}" if why else str(OpFailed("adb.push", res)))
    a, b = remote_sha256(t, remote), sha256_file(local)
    if a != b:
        _mismatch(t.audit, t.serial, remote, local, a, b)
    return {"remote": remote, "local": os.path.abspath(local), "size": os.path.getsize(local),
            "sha256": b, "overwritten": st is not None}


def rm(t: Target, path: str, *, recursive: bool = False, confirm: str | None = None) -> dict:
    st = stat(t, path)
    if st is None:
        raise TargetError(f"{path} : absent sur l'appareil")
    if st["type"] == "dossier" and not recursive:
        raise TargetError(f"{path} est un dossier : --recursive (niveau GOD)")
    op = "adb.rm_recursive" if st["type"] == "dossier" else "adb.rm"
    res = t.run(op, params={"wpath": path}, confirm=confirm)
    if not res.ok and _refused(res) and root.usable(t, write=True):
        res = t.run("su." + op.split(".", 1)[1], params={"wpath": path}, confirm=confirm)
    if not res.ok:
        why = parse.denied(res.stderr, res.stdout)
        raise TargetError(f"{path} : {why}" if why else str(OpFailed(op, res)))
    if stat(t, path) is not None:
        raise TargetError(f"{path} : toujours présent après suppression")
    return {"removed": path, "type": st["type"], "size": st["size"]}


def compare_hash(t: Target, path: str, local: str | None = None) -> dict:
    out = {"remote": path, "remote_sha256": remote_sha256(t, path)}
    if local:
        out["local"] = os.path.abspath(local)
        out["local_sha256"] = sha256_file(local)
        out["same"] = out["local_sha256"] == out["remote_sha256"]
    return out


__all__ = ["IntegrityError", "compare_hash", "du", "ls", "pull", "push", "remote_sha256", "rm", "stat"]
