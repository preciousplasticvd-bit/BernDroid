#!/usr/bin/env python3
"""Faux adb / fastboot pour les tests : rejoue des sorties enregistrées.

Lit le dossier $BERNDROID_FAKE_DIR. Écrit chaque appel dans calls.log.
Un fichier « fastboot-devices.txt » absent = aucun appareil.
"""
import os
import sys
from pathlib import Path

d = Path(os.environ["BERNDROID_FAKE_DIR"])
tool = Path(sys.argv[0]).stem          # « adb » ou « fastboot »
args = sys.argv[1:]
with (d / "calls.log").open("a") as fh:
    fh.write(" ".join([tool, *args]) + "\n")


def body(name: str) -> str:
    p = d / name
    if not p.exists():
        return ""
    return "".join(l for l in p.read_text().splitlines(True) if not l.startswith("# "))


import hashlib
import json
import shlex
import shutil
import time

REMOTE = d / "remote"            # système de fichiers simulé de l'appareil
INSTALLED = d / "installed.txt"   # paquets installés par les tests


def rpath(p: str) -> Path:
    return REMOTE / p.lstrip("/")


def removed_for_user() -> list[str]:
    p = d / "removed-user0"
    return p.read_text().split() if p.exists() else []


def installed() -> list[str]:
    return INSTALLED.read_text().split() if INSTALLED.exists() else []


def out(text: str, rc: int = 0, err: str = "") -> bool:
    sys.stdout.write(text)
    sys.stderr.write(err)
    if rc:
        sys.exit(rc)
    return True


def ls_line(p: Path, name: str) -> str:
    kind = "d" if p.is_dir() else "-"
    size = 3452 if p.is_dir() else p.stat().st_size
    stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(p.stat().st_mtime))
    return f"{kind}rw-rw----  1 u0_a123 media_rw {size:>8} {stamp} {name}\n"


def apk_pkg(path: str) -> str:
    for line in Path(path).read_text().splitlines():
        if line.startswith("package="):
            return line.split("=", 1)[1].strip()
    return Path(path).stem


ROOT = False   # vrai pendant une commande passée par le faux su


def split_device(text: str) -> list[str]:
    lex = shlex.shlex(text, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    return list(lex)


META = ("|", ";", "&", "&&", "||", ">", "<", "(", ")")


def fake_su(argv: list[str], binary: bool = False) -> bool:
    """Faux su (Magisk) : état dans <fake>/su = ok | deny ; absent = su introuvable."""
    global ROOT
    mode = (d / "su").read_text().strip() if (d / "su").exists() else None
    if mode is None:
        return out("", 127, "/system/bin/sh: su: inaccessible or not found\n")
    if mode == "deny":
        return out("", 1, "Permission denied\n")
    if len(argv) != 3:
        return out("", 98, f"fake su : un seul argument attendu après -c, reçu {argv[2:]}\n")
    inner = split_device(argv[2])
    with (d / "su-argv.log").open("a") as fh:
        fh.write(json.dumps(inner) + "\n")
    if any(tok in META for tok in inner) or any(c in argv[2] for c in "`$") and "'" not in argv[2]:
        return out("", 97, f"fake su : métacaractère non quoté {inner}\n")
    if inner == ["id"]:
        return out("uid=0(root) gid=0(root) groups=0(root) context=u:r:magisk:s0\n")
    ROOT = True
    if inner[:3] == ["grep", "-H", "."] and all(x.startswith("/proc/net/") for x in inner[3:]):
        return out(body("net/proc-net.txt"))
    if inner[:2] == ["magisk", "--sqlite"]:
        return out(body("d65/magisk-policies.txt"))
    if inner[:2] == ["cat", "--"]:
        p = rpath(inner[2])
        if not p.is_file():
            return out("", 1, f"cat: {inner[2]}: No such file or directory\n")
        sys.stdout.buffer.write(p.read_bytes())
        return True
    if inner[:2] == ["cp", "--"]:
        src, dst = rpath(inner[2]), rpath(inner[3])
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dst)
        return out("")
    return d4_shell(inner)


def d4_handle(args: list[str]) -> bool:
    """Commandes D4. Comme le vrai adb, « shell » rejoint les arguments et le shell de l'appareil
    les redécoupe : les chemins doivent donc arriver quotés."""
    if args[:1] == ["shell"]:
        lex = shlex.shlex(" ".join(args[1:]), posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        argv = list(lex)
        with (d / "shell-argv.log").open("a") as fh:
            fh.write(json.dumps(argv) + "\n")
        if any(tok in META for tok in argv):
            return out("", 97, f"fake: métacaractère shell non quoté {argv}\n")
        if argv[:2] == ["su", "-c"]:
            return fake_su(argv)
        return d4_shell(argv)
    if args[:3] == ["exec-out", "su", "-c"]:
        return fake_su(split_device(" ".join(args[1:])), binary=True)
    if args[:1] in (["install"], ["install-multiple"]):
        files = [a for a in args[1:] if not a.startswith("-")]
        pkg = apk_pkg(files[0])
        if pkg in installed() and "-r" not in args:
            return out("Performing Streamed Install\n", 1, f"adb: failed to install: Failure [INSTALL_FAILED_ALREADY_EXISTS: {pkg}]\n")
        if pkg not in installed():
            INSTALLED.write_text(" ".join(installed() + [pkg]))
        apk = rpath(f"/data/app/~~test==/{pkg}-1==/base.apk")
        apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(files[0], apk)
        return out("Performing Streamed Install\nSuccess\n")
    if args[:1] == ["uninstall"]:
        return uninstall(args[1])
    if args[:1] == ["push"]:
        src, dst = args[1], rpath(args[2])
        if args[2].startswith("/data/data"):
            return out("", 1, f"adb: error: failed to copy '{src}' to '{args[2]}': remote Permission denied\n")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dst)
        return out(f"{args[1]}: 1 file pushed, 0 skipped.\n")
    if args[:1] == ["pull"]:
        rest = [a for a in args[1:] if a != "-a"]
        src, dst = rpath(rest[0]), Path(rest[1])
        if rest[0].startswith("/data/data"):
            return out("", 1, f"adb: error: failed to stat remote object '{rest[0]}': Permission denied\n")
        if not src.exists():
            return out("", 1, f"adb: error: failed to stat remote object '{rest[0]}': No such file or directory\n")
        shutil.copy(src, dst)
        if (d / "corrupt").exists():
            with dst.open("ab") as fh:
                fh.write(b"x")
        return out(f"{rest[0]}: 1 file pulled, 0 skipped.\n")
    return False


def uninstall(pkg: str) -> bool:
    if pkg not in installed():
        return out("Failure [DELETE_FAILED_INTERNAL_ERROR]\n", 1)
    INSTALLED.write_text(" ".join(x for x in installed() if x != pkg))
    return out("Success\n")


def d4_shell(argv: list[str]) -> bool:
    cmd = argv[0] if argv else ""
    if cmd == "stat" and argv[1:3] == ["-c", "%s"]:
        p = rpath(argv[-1])
        return out(f"{p.stat().st_size}\n") if p.is_file() else out("", 1, f"stat: {argv[-1]}: No such file or directory\n")
    if cmd in ("ls", "stat", "du", "sha256sum", "rm"):
        path = argv[-1]
        if path.startswith(("/sdcard/Android/data", "/data/data")) and not ROOT:
            return out("", 1, f"{cmd}: {path}: Permission denied\n")
        if cmd == "rm" and path.startswith("/system/") and not ROOT:
            return out("", 1, f"rm: {path}: Read-only file system\n")
        p = rpath(path)
        if not p.exists():
            return out("", 1, f"{cmd}: {path}: No such file or directory\n")
        if cmd == "ls":
            if p.is_dir():
                return out("total 8\n" + "".join(ls_line(c, c.name) for c in sorted(p.iterdir())))
            return out(ls_line(p, path))
        if cmd == "stat":
            kind = "directory" if p.is_dir() else "regular file"
            return out(f"{path}|{0 if p.is_dir() else p.stat().st_size}|{int(p.stat().st_mtime)}|{kind}\n")
        if cmd == "du" and path == "/vendor":         # comme le vrai g84 : en partie illisible
            return out(f"12\t{path}/etc\n", 1, f"du: {path}/secret: Permission denied\n")
        if cmd == "du":
            lines = [f"{max(1, sum(f.stat().st_size for f in c.rglob('*') if f.is_file()) // 1024)}\t{path}/{c.name}\n"
                     for c in sorted(p.iterdir()) if c.is_dir()]
            return out("".join(lines) + f"99\t{path}\n")
        if cmd == "sha256sum":
            return out(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {path}\n")
        if cmd == "rm":
            if p.is_dir():
                if "-r" not in argv:
                    return out("", 1, f"rm: {path}: is a directory\n")
                shutil.rmtree(p)
            else:
                p.unlink()
            return out("")
    if cmd == "find" and argv[-3:] == ["-mindepth", "1", "-delete"]:      # vidage d'un cache
        log = d / "cache-cleared.log"
        err = ""
        for path in argv[1:-3]:
            if path.startswith(("/data/data", "/data/user_de")) and not ROOT:
                err += f"find: {path}: Permission denied\n"
                continue
            p = rpath(path)
            if not p.is_dir():
                err += f"find: {path}: No such file or directory\n"
                continue
            for c in list(p.iterdir()):
                shutil.rmtree(c) if c.is_dir() else c.unlink()
            with open(log, "a") as f:
                f.write(path + "\n")
        return out("", 1 if err else 0, err)
    if argv[:2] == ["pm", "help"]:
        new = (d / "pm-cache-only").exists()
        return out("  clear [--user USER_ID]" + (" [--cache-only]" if new else "") + " PACKAGE\n"
                   "  trim-caches DESIRED_FREE_SPACE [internal|UUID]\n")
    if argv[:3] == ["pm", "clear", "--cache-only"]:
        if not (d / "pm-cache-only").exists():
            return out("", 1, "Error: Unknown option: --cache-only\n")
        with open(d / "cache-cleared.log", "a") as f:
            f.write("pm:" + argv[-1] + "\n")
        return out("Success\n")
    if argv[:2] == ["pm", "clear"]:
        raise SystemExit("pm clear sans --cache-only : effacerait les DONNÉES de l'app")
    if argv[:2] == ["am", "force-stop"]:
        with open(d / "cache-cleared.log", "a") as f:
            f.write("stop:" + argv[-1] + "\n")
        return out("")
    if argv[:2] == ["pm", "trim-caches"]:
        with open(d / "cache-cleared.log", "a") as f:
            f.write("trim:" + argv[-1] + "\n")
        return out("")
    if argv[:2] == ["dumpsys", "diskstats"]:
        return out(body("d5/diskstats-g84.txt"))
    if cmd == "date" and argv[1:] == ["+%s"]:
        p = d / "device-time.txt"
        return out((p.read_text().strip() if p.exists() else str(int(time.time()))) + "\n")
    if cmd == "echo":
        return out(" ".join(argv[1:]) + "\n")
    if argv == ["pm", "list", "packages", "-u"]:              # bloatware : retirées comprises
        names = [l.split()[0] for l in body("d4/pm-list.txt").splitlines() if l.startswith("package:")]
        return out("".join(f"{n}\n" for n in names) + "".join(f"package:{x}\n" for x in installed()))
    if argv[:3] == ["pm", "list", "packages"] and "--show-versioncode" in argv:
        gone = set(removed_for_user())
        base = "".join(l + "\n" for l in body("d4/pm-list.txt").splitlines()
                       if not (l.startswith("package:") and l.split()[0][8:] in gone))
        extra = "".join(f"package:{x} versionCode:1 installer=null uid:10999\n" for x in installed()
                        if "-s" not in argv)            # apps installées par les tests : jamais système
        return out(base + extra)
    if argv[:2] == ["dumpsys", "package"]:
        return out(body("d4/dumpsys-package.txt"))
    if argv[:2] == ["pm", "path"]:
        pkg = argv[2]
        if pkg not in installed():
            return out("", 1)
        return out(f"package:/data/app/~~test==/{pkg}-1==/base.apk\n")
    if argv[:4] == ["pm", "uninstall", "--user", "0"] and argv[-1] in installed():
        return uninstall(argv[-1])                     # app utilisateur : désinstallée pour l'utilisateur 0
    if argv[:5] == ["pm", "uninstall", "-k", "--user", "0"] or argv[:4] == ["pm", "uninstall", "--user", "0"]:
        pkg = argv[-1]
        if argv[2] == "-k" and (d / "k-refused").exists():   # comme certains Android : « -k » refusé
            return out("Failure [DELETE_FAILED_INTERNAL_ERROR]\n", 1)
        if pkg in (d / "debloat-fail").read_text().split() if (d / "debloat-fail").exists() else False:
            return out("Failure [DELETE_FAILED_INTERNAL_ERROR]\n", 1)
        with open(d / "removed-user0", "a") as f:
            f.write(pkg + "\n")
        return out("Success\n")
    if argv[:2] == ["pm", "uninstall"]:
        return uninstall(argv[-1])
    if argv[:2] == ["pm", "disable-user"]:
        return out(f"Package {argv[-1]} new state: disabled-user\n")
    if argv[:2] == ["pm", "enable"]:
        return out(f"Package {argv[-1]} new state: enabled\n")
    if argv[:3] == ["cmd", "package", "resolve-activity"]:
        return out("priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=true\n"
                   "com.android.launcher3/.uioverrides.QuickstepLauncher\n")
    if argv[:3] == ["cmd", "package", "install-existing"] and argv[-1] in removed_for_user():
        (d / "removed-user0").write_text("".join(x + "\n" for x in removed_for_user() if x != argv[-1]))
    if argv[:3] == ["cmd", "package", "install-existing"]:
        return out(f"Package {argv[-1]} installed for user: 0\n")
    d65 = {"enabled_accessibility_services": "accessibility.txt", "enabled_notification_listeners":
           "notif-listeners.txt", "always_on_vpn_app": "vpn-always-on.txt"}
    if argv[:3] == ["settings", "get", "secure"] and argv[3] in d65:
        return out(body("d65/" + d65[argv[3]]))
    if argv[:2] == ["dumpsys", "device_policy"]:
        return out(body("d65/device-policy.txt"))
    idle = {"batterystats": "batterystats-c.txt", "netstats": "netstats-detail.txt", "deviceidle": "deviceidle.txt"}
    if argv[:1] == ["dumpsys"] and len(argv) > 1 and argv[1] in idle:
        return out(body("idle/" + idle[argv[1]]))
    if argv == ["cat", "/proc/uptime"]:
        return out(body("idle/uptime.txt"))
    if argv[:2] == ["dumpsys", "role"]:
        return out(body("d65/role.txt"))
    if argv[:3] == ["cmd", "appops", "query-op"]:
        f = {"SYSTEM_ALERT_WINDOW": "overlay", "REQUEST_INSTALL_PACKAGES": "install",
             "GET_USAGE_STATS": "usage", "MANAGE_EXTERNAL_STORAGE": "allfiles", "WRITE_SETTINGS": "writesettings"}
        if argv[3] not in f:
            return out("", 255, f"Error: Unknown operation string: {argv[3]}\n")
        return out(body(f"d65/appops-{f[argv[3]]}.txt"))
    if argv[:4] == ["settings", "get", "secure", "default_input_method"]:
        return out("com.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME\n")
    return False


serial = None
if args[:1] == ["-s"]:
    serial, args = args[1], args[2:]
if tool == "scrcpy" and args == ["--version"]:
    print(os.environ.get("FAKE_SCRCPY_VERSION", "scrcpy 5.0.1 <https://github.com/Genymobile/scrcpy>"))
elif tool == "scrcpy":
    # faux scrcpy : note ses arguments et l'adb reçu (variable ADB), puis tourne jusqu'à SIGTERM
    with (d / "scrcpy-runs.log").open("a") as fh:
        fh.write(json.dumps({"args": args, "adb": os.environ.get("ADB"), "serial": serial}) + "\n")
    if (d / "scrcpy-fail").exists():
        sys.exit(1)
    known = ("--no-control", "--record=", "--max-size=", "--video-bit-rate=", "--max-fps=",
             "--turn-screen-off", "--stay-awake")          # options de scrcpy 5.0.1 (scrcpy --help)
    if any(not a.startswith(known) for a in args):
        print("ERROR: option inconnue", file=sys.stderr)
        sys.exit(1)
    if "--no-control" in args and ({"--turn-screen-off", "--stay-awake"} & set(args)):
        print("ERROR: Cannot request to stay awake if control is disabled", file=sys.stderr)
        sys.exit(1)
    for a in args:
        if a.startswith("--record="):
            Path(a.split("=", 1)[1]).write_bytes(b"fake mp4")
    while True:
        time.sleep(0.2)
elif args == ["--version"]:
    print(f"{tool} version fake")
elif tool == "adb" and args == ["exec-out", "screencap", "-p"]:
    sys.stdout.buffer.write(b"\x89PNG\r\n\x1a\n" + b"fake image")
elif tool == "adb" and args[:1] == ["devices"]:
    sys.stdout.write(body("adb-devices.txt") or "List of devices attached\n\n")
elif tool == "adb" and args == ["shell", "getprop"]:
    sys.stdout.write(body("adb-getprop.txt"))
elif tool == "fastboot" and args[:1] == ["devices"]:
    sys.stdout.write(body("fastboot-devices.txt"))
elif tool == "fastboot" and args == ["getvar", "all"]:
    sys.stderr.write(body("fastboot-getvar.txt"))
elif tool == "fastboot" and args[:1] == ["getvar"] and len(args) == 2:
    want = args[1] + ":"
    line = next((l for l in body("fastboot-getvar.txt").splitlines() if l.startswith("(bootloader) " + want)), None)
    sys.stderr.write((line[len("(bootloader) "):] if line else f"{args[1]}:") + "\nFinished. Total time: 0.001s\n")
elif tool == "fastboot" and args[:1] in (["flash"], ["erase"], ["oem"], ["reboot"]):
    fail = (d / "fastboot-fail").read_text().split() if (d / "fastboot-fail").exists() else []
    with (d / "fastboot-ops.log").open("a") as fh:
        fh.write(" ".join(args) + "\n")
    if len(args) > 1 and args[1] in fail:
        sys.stderr.write(f"FAILED (remote: '{args[1]} refusé')\n")
        sys.exit(1)
    sys.stderr.write("OKAY [  0.010s]\nFinished. Total time: 0.010s\n")
elif tool == "adb" and args[:1] == ["reboot"]:
    with (d / "adb-reboot.log").open("a") as fh:
        fh.write(" ".join(args) + "\n")
elif tool == "adb" and args == ["shell", "dumpsys", "account"]:
    sys.stdout.write(body("accounts.txt") if (d / "accounts.txt").exists() else "Accounts: 0\n")
elif tool == "apksigner":
    sys.stdout.write(body("d4/apksigner.txt"))
elif tool == "adb" and d4_handle(args):
    pass
elif tool == "adb" and (d / "g84" / ("_".join(args).replace("/", "_") + ".txt")).exists():
    sys.stdout.write(body("g84/" + "_".join(args).replace("/", "_") + ".txt"))
else:
    sys.stderr.write(f"fake: commande non prévue {args}\n")
    sys.exit(99)
