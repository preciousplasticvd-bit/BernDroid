"""Interface en ligne de commande de BernDroid (D1 lecture seule, D2 registre et niveaux).

  berndroid tools                 versions d'adb et fastboot
  berndroid devices [--json]      appareils détectés et identifiés
  berndroid info SÉRIE [--json]   fiche détaillée d'un appareil
  berndroid watch                 branchements / débranchements (Ctrl+C pour arrêter)
  berndroid audit-verify          vérifie la chaîne du journal d'audit
  berndroid enroll SÉRIE --kind lab|owned|client --owner NOM [--note] [--until]
  berndroid registry | unenroll SÉRIE
  berndroid god setup|ultra-setup|on SÉRIE|ultra [SÉRIE]|off|status|unlock
                                  (« god ultra SÉRIE » active GOD au besoin, puis ULTRA)
  berndroid lock                  verrouillage d'urgence (coupe GOD et ULTRA)
  berndroid diag SÉRIE [--full] [--format text|json|csv] [--out FICHIER]
  berndroid history SÉRIE | compare SÉRIE | [--advanced] logcat SÉRIE [--lines N]
  D4 : apps, app, apk-pull, apk-sig, install, uninstall, app-disable, app-enable,
       app-remove-user, app-restore-user, files, du, pull, push, rm, hash (voir --help)

Les dates de history et compare sont en UTC, comme les noms des fichiers de rapport et de journal.

Les sorties --json masquent le numéro de série, les IMEI et autres identifiants.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

import getpass
from datetime import datetime, timezone

from . import __version__, apps, diagnostics, discovery, files, ops, reports, root, tools, usbscan
from . import antivirus, avlist, debloat, firmware, impact, malwarebazaar, screen
from . import params as P
from .target import OpFailed, Target, TargetError
from .audit import AuditLog
from .levels import Level
from .registry import EnrollmentError, Kind, Registry
from .session import Privileges, SessionError
from .watch import watch


def _print_json(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _fmt_bool(v: bool | None, yes: str = "oui", no: str = "non") -> str:
    return "inconnu" if v is None else (yes if v else no)


def cmd_tools(args, audit) -> int:
    for t in ("adb", "fastboot", "apksigner", "scrcpy"):
        try:
            where = tools.find_tool(t)
        except tools.ToolMissing:
            where = None
        print(f"{t:9} {tools.version(t)}" + (f"  ({where})" if where else ""))
    return 0


def cmd_devices(args, audit) -> int:
    devices, warnings = discovery.discover(audit)
    for w in warnings:
        print(f"avertissement : {w}", file=sys.stderr)
    if args.json:
        _print_json([d.to_dict() for d in devices])
        return 0
    hints = usbscan.debug_off({d.serial for d in devices})
    for h in hints:
        print(f"remarque : {h['vendor']} {h['product'] or ''} vu en USB ({'MTP' if h['mtp'] else 'USB'}) "
              "mais absent d'adb et de fastboot : débogage USB inactif ?", file=sys.stderr)
    if not devices:
        print("Aucun appareil détecté.")
        return 0
    reg = Registry()
    print(f"{'SÉRIE':18} {'TRANSPORT':9} {'ÉTAT':13} {'APPAREIL':34} {'SYSTÈME':36} ENRÔLÉ")
    for d in devices:
        entry, why = reg.check(d.serial, d.identity())
        enrolled = "-" if entry is None else (entry.kind.value if why is None else f"{entry.kind.value} (refusé)")
        system = d.system_label() if d.state in ("device", "fastboot") else "?"
        print(f"{d.serial:18} {d.transport:9} {d.state:13} {d.label()[:34]:34} {system[:36]:36} {enrolled}")
    return 0


def cmd_info(args, audit) -> int:
    raw, warnings = discovery.list_raw(audit)
    entry = next((e for e in raw if e["serial"] == args.serial), None)
    if entry is None:
        print(f"Appareil {args.serial} non détecté.", file=sys.stderr)
        for w in warnings:
            print(f"avertissement : {w}", file=sys.stderr)
        return 2
    dev = discovery.identify(entry, audit)
    if args.json:
        _print_json(dev.to_dict(include_raw=args.raw))
        return 0
    rows = [
        ("Appareil", dev.label()), ("Transport / état", f"{dev.transport} / {dev.state}"),
        ("SKU", dev.sku), ("Système", dev.system_label()),
        ("ROM", (f"{dev.rom} — {'confirmée' if dev.rom_certain else 'à confirmer'} ({dev.rom_evidence})"
                 if dev.rom else ("aucune ROM custom détectée" if dev.raw and dev.transport == "adb" else None))),
        ("Android (empreinte)", dev.fingerprint_android
         if dev.fingerprint_android and dev.fingerprint_android != dev.android_version else None),
        ("SDK", dev.sdk),
        ("Build", dev.build_id), ("Empreinte", dev.fingerprint),
        ("Correctif de sécurité", dev.security_patch), ("Bootloader", dev.bootloader_version),
        ("Bootloader verrouillé", _fmt_bool(dev.bootloader_locked)),
        ("Démarrage vérifié", dev.verified_boot), ("Démarrage sécurisé", _fmt_bool(dev.secure_boot)), ("FRP", dev.frp),
        ("Slot actif", dev.current_slot), ("Nombre de slots", dev.slot_count), ("USB", dev.usb),
        ("Root", root.label(root.cached(dev.serial)) if dev.transport == "adb" else None),
    ]
    for k, v in rows:
        if v not in (None, ""):
            print(f"{k:24} {v}")
    print("Capacités :")
    for k, v in dev.capabilities.items():
        print(f"  {k:24} {_fmt_bool(v)}")
    if dev.transport == "adb" and dev.state == "unauthorized":
        print("\nAutorise la clé de ce PC sur l'écran de l'appareil, puis relance.")
    return 0


def cmd_watch(args, audit) -> int:
    try:
        for ev in watch(interval=args.interval, duration=args.duration, audit=audit):
            if args.json:
                print(json.dumps(ev, ensure_ascii=False), flush=True)
            else:
                extra = f" ({ev['from']} → {ev['state']})" if ev["event"] == "state" else f" [{ev['state']}]"
                print(f"{ev['event']:12} {ev['transport']:9} {ev['serial']}{extra}", flush=True)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_audit_verify(args, audit) -> int:
    ok, n, msg = audit.verify()
    print(f"{audit.path} : {n} entrées, {msg}")
    return 0 if ok else 1


def _find_device(serial: str, audit):
    raw, warnings = discovery.list_raw(audit)
    entry = next((e for e in raw if e["serial"] == serial), None)
    if entry is None:
        raise SystemExit(f"Appareil {serial} non détecté (branché, débogage autorisé ou fastboot ?).")
    return discovery.identify(entry, audit)


def cmd_enroll(args, audit) -> int:
    dev = _find_device(args.serial, audit)
    try:
        e = Registry().enroll(dev.serial, dev.identity(), args.kind, args.owner, args.note or "", args.until)
    except EnrollmentError as exc:
        print(f"refusé : {exc}", file=sys.stderr)
        return 2
    audit.append("enroll", {"serial": e.serial, "kind": e.kind.value, "owner": e.owner,
                            "until": e.until, "identity": e.identity})
    print(f"Enrôlé : {e.serial} ({dev.label()}) comme {e.kind.value}, propriétaire {e.owner}"
          + (f", jusqu'au {e.until}" if e.until else ""))
    return 0


def cmd_registry(args, audit) -> int:
    reg = Registry()
    if not reg.entries:
        print("Aucun appareil enrôlé.")
        return 0
    for e in reg.entries.values():
        ident = " ".join(v for v in (e.identity.get("manufacturer"), e.identity.get("model"), e.identity.get("sku")) if v)
        print(f"{e.serial:18} {e.kind.value:7} {e.owner:16} {e.until or '-':11} {ident}  {e.note}")
    return 0


def cmd_unenroll(args, audit) -> int:
    if Registry().unenroll(args.serial):
        audit.append("unenroll", {"serial": args.serial})
        Privileges(audit=audit).end(reason="appareil retiré du registre", quiet=True)
        print(f"{args.serial} retiré du registre.")
        return 0
    print(f"{args.serial} n'était pas enrôlé.", file=sys.stderr)
    return 2


def _ask(prompt: str) -> str:
    return getpass.getpass(prompt)


def cmd_god(args, audit) -> int:
    priv = Privileges(audit=audit)
    try:
        if args.action in ("setup", "ultra-setup"):
            which = "god" if args.action == "setup" else "ultra"
            old = _ask(f"Mot de passe {which.upper()} actuel : ") if priv.configured(which) else None
            new = _ask(f"Nouveau mot de passe {which.upper()} : ")
            if new != _ask("Confirmation : "):
                print("Les deux saisies diffèrent.", file=sys.stderr)
                return 2
            priv.setup(which, new, old)
            print(f"Mot de passe {which.upper()} enregistré (argon2id).")
        elif args.action in ("on", "ultra"):
            st = priv.state()
            god_active = "god" in st and (args.serial in (None, st["god"]["serial"]))
            if args.action == "ultra":
                priv.precheck("ultra")
            if not god_active:
                if not args.serial:
                    print(f"berndroid god {args.action} SÉRIE", file=sys.stderr)
                    return 2
                priv.precheck("god")
                dev = _find_device(args.serial, audit)
                reg = Registry()
                entry, why = reg.check(dev.serial, dev.identity())
                if why:
                    raise SessionError(f"GOD refusé : {why}")
                if entry.kind not in (Kind.LAB, Kind.OWNED):
                    raise SessionError("GOD seulement sur un appareil « lab » ou « owned »")
                pw = _ask("Mot de passe GOD : ")
                god = priv.god_on(dev.serial, pw, reg, dev.identity(), days=args.days)
                print(f"GOD actif sur {god['serial']} jusqu'à {_local(god['until'])}.")
            elif args.action == "on":
                print(f"GOD déjà actif sur {st['god']['serial']} jusqu'à {_local(st['god']['until'])}.")
            if args.action == "ultra":
                pw = _ask("Mot de passe ULTRA : ")
                reason = args.reason or input("Motif (écrit au journal) : ")
                u = priv.ultra_on(pw, reason, hours=args.hours)
                print(f"GOD + ULTRA actif sur {u['serial']} jusqu'à {_local(u['until'])}.")
        elif args.action == "off":
            priv.end()
            print("Session privilégiée terminée.")
        elif args.action == "unlock":
            if not priv._secrets().get("emergency_lock"):
                print("Aucun verrouillage d'urgence actif.")
                return 0
            priv.unlock(_ask("Mot de passe GOD : "))
            print("Verrouillage d'urgence levé.")
        else:  # status
            st = priv.state()
            if not st:
                print("Niveau : NORMAL (aucune session privilégiée).")
            for k in ("god", "ultra"):
                if k in st:
                    print(f"{k.upper():6} appareil {st[k]['serial']} jusqu'à {_local(st[k]['until'])}"
                          + (f" ; motif : {st[k]['reason']}" if k == "ultra" else ""))
    except SessionError as exc:
        print(f"refusé : {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_lock(args, audit) -> int:
    Privileges(audit=audit).emergency_lock()
    print("Verrouillage d'urgence : GOD et ULTRA coupés. « berndroid god unlock » pour lever.")
    return 0


def _level(args) -> Level:
    return Level.ADVANCED if getattr(args, "advanced", False) else Level.NORMAL


def cmd_diag(args, audit) -> int:
    try:
        rep = diagnostics.run(args.serial, full=args.full, level=_level(args),
                              privileges=Privileges(), audit=audit)
    except (diagnostics.DiagnosticError, ops.OperationRefused) as exc:
        print(f"refusé : {exc}", file=sys.stderr)
        return 2
    path = reports.save(rep)
    text = {"text": reports.to_text, "json": reports.to_json, "csv": reports.to_csv}[args.format](rep)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + ("" if text.endswith("\n") else "\n"))
        print(f"Export : {args.out}")
    else:
        print(text)
    print(f"\nEnregistré : {path}", file=sys.stderr)
    return 0


def cmd_history(args, audit) -> int:
    paths = reports.history(args.serial)
    if not paths:
        print(f"Aucun diagnostic enregistré pour {args.serial}.")
        return 0
    for p in paths:
        r = reports.load(p)
        b = r["measures"].get("battery", {})
        print(f"{_utc(r['generated_at'])}  {r['kind']:5}  batterie {b.get('level_pct', '?')} %  "
              f"constats {len(r.get('recommendations', []))}  {p.name}")
    return 0


def cmd_compare(args, audit) -> int:
    paths = reports.history(args.serial)
    if len(paths) < 2:
        print("Il faut au moins deux diagnostics enregistrés.", file=sys.stderr)
        return 2
    a, b = reports.load(paths[-2]), reports.load(paths[-1])
    rows = reports.compare(a, b)
    print(f"{_utc(a['generated_at'])} → {_utc(b['generated_at'])}")
    if not rows:
        print("Aucune différence sur les mesures comparées.")
    for r in rows:
        d = f" ({r['delta']:+})" if r["delta"] is not None else ""
        print(f"  {r['metric']:40} {r['before']} → {r['after']}{d}")
    return 0


def cmd_logcat(args, audit) -> int:
    raw, _ = discovery.list_raw(audit)
    entry = next((e for e in raw if e["serial"] == args.serial), None)
    if entry is None or entry["state"] != "device":
        print(f"{args.serial} non disponible en adb.", file=sys.stderr)
        return 2
    dev = discovery.identify(entry, audit)
    try:
        res = ops.execute("adb.logcat", args.serial, level=_level(args), registry=Registry(),
                          identity=dev.identity(), privileges=Privileges(), audit=audit,
                          count=args.lines)
    except ops.OperationRefused as exc:
        hint = " (ajoute --advanced)" if _level(args) < Level.ADVANCED else ""
        print(f"refusé : {exc}{hint}", file=sys.stderr)
        return 2
    d = reports.reports_dir(args.serial).parent.parent / "logs" / reports.reports_dir(args.serial).name
    d.mkdir(parents=True, exist_ok=True)
    path = d / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".txt")
    path.write_text(res.stdout, encoding="utf-8")
    path.chmod(0o600)
    print(f"{len(res.stdout.splitlines())} lignes enregistrées dans {path}")
    print("Attention : un journal système peut contenir des données personnelles.")
    return 0

# ---------- D4 : applications et fichiers ----------



def _confirmer(args):
    """Jeton de confirmation : --confirm NOM, sinon question tapée (terminal seulement)."""
    def ask(expected: str | None, op: str) -> str | None:
        if getattr(args, "confirm", None) is not None:
            return args.confirm
        if expected is None or not sys.stdin.isatty():
            return None
        print(f"Attention : {impact.warning(op) or 'opération irréversible.'}", file=sys.stderr)
        return input(f"Tape « {expected} » pour confirmer : ").strip()
    return ask


def _target(args) -> Target:
    return Target(args.serial, level=_level(args), privileges=Privileges(), audit=AuditLog())


_FILE_CMDS = {"cmd_files", "cmd_du", "cmd_pull", "cmd_push", "cmd_rm", "cmd_hash"}


def _d4(fn):
    """Erreurs D4 communes : refus du moteur, appareil absent, échec d'une commande."""
    def wrapper(args, audit) -> int:
        path = getattr(args, "path", None)
        if isinstance(path, str) and fn.__name__ in _FILE_CMDS:
            w = impact.zone_warning(path, write=fn.__name__ in ("cmd_push", "cmd_rm"))
            if w:
                print(f"Attention : {w}", file=sys.stderr)
        try:
            return fn(args, audit)
        except ops.OperationRefused as exc:
            hint = " (ajoute --advanced)" if "niveau ADVANCED requis" in str(exc) else ""
            print(f"refusé : {exc}{hint}", file=sys.stderr)
            return 2
        except (TargetError, OpFailed, apps.IntegrityError) as exc:
            print(f"erreur : {exc}", file=sys.stderr)
            return 1
    return wrapper


@_d4
def cmd_apps(args, audit) -> int:
    which = "system" if args.system else ("user" if args.user else "all")
    if args.since and not re.fullmatch(r"\d{4}-\d\d-\d\d", args.since):
        print("--since : date AAAA-MM-JJ", file=sys.stderr)
        return 2
    t = _target(args)
    show_sizes = args.sizes or args.sort == "size"
    rows = apps.inventory(t, which)
    if show_sizes:
        apps.attach_sizes(rows, apps.sizes(t))
    rows = apps.sort_apps(apps.filter_sources(rows, args.source), args.sort or "name", args.since)
    try:
        warn = apps.clock_warning(apps.clock(t))
    except (TargetError, OpFailed):
        warn = None
    if warn:
        print(f"Attention : {warn}", file=sys.stderr)
    if args.json:
        _print_json(rows)
        return 0
    if args.csv:
        import csv
        w = csv.writer(sys.stdout)
        keys = ("package", "version_name", "version_code", "installer", "source", "source_kind", "system", "outside_store",
                "first_install", "last_update", "factory", "enabled_state", "uid") + (
                ("apk_bytes", "data_bytes", "cache_bytes", "total_bytes") if show_sizes else ())
        w.writerow(keys)
        for r in rows:
            w.writerow([r.get(k, "") for k in keys])
        return 0
    def day(r, k):
        return "d'usine" if r.get("factory") else (r.get(k) or "?")[:16]
    head = f"  {'PAQUET':46} {'VERSION':14} {'SOURCE':22} {'INSTALLÉE':16} {'MISE À JOUR':16}"
    print(head + (f" {'APK Mo':>8} {'DONN. Mo':>8} {'CACHE Mo':>8} {'TOTAL Mo':>8}" if show_sizes else ""))
    for r in rows:
        mark = "!" if r.get("outside_store") else " "
        line = (f"{mark} {r['package'][:46]:46} {str(r.get('version_name') or r.get('version_code', '?'))[:14]:14} "
                f"{r['source'][:22]:22} {day(r, 'first_install'):16} {day(r, 'last_update'):16}")
        if show_sizes:
            line += "".join(f" {apps.mb(r.get(k)):>8}" for k in ("apk_bytes", "data_bytes", "cache_bytes", "total_bytes"))
        print(line)
    n_out = sum(1 for r in rows if r.get("outside_store"))
    print(f"\n{len(rows)} applications" + (f" ; « ! » = installée hors magasin connu ({n_out})" if n_out else "") + ".")
    if show_sizes:
        measured = [r for r in rows if r.get("total_bytes") is not None]
        print(f"Total : {apps.mb(sum(r['total_bytes'] for r in measured))} Mo pour {len(measured)} apps mesurées "
              f"(source : {apps.SIZE_SOURCE}" + (f", calcul du {age}" if (age := apps.sizes_age(t)) else "") + ").")
        if len(measured) < len(rows):
            print(f"{len(rows) - len(measured)} apps sans taille (absentes du calcul d'Android) : "
                  "« berndroid app SÉRIE PAQUET » mesure l'APK.")
    return 0


@_d4
def cmd_app(args, audit) -> int:
    t = _target(args)
    a = apps.info(t, args.pkg)
    a["size"] = apps.size_of(t, args.pkg)
    if args.json:
        _print_json(a)
        return 0
    for label, key in (("Paquet", "package"), ("Version", "version_name"), ("Code de version", "version_code"),
                       ("SDK min / cible", None), ("Installateur", "installer"), ("Installée le", "first_install"),
                       ("Mise à jour le", "last_update"), ("État", "enabled_state"), ("UID", "uid"),
                       ("Chemin", "code_path"), ("Signature (empreinte)", "signatures")):
        v = f"{a.get('min_sdk', '?')} / {a.get('target_sdk', '?')}" if key is None else a.get(key)
        if isinstance(v, list):
            v = ", ".join(v)
        if v not in (None, ""):
            print(f"{label:24} {v}")
    s = a["size"]
    print(f"{'Taille (Mo)':24} APK {apps.mb(s['apk']) or '?'} · données {apps.mb(s['data']) or '?'} · "
          f"cache {apps.mb(s['cache']) or '?'} · total {apps.mb(s['total']) or '?'}")
    print(f"{'Source de la taille':24} {s['source']}")
    if args.permissions:
        granted = {**a.get("install_permissions", {}), **a.get("runtime_permissions", {})}
        print(f"\nPermissions demandées ({len(a['requested_permissions'])}) :")
        for perm in a["requested_permissions"]:
            g = granted.get(perm)
            print(f"  {'accordée ' if g else ('refusée  ' if g is False else 'inconnue ')} {perm}")
    return 0


def cmd_av_known(args, audit) -> int:
    """Listes d'empreintes connues : afficher, ou ajouter une entrée à la liste de l'atelier."""
    if args.action == "mb-key":
        p = malwarebazaar.key_path()
        try:
            malwarebazaar.load_key()
            print(f"clé MalwareBazaar trouvée et protégée ({p}, ou BERNDROID_MB_KEY)")
            return 0
        except malwarebazaar.MBError as exc:
            print(exc)
            print("Pour l'enregistrer (la clé ne s'affiche pas en la tapant) :\n"
                  f"  mkdir -p {p.parent} && chmod 700 {p.parent}\n"
                  f"  (umask 077; read -rs -p 'Clé MalwareBazaar : ' K; echo; printf '%s\\n' \"$K\" > {p}; unset K)")
            return 1
    if args.action == "sync-mb":
        try:
            res = malwarebazaar.sync(args.limit, audit=audit, force=args.force)
        except malwarebazaar.MBError as exc:
            print(f"échec : {exc}", file=sys.stderr)
            return 1
        if res["skipped"]:
            print(f"rien téléchargé : dernier téléchargement il y a {res['age_h']} h (au moins "
                  f"{malwarebazaar.MIN_INTERVAL_H} h entre deux, fair use ; --force pour forcer) ; "
                  f"{res['entries']} APK dans la liste")
            return 0
        print(f"{res['received']} reçus, {res['new']} nouveaux ; {res['entries']} APK malveillants dans {res['path']}"
              + (f" (vus du {res['first_seen'][0]} au {res['last_seen'][0]})" if res["first_seen"] else ""))
        return 0
    if args.action == "add":
        if not (args.type and args.value and args.label):
            print("add : --type, --value et --label sont obligatoires", file=sys.stderr)
            return 2
        try:
            e = avlist.add({"type": args.type, "value": args.value, "label": args.label,
                            "classification": args.cls, "scope": args.scope, "note": args.note}, audit=audit)
        except avlist.ListError as exc:
            print(f"refusé : {exc}", file=sys.stderr)
            return 2
        print(f"ajouté à {avlist.user_path()} : {e['type']} {e['value']} ({e['classification']})")
        return 0
    known = avlist.load()
    if args.json:
        _print_json(known)
        return 0
    for src in known["sources"]:
        n = sum(1 for e in known["entries"] if e["source"] == src["id"])
        print(f"{src['name']} ({src['origin']}) : {n} entrées, mise à jour {src.get('updated', '?')}"
              + (f", il y a {src['age_days']} j" if src.get("age_days") is not None else "")
              + (" : ANCIENNE" if src["stale"] else "") + (f"\n  {src['url']}" if src.get("url") else ""))
    big = {src["id"] for src in known["sources"]
           if sum(1 for e in known["entries"] if e["source"] == src["id"]) > 50}
    for e in known["entries"]:
        if e["source"] not in big or args.all:
            print(f"  {e['type']:12} {e['value'][:64]:64} {e['classification']:15} {e['label']}")
    if big and not args.all:
        print("  (listes de plus de 50 entrées non détaillées : --all)")
    for err in known["errors"]:
        print(f"refusée : {err}", file=sys.stderr)
    return 1 if known["errors"] else 0


@_d4
def cmd_scan(args, audit) -> int:
    """D6.5, étape 1 : collecte en lecture seule, sans verdict."""
    t = _target(args)
    r = antivirus.collect(t)
    if args.hashes or args.certs:
        antivirus.fingerprints(t, r, certs=args.certs, packages=args.pkg)
    avlist.match(r, avlist.load())
    if args.idle:
        from . import idle
        idle.attach_latest(r, t.serial)
    if args.malwarebazaar:
        hashes = [x["sha256"] for a in r["apps"] for x in a.get("apks", []) if x.get("sha256")]
        if not hashes:
            print("--malwarebazaar : aucune empreinte à chercher (ajoute --hashes ou --certs)", file=sys.stderr)
            return 2
        print(f"Envoi de {len(hashes)} SHA-256 à mb-api.abuse.ch (empreintes seulement, aucun fichier)…",
              file=sys.stderr)
        try:
            malwarebazaar.apply_lookup(r, malwarebazaar.lookup(hashes, audit=audit))
        except malwarebazaar.MBError as exc:
            r["coverage"]["malwarebazaar"] = f"échec : {exc}"
    if args.bernscan:
        return _scan_bernscan(r, args, audit)
    if args.json:
        _print_json(r)
        return 0
    print(f"Collecte {r['serial']} ({r['system']}), {r['started']} : {r['apps_total']} applications.")
    print("\nSources lues :")
    for k, v in r["coverage"].items():
        print(f"  {k:24} {v}")
    print("\nAccès spéciaux :")
    for key, items in r["special"].items():
        label = antivirus.SPECIAL_LABELS.get(key, key)
        print(f"  {label:34} " + (", ".join(i["package"] for i in items) if items else "aucune app"))
    for role, holders in r["roles"].items():
        print(f"  {antivirus.ROLES[role]:34} {', '.join(holders)}")
    for pol in ("refusé", "à demander"):
        pk = [p["package"] for p in r.get("root_policies", []) if p["policy"] == pol]
        if pk:
            print(f"  {'root ' + pol + ' (Magisk)':34} {', '.join(pk)}")
    rows = antivirus.notable(r)
    if not args.all:
        rows = [a for a in rows if not a.get("system") or a["special"] or a["roles"]]
    print(f"\n  {'PAQUET':44} {'SOURCE':22} ACCÈS")
    for a in rows:
        bits = [antivirus.SPECIAL_LABELS.get(s, s) for s in a["special"]]
        bits += [antivirus.ROLES[x] for x in a["roles"]]
        if a["dangerous_granted"]:
            bits.append(f"{len(a['dangerous_granted'])} perm. dangereuses ({', '.join(a['dangerous_granted'][:4])}"
                        + ("…" if len(a["dangerous_granted"]) > 4 else "") + ")")
        mark = "!" if a.get("outside_store") else " "
        print(f"{mark} {a['package'][:44]:44} {str(a.get('source'))[:22]:22} {' ; '.join(bits)}")
    if "fingerprints" in r["coverage"]:
        print(f"\nEmpreintes : {r['coverage']['fingerprints']}")
        for a in r["apps"]:
            if a.get("fingerprint_error"):
                print(f"  {a['package']:44} échec : {a['fingerprint_error']}")
            for apk in a.get("apks", []):
                if apk["path"].endswith("/base.apk"):
                    signer = ((a.get("certificate") or {}).get("signers") or [{}])[0]
                    extra = f"  cert {signer.get('sha256', '?')[:16]}… {signer.get('dn', '')[:40]}" if a.get("certificate") else ""
                    print(f"  {a['package'][:44]:44} {apk['sha256']}{extra}")
        for g in r["signer_groups"]:
            print(f"  même signataire ({g['kind']} {g['signer'][:16]}) : {', '.join(g['packages'])}")
    if "idle_watch" in r["coverage"]:
        print(f"\nSurveillance au repos : {r['coverage']['idle_watch']}")
        busy = sorted((a for a in r["apps"] if a.get("idle")), key=lambda a: -a["idle"]["net_bg_tx"])[:5]
        for a in busy:
            i = a["idle"]
            print(f"  {a['package'][:44]:44} envoyé {i['net_bg_tx'] // 1000} ko, CPU {i['cpu_ms'] // 1000} s, "
                  f"réveils {i['alarms']}" + ("  (hors magasin)" if a.get("outside_store") else ""))
    print(f"\nListes d'empreintes connues : {r['coverage']['known_list']}")
    for src in r["known_lists"]:
        age = "date inconnue" if src["age_days"] is None else f"mise à jour il y a {src['age_days']} j"
        print(f"  {src['name']} ({src['origin']}, {src['entries']} entrées, {age})"
              + (" : ANCIENNE, à mettre à jour" if src["stale"] else ""))
    for err in r["known_list_errors"]:
        print(f"  refusée : {err}")
    for a in r["apps"]:
        for m in a.get("known_matches", []):
            print(f"  >> {a['package']:42} {m['classification']:15} {m['label']} [{m['source_name']}]")
    if not args.certs:
        print("  (certificats comparés seulement avec --certs ; SHA-256 d'APK avec --hashes ou --certs)")
    print(f"\n{len(rows)} apps listées" + ("" if args.all else " (apps système sans accès spécial masquées : --all)")
          + ". « ! » = hors magasin connu. Aucun verdict à cette étape (classement : étape 4).")
    print("Limites : " + " ".join(r["limits"]))
    return 0


def _mb(n: int) -> str:
    return f"{n / 1e6:.1f} Mo" if n >= 100_000 else f"{n // 1000} ko"


@_d4
def cmd_idle(args, audit) -> int:
    """Surveillance au repos : relevé de départ, puis différence par app (lecture seule)."""
    from . import idle
    t = _target(args)
    try:
        if args.action == "start":
            snap = idle.start(t)
            print(f"Relevé de départ enregistré ({snap['taken']}).")
            for k, v in snap["coverage"].items():
                print(f"  {k:14} {v}")
            print(f"\nDébranche maintenant le téléphone, écran éteint (une nuit idéalement), puis rebranche-le et lance :\n"
                  f"  berndroid idle stop {t.serial}\n"
                  "Tant qu'il est branché en USB, il charge et n'entre pas en veille profonde (Doze).")
            return 0
        rep = idle.stop(t)
    except idle.IdleError as exc:
        print(f"berndroid idle : {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(rep)
        return 0
    print(f"Surveillance au repos {rep['serial']} : {rep['start']} → {rep['stop']}")
    print(f"  sur batterie {rep['on_battery_ms'] // 60000} min, dont écran éteint {rep['screen_off_ms'] // 60000} min")
    for n in rep["notes"]:
        print(f"  ! {n}")
    rows = rep["apps"] if args.all else [r for r in rep["apps"] if r["uid"] >= idle.USER_UID][:args.top]
    print(f"\n  {'APP':40} {'ENVOYÉ (fond)':>13} {'REÇU (fond)':>12} {'RÉVEILS':>7} {'TÂCHES':>6} {'WAKELOCK':>9} {'CPU':>7}")
    for r in rows:
        name = (r["packages"][0] if r["packages"] else f"uid {r['uid']}") + (f" +{len(r['packages']) - 1}" if len(r["packages"]) > 1 else "")
        print(f"  {name[:40]:40} {_mb(r['net_bg_tx']):>13} {_mb(r['net_bg_rx']):>12} {r['alarms']:>7} {r['jobs']:>6} "
              f"{r['wakelock_ms'] // 1000:>7} s {r['cpu_ms'] // 1000:>5} s")
    print(f"\nRapport : {rep['path']}")
    print("Limites : " + " ".join(rep["limits"]))
    return 0


@_d4
def cmd_net_dest(args, audit) -> int:
    """Destinations par app : connexions relevées par root pendant une période (lecture seule)."""
    from . import netdest
    t = _target(args)
    print(f"Relevé des connexions toutes les {args.interval:g} s pendant {args.duration:g} s…", file=sys.stderr)
    try:
        rep = netdest.run(t, duration=args.duration, interval=args.interval)
    except netdest.NetDestError as exc:
        print(f"berndroid net-dest : {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(rep)
        return 0
    print(f"Destinations {rep['serial']} : {rep['started']} → {rep['stopped']}, {rep['samples']} relevés")
    for e in rep["sample_errors"]:
        print(f"  ! relevé en échec : {e}")
    for a in rep["apps"]:
        net = [x for x in a["destinations"] if args.all or x["scope"] == "internet"]
        if not net:
            continue
        print(f"\n  {', '.join(a['packages'])[:70]} (uid {a['uid']})")
        for x in net[:args.top]:
            svc = f" {x['service']}" if x["service"] else ""
            print(f"    {x['proto']} {x['remote']}:{x['rport']}{svc}  vu {x['seen']} fois  ({x['scope']})")
        if len(net) > args.top:
            print(f"    … {len(net) - args.top} autres (--top)")
    print(f"\nRapport : {rep['path']}")
    print("Noms de domaine : croiser avec une capture réseau, `berndroid net-lab --pcap CAPTURE --dest "
          f"{rep['path']}`.")
    print("Limites : " + " ".join(rep["limits"]))
    return 0


def cmd_net_lab(args, audit) -> int:
    """Labo réseau : capture (pcap) + relevé net-dest + export mitmproxy (HAR), croisés sur le PC."""
    from . import netdest, netlab
    dests = list(args.dest or [])
    if args.serial and not dests:
        p = netdest.latest(args.serial)
        if p is None:
            print(f"berndroid net-lab : aucun relevé net-dest pour {args.serial}", file=sys.stderr)
            return 1
        dests.append(str(p))
    try:
        rep = netlab.run(pcap_path=args.pcap, dest_paths=dests, har_path=args.har, phone_ips=args.phone_ip,
                         audit=audit)
    except netlab.NetLabError as exc:
        print(f"berndroid net-lab : {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(rep)
        return 0
    c = rep["capture"]
    if c:
        print(f"Capture : {c['packets']} paquets ({', '.join(f'{k} {v}' for k, v in c['links'].items())}), "
              f"{c['first']} → {c['last']} ; appareils vus : {', '.join(c['devices'][:6]) or 'aucun'}")
        if c["packets"] and c["skipped"] == c["packets"]:
            print("  ! aucun paquet IP lisible : capture Wi-Fi chiffrée (mode moniteur) ? Capturer en mode passerelle.")
    for a in rep["apps"]:
        if not a["servers"]:
            continue
        print(f"\n  {a['packages'][0]} (uid {a['uid']}) : envoyé {_mb(a['sent'])}, reçu {_mb(a['received'])}")
        for s in a["servers"][:args.top]:
            if s["scope"] != "internet" and not args.all:
                continue
            extra = f"  aussi vue par {', '.join(s['shared_with'][:3])}" if s["shared_with"] else ""
            print(f"    {s['ip']}:{','.join(map(str, s['ports']))}  {', '.join(s['names'][:3]) or '(nom inconnu)'}"
                  f"  ↑{_mb(s['sent'])} ↓{_mb(s['received'])}{extra}")
    if rep["unattributed"]:
        print(f"\n  Sans app identifiée ({len(rep['unattributed'])} serveurs ; relevé net-dest absent ou "
              "connexion trop courte) :")
        for u in rep["unattributed"][:args.top]:
            print(f"    {u['ip']}:{','.join(map(str, u['ports'][:4]))}  {', '.join(u['names'][:3]) or '(nom inconnu)'}"
                  f"  ↑{_mb(u['sent'])} ↓{_mb(u['received'])}")
    if rep["requests"]:
        print(f"\n  Requêtes déchiffrées (mitmproxy) : {len(rep['requests'])}")
        for r in rep["requests"][:args.top]:
            print(f"    {r['method']:6} {r['host']}{r['path'][:60]}{'?…' if r['query'] else ''}  {r['status']}"
                  f"  ↑{_mb(r['sent'])} ↓{_mb(r['received'])}  {', '.join(r['apps']) or ''}")
    print(f"\nRapport : {rep['path']}")
    print("Limites : " + " ".join(rep["limits"]))
    return 0


def _scan_bernscan(r: dict, args, audit) -> int:
    """`scan --bernscan` : la collecte est confiée à BernScan (programme séparé), qui écrit JSON + HTML."""
    from . import bernscan
    collect = bernscan.write_collect(r)
    apks = bernscan.pulled_apks(r)
    try:
        out = bernscan.run(collect, apks=apks, lang=args.lang)
    except bernscan.BernScanError as exc:
        print(f"berndroid scan : {exc}", file=sys.stderr)
        audit.append("bernscan", {"via": "cli", "serial": args.serial, "input_sha256": bernscan.sha256_file(collect),
                                  "error": str(exc)[:300]})
        return 1
    bernscan.save_meta(out["json"].name, {"serial": args.serial, "via": "cli"})
    audit.append("bernscan", {"via": "cli", "serial": args.serial, "input_sha256": bernscan.sha256_file(collect),
                              "report": out["json"].name, "apks": len(apks)})
    s = out["report"]["summary"]
    print(f"BernScan : {out['verdict']}")
    print(f"  confirmés {s['confirmed']} · fortes présomptions {s['high_confidence']} · suspects {s['suspicious']} "
          f"· PUA {s['pua']} · {s['apps_total']} apps")
    print(f"  JSON : {out['json']}")
    print(f"  HTML : {out['html']}  (à ouvrir dans le navigateur, imprimable en PDF)")
    return 0


@_d4
def cmd_apk_pull(args, audit) -> int:
    from .audit import state_dir
    out = args.out or str(state_dir() / "apks" / "".join(c for c in args.serial if c.isalnum()))
    for f in apps.apk_pull(_target(args), args.pkg, out):
        print(f"{f['local']}  {f['size']} octets  SHA-256 {f['sha256']}  (identique sur l'appareil)")
    return 0


@_d4
def cmd_apk_sig(args, audit) -> int:
    sig = apps.signature(args.file, audit=audit)
    if args.json:
        _print_json(sig)
        return 0
    print(f"Fichier   : {args.file} (SHA-256 {sig['sha256_file']})")
    m = sig.get("manifest", {})
    if m.get("package"):
        print(f"Paquet    : {m['package']} version {m.get('version_name') or '?'} ({m.get('version_code') or '?'})")
    elif m.get("error"):
        print(f"Paquet    : illisible ({m['error']})")
    print(f"Vérifié   : {_fmt_bool(sig['verified'])}"
          + (" — " + ", ".join(f"{k} {'oui' if v else 'non'}" for k, v in sig["schemes"].items()) if sig["schemes"] else ""))
    for i, s in enumerate(sig["signers"], 1):
        print(f"Signataire {i} : {s.get('dn', '?')}\n  SHA-256 du certificat : {s.get('sha256', '?')}")
    for e in sig.get("errors", []):
        print(f"Erreur : {e}")
    return 0 if sig["verified"] else 1


@_d4
def cmd_install(args, audit) -> int:
    msg = apps.install(_target(args), args.files, replace=args.replace, downgrade=args.downgrade)
    print(f"Installé : {', '.join(args.files)} ({msg})")
    return 0


@_d4
def cmd_uninstall(args, audit) -> int:
    msg = apps.uninstall(_target(args), args.pkg, keep_data=args.keep_data, confirm=_confirmer(args))
    print(f"Désinstallé : {args.pkg}{' (données gardées)' if args.keep_data else ''} ({msg})")
    return 0


@_d4
def cmd_app_disable(args, audit) -> int:
    print(apps.set_enabled(_target(args), args.pkg, False, confirm=_confirmer(args)))
    return 0


def _confirm_once(args, pkg: str, op: str) -> str | None:
    if getattr(args, "confirm", None) is not None:
        return args.confirm
    if not sys.stdin.isatty():
        return None
    print(f"Attention : {impact.warning(op)}", file=sys.stderr)
    return input(f"Tape « {pkg} » pour confirmer : ").strip()


@_d4
def cmd_app_clear_cache(args, audit) -> int:
    r = apps.clear_cache(_target(args), args.pkg, confirm=_confirm_once(args, args.pkg, "adb.app_clear_cache"))
    def kb(v):
        return "?" if v is None else f"{v / 1024:.1f} Mo"
    print(f"Cache vidé : {r['package']} — méthode : {r['method']}")
    if r["before_kb"] is not None:
        print(f"Taille mesurée (du) : avant {kb(r['before_kb'])}, après {kb(r['after_kb'])}")
    for n in r["notes"]:
        print(f"Note : {n}")
    return 0


@_d4
def cmd_trim_caches(args, audit) -> int:
    free = int(args.free_gb * 1024 ** 3)
    print(apps.trim_caches(_target(args), free, confirm=_confirm_once(args, "TOUTES", "adb.trim_caches")))
    return 0


# ---------- D6 : firmware officiel et recovery ----------
@_d4
def cmd_firmware(args, audit) -> int:
    if args.action == "list":
        fws = firmware.find()
        print("Dossiers : " + ", ".join(str(r) for r in firmware.roots()))
        if not fws:
            print("Aucun firmware (dossier contenant flashfile.xml).")
        for fw in fws:
            d = fw.to_dict()
            state = "OK" if not d["problems"] else "REFUSÉ : " + " ; ".join(d["problems"])
            print(f"- {d['name']} : modèle {d['model']}, {d['build'] or d['version']}, {d['steps']} étapes, "
                  f"efface {', '.join(d['erases']) or 'rien'}{' ; données gardables (servicefile)' if d['keep_data_possible'] else ''} — {state}")
        return 0
    if not args.name:
        print("berndroid firmware verify|check NOM", file=sys.stderr)
        return 2
    fw = firmware.get(args.name)
    if args.action == "verify":
        v = firmware.verify(fw)
        print(f"{v['ok']} image(s) conformes à flashfile.xml" + (f", {len(v['bad'])} en erreur :" if v["bad"] else "."))
        for b in v["bad"]:
            print(f"  {b}")
        return 0 if not v["bad"] and not fw.problems else 1
    if not args.serial:
        print("berndroid firmware check NOM --serial SÉRIE", file=sys.stderr)
        return 2
    t = firmware.FbTarget(args.serial, privileges=Privileges(), audit=audit)
    pre = firmware.preflight(t, fw, keep_data=args.keep_data)
    for p in pre["problems"]:
        print(f"REFUS : {p}")
    for w in pre["warnings"]:
        print(f"Attention : {w}")
    print(f"{len(pre['steps'])} étapes ; efface : {', '.join(pre['erases']) or 'rien'}")
    print("Prêt pour le flash (GOD + ULTRA)." if not pre["problems"] else "Flash impossible en l'état.")
    return 0 if not pre["problems"] else 1


@_d4
def cmd_flash(args, audit) -> int:
    fw = firmware.get(args.name)
    t = firmware.FbTarget(args.serial, privileges=Privileges(), audit=audit)
    pre = firmware.preflight(t, fw, keep_data=args.keep_data)
    for w in pre["warnings"]:
        print(f"Attention : {w}", file=sys.stderr)
    if pre["problems"]:
        for p in pre["problems"]:
            print(f"refusé : {p}", file=sys.stderr)
        return 2
    print(f"Firmware {fw.name} ({fw.version}) sur {args.serial} ({t.device.label()}).")
    print("EFFACE : " + (", ".join(pre["erases"]) or "rien") + ("" if args.keep_data else " — TOUTES LES DONNÉES DU TÉLÉPHONE"))
    print("Le bootloader ne sera PAS reverrouillé.")
    cs, cp = args.confirm_serial, args.confirm
    if (cs is None or cp is None) and sys.stdin.isatty():
        cs = input(f"Tape les 4 derniers caractères de la série ({args.serial[-4:]}) : ").strip()
        cp = input(f"Tape exactement « {pre['phrase']} » : ").strip()
    def progress(i, n, label):
        print(f"[{i}/{n}] {label}", flush=True)
    r = firmware.flash(t, fw, confirm_serial=cs, confirm_phrase=cp, keep_data=args.keep_data,
                       other_version=args.other_version, progress=progress)
    for w in r["warnings"]:
        print(f"Avertissement : {w}", file=sys.stderr)
    print(f"Flash terminé ({len(r['done'])} étapes), redémarrage. Bootloader laissé tel quel.")
    print("Vérifie que le système démarre. Après un effacement : « berndroid google-guide SÉRIE ».")
    return 0


@_d4
def cmd_reboot_bootloader(args, audit) -> int:
    res = _target(args).run("adb.reboot_bootloader")
    print("Redémarrage en fastboot." if res.ok else f"erreur : {(res.stderr or res.stdout).strip()}")
    return 0 if res.ok else 1


@_d4
def cmd_reset(args, audit) -> int:
    t = Target(args.serial, level=Level.ADVANCED, privileges=Privileges(), audit=audit)
    pre = firmware.reset_preflight(t)
    for w in pre["warnings"]:
        print(f"Attention : {w}", file=sys.stderr)
    if pre["problems"]:
        for p in pre["problems"]:
            print(f"refusé : {p}", file=sys.stderr)
        return 2
    print(f"Réinitialisation d'usine de {args.serial} ({t.device.label()}) par le recovery officiel : "
          "TOUTES LES DONNÉES seront effacées, par toi, sur le téléphone.")
    cs, cp = args.confirm_serial, args.confirm
    if (cs is None or cp is None) and sys.stdin.isatty():
        cs = input(f"Tape les 4 derniers caractères de la série ({args.serial[-4:]}) : ").strip()
        cp = input(f"Tape exactement « {pre['phrase']} » : ").strip()
    r = firmware.reset_via_recovery(t, confirm_serial=cs, confirm_phrase=cp)
    print("\nSur le téléphone :")
    for i, s in enumerate(r["steps"], 1):
        print(f"  {i}. {s}")
    p = firmware.save_guide(args.serial, t.device.label())
    print(f"\nEnsuite, reconnexion au compte Google : guide enregistré dans {p}")
    return 0


def cmd_google_guide(args, audit) -> int:
    print(firmware.guide_text(args.serial), end="")
    print(f"(enregistré dans {firmware.save_guide(args.serial, args.serial)})")
    return 0


@_d4
def cmd_debloat_update(args, audit) -> int:
    m = debloat.update(args.source, args.source_b)
    audit.append("debloat_update", {k: m[k] for k in ("source", "commit", "commit_date", "counts")} | {"b": m.get("b")})
    print(f"Liste de bloatware enregistrée : {sum(m['counts'].values())} entrées "
          f"({', '.join(f'{k} {v}' for k, v in m['counts'].items())})")
    print(f"Source : {m['source']} ; commit {m['commit'] or '?'} du {m['commit_date'] or '?'}")
    print(f"Licence : {m['license']}")
    b = m.get("b") or {}
    if b.get("count"):
        print(f"Liste B (UIBloatwareRegistry) : {b['count']} entrées ; commit {b.get('commit') or '?'} du "
              f"{b.get('commit_date') or '?'} ; licence {b['license']}")
    else:
        print(f"Liste B non disponible : {b.get('error', '?')}", file=sys.stderr)
    return 0


@_d4
def cmd_debloat(args, audit) -> int:
    t = _target(args)
    if args.restore is not None or args.restore_all:
        r = debloat.restore(t, None if args.restore_all else args.restore)
        print(f"Rétablies : {', '.join(r['done']) or 'aucune'}")
        if r.get("redisabled"):
            print(f"Remises désactivées comme avant le retrait : {', '.join(r['redisabled'])}")
        for f in r["failed"]:
            print(f"échec : {f['package']} : {f['error']}", file=sys.stderr)
        return 0 if not r["failed"] else 1
    rows = debloat.scan(t)
    entry = Registry().get(args.serial)
    only = set(args.only or []) | set(debloat.read_selection(args.source) if args.source else [])
    selecting = args.remove or args.disable or args.level or args.list or only
    take, kept = debloat.select(rows, levels=args.level, lists=args.list, keep=args.keep,
                                only=only or None, kind=entry.kind.value if entry else None,
                                method="disable" if args.disable else "remove") if selecting else ([], [])
    if args.json:
        _print_json({"list": debloat.meta(), "recognized": rows, "selected": take, "kept": kept})
        return 0
    if args.csv:
        import csv
        w = csv.writer(sys.stdout)
        keys = ("package", "list", "removal", "level", "state", "protected", "total_bytes", "description")
        w.writerow(keys)
        for r in rows:
            w.writerow([str(r.get(k, ""))[:300] for k in keys])
        return 0
    m = debloat.meta() or {}
    if not selecting:
        cur = None
        for r in rows:
            if (r["list"], r["level"]) != cur:
                cur = (r["list"], r["level"])
                print(f"\n== {r['list_label']} · {r['level']} ==")
            desc = r["description"].splitlines()[0][:70] if r["description"] else ""
            prot = " [protégée]" if r["protected"] else ""
            src = "+".join(r["sources"])
            print(f"  {r['package'][:50]:50} {src:3} {r['state']:10} {apps.mb(r['total_bytes']):>7} Mo{prot}  {desc}")
        counts = {}
        for r in rows:
            counts[r["level"]] = counts.get(r["level"], 0) + 1
        print(f"\n{len(rows)} apps reconnues : " + ", ".join(f"{k} {v}" for k, v in counts.items())
              + f". Listes : A android-debloat-list du {m.get('commit_date', '?')} (AGPL-3.0)"
              + (f", B UIBloatwareRegistry du {m['b'].get('commit_date', '?')} (MIT)" if (m.get("b") or {}).get("count") else "")
              + " ; niveau le plus prudent en cas de désaccord.")
        print("Sélection : --level safe|replace|caution|unsafe, --list google|oem|carrier|aosp|misc, --keep, --only, "
              "--from FICHIER ; puis --remove (ou --disable) --advanced.")
        return 0
    print(f"À {'désactiver' if args.disable else 'retirer'} ({len(take)}) :")
    for r in take:
        print(f"  {r['package'][:50]:50} {r['list_label']:10} {r['level']:10} {apps.mb(r['total_bytes']):>7} Mo")
    if kept:
        print(f"Gardées ({len(kept)}) :")
        for r in kept:
            print(f"  {r['package'][:50]:50} {r['reason']}")
    for w in debloat.dependents(take, rows):
        print(f"Attention : {w}", file=sys.stderr)
    for r in take:
        if r["warning"]:
            print(f"Attention ({r['package']}) : {r['warning'].splitlines()[0][:160]}", file=sys.stderr)
    if not (args.remove or args.disable):
        print("\nAperçu seulement : ajoute --remove (ou --disable) --advanced pour agir.")
        return 0
    if not take:
        print("Rien à faire.")
        return 0
    confirm = args.confirm
    if confirm is None and sys.stdin.isatty():
        confirm = input(f"Tape le nombre d'apps ({len(take)}) pour confirmer : ").strip()
    r = debloat.remove(t, take, confirm, method="disable" if args.disable else "remove")
    print(f"Fait ({len(r['done'])}) : {', '.join(r['done']) or 'aucune'}")
    if r["failed"]:
        print(f"Arrêt sur {r['failed']['package']} : {r['failed']['error']}", file=sys.stderr)
        print(f"Non traitées ({len(r['remaining'])}) : {', '.join(r['remaining']) or 'aucune'}", file=sys.stderr)
        return 1
    print("Pour rétablir : berndroid debloat SÉRIE --restore PAQUET (ou --restore-all) --advanced")
    return 0


@_d4
def cmd_app_enable(args, audit) -> int:
    print(apps.set_enabled(_target(args), args.pkg, True))
    return 0


@_d4
def cmd_av_remove(args, audit) -> int:
    """D6.5, étape 5 : retrait guidé d'une app suspecte (avertissement, confirmation, vérification)."""
    from . import avremove
    t = _target(args)
    try:
        findings = avremove.bernscan_findings(args.report, args.pkg) if args.report else []
        plan = avremove.inspect(t, args.pkg)
    except avremove.RemoveError as exc:
        print(f"berndroid av-remove : {exc}", file=sys.stderr)
        return 1
    app = plan["app"]
    print(f"Retrait guidé de {args.pkg} sur {t.serial}")
    print(f"  source : {app.get('source')}" + ("  (hors magasin)" if app.get("outside_store") else "")
          + ("  (app système)" if plan["system"] else ""))
    bits = [antivirus.SPECIAL_LABELS.get(s, s) for s in app["special"]] + [antivirus.ROLES.get(r, r) for r in app["roles"]]
    print(f"  accès : {', '.join(bits) or 'aucun accès spécial'}")
    for f in findings:
        print(f"  BernScan : {f['classification']} ({f['rule_id']}, {f['source']})")
    if args.report and not findings:
        print("  BernScan : aucun constat pour cette app dans le rapport donné")
    for b in plan["blockers"]:
        print(f"\nRefusé : {b}", file=sys.stderr)
    if plan["blockers"]:
        avremove.run(t, args.pkg, confirm=None, plan=plan, findings=findings)
        return 2
    print("\nÉtapes :")
    for i, s in enumerate(plan["steps"], 1):
        if s.startswith("Copier") and args.no_evidence:
            s = "(copie des APK sautée : --no-evidence)"
        print(f"  {i}. {s}")
    if plan["removed_with_app"]:
        print(f"  Accès qui partent avec l'app : {', '.join(plan['removed_with_app'])}")
    for x in plan["after"]:
        print(f"  Ensuite, à faire : {x}")
    if args.dry_run:
        print("\n--dry-run : rien n'a été modifié.")
        return 0
    op = "adb.app_remove_for_user" if plan["system"] else "adb.uninstall"
    confirm = args.confirm
    if confirm is None:
        if not sys.stdin.isatty():
            print("refusé : confirmation requise (--confirm PAQUET, ou dans un terminal)", file=sys.stderr)
            return 2
        print(f"\nAttention : {impact.warning(op)}", file=sys.stderr)
        confirm = input(f"Tape « {args.pkg} » pour confirmer : ").strip()

    def wait(msg: str) -> bool:
        print(msg, file=sys.stderr)
        if not sys.stdin.isatty():
            return False
        return input("Entrée quand c'est fait (n pour abandonner) : ").strip().lower() not in ("n", "non")

    rep = avremove.run(t, args.pkg, confirm=confirm, evidence=not args.no_evidence, wait=wait, plan=plan,
                       findings=findings)
    for d in rep["done"]:
        print(f"  ✓ {d}")
    for e in rep["evidence"]:
        print(f"    preuve : {e['file']}  SHA-256 {e['sha256']}")
    if rep.get("evidence_error"):
        print(f"  ! copie des APK impossible : {rep['evidence_error']}")
    print(f"\nRésultat : {rep['status']}" + (f" — {rep['detail']}" if rep.get("detail") else ""))
    if rep["status"] == "retirée":
        for x in rep["after"]:
            print(f"  À faire : {x}")
        print(f"  Relancer un scan pour vérifier : berndroid scan {t.serial}")
    print(f"Compte rendu : {rep['path']}")
    return 0 if rep["status"] == "retirée" else 1


@_d4
def cmd_app_remove_user(args, audit) -> int:
    print(apps.remove_for_user(_target(args), args.pkg, confirm=_confirmer(args)))
    return 0


@_d4
def cmd_app_restore_user(args, audit) -> int:
    print(apps.restore_for_user(_target(args), args.pkg))
    return 0


@_d4
def cmd_files(args, audit) -> int:
    rows = files.ls(_target(args), args.path)
    if args.json:
        _print_json(rows)
        return 0
    if not rows:
        print("(dossier vide)")
    for r in rows:
        size = "" if r["size"] is None or r["type"] == "dossier" else str(r["size"])
        print(f"{r['type']:8} {size:>12}  {r['modified']}  {r['name']}"
              + (f" -> {r['target']}" if "target" in r else ""))
    return 0


@_d4
def cmd_du(args, audit) -> int:
    rows = files.du(_target(args), args.path)
    total = rows[-1] if rows and rows[-1]["path"].rstrip("/") == args.path.rstrip("/") else None
    for r in [r for r in rows if r is not total][:args.top]:
        print(f"{r['kb'] / 1024:10.1f} Mo  {r['path']}")
    if total:
        print(f"{total['kb'] / 1024:10.1f} Mo  total ({total['path']})")
    if getattr(rows, "partial", False):
        print(f"Attention : résultat partiel, une partie des dossiers est illisible ({rows.reason}).", file=sys.stderr)
    return 0


@_d4
def cmd_pull(args, audit) -> int:
    r = files.pull(_target(args), args.path, args.local or ".")
    print(f"{r['remote']} → {r['local']}  {r['size']} octets  SHA-256 {r['sha256']} (identique)")
    return 0


@_d4
def cmd_push(args, audit) -> int:
    r = files.push(_target(args), args.local, args.path, overwrite=args.overwrite, confirm=_confirmer(args))
    print(f"{r['local']} → {r['remote']}  {r['size']} octets  SHA-256 {r['sha256']} (identique)"
          + ("  [écrasé]" if r["overwritten"] else ""))
    return 0


@_d4
def cmd_rm(args, audit) -> int:
    r = files.rm(_target(args), args.path, recursive=args.recursive, confirm=_confirmer(args))
    print(f"Supprimé : {r['removed']} ({r['type']})")
    return 0


@_d4
def cmd_hash(args, audit) -> int:
    r = files.compare_hash(_target(args), args.path, args.local)
    print(f"appareil  {r['remote_sha256']}  {r['remote']}")
    if args.local:
        print(f"PC        {r['local_sha256']}  {r['local']}")
        print("identiques" if r["same"] else "DIFFÉRENTS")
        return 0 if r["same"] else 1
    return 0


@_d4
def cmd_screen(args, audit) -> int:
    if args.action == "status":
        live = screen.sessions()
        if not live:
            print("Aucune session écran.")
        for serial, v in live.items():
            print(f"{serial}  {v['mode']:8} depuis {_utc(v['started'])}  pid {v['pid']}"
                  + (f"  → {v['record']}" if v.get("record") else ""))
        return 0
    if not args.serial:
        print("berndroid screen ACTION SÉRIE", file=sys.stderr)
        return 2
    if args.action == "stop":
        s = screen.stop(args.serial, audit=audit)
        print("Aucune session ouverte." if s is None else f"Session {s['mode']} arrêtée après {s['duration_s']} s.")
        return 0 if s else 1
    t = _target(args)
    if args.action == "shot":
        print(f"Capture : {screen.screenshot(t)}")
        return 0
    opts = {k: v for k, v in (("max_size", args.max_size), ("bit_rate", args.bit_rate),
                              ("max_fps", args.max_fps)) if v is not None}
    for k in ("turn_screen_off", "stay_awake"):
        if getattr(args, k):
            opts[k] = True
    op = screen.MODES[args.action]
    entry, _ = t.registry.check(t.serial, t.device.identity())
    print(f"Attention : {impact.warning(op, client=entry is not None and entry.kind.value == 'client')}",
          file=sys.stderr)
    s = screen.start(t, args.action, opts)
    print(f"scrcpy {args.action} lancé (pid {s['pid']}) ; « berndroid screen stop {args.serial} » pour arrêter."
          + (f"\nEnregistrement : {s['record']}" if s.get("record") else ""))
    return 0


@_d4
def cmd_root_status(args, audit) -> int:
    t = _target(args)
    if root.cached(t.serial) is None or args.refresh:
        print(f"Détection du root : {root.MAGISK_HINT}.", file=sys.stderr)
    e = root.detect(t, refresh=args.refresh)
    print(f"Root : {root.label(e)}")
    return 0


@_d4
def cmd_shell(args, audit) -> int:
    words = args.command[1:] if args.command[:1] == ["--"] else args.command
    cmd = " ".join(words).strip()
    if not cmd:
        print("berndroid shell SÉRIE --advanced -- COMMANDE", file=sys.stderr)
        return 2
    res = _target(args).run("adb.shell_free", params={"cmd": cmd}, confirm=_confirmer(args))
    sys.stdout.write(res.stdout)
    sys.stderr.write(res.stderr)
    return res.returncode


def cmd_web(args, audit) -> int:
    from .web import auth, server
    if args.action == "setup":
        a = auth.WebAuth(audit=audit)
        old = _ask("Mot de passe web actuel : ") if a.configured() else None
        new = _ask("Nouveau mot de passe web : ")
        if new != _ask("Confirmation : "):
            print("Les deux saisies diffèrent.", file=sys.stderr)
            return 2
        try:
            a.setup(args.user, new, old)
        except auth.AuthError as exc:
            print(f"refusé : {exc}", file=sys.stderr)
            return 2
        print(f"Mot de passe web enregistré pour « {args.user} » (argon2id).")
        return 0
    return server.serve(port=args.port)


def _utc(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _local(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M")


def _banner() -> None:
    try:
        st = Privileges().state()
    except Exception:  # bannière purement informative
        return
    def r(serial):
        e = root.cached(serial)
        return f" ; root : {e['detail']}" if e else ""
    if "ultra" in st:
        print(f"*** GOD + ULTRA actif sur {st['ultra']['serial']} jusqu'à {_local(st['ultra']['until'])}"
              f"{r(st['ultra']['serial'])} ***", file=sys.stderr)
    elif "god" in st:
        print(f"*** GOD actif sur {st['god']['serial']} jusqu'à {_local(st['god']['until'])}{r(st['god']['serial'])} ***",
              file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="berndroid", description="BernDroid : gestion, diagnostic et réparation d'appareils Android (édition community)")
    p.add_argument("--version", action="version", version=f"berndroid {__version__}")
    p.add_argument("--advanced", action="store_true",
                   help="niveau ADVANCED pour cette commande (plantages, logcat)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("tools", help="versions d'adb et fastboot").set_defaults(func=cmd_tools)
    d = sub.add_parser("devices", help="appareils détectés")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_devices)
    i = sub.add_parser("info", help="fiche d'un appareil")
    i.add_argument("serial")
    i.add_argument("--json", action="store_true")
    i.add_argument("--raw", action="store_true", help="avec --json : inclure les propriétés brutes (masquées)")
    i.set_defaults(func=cmd_info)
    w = sub.add_parser("watch", help="branchements et débranchements")
    w.add_argument("--interval", type=float, default=1.0)
    w.add_argument("--duration", type=float, default=None, help="secondes (défaut : jusqu'à Ctrl+C)")
    w.add_argument("--json", action="store_true")
    w.set_defaults(func=cmd_watch)
    sub.add_parser("audit-verify", help="vérifie le journal d'audit").set_defaults(func=cmd_audit_verify)
    e = sub.add_parser("enroll", help="enrôler un appareil branché")
    e.add_argument("serial")
    e.add_argument("--kind", required=True, choices=[k.value for k in Kind])
    e.add_argument("--owner", required=True)
    e.add_argument("--note", help="référence de l'autorisation écrite (obligatoire pour client)")
    e.add_argument("--until", help="AAAA-MM-JJ (obligatoire pour client, 30 jours au plus)")
    e.set_defaults(func=cmd_enroll)
    sub.add_parser("registry", help="appareils enrôlés").set_defaults(func=cmd_registry)
    u = sub.add_parser("unenroll", help="retirer un appareil du registre")
    u.add_argument("serial")
    u.set_defaults(func=cmd_unenroll)
    g = sub.add_parser("god", help="GOD et GOD + ULTRA")
    g.add_argument("action", choices=["setup", "ultra-setup", "on", "ultra", "off", "status", "unlock"])
    g.add_argument("serial", nargs="?")
    g.add_argument("--days", type=int, default=1, help="durée GOD (1 à 7)")
    g.add_argument("--hours", type=float, default=1, help="durée ULTRA (8 au plus)")
    g.add_argument("--reason", help="motif ULTRA")
    g.set_defaults(func=cmd_god)
    sub.add_parser("lock", help="verrouillage d'urgence").set_defaults(func=cmd_lock)
    dg = sub.add_parser("diag", help="diagnostic d'un appareil enrôlé")
    dg.add_argument("serial")
    dg.add_argument("--full", action="store_true")
    dg.add_argument("--format", choices=["text", "json", "csv"], default="text")
    dg.add_argument("--out")
    dg.add_argument("--advanced", action="store_true", default=argparse.SUPPRESS,
                    help="ajoute les plantages récents")
    dg.set_defaults(func=cmd_diag)
    for name, fn, h in (("history", cmd_history, "diagnostics enregistrés"),
                        ("compare", cmd_compare, "écart entre les deux derniers diagnostics"),
                        ("logcat", cmd_logcat, "copie locale du journal système (--advanced)")):
        sp = sub.add_parser(name, help=h)
        sp.add_argument("serial")
        sp.add_argument("--advanced", action="store_true", default=argparse.SUPPRESS)
        if name == "logcat":
            sp.add_argument("--lines", type=int, default=None, metavar="N",
                            help="nombre de lignes (défaut 5000, de 1 à 50000)")
        sp.set_defaults(func=fn)
    _d4_parsers(sub)
    return p


def _d4_parsers(sub) -> None:
    def add(name, fn, h, *, serial=True):
        sp = sub.add_parser(name, help=h)
        if serial:
            sp.add_argument("serial")
        sp.add_argument("--advanced", action="store_true", default=argparse.SUPPRESS)
        sp.set_defaults(func=fn)
        return sp

    sp = add("apps", cmd_apps, "inventaire des applications")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--system", action="store_true")
    g.add_argument("--user", action="store_true", help="apps installées seulement")
    sp.add_argument("--sort", choices=apps.SORTS, help="installed / updated : plus récentes d'abord ; name (défaut)")
    sp.add_argument("--since", metavar="AAAA-MM-JJ", help="installées ou mises à jour depuis ce jour")
    sp.add_argument("--source", action="append", choices=list(apps.SOURCE_KINDS), metavar="SOURCE",
                    help="garder une source (répétable) : " + ", ".join(apps.SOURCE_KINDS))
    sp.add_argument("--sizes", action="store_true", help="taille en Mo : APK, données, cache, total (--sort size : plus grosses d'abord)")
    f = sp.add_mutually_exclusive_group()
    f.add_argument("--json", action="store_true")
    f.add_argument("--csv", action="store_true")
    sp = add("app", cmd_app, "fiche d'une application")
    sp.add_argument("pkg")
    sp.add_argument("--permissions", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp = add("scan", cmd_scan, "anti-virus manuel : collecte en lecture seule (D6.5)")
    sp.add_argument("--all", action="store_true", help="montrer aussi les apps système sans accès spécial")
    sp.add_argument("--hashes", action="store_true", help="SHA-256 des APK des apps surveillées (sur l'appareil)")
    sp.add_argument("--certs", action="store_true",
                    help="copie les APK surveillés sur le PC et lit leur certificat (--advanced)")
    sp.add_argument("--pkg", action="append", metavar="PAQUET", help="empreintes de ces apps seulement (répétable)")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--bernscan", action="store_true",
                    help="analyser la collecte avec BernScan (programme séparé) : rapport JSON + HTML")
    sp.add_argument("--lang", choices=("fr", "en"), default="fr", help="langue du rapport BernScan")
    sp.add_argument("--idle", action="store_true",
                    help="joindre la dernière surveillance au repos (berndroid idle, moins de 7 jours)")
    sp.add_argument("--malwarebazaar", action="store_true",
                    help="chercher les SHA-256 en direct sur MalwareBazaar (empreintes seulement, clé requise)")
    sp = add("av-remove", cmd_av_remove, "retrait guidé d'une app suspecte (preuve, confirmation, vérification)")
    sp.add_argument("pkg")
    sp.add_argument("--report", metavar="RAPPORT", help="rapport BernScan (.json) : montrer ses constats sur l'app")
    sp.add_argument("--dry-run", action="store_true", help="montrer le plan sans rien modifier")
    sp.add_argument("--no-evidence", action="store_true", help="ne pas copier les APK sur le PC avant le retrait")
    sp.add_argument("--confirm", metavar="PAQUET", help="confirmation sans question (retaper le nom du paquet)")
    sp = add("idle", cmd_idle, "surveillance au repos : ce que font les apps écran éteint (lecture seule)",
             serial=False)
    sp.add_argument("action", choices=("start", "stop"))
    sp.add_argument("serial")
    sp.add_argument("--top", type=int, default=25, help="stop : nombre d'apps affichées (défaut 25)")
    sp.add_argument("--all", action="store_true", help="stop : toutes les apps, uids système compris")
    sp.add_argument("--json", action="store_true")
    sp = add("net-dest", cmd_net_dest, "destinations par app : connexions relevées par root (GOD, lecture seule)")
    sp.add_argument("--duration", type=float, default=60, help="durée du relevé en secondes (défaut 60, 3 h au plus)")
    sp.add_argument("--interval", type=float, default=5, help="secondes entre deux relevés (défaut 5)")
    sp.add_argument("--top", type=int, default=10, help="destinations affichées par app")
    sp.add_argument("--all", action="store_true", help="montrer aussi le réseau local")
    sp.add_argument("--json", action="store_true")
    sp = add("net-lab", cmd_net_lab, "labo réseau : croiser une capture (pcap), un relevé net-dest et mitmproxy (HAR)",
             serial=False)
    sp.add_argument("--pcap", metavar="FICHIER", help="capture pcap ou pcapng (Pineapple, Wireshark, tcpdump)")
    sp.add_argument("--dest", action="append", metavar="RELEVÉ", help="relevé net-dest (répétable)")
    sp.add_argument("--serial", help="prendre le dernier relevé net-dest de cet appareil")
    sp.add_argument("--har", metavar="FICHIER", help="export HAR de mitmproxy (requêtes déchiffrées)")
    sp.add_argument("--phone-ip", action="append", metavar="IP", help="adresse du téléphone dans la capture (répétable)")
    sp.add_argument("--top", type=int, default=10)
    sp.add_argument("--all", action="store_true", help="montrer aussi le réseau local")
    sp.add_argument("--json", action="store_true")
    sp = add("av-known", cmd_av_known, "listes d'empreintes connues (anti-virus manuel)", serial=False)
    sp.add_argument("action", choices=("list", "add", "sync-mb", "mb-key"), nargs="?", default="list",
                    help="sync-mb : télécharger les APK malveillants récents de MalwareBazaar ; "
                         "mb-key : vérifier ou enregistrer la clé")
    sp.add_argument("--limit", type=int, default=1000, help="sync-mb : nombre d'APK (1000 au plus)")
    sp.add_argument("--force", action="store_true",
                    help="sync-mb : télécharger même si le dernier téléchargement a moins de 6 h")
    sp.add_argument("--all", action="store_true", help="list : détailler aussi les grandes listes")
    sp.add_argument("--type", choices=avlist.TYPES)
    sp.add_argument("--value", help="SHA-256 (APK ou certificat) ou nom de paquet")
    sp.add_argument("--label", help="ce que c'est, en clair")
    sp.add_argument("--class", dest="cls", choices=avlist.CLASSES, default="suspicious")
    sp.add_argument("--scope", choices=avlist.SCOPES, default="all",
                    help="user_apps : ignorer les apps système et préinstallées")
    sp.add_argument("--note")
    sp.add_argument("--json", action="store_true")
    sp = add("apk-pull", cmd_apk_pull, "extraire l'APK d'une app (--advanced)")
    sp.add_argument("pkg")
    sp.add_argument("--out", help="dossier (défaut : <état>/apks/<série>)")
    sp = add("apk-sig", cmd_apk_sig, "signature et certificat d'un APK (sur le PC)", serial=False)
    sp.add_argument("file")
    sp.add_argument("--json", action="store_true")
    sp = add("install", cmd_install, "installer un APK, ou les APK scindés d'une app (--advanced)")
    sp.add_argument("files", nargs="+")
    sp.add_argument("--replace", action="store_true", help="mise à jour, données gardées")
    sp.add_argument("--downgrade", action="store_true", help="version plus ancienne (GOD)")
    sp = add("uninstall", cmd_uninstall, "désinstaller une app (--advanced, confirmation)")
    sp.add_argument("pkg")
    sp.add_argument("--keep-data", action="store_true", help="garder les données (pas de confirmation)")
    sp.add_argument("--confirm", metavar="NOM", help="nom exact du paquet, pour les scripts")
    for name, fn, h, confirm in (
            ("app-disable", cmd_app_disable, "désactiver une app pour l'utilisateur (--advanced)", True),
            ("app-enable", cmd_app_enable, "réactiver une app (--advanced)", False),
            ("app-remove-user", cmd_app_remove_user, "retirer une app système pour l'utilisateur (GOD)", True),
            ("app-restore-user", cmd_app_restore_user, "rétablir une app système retirée (--advanced)", False)):
        sp = add(name, fn, h)
        sp.add_argument("pkg")
        if confirm:
            sp.add_argument("--confirm", metavar="NOM")
    sp = add("firmware", cmd_firmware, "D6 : firmwares officiels rangés (list), empreintes (verify), "
             "vérification avant flash (check)", serial=False)
    sp.add_argument("action", choices=("list", "verify", "check"))
    sp.add_argument("name", nargs="?", help="nom du firmware (berndroid firmware list)")
    sp.add_argument("--serial", help="appareil en fastboot (check)")
    sp.add_argument("--keep-data", action="store_true", help="servicefile.xml : sans effacer les données")
    sp = add("flash", cmd_flash, "D6 : flash d'un firmware officiel vérifié (GOD + ULTRA, lab / owned, fastboot)")
    sp.add_argument("name")
    sp.add_argument("--keep-data", action="store_true", help="servicefile.xml : sans effacer les données")
    sp.add_argument("--other-version", action="store_true", help="accepter une version différente de l'appareil")
    sp.add_argument("--confirm-serial", metavar="XXXX")
    sp.add_argument("--confirm", metavar="PHRASE")
    sp = add("reboot-bootloader", cmd_reboot_bootloader, "redémarrer en mode fastboot (--advanced)")
    sp = add("reset", cmd_reset, "D6 : réinitialisation d'usine par le recovery officiel (GOD + ULTRA, lab / owned)")
    sp.add_argument("--confirm-serial", metavar="XXXX")
    sp.add_argument("--confirm", metavar="PHRASE")
    sp = add("google-guide", cmd_google_guide, "D6 : étapes officielles de reconnexion au compte Google après réinitialisation")
    sp = add("debloat-update", cmd_debloat_update,
             "télécharger la liste de bloatware android-debloat-list (AGPL-3.0)", serial=False)
    sp.add_argument("--from", dest="source", metavar="DOSSIER", help="importer d'un clone local de android-debloat-list")
    sp.add_argument("--from-b", dest="source_b", metavar="DOSSIER", help="importer d'un clone local de UIBloatwareRegistry")
    sp = add("debloat", cmd_debloat, "bloatware reconnu ; sélection, retrait en lot (--remove), --restore")
    sp.add_argument("--level", action="append", metavar="NIVEAU", help="safe, replace, caution, unsafe (répétable)")
    sp.add_argument("--list", action="append", choices=list(debloat.LISTS), help="liste (répétable)")
    sp.add_argument("--keep", action="append", default=[], metavar="PAQUET", help="à garder (répétable)")
    sp.add_argument("--only", action="append", metavar="PAQUET", help="seulement ces paquets (répétable)")
    sp.add_argument("--from", dest="source", metavar="FICHIER", help="sélection enregistrée (un paquet par ligne ou JSON)")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--remove", action="store_true", help="retirer pour l'utilisateur 0 (réversible)")
    g.add_argument("--disable", action="store_true", help="désactiver au lieu de retirer")
    g.add_argument("--restore", nargs="*", metavar="PAQUET", help="rétablir ces paquets (journal)")
    g.add_argument("--restore-all", action="store_true", help="rétablir tout le journal de l'appareil")
    sp.add_argument("--confirm", metavar="N", help="nombre d'apps, pour les scripts")
    f = sp.add_mutually_exclusive_group()
    f.add_argument("--json", action="store_true")
    f.add_argument("--csv", action="store_true")
    sp = add("app-clear-cache", cmd_app_clear_cache,
             "vider le cache d'UNE app (--advanced ; données gardées ; confirmation par le nom du paquet)")
    sp.add_argument("pkg")
    sp.add_argument("--confirm", metavar="NOM")
    sp = add("trim-caches", cmd_trim_caches, "réduire les caches de TOUTES les apps (--advanced ; taper TOUTES)")
    sp.add_argument("--free-gb", type=float, default=1000.0,
                    help="espace libre visé en Go (défaut 1000 : vider autant que possible)")
    sp.add_argument("--confirm", metavar="TOUTES")
    sp = add("files", cmd_files, "lister un dossier (défaut /sdcard)")
    sp.add_argument("path", nargs="?", default="/sdcard")
    sp.add_argument("--json", action="store_true")
    sp = add("du", cmd_du, "occupation du stockage par dossier")
    sp.add_argument("path", nargs="?", default="/sdcard")
    sp.add_argument("--top", type=int, default=20)
    sp = add("pull", cmd_pull, "copier un fichier vers le PC, vérifié par SHA-256 (--advanced)")
    sp.add_argument("path")
    sp.add_argument("local", nargs="?")
    sp = add("push", cmd_push, "copier un fichier vers l'appareil, vérifié par SHA-256 (--advanced)")
    sp.add_argument("local")
    sp.add_argument("path")
    sp.add_argument("--overwrite", action="store_true", help="écraser un fichier existant (confirmation)")
    sp.add_argument("--confirm", metavar="NOM", help="nom exact du fichier écrasé")
    sp = add("rm", cmd_rm, "supprimer un fichier (--advanced, confirmation ; dossier : --recursive en GOD)")
    sp.add_argument("path")
    sp.add_argument("--recursive", action="store_true")
    sp.add_argument("--confirm", metavar="NOM", help="nom exact du fichier ou du dossier")
    sp = add("root-status", cmd_root_status, "root : « su -c id » (demande Magisk sur le téléphone) ; --refresh")
    sp.add_argument("--refresh", action="store_true", help="redemander (sinon : résultat gardé)")
    sp = add("hash", cmd_hash, "SHA-256 d'un fichier de l'appareil, comparé à un fichier local")
    sp.add_argument("path")
    sp.add_argument("local", nargs="?")
    # --- D5 ---
    sp = sub.add_parser("screen", help="écran : shot, mirror, control, record, stop, status (scrcpy)")
    sp.add_argument("action", choices=["shot", "mirror", "control", "record", "stop", "status"])
    sp.add_argument("serial", nargs="?")
    sp.add_argument("--advanced", action="store_true", default=argparse.SUPPRESS)
    sp.add_argument("--max-size", type=int, help="480 à 2560")
    sp.add_argument("--bit-rate", type=int, help="Mb/s, 1 à 32")
    sp.add_argument("--max-fps", type=int, help="10 à 60")
    sp.add_argument("--turn-screen-off", action="store_true")
    sp.add_argument("--stay-awake", action="store_true")
    sp.set_defaults(func=cmd_screen)
    sp = add("shell", cmd_shell, "commande shell libre (--advanced, avertissement, confirmation ; jamais sur client)")
    sp.add_argument("--confirm", metavar="PROGRAMME", help="nom du programme lancé (ex. pm), pour les scripts")
    sp.add_argument("command", nargs="*", help="après « -- » (ex. -- pm list users)")
    sp = sub.add_parser("web", help="interface web locale (127.0.0.1) ; « web setup » : mot de passe")
    sp.add_argument("action", nargs="?", choices=["setup", "run"], default="run")
    sp.add_argument("--port", type=int, default=8420)
    sp.add_argument("--user", default="user", help="nom de connexion (web setup)")
    sp.set_defaults(func=cmd_web)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _banner()
    try:
        return args.func(args, AuditLog())
    except tools.ToolMissing as exc:
        print(f"erreur : {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
