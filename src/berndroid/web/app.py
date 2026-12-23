"""Application FastAPI de `berndroid web` (D5).

Défenses, dans l'ordre de chaque requête :
  1. en-tête Host = 127.0.0.1:PORT ou localhost:PORT, sinon 400 (rebinding DNS) ;
  2. jeton de lancement (affiché par `berndroid web`) → cookie HttpOnly SameSite=Strict, sinon 403 ;
  3. POST : en-tête Origin local exigé, puis session web (argon2id) et jeton CSRF, sinon 403 ;
  4. réponses : CSP sans ressource externe, X-Frame-Options DENY, pas de cache.

L'interface ne lance jamais rien elle-même : appareils via `Target` / modules (→ `ops.execute`),
sessions GOD / ULTRA via `Privileges`. Chaque action est notée à l'audit avec {"via": "web", "user"}.
"""

from __future__ import annotations

import hmac
import re
import os
import secrets
import shutil
import sys
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import antivirus, apps, bernscan, debloat, diagnostics, discovery, files, impact, ops, reports, root, screen
from .. import params as P
from ..audit import AuditLog, state_dir
from ..diagnostics import DiagnosticError
from ..levels import Level
from ..redact import mask_serial
from ..registry import CLIENT_MAX_DAYS, EnrollmentError, Kind, Registry
from ..session import Privileges, SessionError
from ..target import OpFailed, Target, TargetError
from .auth import AuthError, WebAuth

HERE = Path(__file__).parent
LAUNCH_COOKIE = "bd_launch"
SESSION_COOKIE = "bd_session"
CSP = ("default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
MAX_UPLOAD = 512 * 1024 * 1024
BERNSCAN_MAX_COLLECT = 20 * 1024 * 1024     # même limite que BernScan
BERNSCAN_MAX_APKS = 20


class LoginRequired(Exception):
    pass


class Forbidden(Exception):
    pass


def _same(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(a.encode(), b.encode())


def _local_origin(request: Request, origins: set[str]) -> bool:
    """Origin exactement http://127.0.0.1:PORT ou http://localhost:PORT. Si le navigateur envoie
    « Origin: null » ou rien, on se rabat sur un Referer de même origine (le jeton CSRF reste exigé)."""
    if request.headers.get("sec-fetch-site") == "cross-site":
        return False
    origin = request.headers.get("origin")
    if origin is not None and origin != "null":
        return origin in origins
    ref = request.headers.get("referer")
    if ref:
        return any(ref == o or ref.startswith(o + "/") for o in origins)
    # ni Origin ni Referer (navigateur strict) : le navigateur atteste une requête de même origine
    return request.headers.get("sec-fetch-site") == "same-origin"


def _log_refusal(request: Request, why: str) -> None:
    """Trace d'un refus dans la sortie du serveur : en-têtes utiles seulement, jamais jeton, cookie ni mot de passe."""
    h = request.headers
    print(f"berndroid web : refus ({why}) {request.method} {request.url.path} host={h.get('host')!r} "
          f"origin={h.get('origin')!r} referer={(h.get('referer') or '').split('?')[0]!r} "
          f"sec-fetch-site={h.get('sec-fetch-site')!r}", file=sys.stderr, flush=True)


# ---------- actions qui modifient l'état : toutes passent par une page d'avertissement ----------
def _opts(f) -> dict:
    out = {}
    for k in P.SCRCPY_INT:
        v = (f.get(k) or "").strip()
        if v:
            if not v.isdigit():
                raise TargetError(f"{k} : nombre entier attendu")
            out[k] = int(v)
    for k in P.SCRCPY_BOOL:
        if f.get(k):
            out[k] = True
    return out


def _uploaded(value: str) -> str:
    """Seuls les fichiers téléversés par l'interface peuvent être envoyés ou installés."""
    root = (state_dir() / "web-uploads").resolve()
    path = Path(value or "").resolve()
    if root not in path.parents or not path.is_file():
        raise TargetError("fichier local inconnu : téléverse-le d'abord")
    return str(path)


def _cache_msg(r: dict) -> str:
    def mo(v):
        return "?" if v is None else f"{v / 1024:.1f} Mo"
    msg = f"Cache vidé : {r['package']} — méthode : {r['method']}"
    if r["before_kb"] is not None:
        msg += f" — mesuré avant {mo(r['before_kb'])}, après {mo(r['after_kb'])}"
    return msg + "".join(f" — note : {n}" for n in r["notes"])


# nom web → (opération du moteur, champs du formulaire, exécution)
ACTIONS = {
    "uninstall": ("adb.uninstall", ("pkg",),
                  lambda t, f, c: "Désinstallé : " + apps.uninstall(t, f["pkg"], confirm=c)),
    "uninstall_keep": ("adb.uninstall_keep", ("pkg",),
                       lambda t, f, c: "Désinstallé, données gardées : " + apps.uninstall(t, f["pkg"], keep_data=True)),
    "disable": ("adb.app_disable", ("pkg",),
                lambda t, f, c: apps.set_enabled(t, f["pkg"], False, confirm=c)),
    "enable": ("adb.app_enable", ("pkg",), lambda t, f, c: apps.set_enabled(t, f["pkg"], True)),
    "remove_user": ("adb.app_remove_for_user", ("pkg",),
                    lambda t, f, c: apps.remove_for_user(t, f["pkg"], confirm=c)),
    "clear_cache": ("adb.app_clear_cache", ("pkg",), lambda t, f, c: _cache_msg(apps.clear_cache(t, f["pkg"], confirm=c))),
    "trim_caches": ("adb.trim_caches", ("free",),
                    lambda t, f, c: "Caches de toutes les apps réduits : " + apps.trim_caches(t, int(f["free"]), confirm=c)),
    "restore_user": ("adb.app_restore_for_user", ("pkg",), lambda t, f, c: apps.restore_for_user(t, f["pkg"])),
    "install": ("adb.install", ("local",), lambda t, f, c: apps.install(t, [_uploaded(f["local"])])),
    "install_replace": ("adb.install_replace", ("local",),
                        lambda t, f, c: apps.install(t, [_uploaded(f["local"])], replace=True)),
    "push": ("adb.push", ("local", "wpath"),
             lambda t, f, c: "Envoyé : {remote} (SHA-256 vérifié)".format(**files.push(t, _uploaded(f["local"]), f["wpath"]))),
    "push_overwrite": ("adb.push_overwrite", ("local", "wpath"),
                       lambda t, f, c: "Remplacé : {remote} (SHA-256 vérifié)".format(
                           **files.push(t, _uploaded(f["local"]), f["wpath"], overwrite=True, confirm=c))),
    "rm": ("adb.rm", ("wpath",), lambda t, f, c: "Supprimé : {removed}".format(**files.rm(t, f["wpath"], confirm=c))),
    "rm_recursive": ("adb.rm_recursive", ("wpath",),
                     lambda t, f, c: "Supprimé : {removed}".format(**files.rm(t, f["wpath"], recursive=True, confirm=c))),
    "mirror": ("scrcpy.mirror", ("opts",), lambda t, f, c: _screen(t, "mirror", f)),
    "control": ("scrcpy.control", ("opts",), lambda t, f, c: _screen(t, "control", f)),
    "record": ("scrcpy.record", ("opts",), lambda t, f, c: _screen(t, "record", f)),
    "shell": ("adb.shell_free", ("cmd",), lambda t, f, c: t.run("adb.shell_free", params={"cmd": f["cmd"]}, confirm=c)),
}


def _screen(t: Target, mode: str, f) -> str:
    s = screen.start(t, mode, _opts(f))
    return (f"scrcpy {mode} lancé (pid {s['pid']}) : la fenêtre s'ouvre sur le bureau du PC."
            + (f" Enregistrement : {s['record']}" if s.get("record") else ""))


def _declared_reads() -> list[str]:
    """Opérations déclarées proposées dans la console : lecture seule, sans paramètre."""
    return sorted(o.name for o in ops.REGISTRY.values()
                  if o.needs_device and not o.modifies_state and not o.params and o.count is None
                  and not o.spawn and not o.binary and not o.identification and o.tool == "adb")


def create_app(launch_token: str, port: int, *, auth: WebAuth | None = None,
               audit: AuditLog | None = None) -> FastAPI:
    audit = audit if audit is not None else AuditLog()
    auth = auth or WebAuth(audit=audit)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    origins = {f"http://{h}" for h in hosts}
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    def secure(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        # « no-referrer » faisait envoyer « Origin: null » aux formulaires (norme Fetch) → « origine refusée ».
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.headers.get("host", "") not in hosts:
            _log_refusal(request, "hôte")
            return secure(PlainTextResponse("hôte refusé", status_code=400))
        given = request.query_params.get("t")
        if given is not None:
            if not _same(given, launch_token):
                return secure(PlainTextResponse("jeton de lancement invalide", status_code=403))
            resp = RedirectResponse(request.url.path, status_code=303)
            resp.set_cookie(LAUNCH_COOKIE, launch_token, httponly=True, samesite="strict", path="/")
            return secure(resp)
        if not _same(request.cookies.get(LAUNCH_COOKIE), launch_token):
            _log_refusal(request, "jeton absent")
            return secure(PlainTextResponse(
                "jeton de lancement absent : ouvre l'adresse complète affichée par « berndroid web » "
                "(avec ?t=…, depuis le dernier lancement, sans passer de 127.0.0.1 à localhost)", status_code=403))
        if request.method not in ("GET", "HEAD") and not _local_origin(request, origins):
            _log_refusal(request, "origine")
            return secure(PlainTextResponse("origine refusée", status_code=403))
        return secure(await call_next(request))

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc):
        if request.method == "GET":
            return secure(RedirectResponse("/login", status_code=303))
        return secure(PlainTextResponse("connexion requise", status_code=401))

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, exc):
        return secure(PlainTextResponse(str(exc) or "refusé", status_code=403))

    # ---------- utilitaires ----------
    def need(request: Request) -> dict:
        s = auth.session(request.cookies.get(SESSION_COOKIE))
        if s is None:
            raise LoginRequired()
        return s

    async def posted(request: Request) -> tuple[dict, object]:
        sess = need(request)
        form = await request.form()
        if not _same(form.get("csrf") or request.headers.get("x-berndroid-csrf"), sess["csrf"]):
            raise Forbidden("jeton CSRF absent ou invalide")
        return sess, form

    def actor(sess: dict) -> dict:
        return {"via": "web", "user": sess["user"]}

    def privileges() -> Privileges:
        return Privileges(audit=audit)

    def target(sess: dict, serial: str, advanced: bool = False) -> Target:
        return Target(serial, level=Level.ADVANCED if advanced else Level.NORMAL, privileges=privileges(),
                      audit=audit, actor=actor(sess))

    def kind_of(t: Target) -> str | None:
        entry, _ = t.registry.check(t.serial, t.device.identity())
        return entry.kind.value if entry else None

    def page(request: Request, template: str, sess: dict | None, status: int = 200, **ctx):
        try:
            priv = privileges().state()
        except Exception:      # bannière seulement informative
            priv = {}
        ctx.update(user=sess["user"] if sess else None, csrf=sess["csrf"] if sess else "",
                   priv=priv, mask=mask_serial)
        return templates.TemplateResponse(request, template, ctx, status_code=status)

    def result(request, sess, serial, title, message=None, error=None, output=None, status=200):
        return page(request, "result.html", sess, status=status, serial=serial, title=title,
                    message=message, error=error, output=output)

    def guarded(request, sess, serial, title, fn):
        """Erreurs communes du moteur et des modules, affichées sans trace Python."""
        try:
            return fn()
        except ops.OperationRefused as exc:
            hint = " — coche « niveau ADVANCED » si l'opération l'exige" if "ADVANCED requis" in str(exc) else ""
            return result(request, sess, serial, title, error=f"refusé : {exc}{hint}", status=403)
        except (TargetError, OpFailed, apps.IntegrityError, DiagnosticError, SessionError) as exc:
            return result(request, sess, serial, title, error=f"erreur : {exc}", status=400)

    # ---------- connexion ----------
    @app.get("/login", response_class=HTMLResponse)
    async def login_form(request: Request):
        return page(request, "login.html", None, configured=auth.configured())

    @app.post("/login")
    async def login(request: Request):
        form = await request.form()
        try:
            token = auth.login(str(form.get("user", "")), str(form.get("password", "")))
        except AuthError as exc:
            return page(request, "login.html", None, status=401, error=str(exc), configured=auth.configured())
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict", path="/")
        return resp

    @app.post("/logout")
    async def logout(request: Request):
        await posted(request)
        auth.logout(request.cookies.get(SESSION_COOKIE))
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    # ---------- tableau de bord ----------
    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        sess = need(request)
        devices, warnings = discovery.discover(audit)
        reg = Registry()
        rows = []
        for d in devices:
            entry, why = reg.check(d.serial, d.identity())
            rows.append({"dev": d, "kind": entry.kind.value if entry and not why else None, "why": why,
                         "enrolled": d.serial in reg.entries})
        return page(request, "index.html", sess, rows=rows, warnings=warnings, screens=screen.sessions())

    # ---------- enrôlement (même fonction que « berndroid enroll » / « unenroll ») ----------
    KIND_HELP = {
        "lab": "appareil de test, sacrifiable : toutes les opérations, GOD et GOD + ULTRA possibles.",
        "owned": "appareil à toi, à préserver : toutes les opérations avec avertissements, GOD et GOD + ULTRA possibles.",
        "client": f"appareil d'un client : autorisation écrite obligatoire (référence dans la note), {CLIENT_MAX_DAYS} jours "
                  "au plus ; pas de GOD ni ULTRA, pas de root ; retrait d'apps permis, le reste en lecture.",
    }

    def plugged(serial: str):
        """Appareil détecté maintenant (identification seulement : rien n'est modifié sur le téléphone)."""
        devices, _ = discovery.discover(audit)
        return next((d for d in devices if d.serial == serial), None)

    def fingerprint(identity: dict) -> str:
        import hashlib, json
        return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:16]

    def enroll_page(request, sess, dev, status=200, error=None, form=None):
        return page(request, "enroll.html", sess, status=status, error=error, dev=dev, serial=dev.serial,
                    fp=fingerprint(dev.identity()), help=KIND_HELP, form=form or {}, max_days=CLIENT_MAX_DAYS)

    @app.get("/enroll/{serial}", response_class=HTMLResponse)
    async def enroll_form(request: Request, serial: str):
        sess = need(request)
        dev = plugged(serial)
        if dev is None:
            return result(request, sess, None, "Enrôlement", error="appareil non détecté (branché, débogage autorisé ?)", status=404)
        if serial in Registry().entries:
            return result(request, sess, serial, "Enrôlement", error="déjà enrôlé : retire-le d'abord pour changer son type", status=400)
        return enroll_page(request, sess, dev)

    @app.post("/enroll/{serial}")
    async def enroll_post(request: Request, serial: str):
        sess, f = await posted(request)
        form = {k: str(f.get(k, "")).strip() for k in ("kind", "owner", "note", "until", "confirm")}
        dev = plugged(serial)
        if dev is None:
            return result(request, sess, None, "Enrôlement", error="appareil débranché entre-temps", status=404)
        if str(f.get("fp", "")) != fingerprint(dev.identity()):
            return enroll_page(request, sess, dev, 400, "l'appareil branché n'est plus celui affiché : recommence", form)
        if serial in Registry().entries:
            return result(request, sess, serial, "Enrôlement", error="déjà enrôlé", status=400)
        if form["kind"] not in KIND_HELP:
            return enroll_page(request, sess, dev, 400, "type : lab, owned ou client", form)
        if form["confirm"] != serial[-4:]:
            return enroll_page(request, sess, dev, 400, "confirmation : tape les 4 derniers caractères de la série", form)
        try:
            e = Registry().enroll(dev.serial, dev.identity(), form["kind"], form["owner"], form["note"],
                                  form["until"] or None)
        except EnrollmentError as exc:
            return enroll_page(request, sess, dev, 400, f"refusé : {exc}", form)
        audit.append("enroll", {"serial": e.serial, "kind": e.kind.value, "owner": e.owner, "until": e.until,
                                "identity": e.identity, **actor(sess)})
        return RedirectResponse("/", status_code=303)

    @app.get("/unenroll/{serial}", response_class=HTMLResponse)
    async def unenroll_form(request: Request, serial: str):
        sess = need(request)
        e = Registry().entries.get(serial)
        if e is None:
            return result(request, sess, None, "Retrait", error="appareil non enrôlé", status=404)
        return page(request, "unenroll.html", sess, e=e, serial=serial, error=None)

    @app.post("/unenroll/{serial}")
    async def unenroll_post(request: Request, serial: str):
        sess, f = await posted(request)
        e = Registry().entries.get(serial)
        if e is None:
            return result(request, sess, None, "Retrait", error="appareil non enrôlé", status=404)
        if str(f.get("confirm", "")).strip() != serial[-4:]:
            return page(request, "unenroll.html", sess, e=e, serial=serial, status=400,
                        error="confirmation : tape les 4 derniers caractères de la série")
        Registry().unenroll(serial)
        audit.append("unenroll", {"serial": serial, **actor(sess)})
        priv = privileges()
        st = priv.state()
        if any((st.get(k) or {}).get("serial") == serial for k in ("god", "ultra")):
            priv.end(reason="appareil retiré du registre", quiet=True)
        return RedirectResponse("/", status_code=303)

    @app.get("/device/{serial}", response_class=HTMLResponse)
    async def device(request: Request, serial: str):
        sess = need(request)
        def show():
            t = target(sess, serial)
            return page(request, "device.html", sess, t=t, serial=serial, kind=kind_of(t),
                        root_label=root.label(root.cached(serial)), magisk=root.MAGISK_HINT,
                        history=[p.name for p in reversed(reports.history(serial))][:20],
                        screen=screen.sessions().get(serial))
        return guarded(request, sess, serial, "Appareil", show)

    @app.post("/device/{serial}/root")
    async def root_detect(request: Request, serial: str):
        sess, f = await posted(request)
        def run():
            e = root.detect(target(sess, serial), refresh=True)
            return result(request, sess, serial, "Root", message=f"Root : {root.label(e)}")
        return guarded(request, sess, serial, "Root", run)

    # ---------- diagnostic et rapport imprimable ----------
    @app.post("/device/{serial}/diag")
    async def diag(request: Request, serial: str):
        sess, f = await posted(request)
        def run():
            rep = diagnostics.run(serial, full=f.get("kind") == "full",
                                  level=Level.ADVANCED if f.get("advanced") else Level.NORMAL,
                                  registry=Registry(), privileges=privileges(), audit=audit, actor=actor(sess))
            path = reports.save(rep)
            return RedirectResponse(f"/device/{serial}/report/{path.name}", status_code=303)
        return guarded(request, sess, serial, "Diagnostic", run)

    @app.get("/device/{serial}/report/{name}", response_class=HTMLResponse)
    async def report(request: Request, serial: str, name: str):
        sess = need(request)
        path = next((p for p in reports.history(serial) if p.name == name), None)
        if path is None:
            return result(request, sess, serial, "Rapport", error="rapport introuvable", status=404)
        rep = reports.redacted(reports.load(path))
        return page(request, "report.html", sess, serial=serial, name=name, rep=rep,
                    text=reports.to_text(rep))

    # ---------- applications ----------
    @app.get("/device/{serial}/apps", response_class=HTMLResponse)
    async def apps_page(request: Request, serial: str, which: str = "user", q: str = "",
                        sort: str = "installed", since: str = "", source: str = ""):
        sess = need(request)
        if which not in ("all", "system", "user"):
            which = "user"
        if sort not in apps.SORTS:
            sort = "installed"
        if since and not re.fullmatch(r"\d{4}-\d\d-\d\d", since):
            since = ""
        if source not in apps.SOURCE_KINDS:
            source = ""
        def show():
            t = target(sess, serial)
            lst = apps.inventory(t, which)
            counts = apps.source_counts(lst)
            apps.attach_sizes(lst, apps.sizes(t))
            lst = apps.sort_apps(apps.filter_sources(lst, [source] if source else None), sort, since or None)
            if q:
                lst = [a for a in lst if q.lower() in a["package"].lower()]
            try:
                warn = apps.clock_warning(apps.clock(t))
            except (TargetError, OpFailed):
                warn = None
            return page(request, "apps.html", sess, serial=serial, apps=lst, which=which, q=q, sort=sort,
                        since=since, source=source, source_kinds=apps.SOURCE_KINDS, source_counts=counts,
                        clock_warning=warn, kind=kind_of(t), risk=impact.risk,
                        outside=sum(1 for a in lst if a.get("outside_store")), mb=apps.mb,
                        size_total=sum(a.get("total_bytes") or 0 for a in lst),
                        size_count=sum(1 for a in lst if a.get("total_bytes") is not None),
                        size_source=apps.SIZE_SOURCE, god=god_bulk(serial, kind_of(t)),
                        god_missing=god_missing(serial, kind_of(t)))
        return guarded(request, sess, serial, "Applications", show)

    # ---------- retrait groupé des apps cochées (session GOD ; le moteur revérifie le niveau) ----------
    def god_bulk(serial: str, kind: str | None) -> bool:
        return god_missing(serial, kind) is None

    def god_missing(serial: str, kind: str | None) -> str | None:
        """Pourquoi les cases du retrait groupé ne sont pas proposées (None : elles le sont)."""
        if kind not in ("lab", "owned"):
            return (f"appareil enregistré comme « {kind} » : le retrait groupé n'existe que sur un appareil lab "
                    "ou owned" if kind else "appareil non enrôlé")
        try:
            st = privileges().state()
        except Exception:
            st = {}
        god = st.get("god") or {}
        if not god:
            return "aucune session GOD active"
        if god.get("serial") != serial:
            return f"la session GOD active concerne un autre appareil ({mask_serial(str(god.get('serial')))})"
        return None

    def god_target(sess, serial) -> Target:
        t = target(sess, serial, advanced=True)
        if not god_bulk(serial, kind_of(t)):
            raise ops.OperationRefused("retrait groupé : session GOD active sur cet appareil (lab ou owned) exigée")
        return t

    @app.post("/device/{serial}/apps/remove-preview")
    async def apps_remove_preview(request: Request, serial: str):
        sess, f = await posted(request)
        def run():
            t = god_target(sess, serial)
            take, kept = debloat.god_selection(t, f.getlist("pkg"))
            return page(request, "apps_remove_preview.html", sess, serial=serial, take=take, kept=kept,
                        mb=apps.mb, warning=impact.warning(debloat.GOD_OP))
        return guarded(request, sess, serial, "Retrait groupé", run)

    @app.post("/device/{serial}/apps/remove-apply")
    async def apps_remove_apply(request: Request, serial: str):
        sess, f = await posted(request)
        def run():
            t = god_target(sess, serial)
            take, _ = debloat.god_selection(t, f.getlist("pkg"))      # tout est revérifié côté serveur
            r = debloat.god_remove(t, take, str(f.get("confirm", "")).strip())
            msg = f"Retirées ({len(r['done'])}) : {', '.join(r['done']) or 'aucune'}."
            if r["failed"]:
                return result(request, sess, serial, "Retrait groupé", message=msg, status=400,
                              error=f"arrêt sur {r['failed']['package']} : {r['failed']['error']} ; "
                                    f"non traitées ({len(r['remaining'])}) : {', '.join(r['remaining']) or 'aucune'}")
            return result(request, sess, serial, "Retrait groupé",
                          message=msg + " Les apps système se rétablissent depuis la page Bloatware.")
        return guarded(request, sess, serial, "Retrait groupé", run)

    # ---------- bloatware (android-debloat-list) ----------
    def debloat_kind(serial: str) -> str | None:
        e = Registry().get(serial)
        return e.kind.value if e else None

    @app.get("/device/{serial}/debloat", response_class=HTMLResponse)
    async def debloat_page(request: Request, serial: str):
        sess = need(request)
        def show():
            m = debloat.meta()
            if m is None:
                return page(request, "debloat.html", sess, serial=serial, meta=None, groups=[], journal={})
            t = target(sess, serial)
            rows = debloat.scan(t)
            groups = []
            for r in rows:
                key = (r["list_label"], r["level"])
                if not groups or groups[-1][0] != key:
                    groups.append((key, []))
                groups[-1][1].append(r)
            return page(request, "debloat.html", sess, serial=serial, meta=m, groups=groups, mb=apps.mb,
                        journal=debloat.journal(serial), kind=debloat_kind(serial), count=len(rows))
        return guarded(request, sess, serial, "Bloatware", show)

    @app.post("/device/{serial}/debloat/update")
    async def debloat_update(request: Request, serial: str):
        sess, f = await posted(request)
        def run():
            m = debloat.update()
            audit.append("debloat_update", {"commit": m["commit"], "counts": m["counts"], **actor(sess)})
            return RedirectResponse(f"/device/{serial}/debloat", status_code=303)
        return guarded(request, sess, serial, "Bloatware", run)

    def debloat_selection(sess, serial, f):
        t = target(sess, serial, advanced=bool(f.get("advanced")))
        rows = debloat.scan(t)
        only = {str(p) for p in f.getlist("pkg")}
        take, kept = debloat.select(rows, only=only, kind=debloat_kind(serial),
                                    method="disable" if f.get("method") == "disable" else "remove")
        return t, rows, take, kept

    @app.post("/device/{serial}/debloat/preview")
    async def debloat_preview(request: Request, serial: str):
        sess, f = await posted(request)
        method = "disable" if f.get("method") == "disable" else "remove"
        def run():
            _, rows, take, kept = debloat_selection(sess, serial, f)
            warns = debloat.dependents(take, rows) + [f"{r['package']} : {r['warning'].splitlines()[0][:200]}"
                                                       for r in take if r["warning"]]
            return page(request, "debloat_preview.html", sess, serial=serial, take=take, kept=kept, warns=warns,
                        method=method, mb=apps.mb)
        return guarded(request, sess, serial, "Bloatware", run)

    @app.post("/device/{serial}/debloat/apply")
    async def debloat_apply(request: Request, serial: str):
        sess, f = await posted(request)
        method = "disable" if f.get("method") == "disable" else "remove"
        def run():
            t, _, take, _ = debloat_selection(sess, serial, f)    # tout est revérifié côté serveur
            r = debloat.remove(t, take, str(f.get("confirm", "")).strip(), method=method)
            msg = f"Fait ({len(r['done'])}) : {', '.join(r['done']) or 'aucune'}."
            if r["failed"]:
                return result(request, sess, serial, "Bloatware", message=msg, status=400,
                              error=f"arrêt sur {r['failed']['package']} : {r['failed']['error']} ; "
                                    f"non traitées ({len(r['remaining'])}) : {', '.join(r['remaining']) or 'aucune'}")
            return result(request, sess, serial, "Bloatware", message=msg + " Rétablissables depuis la page Bloatware.")
        return guarded(request, sess, serial, "Bloatware", run)

    @app.post("/device/{serial}/debloat/restore")
    async def debloat_restore(request: Request, serial: str):
        sess, f = await posted(request)
        def run():
            t = target(sess, serial, advanced=True)
            pkgs = [str(p) for p in f.getlist("pkg")]
            r = debloat.restore(t, pkgs or None) if pkgs or f.get("all") else {"done": [], "failed": []}
            err = "; ".join(f"{x['package']} : {x['error']}" for x in r["failed"]) or None
            return result(request, sess, serial, "Bloatware", error=err,
                          message=f"Rétablies : {', '.join(r['done']) or 'aucune'}."
                                  + (f" Remises désactivées comme avant : {', '.join(r['redisabled'])}." if r.get("redisabled") else ""))
        return guarded(request, sess, serial, "Bloatware", run)

    @app.get("/device/{serial}/app/{pkg}", response_class=HTMLResponse)
    async def app_page(request: Request, serial: str, pkg: str):
        sess = need(request)
        def show():
            t = target(sess, serial)
            return page(request, "app.html", sess, serial=serial, pkg=pkg, info=apps.info(t, pkg),
                        size=apps.size_of(t, pkg), mb=apps.mb,
                        kind=kind_of(t), risk=impact.risk)
        return guarded(request, sess, serial, "Application", show)

    # ---------- fichiers ----------
    @app.get("/device/{serial}/files", response_class=HTMLResponse)
    async def files_page(request: Request, serial: str, path: str = "/sdcard", du: int = 0):
        sess = need(request)
        def show():
            t = target(sess, serial)
            sizes = files.du(t, path) if du else None
            return page(request, "files.html", sess, serial=serial, path=path, entries=files.ls(t, path),
                        sizes=sizes, kind=kind_of(t), risk=impact.risk, zone=impact.zone_warning(path))
        return guarded(request, sess, serial, "Fichiers", show)

    @app.post("/device/{serial}/pull")
    async def pull(request: Request, serial: str):
        sess, f = await posted(request)
        def run():
            t = target(sess, serial, advanced=bool(f.get("advanced")))
            d = state_dir() / "web-pulls" / "".join(c for c in serial if c.isalnum())
            d.mkdir(parents=True, exist_ok=True)
            r = files.pull(t, str(f.get("path", "")), str(d))
            return result(request, sess, serial, "Copie vers le PC",
                          message=f"Copié : {r['local']} ({r['size']} octets, SHA-256 vérifié {r['sha256'][:16]}…)")
        return guarded(request, sess, serial, "Copie vers le PC", run)

    @app.post("/device/{serial}/upload")
    async def upload(request: Request, serial: str):
        """Téléverse un fichier sur le PC (rien n'est envoyé au téléphone), puis page d'avertissement."""
        sess, f = await posted(request)
        up = f.get("file")
        action = str(f.get("action", ""))
        if action not in ("push", "install") or up is None or not getattr(up, "filename", ""):
            return result(request, sess, serial, "Téléversement", error="fichier ou action manquant", status=400)
        name = os.path.basename(up.filename).replace("\0", "") or "fichier"
        d = state_dir() / "web-uploads" / secrets.token_hex(8)
        d.mkdir(parents=True, mode=0o700)
        dest = d / name
        size = 0
        with open(dest, "wb") as out:
            while chunk := await up.read(1 << 20):
                size += len(chunk)
                if size > MAX_UPLOAD:
                    out.close()
                    shutil.rmtree(d)
                    return result(request, sess, serial, "Téléversement", error="fichier trop gros (512 Mo max)", status=400)
                out.write(chunk)
        os.chmod(dest, 0o600)
        audit.append("web_upload", {"user": sess["user"], "name": name, "size": size,
                                    "sha256": apps.sha256_file(str(dest))})
        q = {"action": action, "local": str(dest)}
        if action == "push":
            q["wpath"] = str(f.get("wpath", "/sdcard/Download")).rstrip("/") + "/" + name
        from urllib.parse import urlencode
        return RedirectResponse(f"/device/{serial}/confirm?{urlencode(q)}", status_code=303)

    # ---------- écran ----------
    @app.get("/device/{serial}/screen", response_class=HTMLResponse)
    async def screen_page(request: Request, serial: str):
        sess = need(request)
        shots = sorted((state_dir() / "screenshots" / "".join(c for c in serial if c.isalnum())).glob("*.png"),
                       reverse=True)[:6]
        return page(request, "screen.html", sess, serial=serial, session=screen.sessions().get(serial),
                    shots=[p.name for p in shots], version=screen.scrcpy_version(), risk=impact.risk,
                    ints=P.SCRCPY_INT, bools=P.SCRCPY_BOOL)

    @app.post("/device/{serial}/screenshot")
    async def screenshot(request: Request, serial: str):
        sess, f = await posted(request)
        def run():
            screen.screenshot(target(sess, serial))
            return RedirectResponse(f"/device/{serial}/screen", status_code=303)
        return guarded(request, sess, serial, "Capture d'écran", run)

    @app.get("/device/{serial}/screenshot/{name}")
    async def screenshot_file(request: Request, serial: str, name: str):
        need(request)
        d = (state_dir() / "screenshots" / "".join(c for c in serial if c.isalnum())).resolve()
        p = (d / name).resolve()
        if p.parent != d or p.suffix != ".png" or not p.is_file():
            return PlainTextResponse("introuvable", status_code=404)
        return FileResponse(p, media_type="image/png")

    @app.post("/device/{serial}/screen/stop")
    async def screen_stop(request: Request, serial: str):
        sess, f = await posted(request)
        s = screen.stop(serial, audit=audit, actor=actor(sess))
        return result(request, sess, serial, "Écran",
                      message="Aucune session ouverte." if s is None else
                      f"Session {s['mode']} arrêtée après {s['duration_s']} s.")

    # ---------- console ADB ----------
    @app.get("/device/{serial}/console", response_class=HTMLResponse)
    async def console(request: Request, serial: str):
        sess = need(request)
        return page(request, "console.html", sess, serial=serial, declared=_declared_reads(),
                    describe={n: ops.REGISTRY[n].description for n in _declared_reads()},
                    warning=impact.warning("adb.shell_free"))

    @app.post("/device/{serial}/console")
    async def console_run(request: Request, serial: str):
        sess, f = await posted(request)
        name = str(f.get("op", ""))
        if name not in _declared_reads():
            return result(request, sess, serial, "Console", error="opération non proposée ici", status=400)
        def run():
            res = target(sess, serial).run(name)
            return result(request, sess, serial, f"Console : {name}", output=res.stdout + res.stderr,
                          message=f"code de retour {res.returncode}")
        return guarded(request, sess, serial, "Console", run)

    # ---------- avertissement puis exécution ----------
    @app.get("/device/{serial}/confirm", response_class=HTMLResponse)
    async def confirm(request: Request, serial: str, action: str):
        sess = need(request)
        if action not in ACTIONS:
            return result(request, sess, serial, "Action", error="action inconnue", status=400)
        op, fields, _ = ACTIONS[action]
        values = {k: request.query_params.get(k, "") for k in fields if k != "opts"}
        def show():
            t = target(sess, serial)
            kind = kind_of(t)
            o = ops.REGISTRY[op]
            return page(request, "confirm.html", sess, serial=serial, action=action, op=o, values=values,
                        warning=impact.warning(op, client=kind == "client"), risk=impact.risk(op), kind=kind,
                        zone=impact.zone_warning(values["wpath"], write=True) if "wpath" in values else None,
                        expected=Target.expected_confirm(op, values), needs_opts="opts" in fields,
                        ints=P.SCRCPY_INT, bools=P.SCRCPY_BOOL, defaults=request.query_params)
        return guarded(request, sess, serial, "Confirmation", show)

    @app.post("/device/{serial}/action")
    async def action(request: Request, serial: str):
        sess, f = await posted(request)
        name = str(f.get("action", ""))
        if name not in ACTIONS:
            return result(request, sess, serial, "Action", error="action inconnue", status=400)
        op, fields, run = ACTIONS[name]
        if f.get("acknowledged") != "1":       # l'avertissement doit avoir été affiché
            return result(request, sess, serial, "Action", error="passe par la page d'avertissement", status=400)
        values = {k: str(f.get(k, "")) for k in fields if k != "opts"}
        for k in P.SCRCPY_INT:
            values.setdefault(k, str(f.get(k, "")))
        for k in P.SCRCPY_BOOL:
            if f.get(k):
                values[k] = "1"
        audit.append("web_action", {"user": sess["user"], "action": name, "op": op, "serial": serial})
        def go():
            t = target(sess, serial, advanced=bool(f.get("advanced")))
            out = run(t, values, str(f.get("confirm", "")).strip() or None)
            if hasattr(out, "stdout"):          # shell libre : sortie affichée telle quelle
                return result(request, sess, serial, "Shell libre", output=out.stdout + out.stderr,
                              message=f"code de retour {out.returncode}")
            return result(request, sess, serial, ops.REGISTRY[op].description or name, message=str(out))
        return guarded(request, sess, serial, "Action", go)

    # ---------- BernScan (programme séparé ; BernDroid marche sans lui) ----------
    def enrolled_devices() -> list:
        devices, _ = discovery.discover(audit)
        reg = Registry()
        return [d for d in devices if reg.check(d.serial, d.identity())[0]]

    def bernscan_page(request, sess, status=200, error=None, **ctx):
        return page(request, "bernscan.html", sess, status=status, error=error, installed=bernscan.find(),
                    hint=bernscan.INSTALL_HINT, history=bernscan.history(),
                    dw=bernscan.droidwatch_status() if bernscan.find() else {"missing": ["bernscan"]}, **ctx)

    async def save_upload(up, dest: Path, limit: int) -> tuple[int, str] | None:
        size = 0
        with open(dest, "wb") as out:
            while chunk := await up.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    return None
                out.write(chunk)
        os.chmod(dest, 0o600)
        return size, bernscan.sha256_file(dest)

    def run_bernscan(request, sess, collect: Path, apks: list[str], apk_map: Path | None, lang: str,
                     serial: str | None, uploads: list[dict], **dw):
        entry = {"via": "web", "user": sess["user"], "input_sha256": bernscan.sha256_file(collect),
                 "serial": serial, "lang": lang, "files": uploads}
        event = ("bernscan_droidwatch" if dw.get("droidwatch_confirm") else
                 "bernscan_droidwatch_import" if dw.get("droidwatch_import") else "bernscan")
        if dw.get("droidwatch_confirm"):
            entry |= {"droidwatch_sha256": dw["droidwatch_confirm"], "device_kind": dw.get("device_kind"),
                      "client_consent": dw.get("client_consent")}
        try:
            out = bernscan.run(collect, apks=apks, apk_map=apk_map, lang=lang, **dw)
        except bernscan.BernScanError as exc:
            audit.append(event, entry | {"error": str(exc)[:300]})
            return bernscan_page(request, sess, status=400, error=str(exc))
        inputs = {"collect": str(collect), "apks": apks, "apk_map": str(apk_map) if apk_map else None,
                  "uploads": uploads, "lang": lang, "imports": list(dw.get("droidwatch_import") or [])}
        bernscan.save_meta(out["json"].name, {"serial": serial, "user": sess["user"], "via": "web", "inputs": inputs})
        tp = [f for f in out["report"].get("findings", []) if f.get("third_party")]
        audit.append(event, entry | {"report": out["json"].name, "third_party_findings": len(tp)})
        return RedirectResponse(f"/bernscan/report/{out['json'].name}", status_code=303)

    def device_kind(serial: str | None) -> str:
        e = Registry().entries.get(serial) if serial else None
        return e.kind.value if e else "client"          # inconnu : règles les plus strictes

    def dw_input(name: str, sha: str):
        """(meta, chemin de l'APK déposé dont le SHA-256 vaut sha) ou None."""
        if not re.fullmatch(r"[0-9a-f]{64}", sha or "") or bernscan.report_path(name) is None:
            return None
        meta = bernscan.load_meta(name)
        inputs = meta.get("inputs") or {}
        root = bernscan.reports_dir().resolve() / "inputs"
        for a in inputs.get("apks") or []:
            pa = Path(a).resolve()
            if root in pa.parents and pa.is_file() and bernscan.sha256_file(pa) == sha:
                return meta, pa
        return None

    @app.get("/bernscan", response_class=HTMLResponse)
    async def bernscan_home(request: Request):
        sess = need(request)
        try:
            devs = enrolled_devices()
        except Exception:          # liste de confort seulement
            devs = []
        return bernscan_page(request, sess, devices=devs)

    @app.post("/bernscan")
    async def bernscan_upload(request: Request):
        sess, f = await posted(request)
        lang = str(f.get("lang", "fr"))
        if lang not in bernscan.LANGS:
            lang = "fr"
        serial = str(f.get("serial", "")).strip() or None
        if serial and serial not in {d.serial for d in enrolled_devices()}:
            serial = None                       # lien vers les actions seulement pour un appareil enrôlé branché
        col = f.get("collect")
        if col is None or not getattr(col, "filename", ""):
            return bernscan_page(request, sess, status=400, error="dépose d'abord le fichier .json de la collecte")
        apk_ups = [u for u in f.getlist("apks") if getattr(u, "filename", "")]
        if len(apk_ups) > BERNSCAN_MAX_APKS:
            return bernscan_page(request, sess, status=400, error=f"{BERNSCAN_MAX_APKS} APK au plus")
        d = bernscan.work_dir()
        uploads = []
        got = await save_upload(col, d / "collect.json", BERNSCAN_MAX_COLLECT)
        if got is None:
            shutil.rmtree(d)
            return bernscan_page(request, sess, status=400, error="collecte trop grosse (20 Mo max)")
        uploads.append({"role": "collect", "name": os.path.basename(col.filename)[:120], "size": got[0], "sha256": got[1]})
        apks = []
        for i, u in enumerate(apk_ups):
            dest = d / f"apk-{i:02d}.apk"
            got = await save_upload(u, dest, MAX_UPLOAD)
            if got is None:
                shutil.rmtree(d)
                return bernscan_page(request, sess, status=400, error="APK trop gros (512 Mo max)")
            uploads.append({"role": "apk", "name": os.path.basename(u.filename)[:120], "size": got[0], "sha256": got[1]})
            apks.append(str(dest))
        apk_map = None
        m = f.get("apk_map")
        if m is not None and getattr(m, "filename", ""):
            got = await save_upload(m, d / "apk-pull.json", 5 * 1024 * 1024)
            if got is None:
                shutil.rmtree(d)
                return bernscan_page(request, sess, status=400, error="fichier apk-pull trop gros (5 Mo max)")
            uploads.append({"role": "apk-pull", "name": os.path.basename(m.filename)[:120], "size": got[0], "sha256": got[1]})
            apk_map = d / "apk-pull.json"
        imports = []
        r = f.get("dwreport")
        if r is not None and getattr(r, "filename", ""):
            ext = Path(r.filename).suffix.lower()
            if ext not in (".html", ".htm", ".json"):
                shutil.rmtree(d)
                return bernscan_page(request, sess, status=400, error="rapport Droidwatch : .html ou .json attendu")
            if not apks:
                shutil.rmtree(d)
                return bernscan_page(request, sess, status=400, error="rapport Droidwatch : dépose aussi son APK")
            dest = d / f"droidwatch-00{'.json' if ext == '.json' else '.html'}"
            got = await save_upload(r, dest, 5 * 1024 * 1024)
            if got is None:
                shutil.rmtree(d)
                return bernscan_page(request, sess, status=400, error="rapport Droidwatch trop gros (5 Mo max)")
            uploads.append({"role": "droidwatch-report", "name": os.path.basename(r.filename)[:120],
                            "size": got[0], "sha256": got[1]})
            imports.append(str(dest))
        return run_bernscan(request, sess, d / "collect.json", apks, apk_map, lang, serial, uploads,
                            **({"droidwatch_import": imports} if imports else {}))

    @app.post("/device/{serial}/bernscan")
    async def device_bernscan(request: Request, serial: str):
        """Collecte en lecture seule (NORMAL) puis analyse par BernScan."""
        sess, f = await posted(request)
        lang = str(f.get("lang", "fr"))
        if lang not in bernscan.LANGS:
            lang = "fr"
        def go():
            rep = antivirus.collect(target(sess, serial))
            collect = bernscan.write_collect(rep)
            return run_bernscan(request, sess, collect, [], None, lang, serial, [{"role": "collect", "name": "berndroid scan"}])
        return guarded(request, sess, serial, "BernScan", go)

    @app.get("/bernscan/report/{name}", response_class=HTMLResponse)
    async def bernscan_report(request: Request, name: str):
        sess = need(request)
        try:
            rep = bernscan.load(name)
        except (bernscan.BernScanError, ValueError) as exc:
            return bernscan_page(request, sess, status=404, error=str(exc))
        meta = bernscan.load_meta(name)
        serial = meta.get("serial")
        try:
            plugged = serial in {d.serial for d in enrolled_devices()} if serial else False
        except Exception:
            plugged = False
        links = {f["finding_id"]: bernscan.action_link(f, serial if plugged else None) for f in rep["findings"]}
        order = {"confirmed": 0, "high_confidence": 1, "suspicious": 2, "pua": 3, "unknown": 4}
        findings_sorted = sorted(rep["findings"], key=lambda x: (order.get(x["classification"], 9), x["target"]))
        dw = bernscan.droidwatch_status() if rep.get("files") and (meta.get("inputs") or {}).get("apks") else None
        return page(request, "bernscan_report.html", sess, rep=rep, name=name, html_name=name[:-5] + ".html",
                    findings=findings_sorted, links=links, report_serial=serial, plugged=plugged, dw=dw)

    @app.get("/bernscan/droidwatch", response_class=HTMLResponse)
    async def droidwatch_confirm(request: Request, report: str = "", sha: str = ""):
        sess = need(request)
        found = dw_input(report, sha)
        if found is None:
            return bernscan_page(request, sess, status=404, error="APK introuvable pour ce rapport")
        meta, path = found
        st = bernscan.droidwatch_status()
        up = next((u for u in (meta.get("inputs") or {}).get("uploads", []) if u.get("sha256") == sha), {})
        return page(request, "bernscan_droidwatch.html", sess, report=report, sha=sha, size=path.stat().st_size,
                    original=up.get("name") or path.name, st=st, kind=device_kind(meta.get("serial")),
                    report_serial=meta.get("serial"))

    @app.get("/bernscan/apk")
    async def bernscan_apk(request: Request, report: str = "", sha: str = ""):
        """APK déposé, à envoyer soi-même sur droidwatch.app (mode manuel)."""
        sess = need(request)
        found = dw_input(report, sha)
        if found is None:
            return bernscan_page(request, sess, status=404, error="APK introuvable pour ce rapport")
        meta, path = found
        up = next((u for u in (meta.get("inputs") or {}).get("uploads", []) if u.get("sha256") == sha), {})
        name = re.sub(r"[^\w.+-]", "_", up.get("name") or path.name)[:120]
        audit.append("bernscan_apk_download", {"via": "web", "user": sess["user"], "report": report, "sha256": sha})
        return FileResponse(path, media_type="application/vnd.android.package-archive", filename=name,
                            content_disposition_type="attachment")

    @app.post("/bernscan/droidwatch-import")
    async def droidwatch_import(request: Request):
        """Rapport Droidwatch téléchargé à la main : relance BernScan avec --droidwatch-import."""
        sess, f = await posted(request)
        name = str(f.get("report", ""))
        if bernscan.report_path(name) is None:
            return bernscan_page(request, sess, status=404, error="rapport introuvable")
        meta = bernscan.load_meta(name)
        inputs = meta.get("inputs") or {}
        if not inputs.get("apks"):
            return bernscan_page(request, sess, status=400, error="ce rapport n'a pas d'APK déposé")
        up = f.get("dwreport")
        if up is None or not getattr(up, "filename", ""):
            return bernscan_page(request, sess, status=400, error="dépose le rapport Droidwatch (.html ou .json)")
        ext = Path(up.filename).suffix.lower()
        if ext not in (".html", ".htm", ".json"):
            return bernscan_page(request, sess, status=400, error="rapport Droidwatch : .html ou .json attendu")
        d = Path(inputs["collect"]).parent
        root = bernscan.reports_dir().resolve() / "inputs"
        if root not in d.resolve().parents:
            return bernscan_page(request, sess, status=400, error="dossier de travail inattendu")
        imports = [i for i in inputs.get("imports") or [] if Path(i).is_file()]
        dest = d / f"droidwatch-{len(imports):02d}{'.json' if ext == '.json' else '.html'}"
        got = await save_upload(up, dest, 5 * 1024 * 1024)
        if got is None:
            dest.unlink(missing_ok=True)
            return bernscan_page(request, sess, status=400, error="rapport Droidwatch trop gros (5 Mo max)")
        uploads = list(inputs.get("uploads", [])) + [{"role": "droidwatch-report", "name": os.path.basename(up.filename)[:120],
                                                      "size": got[0], "sha256": got[1]}]
        return run_bernscan(request, sess, Path(inputs["collect"]), inputs["apks"],
                            Path(inputs["apk_map"]) if inputs.get("apk_map") else None,
                            inputs.get("lang", "fr"), meta.get("serial"), uploads,
                            droidwatch_import=imports + [str(dest)])

    @app.post("/bernscan/droidwatch")
    async def droidwatch_send(request: Request):
        sess, f = await posted(request)
        name, sha = str(f.get("report", "")), str(f.get("sha", ""))
        found = dw_input(name, sha)
        if found is None:
            return bernscan_page(request, sess, status=404, error="APK introuvable pour ce rapport")
        if f.get("acknowledged") != "1":
            return bernscan_page(request, sess, status=400, error="passe par la page de confirmation")
        meta, path = found
        kind = device_kind(meta.get("serial"))
        consent = str(f.get("consent_ref", "")).strip()[:200] or None
        if kind == "client" and (f.get("consent") != "1" or not consent):
            return bernscan_page(request, sess, status=400,
                                 error="appareil d'un client : coche le consentement écrit et donne sa référence")
        st = bernscan.droidwatch_status()
        if not st.get("ready"):
            return bernscan_page(request, sess, status=400,
                                 error="Droidwatch n'est pas prêt : " + ", ".join(st.get("missing", [])))
        inputs = meta["inputs"]
        return run_bernscan(request, sess, Path(inputs["collect"]), inputs["apks"],
                            Path(inputs["apk_map"]) if inputs.get("apk_map") else None,
                            inputs.get("lang", "fr"), meta.get("serial"), inputs.get("uploads", []),
                            droidwatch_confirm=[sha], device_kind=kind, client_consent=consent,
                            droidwatch_import=[i for i in inputs.get("imports") or [] if Path(i).is_file()])

    @app.get("/bernscan/file/{name}")
    async def bernscan_file(request: Request, name: str):
        need(request)
        p = bernscan.report_path(name)
        if p is None:
            return PlainTextResponse("introuvable", status_code=404)
        media = "application/json" if name.endswith(".json") else "text/html"
        return FileResponse(p, media_type=media, filename=name, content_disposition_type="attachment")

    # ---------- GOD / ULTRA ----------
    @app.get("/priv", response_class=HTMLResponse)
    async def priv_page(request: Request):
        sess = need(request)
        p = privileges()
        devices, _ = discovery.discover(audit)
        reg = Registry()
        eligible = [d for d in devices if (e := reg.check(d.serial, d.identity())[0]) and e.kind in (Kind.LAB, Kind.OWNED)]
        return page(request, "priv.html", sess, state=p.state(), eligible=eligible,
                    locked=bool(p._secrets().get("emergency_lock")))

    @app.post("/priv")
    async def priv_post(request: Request):
        sess, f = await posted(request)
        p = privileges()
        what = str(f.get("what", ""))
        audit.append("web_priv", {"user": sess["user"], "what": what})
        try:
            if what == "god":
                p.precheck("god")
                serial = str(f.get("serial", ""))
                t = Target(serial, audit=audit, actor=actor(sess))
                god = p.god_on(serial, str(f.get("password", "")), Registry(), t.device.identity(),
                               days=int(f.get("days") or 1))
                msg = f"GOD actif sur {god['serial']} jusqu'au {god['until']}."
            elif what == "ultra":
                p.precheck("ultra")
                u = p.ultra_on(str(f.get("password", "")), str(f.get("reason", "")),
                               hours=float(f.get("hours") or 1))
                msg = f"GOD + ULTRA actif sur {u['serial']} jusqu'au {u['until']}."
            elif what == "off":
                p.end(reason="fin demandée (web)")
                msg = "Session privilégiée terminée."
            elif what == "lock":
                p.emergency_lock()
                msg = "Verrouillage d'urgence : GOD et ULTRA coupés."
            elif what == "unlock":
                p.unlock(str(f.get("password", "")))
                msg = "Verrouillage d'urgence levé."
            else:
                return result(request, sess, None, "Modes privilégiés", error="action inconnue", status=400)
        except (SessionError, TargetError, ValueError) as exc:
            return result(request, sess, None, "Modes privilégiés", error=f"refusé : {exc}", status=403)
        return result(request, sess, None, "Modes privilégiés", message=msg)

    return app
