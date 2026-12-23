"""D5 : écran (faux scrcpy), shell libre, avertissements, interface web (aucune commande vers un vrai appareil)."""

import ast
import inspect
import json
import os
import re
import stat
from datetime import date, timedelta
from pathlib import Path

import pytest
from argon2 import PasswordHasher

from berndroid import impact, ops, screen, tools
from berndroid.audit import AuditLog, state_dir
from berndroid.levels import Level
from berndroid.registry import Registry
from berndroid.session import Privileges
from berndroid.target import Target, TargetError

SERIAL = "R52TEST0001"
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"}
FAST = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
WEB_PW = "mot-de-passe-web-123"


@pytest.fixture
def owned(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "owned", "user")
    yield reg
    for s in list(screen.sessions()):
        screen.stop(s)


@pytest.fixture
def client(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "client", "Client A", note="autorisation écrite n° 1",
               until=(date.today() + timedelta(days=5)).isoformat())
    yield reg
    for s in list(screen.sessions()):
        screen.stop(s)


def T(reg, level=Level.ADVANCED):
    return Target(SERIAL, level=level, registry=reg, audit=AuditLog())


def events(kind=None):
    p = state_dir() / "audit.jsonl"
    rows = [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []
    return [r for r in rows if kind is None or r["event"] == kind]


def runs(fake):
    p = fake / "scrcpy-runs.log"
    return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []


# ---------- scrcpy ----------

def test_scrcpy_detecte_et_adb_debian_transmis(owned, fake):
    assert screen.scrcpy_version() == (5, 0, 1)
    s = screen.start(T(owned), "mirror", {"max_size": 1024, "bit_rate": 8})
    assert screen.sessions()[SERIAL]["pid"] == s["pid"]
    r = runs(fake)[-1]
    assert r["serial"] == SERIAL and r["adb"] == str(fake / "adb")       # adb de BernDroid, pas celui de scrcpy
    assert r["args"][:1] == ["--no-control"]
    assert "--max-size=1024" in r["args"] and "--video-bit-rate=8M" in r["args"]
    with pytest.raises(TargetError, match="déjà ouverte"):
        screen.start(T(owned), "control")
    out = screen.stop(SERIAL, audit=AuditLog(), actor={"via": "web", "user": "user"})
    assert out["mode"] == "mirror" and SERIAL not in screen.sessions()
    stop = events("screen_stop")[-1]["data"]
    assert stop["duration_s"] >= 0 and stop["user"] == "user"
    op = [e["data"] for e in events("op") if e["data"]["op"] == "scrcpy.mirror"][-1]
    assert op["pid"] == s["pid"] and op["modifies_state"] is True


def test_scrcpy_controle_enregistrement_et_bornes(owned, fake):
    s = screen.start(T(owned), "control")
    assert "--no-control" not in runs(fake)[-1]["args"]
    screen.stop(SERIAL)
    s = screen.start(T(owned), "record")
    rec = Path(s["record"])
    assert rec.parent == state_dir() / "recordings" / SERIAL and rec.suffix == ".mp4"
    assert f"--record={rec}" in runs(fake)[-1]["args"]
    screen.stop(SERIAL)
    for bad in ({"max_size": 100}, {"bit_rate": 99}, {"max_fps": 5}, {"crop": "1:1"}, {"stay_awake": "oui"}):
        with pytest.raises(ops.OperationRefused):
            screen.start(T(owned), "control", bad)
    with pytest.raises(ops.OperationRefused, match="ADVANCED"):
        screen.start(T(owned, Level.NORMAL), "mirror")


def test_scrcpy_trop_ancien_ou_qui_echoue(owned, fake, monkeypatch):
    monkeypatch.setenv("FAKE_SCRCPY_VERSION", "scrcpy 1.25")
    with pytest.raises(TargetError, match="2.0 ou plus récent"):
        screen.start(T(owned), "mirror")
    monkeypatch.delenv("FAKE_SCRCPY_VERSION")
    (fake / "scrcpy-fail").write_text("")
    with pytest.raises(TargetError, match="arrêté tout de suite"):
        screen.start(T(owned), "mirror")


def test_scrcpy_client_permis_avec_avertissement(client, fake):
    assert impact.CLIENT_NOTE in impact.warning("scrcpy.mirror", client=True)
    screen.start(T(client), "mirror")
    screen.stop(SERIAL)


def test_scrcpy_refuse_sans_enrolement(fake):
    with pytest.raises(ops.OperationRefused):
        screen.start(Target(SERIAL, level=Level.ADVANCED, audit=AuditLog()), "mirror")
    assert not runs(fake)


def test_capture_d_ecran(owned, fake):
    p = screen.screenshot(T(owned, Level.NORMAL))
    assert p.read_bytes().startswith(b"\x89PNG")
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert [e["data"]["out_bytes"] for e in events("op") if e["data"]["op"] == "adb.screenshot"]


# ---------- shell libre ----------

def test_shell_libre_refus_et_audit_resume(owned, client_free=None):
    t = T(owned)
    with pytest.raises(ops.OperationRefused, match="ADVANCED"):
        T(owned, Level.NORMAL).run("adb.shell_free", params={"cmd": "echo bonjour"}, confirm="echo")
    with pytest.raises(ops.OperationRefused, match="confirmation"):
        t.run("adb.shell_free", params={"cmd": "echo bonjour"})
    with pytest.raises(ops.OperationRefused):
        t.run("adb.shell_free", params={"cmd": "echo a\nreboot"}, confirm="echo")
    res = t.run("adb.shell_free", params={"cmd": "echo bonjour"}, confirm="echo")
    assert res.stdout == "bonjour\n"
    data = [e["data"] for e in events("op") if e["data"]["op"] == "adb.shell_free"][-1]
    assert data["out_lines"] == 1 and len(data["out_sha256"]) == 64
    assert "bonjour\\n" not in (state_dir() / "audit.jsonl").read_text()      # jamais la sortie


def test_shell_libre_interdit_sur_client(client):
    with pytest.raises(ops.OperationRefused, match="client"):
        T(client).run("adb.shell_free", params={"cmd": "echo x"}, confirm="echo")


# ---------- avertissements ----------

def test_chaque_operation_qui_modifie_a_un_avertissement():
    for name, op in ops.REGISTRY.items():
        if op.modifies_state:
            assert name in impact.IMPACT, name
            assert impact.warning(name)
        else:
            assert impact.warning(name) is None
    assert impact.risk("adb.uninstall") == "destructif" and impact.risk("adb.ls") == "lecture"
    assert impact.risk("adb.app_disable") == "écriture"


# ---------- interface web ----------

@pytest.fixture
def web(owned):
    from fastapi.testclient import TestClient

    from berndroid.web import app as webapp
    from berndroid.web.auth import WebAuth
    audit = AuditLog()
    auth = WebAuth(audit=audit, hasher=FAST)
    auth.setup("user", WEB_PW)
    app = webapp.create_app("JETON-LANCEMENT", 8420, auth=auth, audit=audit)
    c = TestClient(app, base_url="http://127.0.0.1:8420", follow_redirects=False)
    c.auth_ = auth
    return c


ORIGIN = {"origin": "http://127.0.0.1:8420"}


def launch(c):
    r = c.get("/?t=JETON-LANCEMENT")
    assert r.status_code == 303 and "bd_launch" in r.cookies
    return c


def login(c):
    launch(c)
    r = c.post("/login", data={"user": "user", "password": WEB_PW}, headers=ORIGIN)
    assert r.status_code == 303, r.text
    return c


def csrf(c):
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/").text).group(1)


def test_web_jeton_hote_et_entetes(web):
    assert web.get("/").status_code == 403                                   # sans jeton
    assert web.get("/?t=faux").status_code == 403
    r = web.get("/login", headers={"host": "evil.example:8420"})
    assert r.status_code == 400                                              # rebinding DNS
    launch(web)
    r = web.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = web.get("/login")
    assert r.status_code == 200
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    assert "http" not in re.sub(r'http://127\.0\.0\.1', "", r.text.split("<body>")[0])   # pas de ressource externe


def test_web_origin_csrf_et_connexion(web, fake):
    launch(web)
    assert web.post("/login", data={"user": "user", "password": WEB_PW}).status_code == 403   # sans Origin
    assert web.post("/login", data={"user": "user", "password": WEB_PW},
                    headers={"origin": "http://evil.example"}).status_code == 403
    assert web.post("/login", data={"user": "user", "password": "mauvais"}, headers=ORIGIN).status_code == 401
    # écriture sans connexion : refusée, rien envoyé à l'appareil
    before = (fake / "calls.log").read_text() if (fake / "calls.log").exists() else ""
    r = web.post(f"/device/{SERIAL}/action", data={"action": "uninstall", "pkg": "org.x", "acknowledged": "1"},
                 headers=ORIGIN)
    assert r.status_code == 401
    after = (fake / "calls.log").read_text() if (fake / "calls.log").exists() else ""
    assert "uninstall" not in after[len(before):]
    login(web)
    assert web.get("/").status_code == 200
    r = web.post(f"/device/{SERIAL}/screenshot", data={}, headers=ORIGIN)
    assert r.status_code == 403                                              # sans CSRF
    r = web.post(f"/device/{SERIAL}/screenshot", data={"csrf": "faux"}, headers=ORIGIN)
    assert r.status_code == 403
    r = web.post(f"/device/{SERIAL}/screenshot", headers={**ORIGIN, "x-berndroid-csrf": csrf(web)})
    assert r.status_code == 303


def test_web_blocage_apres_erreurs_et_expiration(web):
    launch(web)
    for _ in range(5):
        web.post("/login", data={"user": "user", "password": "mauvais"}, headers=ORIGIN)
    r = web.post("/login", data={"user": "user", "password": WEB_PW}, headers=ORIGIN)
    assert r.status_code == 401 and "bloqué" in r.text
    from datetime import datetime, timezone

    from berndroid.web.auth import IDLE_MAX, WebAuth
    a = WebAuth(base=state_dir() / "autre", hasher=FAST)
    a.setup("user", WEB_PW)
    tok = a.login("user", WEB_PW)
    assert a.session(tok) is not None
    assert a.session(tok, now=datetime.now(timezone.utc) + IDLE_MAX * 2) is None


def test_web_mot_de_passe_distinct_de_god(fake):
    from berndroid.web.auth import AuthError, WebAuth
    Privileges().setup("god", "mot-de-passe-god-1")
    a = WebAuth(hasher=FAST)
    with pytest.raises(AuthError, match="au moins"):
        a.setup("user", "court")
    with pytest.raises(AuthError, match="différer"):
        a.setup("user", "mot-de-passe-god-1")


def test_web_cycle_app_avec_avertissement_et_audit(web, fake, tmp_path):
    login(web)
    tok = csrf(web)
    f = tmp_path / "org.example.web.apk"
    f.write_text("package=org.example.web\nv1\n")
    r = web.post(f"/device/{SERIAL}/upload", data={"csrf": tok, "action": "install"},
                 files={"file": ("org.example.web.apk", f.read_bytes())}, headers=ORIGIN)
    assert r.status_code == 303 and "/confirm?" in r.headers["location"]
    page = web.get(r.headers["location"])
    assert page.status_code == 200 and "Attention" in page.text and "installée" in page.text
    local = re.search(r'name="local" value="([^"]+)"', page.text).group(1)
    form = {"csrf": tok, "action": "install", "local": local, "advanced": "1"}
    assert web.post(f"/device/{SERIAL}/action", data=form, headers=ORIGIN).status_code == 400   # sans avertissement
    r = web.post(f"/device/{SERIAL}/action", data={**form, "acknowledged": "1"}, headers=ORIGIN)
    assert r.status_code == 200 and "Success" in r.text
    # un chemin local hors des téléversements est refusé
    r = web.post(f"/device/{SERIAL}/action", data={**form, "acknowledged": "1", "local": str(f)}, headers=ORIGIN)
    assert r.status_code == 400 and "téléverse" in r.text
    page = web.get(f"/device/{SERIAL}/confirm?action=uninstall&pkg=org.example.web")
    assert "non récupérable" in page.text and "<code>org.example.web</code>" in page.text
    form = {"csrf": tok, "action": "uninstall", "pkg": "org.example.web", "acknowledged": "1", "advanced": "1"}
    r = web.post(f"/device/{SERIAL}/action", data=form, headers=ORIGIN)
    assert r.status_code == 403 and "confirmation" in r.text
    r = web.post(f"/device/{SERIAL}/action", data={**form, "confirm": "org.example.web"}, headers=ORIGIN)
    assert r.status_code == 200 and "Désinstallé" in r.text
    web_ops = [e["data"] for e in events("op") if e["data"].get("via") == "web"]
    assert {"adb.install", "adb.uninstall"} <= {d["op"] for d in web_ops}
    assert all(d["user"] == "user" for d in web_ops)
    refused = [e["data"] for e in events("refused") if e["data"]["op"] == "adb.uninstall"]
    assert refused and refused[-1]["via"] == "web"
    assert [e for e in events("web_action") if e["data"]["action"] == "uninstall"]


def test_web_pages_lecture_et_rapport_imprimable(web, fake):
    (fake / "remote" / "sdcard" / "Download").mkdir(parents=True)
    login(web)
    tok = csrf(web)
    assert SERIAL in web.get("/").text
    assert "SM-T380" in web.get(f"/device/{SERIAL}").text
    assert web.get(f"/device/{SERIAL}/apps?which=all").status_code == 200
    assert "com.android.chrome" in web.get(f"/device/{SERIAL}/app/com.android.chrome").text
    assert web.get(f"/device/{SERIAL}/files").status_code == 200
    assert web.get(f"/device/{SERIAL}/screen").status_code == 200
    assert web.get(f"/device/{SERIAL}/console").status_code == 200
    r = web.post(f"/device/{SERIAL}/diag", data={"csrf": tok, "kind": "quick"}, headers=ORIGIN)
    assert r.status_code == 303
    rep = web.get(r.headers["location"])
    assert rep.status_code == 200 and "Imprimer" in rep.text and "@media print" in web.get("/static/style.css").text
    assert SERIAL not in rep.text.split("<article")[1]                       # série masquée dans le rapport
    assert events("diagnostic")[-1]["data"]["via"] == "web"


def test_web_shell_libre_et_console(web):
    login(web)
    tok = csrf(web)
    page = web.get(f"/device/{SERIAL}/confirm?action=shell&cmd=echo+salut")
    assert "non vérifiée" in page.text and "<code>echo</code>" in page.text
    form = {"csrf": tok, "action": "shell", "cmd": "echo salut", "acknowledged": "1", "advanced": "1"}
    assert web.post(f"/device/{SERIAL}/action", data=form, headers=ORIGIN).status_code == 403
    r = web.post(f"/device/{SERIAL}/action", data={**form, "confirm": "echo"}, headers=ORIGIN)
    assert r.status_code == 200 and "salut" in r.text
    r = web.post(f"/device/{SERIAL}/console", data={"csrf": tok, "op": "adb.shell_free"}, headers=ORIGIN)
    assert r.status_code == 400                                              # seules les lectures déclarées


def test_web_ecran(web, fake):
    login(web)
    tok = csrf(web)
    form = {"csrf": tok, "action": "mirror", "acknowledged": "1", "advanced": "1", "max_size": "1024"}
    r = web.post(f"/device/{SERIAL}/action", data=form, headers=ORIGIN)
    assert r.status_code == 200 and "lancé" in r.text
    assert "--max-size=1024" in runs(fake)[-1]["args"]
    r = web.post(f"/device/{SERIAL}/action", data={**form, "max_size": "99999"}, headers=ORIGIN)
    assert r.status_code in (400, 403)
    r = web.post(f"/device/{SERIAL}/screen/stop", data={"csrf": tok}, headers=ORIGIN)
    assert "arrêtée" in r.text
    assert events("screen_stop")[-1]["data"]["via"] == "web"


def test_web_god_ultra_et_verrouillage(web):
    p = Privileges()
    p.setup("god", "mot-de-passe-god-1")
    p.setup("ultra", "mot-de-passe-ultra-1")
    login(web)
    tok = csrf(web)
    r = web.post("/priv", data={"csrf": tok, "what": "god", "serial": SERIAL, "password": WEB_PW}, headers=ORIGIN)
    assert r.status_code == 403                                              # le mot de passe web ne suffit pas
    r = web.post("/priv", data={"csrf": tok, "what": "god", "serial": SERIAL, "password": "mot-de-passe-god-1"},
                 headers=ORIGIN)
    assert r.status_code == 200 and "GOD actif" in r.text
    assert "GOD actif sur" in web.get("/").text                              # bannière
    r = web.post("/priv", data={"csrf": tok, "what": "ultra", "password": "mot-de-passe-ultra-1",
                                "reason": "test du web D5", "hours": "1"}, headers=ORIGIN)
    assert "GOD + ULTRA actif" in r.text
    r = web.post("/priv", data={"csrf": tok, "what": "lock"}, headers=ORIGIN)
    assert "Verrouillage" in r.text and not Privileges().state()
    assert [e for e in events("web_priv") if e["data"]["user"] == "user"]


# ---------- l'interface ne contourne jamais le moteur ----------

WEB_DIR = Path(__file__).resolve().parent.parent / "src" / "berndroid" / "web"


def test_web_sans_acces_direct_aux_outils():
    for f in WEB_DIR.glob("*.py"):
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names] + [getattr(node, "module", None) or ""]
                assert not {"subprocess", "pty", "pexpect"} & set(names), f"{f.name} importe {names}"
                if isinstance(node, ast.ImportFrom) and node.module in ("tools", "..tools") or "tools" in names:
                    pytest.fail(f"{f.name} importe tools")
            if isinstance(node, ast.Attribute) and node.attr in ("system", "popen", "execv", "execvp", "spawnv"):
                pytest.fail(f"{f.name} appelle os.{node.attr}")


def test_web_chaque_commande_passe_par_le_moteur(web, monkeypatch, tmp_path):
    seen = []
    real_run, real_spawn = tools.run, tools.spawn

    def check(kind):
        frames = [(Path(fr.filename).name, fr.function) for fr in inspect.stack()]
        via_engine = ("ops.py", "execute") in frames
        local_version = ("tools.py", "version") in frames        # « outil --version » sur le PC
        seen.append((kind, via_engine or local_version))

    def run(*a, **k):
        check("run")
        return real_run(*a, **k)

    def spawn(*a, **k):
        check("spawn")
        return real_spawn(*a, **k)

    monkeypatch.setattr(tools, "run", run)
    monkeypatch.setattr(tools, "spawn", spawn)
    login(web)
    tok = csrf(web)
    web.get(f"/device/{SERIAL}/apps")
    web.get(f"/device/{SERIAL}/files")
    web.post(f"/device/{SERIAL}/screenshot", data={"csrf": tok}, headers=ORIGIN)
    web.post(f"/device/{SERIAL}/action", data={"csrf": tok, "action": "mirror", "acknowledged": "1",
                                              "advanced": "1"}, headers=ORIGIN)
    web.post(f"/device/{SERIAL}/screen/stop", data={"csrf": tok}, headers=ORIGIN)
    web.post(f"/device/{SERIAL}/action", data={"csrf": tok, "action": "shell", "cmd": "echo a", "confirm": "echo",
                                              "acknowledged": "1", "advanced": "1"}, headers=ORIGIN)
    assert seen and all(ok for _, ok in seen), seen
    assert ("spawn", True) in seen


def test_cli_ecran_et_shell(owned, fake, capsys):
    from berndroid import cli
    assert cli.main(["tools"]) == 0
    assert "scrcpy" in capsys.readouterr().out
    assert cli.main(["screen", "shot", SERIAL]) == 0
    assert "Capture" in capsys.readouterr().out
    assert cli.main(["screen", "mirror", SERIAL, "--advanced", "--max-size", "800"]) == 0
    assert "Attention" in capsys.readouterr().err
    assert cli.main(["screen", "status"]) == 0
    assert "mirror" in capsys.readouterr().out
    assert cli.main(["screen", "stop", SERIAL]) == 0
    assert cli.main(["shell", SERIAL, "--", "echo", "salut"]) == 2               # sans --advanced
    assert cli.main(["shell", SERIAL, "--advanced", "--confirm", "echo", "--", "echo", "salut"]) == 0
    assert "salut" in capsys.readouterr().out


def test_web_origine_null_ou_absente_cas_de_user(web):
    """Navigateur qui envoie « Origin: null » (ancienne politique no-referrer) : Referer local + CSRF."""
    launch(web)
    assert web.get("/login").headers["referrer-policy"] == "same-origin"
    data = {"user": "user", "password": WEB_PW}
    for h in ({"origin": "null"}, {}):
        assert web.post("/login", data=data, headers=h).status_code == 403            # ni Origin ni Referer
        assert web.post("/login", data=data, headers={**h, "referer": "http://evil.example/login"}).status_code == 403
        assert web.post("/login", data=data,
                        headers={**h, "referer": "http://127.0.0.1:8420.evil.example/"}).status_code == 403
    r = web.post("/login", data=data, headers={"origin": "null", "referer": "http://127.0.0.1:8420/login"})
    assert r.status_code == 303
    tok = csrf(web)
    ref = {"origin": "null", "referer": f"http://127.0.0.1:8420/device/{SERIAL}/screen"}
    assert web.post(f"/device/{SERIAL}/screenshot", data={}, headers=ref).status_code == 403   # CSRF toujours exigé
    assert web.post(f"/device/{SERIAL}/screenshot", data={"csrf": tok}, headers=ref).status_code == 303
    # localhost au lieu de 127.0.0.1, même port : accepté ; autre port : refusé
    loc = {"origin": "http://localhost:8420"}
    assert web.post(f"/device/{SERIAL}/screenshot", data={"csrf": tok}, headers=loc).status_code == 303
    assert web.post(f"/device/{SERIAL}/screenshot", data={"csrf": tok},
                    headers={"origin": "http://127.0.0.1:9999"}).status_code == 403


def test_web_sec_fetch_site_navigateur_strict(web, capsys):
    """Brave et navigateurs stricts : Origin null ou absent, sans Referer → Sec-Fetch-Site décide."""
    launch(web)
    data = {"user": "user", "password": WEB_PW}
    for origin in ("null", None):
        h = {} if origin is None else {"origin": origin}
        assert web.post("/login", data=data, headers={**h, "sec-fetch-site": "cross-site"}).status_code == 403
        assert web.post("/login", data=data, headers={**h, "sec-fetch-site": "same-site"}).status_code == 403
        assert web.post("/login", data=data, headers={**h, "sec-fetch-site": "none"}).status_code == 403
    # cross-site l'emporte même avec une origine locale (en-tête forgé par une page étrangère impossible,
    # mais on refuse par prudence)
    assert web.post("/login", data=data, headers={**ORIGIN, "sec-fetch-site": "cross-site"}).status_code == 403
    r = web.post("/login", data=data, headers={"origin": "null", "sec-fetch-site": "same-origin"})
    assert r.status_code == 303 and r.headers["location"] == "/"          # redirection relative : même hôte
    tok = csrf(web)
    sf = {"sec-fetch-site": "same-origin"}
    assert web.post(f"/device/{SERIAL}/screenshot", data={}, headers=sf).status_code == 403     # CSRF exigé
    assert web.post(f"/device/{SERIAL}/screenshot", data={"csrf": tok}, headers=sf).status_code == 303
    err = capsys.readouterr().err
    assert "refus (origine)" in err and "sec-fetch-site='cross-site'" in err
    assert WEB_PW not in err and "JETON-LANCEMENT" not in err


def test_web_localhost_et_127_independants(web):
    """Les cookies sont propres à l'hôte : chaque hôte demande l'adresse avec ?t=."""
    from fastapi.testclient import TestClient
    c = TestClient(web.app, base_url="http://localhost:8420", follow_redirects=False)
    assert c.get("/login").status_code == 403
    assert c.get("/?t=JETON-LANCEMENT").status_code == 303
    r = c.post("/login", data={"user": "user", "password": WEB_PW}, headers={"origin": "http://localhost:8420"})
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert c.get("/").status_code == 200
    for host in ("0.0.0.0:8420", "[::1]:8420", "127.0.0.1:9999"):
        assert c.get("/login", headers={"host": host}).status_code == 400


def test_options_de_controle_refusees_sans_controle(owned, fake):
    """Cas réel du g84 : « Cannot request to stay awake if control is disabled »."""
    for mode in ("mirror", "record"):
        for k in ("stay_awake", "turn_screen_off"):
            with pytest.raises(TargetError, match="seulement en mode « control »"):
                screen.start(T(owned), mode, {k: True})
    assert not runs(fake)                                   # refusé avant de lancer scrcpy
    screen.start(T(owned), "control", {"stay_awake": True, "turn_screen_off": True})
    assert {"--stay-awake", "--turn-screen-off"} <= set(runs(fake)[-1]["args"])
    screen.stop(SERIAL)


# ---------- applications par date d'installation ----------

from conftest import FIX  # noqa: E402

from berndroid import apps as A  # noqa: E402
from berndroid.engines import apps as aparse  # noqa: E402


def test_dates_d_usine_et_systeme_extrait_reel_g84_lab():
    text = "".join(l for l in (FIX / "d5" / "dumpsys-lab-extract.txt").read_text().splitlines(True)
                   if not l.startswith("# "))
    d = aparse.parse_dumpsys_packages(text)
    for a in d.values():
        A.annotate(a)
        assert a["system"] is True and a["factory"] is True           # 2008-12-31 et 1969-12-31
    assert d["com.aura.oobe.motorola"]["source"] == "com.aura.oobe.motorola"
    assert d["com.google.android.networkstack.tethering"]["first_install"].startswith("1969-12-31")
    assert d["com.android.chrome"]["source"] == "d'usine" and not d["com.android.chrome"]["outside_store"]


def _apps():
    rows = [
        {"package": "a.usine", "system": True, "first_install": "2008-12-31 19:00:00", "last_update": "2008-12-31 19:00:00"},
        {"package": "b.store", "system": False, "installer": "com.android.vending",
         "first_install": "2026-10-01 10:00:00", "last_update": "2026-12-10 08:00:00"},
        {"package": "c.apk", "system": False, "installer": "com.google.android.packageinstaller",
         "first_install": "2026-11-20 09:00:00", "last_update": "2026-11-20 09:00:00"},
        {"package": "d.adb", "system": False, "first_install": "2026-12-01 12:00:00", "last_update": "2026-12-01 12:00:00"},
        {"package": "e.fdroid", "system": False, "installer": "org.fdroid.fdroid",
         "first_install": "2026-06-01 12:00:00", "last_update": "2026-06-01 12:00:00"},
    ]
    return [A.annotate(r) for r in rows]


def test_tri_installation_mise_a_jour_et_depuis():
    rows = _apps()
    assert [a["package"] for a in A.sort_apps(rows, "installed")] == ["d.adb", "c.apk", "b.store", "e.fdroid", "a.usine"]
    assert [a["package"] for a in A.sort_apps(rows, "updated")][0] == "b.store"
    assert [a["package"] for a in A.sort_apps(rows, "name")][0] == "a.usine"
    since = [a["package"] for a in A.sort_apps(rows, "installed", "2026-11-15")]
    assert since == ["d.adb", "c.apk", "b.store"]                      # b.store : mise à jour le 10/12
    src = {a["package"]: (a["source"], a["outside_store"]) for a in rows}
    assert src["b.store"] == ("Play Store", False) and src["e.fdroid"] == ("F-Droid", False)
    assert src["c.apk"] == ("APK installé à la main", True) and src["d.adb"] == ("adb ou inconnu", True)
    assert src["a.usine"] == ("d'usine", False)
    pre = A.annotate({"package": "com.facebook.katana", "system": False, "code_path": "/product/preinstall/facebook",
                      "first_install": "2008-12-31 19:00:00"})                # cas réel du g84 lab
    assert pre["source"] == "préinstallée (fabricant)" and not pre["outside_store"]


def test_horloge_du_telephone(owned, fake):
    import time
    assert A.clock_warning(A.clock(T(owned, Level.NORMAL))) is None
    (fake / "device-time.txt").write_text(str(int(time.time()) - 580 * 86400))   # cas du g84 lab
    w = A.clock_warning(A.clock(T(owned, Level.NORMAL)))
    assert "en retard" in w and ("579 jours" in w or "580 jours" in w)


def test_cli_apps_tri(owned, fake, capsys):
    from berndroid import cli
    import time
    (fake / "device-time.txt").write_text(str(int(time.time()) - 580 * 86400))
    assert cli.main(["apps", SERIAL, "--sort", "installed"]) == 0
    out, err = capsys.readouterr()
    assert "INSTALLÉE" in out and "d'usine" in out and "horloge du téléphone fausse" in err
    assert cli.main(["apps", SERIAL, "--sort", "updated", "--since", "2030-01-01", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert cli.main(["apps", SERIAL, "--since", "hier"]) == 2


def test_web_apps_tri_et_depuis(web, fake):
    import time
    (fake / "device-time.txt").write_text(str(int(time.time()) - 580 * 86400))
    login(web)
    r = web.get(f"/device/{SERIAL}/apps?which=all&sort=updated&since=2000-01-01")
    assert r.status_code == 200 and "Installée le" in r.text and "horloge du téléphone fausse" in r.text
    assert web.get(f"/device/{SERIAL}/apps?sort=n'importe&since=pas-une-date").status_code == 200


# ---------- hors zone : lecture en GOD, écriture en GOD + ULTRA (lab / owned seulement) ----------

from berndroid import files as F  # noqa: E402
from berndroid import params as PP  # noqa: E402

GOD_PW, ULTRA_PW = "mot-de-passe-god-1", "mot-de-passe-ultra-1"


def _god(reg, ultra=False):
    p = Privileges()
    p.setup("god", GOD_PW)
    p.god_on(SERIAL, GOD_PW, reg, TAB)
    if ultra:
        p.setup("ultra", ULTRA_PW)
        p.ultra_on(ULTRA_PW, "essai hors zone D5")
    return p


def TP(reg, priv, level=Level.ADVANCED):
    return Target(SERIAL, level=level, registry=reg, privileges=priv, audit=AuditLog())


def test_lecture_hors_zone_refusee_sans_god(owned, fake):
    (fake / "remote" / "system" / "etc").mkdir(parents=True)
    for lvl in (Level.NORMAL, Level.ADVANCED):
        with pytest.raises(ops.OperationRefused, match="niveau GOD"):
            F.ls(TP(owned, Privileges(), lvl), "/system")


def test_lecture_hors_zone_permise_en_god(owned, fake):
    (fake / "remote" / "system" / "etc").mkdir(parents=True)
    (fake / "remote" / "system" / "build.prop").write_text("ro.x=1\n")
    t = TP(owned, _god(owned), Level.NORMAL)
    assert {e["name"] for e in F.ls(t, "/system")} == {"etc", "build.prop"}
    assert F.du(t, "/system")[-1]["path"] == "/system"
    assert len(F.remote_sha256(t, "/system/build.prop")) == 64
    ev = [e["data"] for e in events("op") if e["data"]["op"] == "adb.ls"][-1]
    assert ev["hors_zone"] is True and ev["path"] == "/system"
    with pytest.raises(TargetError, match="accès refusé"):          # « Permission denied » d'Android
        F.ls(t, "/data/data")
    for bad in ("/system/../data", "/system/./etc", "/system//etc", "/system/a\nb"):
        with pytest.raises(ops.OperationRefused):
            F.ls(t, bad)
    with pytest.raises(ops.OperationRefused, match="GOD \\+ ULTRA"):   # écriture : GOD ne suffit pas
        F.rm(t, "/system/build.prop", confirm="/system/build.prop")


def test_ecriture_hors_zone_en_ultra_confirmation_chemin_complet(owned, fake, tmp_path):
    (fake / "remote" / "mnt" / "test").mkdir(parents=True)
    (fake / "remote" / "mnt" / "test" / "x.txt").write_text("x")
    (fake / "remote" / "system").mkdir(parents=True)
    (fake / "remote" / "system" / "y.txt").write_text("y")
    t = TP(owned, _god(owned, ultra=True))
    assert t.expected_confirm("adb.rm", {"wpath": "/mnt/test/x.txt"}) == "/mnt/test/x.txt"
    assert t.expected_confirm("adb.rm", {"wpath": "/sdcard/x.txt"}) == "x.txt"      # dans la zone : inchangé
    with pytest.raises(ops.OperationRefused, match="confirmation"):
        F.rm(t, "/mnt/test/x.txt", confirm="x.txt")
    assert F.rm(t, "/mnt/test/x.txt", confirm="/mnt/test/x.txt")["removed"] == "/mnt/test/x.txt"
    ev = [e["data"] for e in events("op") if e["data"]["op"] == "adb.rm"][-1]
    assert ev["hors_zone"] is True
    with pytest.raises(TargetError, match="lecture seule"):        # Android refuse : message clair
        F.rm(t, "/system/y.txt", confirm="/system/y.txt")
    with pytest.raises(ops.OperationRefused, match="premier niveau"):
        F.rm(t, "/system", recursive=True, confirm="/system")
    f = tmp_path / "z.txt"
    f.write_text("z")
    assert F.push(t, str(f), "/mnt/test/z.txt")["remote"] == "/mnt/test/z.txt"


def test_hors_zone_jamais_sur_client(client, fake):
    class Ultra:                                        # même si une session ULTRA existait
        def level_for(self, serial):
            return Level.ULTRA
    (fake / "remote" / "system").mkdir(parents=True)
    t = TP(client, Ultra())
    with pytest.raises(ops.OperationRefused, match="hors zone"):
        F.ls(t, "/system")
    assert impact.zone_warning("/system") == impact.ZONE_READ
    assert impact.zone_warning("/sdcard") is None
    assert impact.zone_warning("/mnt/x", write=True) == impact.ZONE_WRITE


def test_cli_et_web_hors_zone_en_god(owned, fake, capsys, web):
    from berndroid import cli
    (fake / "remote" / "vendor").mkdir(parents=True)
    _god(owned)
    assert cli.main(["files", SERIAL, "/vendor"]) == 0
    assert "hors zone" in capsys.readouterr().err
    login(web)
    r = web.get(f"/device/{SERIAL}/files?path=/vendor")
    assert r.status_code == 200 and "hors zone" in r.text
    Privileges().end()
    r = web.get(f"/device/{SERIAL}/files?path=/vendor")
    assert r.status_code == 403 and "niveau GOD" in r.text


def test_du_partiel_hors_zone(owned, fake, capsys):
    from berndroid import cli
    (fake / "remote" / "vendor" / "etc").mkdir(parents=True)
    _god(owned)
    rows = F.du(TP(owned, Privileges()), "/vendor")
    assert rows.partial and "accès refusé" in rows.reason and rows[0]["path"] == "/vendor/etc"
    assert cli.main(["du", SERIAL, "/vendor"]) == 0
    assert "résultat partiel" in capsys.readouterr().err


# ---------- root par su (B-8) : lecture en GOD, écriture en GOD + ULTRA, lab / owned ----------

from berndroid import root as R  # noqa: E402


def su_calls(fake):
    p = fake / "su-argv.log"
    return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []


def _protected(fake):
    d = fake / "remote" / "data" / "data" / "org.example"
    d.mkdir(parents=True)
    (d / "notes.txt").write_text("secret\n")
    return d


def test_root_detection_et_cache(owned, fake):
    t = TP(owned, Privileges(), Level.NORMAL)
    assert R.detect(t)["su"] is False and "su absent" in R.detect(t)["detail"]
    (fake / "su").write_text("deny")
    assert "refusé sur le téléphone" in R.detect(t, refresh=True)["detail"]
    (fake / "su").write_text("ok")
    assert R.detect(t)["su"] is False                       # cache tant qu'on ne redemande pas
    e = R.detect(t, refresh=True)
    assert e["su"] is True and e["detail"] == "oui (su)"
    assert R.classify(-1, "", "délai dépassé (40 s)")[1].startswith("pas de réponse de su")
    assert [x for x in events("op") if x["data"]["op"] == "su.id"][-1]["data"]["via_su"] is True


def test_lecture_protegee_par_su_en_god(owned, fake, tmp_path):
    _protected(fake)
    (fake / "su").write_text("ok")
    with pytest.raises(ops.OperationRefused, match="niveau GOD"):      # sans GOD : ni hors zone, ni su
        F.ls(TP(owned, Privileges()), "/data/data")
    assert not su_calls(fake)
    t = TP(owned, _god(owned))
    assert {e["name"] for e in F.ls(t, "/data/data")} == {"org.example"}
    assert F.stat(t, "/data/data/org.example/notes.txt")["type"] == "fichier"
    out = tmp_path / "out"
    out.mkdir()
    r = F.pull(t, "/data/data/org.example/notes.txt", str(out))
    assert r["via_su"] and (out / "notes.txt").read_text() == "secret\n"
    assert stat.S_IMODE((out / "notes.txt").stat().st_mode) == 0o600
    ev = [e["data"] for e in events("op") if e["data"]["op"].startswith("su.")]
    assert {e["op"] for e in ev} >= {"su.ls", "su.stat", "su.cat", "su.sha256"}
    assert all(e["via_su"] and e["hors_zone"] for e in ev if e["op"] != "su.id")
    with pytest.raises(ops.OperationRefused, match="ULTRA"):            # écriture : GOD ne suffit pas
        ops.execute("su.rm", SERIAL, registry=owned, identity=TAB, privileges=Privileges(),
                    params={"wpath": "/data/data/org.example/notes.txt"}, confirm="/data/data/org.example/notes.txt")


def test_su_refuse_sur_le_telephone_ou_absent(owned, fake):
    _protected(fake)
    t = TP(owned, _god(owned))
    with pytest.raises(TargetError, match="accès refusé"):             # su absent : refus d'Android rapporté
        F.ls(t, "/data/data")
    (fake / "su").write_text("deny")
    with pytest.raises(TargetError, match="accès refusé"):
        F.ls(t, "/data/data")


def test_ecriture_par_su_en_ultra(owned, fake, tmp_path):
    d = _protected(fake)
    (fake / "su").write_text("ok")
    t = TP(owned, _god(owned, ultra=True))
    src = tmp_path / "cfg.txt"
    src.write_text("nouveau\n")
    r = F.push(t, str(src), "/data/data/org.example/cfg.txt")
    assert (d / "cfg.txt").read_text() == "nouveau\n" and r["remote"] == "/data/data/org.example/cfg.txt"
    assert not list((fake / "remote" / "data" / "local" / "tmp").glob("berndroid-stage-*"))   # nettoyé
    with pytest.raises(ops.OperationRefused, match="confirmation"):
        F.rm(t, "/data/data/org.example/notes.txt", confirm="notes.txt")
    F.rm(t, "/data/data/org.example/notes.txt", confirm="/data/data/org.example/notes.txt")
    assert not (d / "notes.txt").exists()
    assert [e for e in events("op") if e["data"]["op"] == "su.rm" and e["data"]["via_su"]]
    with pytest.raises(ops.OperationRefused, match="premier niveau"):
        ops.execute("su.rm_recursive", SERIAL, level=Level.ADVANCED, registry=owned, identity=TAB,
                    privileges=Privileges(), params={"wpath": "/data"}, confirm="/data")


def test_su_jamais_sur_client(client, fake):
    class Ultra:
        def level_for(self, serial):
            return Level.ULTRA
    (fake / "su").write_text("ok")
    for name, params in (("su.id", {}), ("su.ls", {"path": "/data"}), ("su.rm", {"wpath": "/data/x/y"})):
        with pytest.raises(ops.OperationRefused, match="client"):
            ops.execute(name, SERIAL, level=Level.ADVANCED, registry=client, identity=TAB,
                        privileges=Ultra(), params=params, confirm="/data/x/y")
    assert not R.usable(TP(client, Ultra()))
    assert not su_calls(fake)


@pytest.mark.parametrize("name", ["a;reboot", "$(reboot)", "`reboot`", "x y", "it's", "a|b", "a&&b"])
def test_su_double_guillemets_contre_l_injection(owned, fake, name):
    d = fake / "remote" / "data" / "data"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text("x")
    (fake / "su").write_text("ok")
    t = TP(owned, _god(owned))
    path = f"/data/data/{name}"
    assert F.stat(t, path)["type"] == "fichier"
    inner = su_calls(fake)[-1]
    assert inner[-1] == path and inner[:4] == ["stat", "-L", "-c", "%n|%s|%Y|%F"]   # un seul argument intact
