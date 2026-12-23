"""Pont BernScan (contrat BernScan §4) : faux bernscan, puis le vrai s'il est installé. Aucun réseau."""

import json
import os
import re
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
from argon2 import PasswordHasher
from conftest import FIX

from berndroid import bernscan, cli
from berndroid.audit import AuditLog, state_dir
from berndroid.registry import Registry

SERIAL = "R52TEST0001"
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"}
FAST = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
WEB_PW = "mot-de-passe-web-123"
ORIGIN = {"origin": "http://127.0.0.1:8420"}
REAL = Path.home() / "IA" / "BernScan" / ".venv" / "bin" / "bernscan"

FAKE = r'''
import json, sys, hashlib, os
from pathlib import Path
a = sys.argv[1:]
if a[0] == "droidwatch-status":
    ready = bool(os.environ.get("FAKE_DW_READY"))
    print(json.dumps({"service": "droidwatch", "ready": ready, "missing": [] if ready else ["edition", "key"],
                      "key_error": None, "daily_limit": 5, "used_today": 1, "remaining": 4, "edition": "lab",
                      "preview": bool(os.environ.get("FAKE_DW_PREVIEW")),
                      "max_upload_bytes": 209715200})); sys.exit(0)
log = Path(os.environ["FAKE_BERNSCAN_LOG"]); log.write_text(json.dumps(a))
with open(str(log) + ".all", "a") as fh: fh.write(json.dumps(a) + "\n")
if os.environ.get("FAKE_BERNSCAN_FAIL"):
    print("entrée refusée : schéma refusé", file=sys.stderr); sys.exit(2)
src = Path(a[a.index("--in") + 1]).read_bytes(); out = Path(a[a.index("--out") + 1]); lang = a[a.index("--lang") + 1]
h = hashlib.sha256(src).hexdigest()
rep = {"schema": "bernscan.android-report/1", "bernscan_version": "0.0-fake", "generated": "2026-12-16T20:00:00+00:00",
       "lang": lang, "input": {"schema": "berndroid.av-collect/1", "sha256": h, "collected": None, "device": {"model": "SM-T380"},
       "system": "Android 9", "serial_masked": "R5*******01"}, "intelligence": [{"source": "clamav", "revision": "1",
       "updated": None, "age_days": 40, "status": "stale", "used": True}],
       "coverage": {"methods": {"clamav": "performed", "yara": "not_performed"}},
       "summary": {"confirmed": 1, "high_confidence": 1, "suspicious": 0, "pua": 0, "findings_total": 2, "apps_total": 3,
                   "verdict": "2 constat(s)"},
       "findings": [{"finding_id": "BSF-1", "target": "org.example.spy", "classification": "confirmed", "detection_type": "signature",
                     "rule_id": "BS-AND-L-APK", "evidence": ["<script>x</script>"], "confidence": "c", "recommendation": "uninstall",
                     "berndroid_action": "uninstall"},
                    {"finding_id": "BSF-2", "target": "com.example.adm", "classification": "high_confidence", "detection_type": "clamav",
                     "rule_id": "CLAMAV:X", "evidence": [], "confidence": "c", "recommendation": "disable", "berndroid_action": "app-disable"}],
       "limits": ["limite <b>non échappée ?</b>"]}
apks = a[a.index("--apk") + 1:] if "--apk" in a else []
apks = [x for x in apks if not x.startswith("--")][:len([x for x in apks if x.endswith(".apk")])]
rep["files"] = [{"name": Path(x).name, "sha256": hashlib.sha256(Path(x).read_bytes()).hexdigest(), "size": 1,
                 "package": None, "link": None} for x in apks]
n = len(list(out.glob("*.json")))
stem = "android-report-20261216T200000Z-" + h[:8] + (f"-{n}" if n else "")
(out / (stem + ".json")).write_text(json.dumps(rep)); (out / (stem + ".html")).write_text("<!DOCTYPE html><p>rapport</p>")
print(out / (stem + ".json")); print(out / (stem + ".html")); print("2 constat(s)")
'''


@pytest.fixture
def fake_bernscan(tmp_path, monkeypatch):
    exe = tmp_path / "bernscan"
    exe.write_text(f"#!{sys.executable}\n" + FAKE)
    exe.chmod(0o755)
    monkeypatch.setenv("BERNDROID_BERNSCAN", str(exe))
    monkeypatch.setenv("FAKE_BERNSCAN_LOG", str(tmp_path / "bernscan-args.json"))
    return tmp_path / "bernscan-args.json"


@pytest.fixture
def owned(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "owned", "user")
    return reg


@pytest.fixture
def web(owned):
    from fastapi.testclient import TestClient

    from berndroid.web import app as webapp
    from berndroid.web.auth import WebAuth
    audit = AuditLog()
    auth = WebAuth(audit=audit, hasher=FAST)
    auth.setup("user", WEB_PW)
    c = TestClient(webapp.create_app("JETON-LANCEMENT", 8420, auth=auth, audit=audit),
                   base_url="http://127.0.0.1:8420", follow_redirects=False)
    assert c.get("/?t=JETON-LANCEMENT").status_code == 303
    assert c.post("/login", data={"user": "user", "password": WEB_PW}, headers=ORIGIN).status_code == 303
    return c


def csrf(c):
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/bernscan").text).group(1)


def events(kind):
    p = state_dir() / "audit.jsonl"
    return [json.loads(l) for l in p.read_text().splitlines() if json.loads(l)["event"] == kind] if p.exists() else []


def _collect_bytes():
    return json.dumps({"schema": "berndroid.av-collect/1", "coverage": {}, "apps": []}).encode()


# ---------- module ----------

def test_absent_ne_casse_rien(monkeypatch, tmp_path, fake):
    monkeypatch.setenv("BERNDROID_BERNSCAN", str(tmp_path / "absent"))
    assert bernscan.find() is None
    with pytest.raises(bernscan.BernScanError, match="non installé"):
        bernscan.run(tmp_path / "x.json")


def test_noms_de_rapport_et_liens(fake):
    assert bernscan.report_path("../../etc/passwd") is None and bernscan.report_path("x.json") is None
    f = {"berndroid_action": "uninstall", "target": "org.example.spy"}
    assert bernscan.action_link(f, SERIAL) == f"/device/{SERIAL}/confirm?action=uninstall&pkg=org.example.spy"
    assert bernscan.action_link(f | {"target": "x&action=rm"}, SERIAL) is None
    assert bernscan.action_link(f | {"berndroid_action": "rm"}, SERIAL) is None
    assert bernscan.action_link(f, None) is None


def test_erreur_de_bernscan_montree(fake, fake_bernscan, monkeypatch, tmp_path):
    monkeypatch.setenv("FAKE_BERNSCAN_FAIL", "1")
    p = tmp_path / "c.json"
    p.write_bytes(_collect_bytes())
    with pytest.raises(bernscan.BernScanError, match="schéma refusé"):
        bernscan.run(p)


# ---------- CLI ----------

def test_cli_scan_bernscan(fake, owned, fake_bernscan, capsys):
    rc = cli.main(["scan", SERIAL, "--bernscan", "--lang", "en"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "BernScan : 2 constat(s)" in out and "HTML :" in out
    args = json.loads(fake_bernscan.read_text())
    assert args[0] == "android-report" and args[args.index("--lang") + 1] == "en"
    collect = Path(args[args.index("--in") + 1])
    assert json.loads(collect.read_text())["schema"] == "berndroid.av-collect/1"
    assert collect.parent.parent == bernscan.reports_dir() / "inputs" and oct(collect.stat().st_mode & 0o777) == "0o600"
    e = events("bernscan")[-1]["data"]
    assert e["via"] == "cli" and e["report"].startswith("android-report-") and len(e["input_sha256"]) == 64


def test_cli_scan_bernscan_absent(fake, owned, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("BERNDROID_BERNSCAN", str(tmp_path / "absent"))
    assert cli.main(["scan", SERIAL, "--bernscan"]) == 1
    assert "BernScan non installé" in capsys.readouterr().err


# ---------- interface web ----------

def test_web_bernscan_non_installe(web, monkeypatch, tmp_path):
    monkeypatch.setenv("BERNDROID_BERNSCAN", str(tmp_path / "absent"))
    r = web.get("/bernscan")
    assert r.status_code == 200 and "BernScan non installé" in r.text and "pip install" in r.text
    assert 'href="/bernscan"' in web.get("/").text                     # entrée de navigation
    assert web.get(f"/device/{SERIAL}").status_code == 200              # le reste marche


def test_web_depot_protections(web, fake_bernscan):
    files = {"collect": ("collecte.json", _collect_bytes(), "application/json")}
    assert web.post("/bernscan", files=files, data={"csrf": csrf(web)}).status_code == 403          # sans Origin
    assert web.post("/bernscan", files=files, data={"csrf": "faux"}, headers=ORIGIN).status_code == 403
    r = web.post("/bernscan", data={"csrf": csrf(web)}, headers=ORIGIN)
    assert r.status_code == 400 and "dépose" in r.text
    assert not fake_bernscan.exists()


def test_web_depot_et_rapport(web, fake_bernscan):
    tok = csrf(web)
    files = [("collect", ("../../evil name.json", _collect_bytes(), "application/json")),
             ("apks", ("base.apk", b"PK apk 1", "application/octet-stream")),
             ("apks", ("split.apk", b"PK apk 2", "application/octet-stream"))]
    r = web.post("/bernscan", files=files, data={"csrf": tok, "lang": "fr", "serial": SERIAL}, headers=ORIGIN)
    assert r.status_code == 303, r.text
    loc = r.headers["location"]
    assert loc.startswith("/bernscan/report/android-report-")
    args = json.loads(fake_bernscan.read_text())
    apk_args = args[args.index("--apk") + 1:]
    assert [Path(a).name for a in apk_args] == ["apk-00.apk", "apk-01.apk"]           # noms générés
    assert Path(args[args.index("--in") + 1]).name == "collect.json"
    e = events("bernscan")[-1]["data"]
    assert e["via"] == "web" and e["user"] == "user" and len(e["input_sha256"]) == 64
    assert [f["role"] for f in e["files"]] == ["collect", "apk", "apk"] and e["files"][0]["name"] == "evil name.json"
    page = web.get(loc)
    assert page.status_code == 200 and "2 constat(s)" in page.text and "Forte présomption" in page.text
    assert "&lt;script&gt;" in page.text and "<script>x" not in page.text and "<b>non" not in page.text
    assert f"/device/{SERIAL}/confirm?action=uninstall&amp;pkg=org.example.spy" in page.text       # lien, pas d'action
    assert f"/device/{SERIAL}/confirm?action=disable&amp;pkg=com.example.adm" in page.text
    name = loc.rsplit("/", 1)[1]
    j = web.get(f"/bernscan/file/{name}")
    assert j.status_code == 200 and j.json()["schema"] == "bernscan.android-report/1"
    assert "attachment" in j.headers["content-disposition"]
    assert web.get(f"/bernscan/file/{name[:-5]}.html").status_code == 200
    assert web.get("/bernscan/file/..%2F..%2Faudit.jsonl").status_code == 404
    assert name in web.get("/bernscan").text                                            # historique


def test_web_sans_appareil_pas_de_lien(web, fake_bernscan):
    r = web.post("/bernscan", files={"collect": ("c.json", _collect_bytes(), "application/json")},
                 data={"csrf": csrf(web), "serial": "INCONNU999"}, headers=ORIGIN)
    page = web.get(r.headers["location"]).text
    assert "/confirm?" not in page


def test_web_trop_gros(web, fake_bernscan, monkeypatch):
    from berndroid.web import app as webapp
    monkeypatch.setattr(webapp, "BERNSCAN_MAX_COLLECT", 10)
    r = web.post("/bernscan", files={"collect": ("c.json", _collect_bytes(), "application/json")},
                 data={"csrf": csrf(web)}, headers=ORIGIN)
    assert r.status_code == 400 and "trop grosse" in r.text and not fake_bernscan.exists()
    assert not any((bernscan.reports_dir() / "inputs").glob("*/collect.json"))      # dépôt refusé effacé


def test_web_depuis_la_fiche(web, fake_bernscan):
    r = web.post(f"/device/{SERIAL}/bernscan", data={"csrf": csrf(web), "lang": "en"}, headers=ORIGIN)
    assert r.status_code == 303, r.text
    args = json.loads(fake_bernscan.read_text())
    assert args[args.index("--lang") + 1] == "en"
    assert "Collecter et analyser" in web.get(f"/device/{SERIAL}").text


# ---------- vrai BernScan (si installé à côté) ----------

@pytest.mark.skipif(not os.access(REAL, os.X_OK), reason="BernScan non installé dans ~/IA/BernScan/.venv")
def test_vrai_bernscan_de_bout_en_bout(web, monkeypatch, tmp_path):
    monkeypatch.setenv("BERNDROID_BERNSCAN", str(REAL))
    monkeypatch.setenv("BERNSCAN_STATE", str(tmp_path / "bernscan-state"))
    monkeypatch.setenv("BERNSCAN_SETTINGS", str(tmp_path / "bernscan-settings.json"))
    r = web.post(f"/device/{SERIAL}/bernscan", data={"csrf": csrf(web), "lang": "fr"}, headers=ORIGIN)
    assert r.status_code == 303, r.text
    page = web.get(r.headers["location"]).text
    assert "BernScan" in page and ("Aucune détection" in page or "constat(s)" in page)
    name = r.headers["location"].rsplit("/", 1)[1]
    rep = web.get(f"/bernscan/file/{name}").json()
    assert rep["input"]["schema"] == "berndroid.av-collect/1" and rep["coverage"]["methods"]["heuristics"] == "performed"
    assert SERIAL not in json.dumps(rep)                                  # série masquée par BernScan


# ---------- Droidwatch depuis la page BernScan ----------

def _deposit(web, serial=None):
    files = [("collect", ("c.json", _collect_bytes(), "application/json")),
             ("apks", ("mon appli.apk", b"PK apk droidwatch", "application/octet-stream"))]
    data = {"csrf": csrf(web)} | ({"serial": serial} if serial else {})
    r = web.post("/bernscan", files=files, data=data, headers=ORIGIN)
    assert r.status_code == 303, r.text
    import hashlib
    return r.headers["location"].rsplit("/", 1)[1], hashlib.sha256(b"PK apk droidwatch").hexdigest()


def test_droidwatch_indisponible_explique(web, fake_bernscan):
    name, sha = _deposit(web)
    page = web.get(f"/bernscan/report/{name}").text
    assert "Indisponible" in page and "édition « lab » non réglée" in page and "clé API absente" in page
    assert "/bernscan/droidwatch?" not in page


def test_droidwatch_appareil_a_moi(web, fake_bernscan, monkeypatch):
    monkeypatch.setenv("FAKE_DW_READY", "1")
    name, sha = _deposit(web, SERIAL)
    page = web.get(f"/bernscan/report/{name}").text
    assert f"/bernscan/droidwatch?report={name}&amp;sha={sha}" in page
    conf = web.get(f"/bernscan/droidwatch?report={name}&sha={sha}")
    assert conf.status_code == 200
    for want in ("mon appli.apk", sha, "4 sur 5", "Droidwatch", "owned"):
        assert want in conf.text
    assert 'name="consent"' not in conf.text                              # appareil à moi : pas de consentement
    tok = csrf(web)
    assert web.post("/bernscan/droidwatch", data={"csrf": tok, "report": name, "sha": sha},
                    headers=ORIGIN).status_code == 400                    # sans la page de confirmation
    assert web.post("/bernscan/droidwatch", data={"report": name, "sha": sha, "acknowledged": "1"},
                    headers=ORIGIN).status_code == 403                    # sans CSRF
    r = web.post("/bernscan/droidwatch", data={"csrf": tok, "report": name, "sha": sha, "acknowledged": "1"},
                 headers=ORIGIN)
    assert r.status_code == 303, r.text
    args = json.loads(fake_bernscan.read_text())
    assert args[args.index("--droidwatch-confirm") + 1] == sha and args[args.index("--device-kind") + 1] == "owned"
    assert "--client-consent" not in args
    e = events("bernscan_droidwatch")[-1]["data"]
    assert e["user"] == "user" and e["droidwatch_sha256"] == [sha] and e["device_kind"] == "owned"


def test_droidwatch_client_exige_consentement(web, fake_bernscan, monkeypatch):
    monkeypatch.setenv("FAKE_DW_READY", "1")
    name, sha = _deposit(web)                                             # aucun appareil : règles « client »
    assert 'name="consent"' in web.get(f"/bernscan/droidwatch?report={name}&sha={sha}").text
    tok = csrf(web)
    base = {"csrf": tok, "report": name, "sha": sha, "acknowledged": "1"}
    r = web.post("/bernscan/droidwatch", data=base, headers=ORIGIN)
    assert r.status_code == 400 and "consentement" in r.text
    r = web.post("/bernscan/droidwatch", data=base | {"consent": "1", "consent_ref": "accord écrit n° 3"}, headers=ORIGIN)
    assert r.status_code == 303
    args = json.loads(fake_bernscan.read_text())
    assert args[args.index("--device-kind") + 1] == "client" and args[args.index("--client-consent") + 1] == "accord écrit n° 3"


def test_droidwatch_refuse_fichier_inconnu(web, fake_bernscan, monkeypatch):
    monkeypatch.setenv("FAKE_DW_READY", "1")
    name, sha = _deposit(web)
    assert web.get(f"/bernscan/droidwatch?report={name}&sha={'0' * 64}").status_code == 404
    assert web.get(f"/bernscan/droidwatch?report=../../x.json&sha={sha}").status_code == 404
    r = web.post("/bernscan/droidwatch", data={"csrf": csrf(web), "report": name, "sha": "0" * 64, "acknowledged": "1"},
                 headers=ORIGIN)
    assert r.status_code == 404


def test_droidwatch_pas_pret_refuse_a_l_envoi(web, fake_bernscan):
    name, sha = _deposit(web, SERIAL)
    r = web.post("/bernscan/droidwatch", data={"csrf": csrf(web), "report": name, "sha": sha, "acknowledged": "1"},
                 headers=ORIGIN)
    assert r.status_code == 400 and "pas prêt" in r.text


@pytest.mark.skipif(not os.access(REAL, os.X_OK), reason="BernScan non installé dans ~/IA/BernScan/.venv")
def test_vrai_bernscan_droidwatch_status(monkeypatch, tmp_path):
    monkeypatch.setenv("BERNSCAN_STATE", str(tmp_path / "s"))
    monkeypatch.setenv("BERNSCAN_SETTINGS", str(tmp_path / "settings.json"))
    st = bernscan.droidwatch_status(binary=str(REAL))
    assert st["ready"] is False and "edition" in st["missing"] and st["daily_limit"] == 5


# ---------- Droidwatch, mode manuel ----------

def test_droidwatch_apercu_communautaire(web, fake_bernscan, monkeypatch):
    monkeypatch.setenv("FAKE_DW_PREVIEW", "1")
    name, sha = _deposit(web)
    page = web.get(f"/bernscan/report/{name}").text
    assert "Analyse automatique réservée aux abonnés" in page and "disabled" in page
    assert "/bernscan/droidwatch?" not in page
    assert f"/bernscan/apk?report={name}&amp;sha={sha}" in page and "https://droidwatch.app/" in page
    assert 'action="/bernscan/droidwatch-import"' in page


def test_telecharger_apk_depose(web, fake_bernscan):
    name, sha = _deposit(web)
    r = web.get(f"/bernscan/apk?report={name}&sha={sha}")
    assert r.status_code == 200 and r.content == b"PK apk droidwatch"
    assert "attachment" in r.headers["content-disposition"] and "mon_appli.apk" in r.headers["content-disposition"]
    assert events("bernscan_apk_download")[-1]["data"]["sha256"] == sha
    assert web.get(f"/bernscan/apk?report={name}&sha={'0' * 64}").status_code == 404


def test_import_rapport_droidwatch(web, fake_bernscan):
    name, sha = _deposit(web)
    files = [("dwreport", ("rapport dw.html", b"<html>Generated by Droidwatch</html>", "text/html"))]
    assert web.post("/bernscan/droidwatch-import", data={"report": name}, files=files,
                    headers=ORIGIN).status_code == 403                    # sans CSRF
    r = web.post("/bernscan/droidwatch-import", data={"csrf": csrf(web), "report": name}, files=files, headers=ORIGIN)
    assert r.status_code == 303, r.text
    args = json.loads(fake_bernscan.read_text())
    imp = args[args.index("--droidwatch-import") + 1]
    assert imp.endswith("droidwatch-00.html") and "--droidwatch-confirm" not in args
    e = events("bernscan_droidwatch_import")[-1]["data"]
    assert e["files"][-1]["role"] == "droidwatch-report" and e["files"][-1]["name"] == "rapport dw.html"
    # un second import garde le premier
    name2 = r.headers["location"].rsplit("/", 1)[1]
    r = web.post("/bernscan/droidwatch-import", data={"csrf": csrf(web), "report": name2}, files=files, headers=ORIGIN)
    assert r.status_code == 303
    args = json.loads(fake_bernscan.read_text())
    assert args.count("--droidwatch-import") == 2


def test_import_refuse_mauvais_type(web, fake_bernscan):
    name, sha = _deposit(web)
    files = [("dwreport", ("x.exe", b"MZ", "application/octet-stream"))]
    r = web.post("/bernscan/droidwatch-import", data={"csrf": csrf(web), "report": name}, files=files, headers=ORIGIN)
    assert r.status_code == 400 and ".html ou .json" in r.text
    r = web.post("/bernscan/droidwatch-import", data={"csrf": csrf(web), "report": "../x.json"},
                 files=[("dwreport", ("a.html", b"<html>", "text/html"))], headers=ORIGIN)
    assert r.status_code == 404


def test_droidwatch_explique_sans_apk(web, fake_bernscan):
    r = web.post("/bernscan", files=[("collect", ("c.json", _collect_bytes(), "application/json"))],
                 data={"csrf": csrf(web)}, headers=ORIGIN)
    page = web.get(r.headers["location"]).text
    assert "Aucun fichier APK dans cette analyse" in page
    home = web.get("/bernscan").text
    assert 'id="droidwatch"' in home and "Mode manuel : <strong>disponible</strong>" in home
    assert "https://droidwatch.app/" in home and 'name="dwreport"' in home


def test_droidwatch_page_bernscan_etat(web, fake_bernscan, monkeypatch):
    monkeypatch.setenv("FAKE_DW_PREVIEW", "1")
    assert "réservé aux abonnés" in web.get("/bernscan").text
    monkeypatch.delenv("FAKE_DW_PREVIEW")
    monkeypatch.setenv("FAKE_DW_READY", "1")
    assert "<strong>actif</strong> (4 envoi(s) restant(s)" in web.get("/bernscan").text


def test_depot_direct_collecte_apk_rapport_droidwatch(web, fake_bernscan):
    files = [("collect", ("c.json", _collect_bytes(), "application/json")),
             ("apks", ("a.apk", b"PK x", "application/octet-stream")),
             ("dwreport", ("dw.html", b"<html>Generated by Droidwatch</html>", "text/html"))]
    r = web.post("/bernscan", files=files, data={"csrf": csrf(web)}, headers=ORIGIN)
    assert r.status_code == 303, r.text
    args = json.loads(fake_bernscan.read_text())
    assert args[args.index("--droidwatch-import") + 1].endswith("droidwatch-00.html")
    assert events("bernscan_droidwatch_import")[-1]["data"]["files"][-1]["role"] == "droidwatch-report"
    # rapport sans APK : refusé
    r = web.post("/bernscan", files=files[:1] + files[2:], data={"csrf": csrf(web)}, headers=ORIGIN)
    assert r.status_code == 400 and "dépose aussi son APK" in r.text
