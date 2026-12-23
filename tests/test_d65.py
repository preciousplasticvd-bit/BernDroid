"""D6.5 : anti-virus manuel, étape 1 (collecte en lecture seule). Faux adb ; sorties réelles du g84 lab."""

import json
from pathlib import Path
import shutil
from datetime import date, timedelta

import pytest
from conftest import FIX

from berndroid import antivirus, cli, ops
from berndroid.audit import AuditLog
from berndroid.engines import scan as sparse
from berndroid.levels import Level
from berndroid.registry import Registry
from berndroid.target import Target

SERIAL = "R52TEST0001"
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"}


def _fix(name):
    return (FIX / "d65" / name).read_text()


@pytest.fixture
def client(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "client", "Client A", note="autorisation écrite n° 1",
               until=(date.today() + timedelta(days=5)).isoformat())
    return reg


# ---------- analyseurs, sorties réelles ----------

def test_listes_de_composants_reelles():
    assert sparse.parse_component_list(_fix("accessibility.txt")) == []
    got = sparse.parse_component_list(_fix("notif-listeners.txt"))
    assert [g["package"] for g in got] == ["com.google.android.projection.gearhead", "com.motorola.launcher3",
                                           "com.motorola.mobiledesktop"]
    assert got[0]["component"].endswith("SharedNotificationListenerManager$ListenerService")
    assert sparse.parse_setting_package(_fix("vpn-always-on.txt")) is None
    assert sparse.parse_setting_package("org.example.vpn\n") == "org.example.vpn"


def test_appops_reels():
    assert sparse.parse_appops_packages(_fix("appops-overlay.txt")) == [
        "com.google.android.dialer", "com.google.android.googlequicksearchbox"]
    assert sparse.parse_appops_packages(_fix("appops-install.txt")) == []      # « No operations. »
    assert sparse.parse_appops_packages(_fix("appops-usage.txt")) == []        # sortie vide


def test_device_policy_reel_sans_admin():
    assert sparse.parse_device_policy(_fix("device-policy.txt")) == {"admins": [], "owners": []}


def test_device_policy_admins_et_proprietaire():
    dp = sparse.parse_device_policy(_fix("device-policy-admins.txt"))
    assert [a["package"] for a in dp["admins"]] == ["org.example.spy", "com.google.android.gms"]
    assert dp["admins"][1]["component"] == "com.google.android.gms/.mdm.receivers.MdmDeviceAdminReceiver"
    assert dp["owners"] == [{"package": "com.example.mdm", "component": "com.example.mdm/com.example.mdm.AdminReceiver",
                             "kind": "profil"}]


def test_roles_reels():
    roles = sparse.parse_roles(_fix("role.txt"))
    assert roles["android.app.role.SMS"] == ["com.google.android.apps.messaging"]
    assert roles["android.app.role.DIALER"] == ["com.google.android.dialer"]
    assert "android.app.role.CALL_SCREENING" not in roles          # rôle sans titulaire


# ---------- moteur ----------

def test_operations_en_lecture_seule():
    sec = [o for n, o in ops.REGISTRY.items() if n.startswith("adb.sec_")]
    assert len(sec) == 10
    for o in sec:
        assert o.level == Level.NORMAL and not o.modifies_state and not o.destructive and o.client_allowed


def test_collecte_sur_client_sans_ecriture(fake, client):
    audit = AuditLog()
    r = antivirus.collect(Target(SERIAL, registry=client, audit=audit))
    assert r["schema"] == antivirus.SCHEMA
    assert r["coverage"].pop("root_magisk") == "non lu : GOD requis (base de Magisk lue par su)"
    assert set(r["coverage"].values()) == {"lu"}
    assert [x["package"] for x in r["special"]["overlay"]] == ["com.google.android.dialer",
                                                               "com.google.android.googlequicksearchbox"]
    dialer = next(a for a in r["apps"] if a["package"] == "com.google.android.dialer")
    assert "overlay" in dialer["special"] and "android.app.role.DIALER" in dialer["roles"]
    calls = (fake / "calls.log").read_text()
    for forbidden in ("uninstall", "disable-user", "install", " rm ", "push", "settings put", "set-mode"):
        assert forbidden not in calls.replace("install-existing", "")


def test_app_suspecte_et_hors_inventaire(fake, client):
    (fake / "d65" / "accessibility.txt").write_text("org.example.spy/org.example.spy.Svc\n")
    shutil.copy(FIX / "d65" / "device-policy-admins.txt", fake / "d65" / "device-policy.txt")
    (fake / "d65" / "appops-install.txt").write_text("org.example.spy\n")
    r = antivirus.collect(Target(SERIAL, registry=client, audit=AuditLog()))
    spy = next(a for a in r["apps"] if a["package"] == "org.example.spy")
    assert spy["not_in_inventory"] is True
    assert spy["special"] == ["accessibility", "device_admins", "install_unknown"]
    mdm = next(a for a in r["apps"] if a["package"] == "com.example.mdm")
    assert mdm["special"] == ["propriétaire (profil)"]
    assert spy in antivirus.notable(r)


def test_sources_vides_sans_erreur(fake, client):
    (fake / "d65" / "role.txt").unlink()
    (fake / "d65").joinpath("appops-overlay.txt").unlink()
    r = antivirus.collect(Target(SERIAL, registry=client, audit=AuditLog()))
    assert r["coverage"]["roles"] == "lu" and r["roles"] == {}        # vide, pas une erreur
    assert r["special"]["overlay"] == []


def test_appareil_non_enrole_refuse(fake):
    with pytest.raises(ops.OperationRefused):
        antivirus.collect(Target(SERIAL, registry=Registry(), audit=AuditLog()))


def test_cli_scan(fake, client, capsys):
    rc = cli.main(["scan", SERIAL, "--json"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert json.loads(out)["schema"] == antivirus.SCHEMA


# ---------- étape 2 : empreintes et signatures ----------

def _install_fake(fake, pkg="org.example.test", content=b"APK de test\n"):
    (fake / "installed.txt").write_text(pkg)
    apk = fake / "remote" / "data" / "app" / "~~test==" / f"{pkg}-1==" / "base.apk"
    apk.parent.mkdir(parents=True, exist_ok=True)
    apk.write_bytes(content)
    import hashlib
    return hashlib.sha256(content).hexdigest()


def test_empreintes_sur_appareil(fake, client):
    want = _install_fake(fake)
    t = Target(SERIAL, registry=client, audit=AuditLog())
    r = antivirus.collect(t)
    assert "org.example.test" in antivirus.watch_list(r)
    antivirus.fingerprints(t, r, packages=["org.example.test"])
    a = next(x for x in r["apps"] if x["package"] == "org.example.test")
    assert a["apks"] == [{"path": "/data/app/~~test==/org.example.test-1==/base.apk", "sha256": want}]
    assert r["coverage"]["fingerprints"] == "1 apps sur 1 (SHA-256 sur l'appareil)"
    assert "pull" not in (fake / "calls.log").read_text()          # rien copié sans --certs


def test_certificats_niveau_advanced(fake, client, tmp_path):
    _install_fake(fake)
    t = Target(SERIAL, registry=client, audit=AuditLog())
    r = antivirus.collect(t)
    with pytest.raises(ops.OperationRefused):                       # copie vers le PC : ADVANCED
        antivirus.fingerprints(t, r, certs=True, packages=["org.example.test"], outdir=str(tmp_path / "a"))
    t = Target(SERIAL, level=Level.ADVANCED, registry=client, audit=AuditLog())
    antivirus.fingerprints(t, r, certs=True, packages=["org.example.test"], outdir=str(tmp_path / "b"))
    a = next(x for x in r["apps"] if x["package"] == "org.example.test")
    assert a["certificate"]["verified"] is True
    assert a["certificate"]["signers"][0]["dn"].startswith("CN=FDroid")
    assert a["apks"][0]["local"].startswith(str(tmp_path / "b"))


def test_echec_note_pas_cache(fake, client):
    t = Target(SERIAL, registry=client, audit=AuditLog())
    r = antivirus.collect(t)
    r["apps"].append({"package": "org.absent", "special": [], "roles": [], "dangerous_granted": []})
    antivirus.fingerprints(t, r, packages=["org.absent"])
    assert "adb.app_path" in r["apps"][-1]["fingerprint_error"]
    assert r["coverage"]["fingerprints"] == "0 apps sur 1, 1 en échec (SHA-256 sur l'appareil)"


def test_groupes_de_signataires():
    r = {"apps": [
        {"package": "a.mod1", "signatures": ["d7f1f224"]},
        {"package": "b.mod2", "signatures": ["d7f1f224"]},
        {"package": "c.seul", "signatures": ["11111111"]},
        {"package": "d.cert", "certificate": {"signers": [{"sha256": "ab" * 32}]}, "signatures": ["d7f1f224"]},
        {"package": "e.cert", "certificate": {"signers": [{"sha256": "ab" * 32}]}},
        {"package": "android.sys1", "system": True, "signatures": ["99999999"]},
        {"package": "android.sys2", "system": True, "signatures": ["99999999"]},
    ]}
    assert antivirus.signer_groups(r) == [
        {"kind": "certificat", "signer": "ab" * 32, "packages": ["d.cert", "e.cert"]},
        {"kind": "identifiant court", "signer": "d7f1f224", "packages": ["a.mod1", "b.mod2"]}]



# ---------- root accordé par Magisk (lecture par su, GOD, lab / owned) ----------

GOD_PW = "mot-de-passe-god-essai"


@pytest.fixture
def owned(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "owned", "user")
    return reg


def _god(reg):
    from berndroid.session import Privileges
    p = Privileges()
    p.setup("god", GOD_PW)
    p.god_on(SERIAL, GOD_PW, reg, TAB)
    return p


def test_magisk_politiques():
    got = sparse.parse_magisk_policies(_fix("magisk-policies.txt"))
    assert got[0] == {"uid": 10236, "policy": "accordé", "until": 0}
    assert [g["policy"] for g in got] == ["accordé", "refusé", "accordé", "à demander"]


def test_root_accorde_en_god(fake, owned):
    (fake / "su").write_text("ok")
    t = Target(SERIAL, registry=owned, privileges=_god(owned), audit=AuditLog())
    r = antivirus.collect(t)
    assert r["coverage"]["root_magisk"] == "lu"
    videos = next(a for a in r["apps"] if a["package"] == "com.google.android.videos")
    assert "root_granted" in videos["special"]
    pol = {(p["package"], p.get("user")): p["policy"] for p in r["root_policies"]}
    assert pol[("com.google.android.videos", None)] == "accordé"
    assert pol[("com.google.android.videos", 10)] == "accordé"          # autre utilisateur, même app
    assert pol[("com.motorola.systemserver", None)] == "refusé"
    assert pol[("uid 10999", None)] == "à demander"                     # uid sans app connue


def test_root_refuse_par_le_telephone_note(fake, owned):
    (fake / "su").write_text("deny")
    r = antivirus.collect(Target(SERIAL, registry=owned, privileges=_god(owned), audit=AuditLog()))
    assert r["coverage"]["root_magisk"].startswith("échec (pas de Magisk, ou root refusé à « Shell »)")
    assert "root_granted" not in r["special"]                    # inconnu, pas « aucune app »


def test_root_jamais_sur_client(fake, client):
    (fake / "su").write_text("ok")
    r = antivirus.collect(Target(SERIAL, level=Level.ULTRA, registry=client, audit=AuditLog()))
    assert r["coverage"]["root_magisk"].startswith("non lu")
    assert not (fake / "su-argv.log").exists()


# ---------- étape 3 : listes d'empreintes connues ----------

from berndroid import avlist  # noqa: E402

TESTKEY = "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc"


def test_liste_livree_valide(fake):
    # fake : dossier d'état isolé, sinon la vraie liste MalwareBazaar de l'atelier serait lue
    known = avlist.load(user=Path("/nonexistent/known.json"))
    assert {s["origin"] for s in known["sources"]} == {"livrée"}
    assert known["errors"] == []
    assert {e["value"] for e in known["entries"]} >= {TESTKEY}
    assert all(e["source"] == "aosp-test-keys" and e["scope"] == "user_apps" for e in known["entries"])
    src = known["sources"][0]
    assert src["url"].startswith("https://android.googlesource.com/") and src["license"] == "Apache-2.0"


def test_entrees_invalides_refusees_et_signalees(tmp_path):
    f = tmp_path / "known.json"
    f.write_text(json.dumps({"schema": avlist.SCHEMA, "sources": [{"id": "x", "name": "X", "updated": "2020-01-01"}],
                             "entries": [{"type": "apk_sha256", "value": "zz", "label": "l", "classification": "pua",
                                          "source": "x"},
                                         {"type": "package", "value": "org.bad", "label": "l",
                                          "classification": "confirmé", "source": "x"},
                                         {"type": "package", "value": "org.ok", "label": "l",
                                          "classification": "pua", "source": "inconnue"},
                                         {"type": "package", "value": "org.ok", "label": "ok",
                                          "classification": "pua", "source": "x"}]}))
    known = avlist.load(user=f, today=date(2026, 12, 17))
    assert len(known["errors"]) == 3
    assert "SHA-256 invalide" in known["errors"][0] and "classement inconnu" in known["errors"][1]
    assert "source inconnue" in known["errors"][2]
    x = next(s for s in known["sources"] if s["id"] == "x")
    assert x["stale"] is True and x["age_days"] > avlist.STALE_DAYS


def test_ajout_atelier_atomique_et_doublon(fake):
    e = avlist.add({"type": "package", "value": "ru.gowkuhxt.kdvrldial", "label": "boutique GetModsApk",
                    "classification": "pua"}, audit=AuditLog())
    assert e["source"] == "atelier" and e["added"]
    with pytest.raises(avlist.ListError, match="déjà"):
        avlist.add({"type": "package", "value": "ru.gowkuhxt.kdvrldial", "label": "x", "classification": "pua"})
    avlist.add({"type": "apk_sha256", "value": "AB" * 32, "label": "y", "classification": "suspicious"})
    assert avlist.user_path().with_suffix(".json.bak").exists()
    known = avlist.load()
    assert {e["value"] for e in known["entries"] if e["source"] == "atelier"} == {"ru.gowkuhxt.kdvrldial", "ab" * 32}


def test_correspondances_portee_et_couverture(fake):
    avlist.add({"type": "package", "value": "org.example.mod", "label": "app modifiée", "classification": "pua"})
    r = {"coverage": {}, "apps": [
        {"package": "org.example.mod", "system": False},
        {"package": "org.example.signed", "system": False, "certificate": {"signers": [{"sha256": TESTKEY.upper()}]},
         "apks": [{"sha256": "cd" * 32}]},
        {"package": "android.rom.app", "system": True, "certificate": {"signers": [{"sha256": TESTKEY}]}},
    ]}
    avlist.match(r, avlist.load())
    assert r["apps"][0]["known_matches"][0]["source_name"] == "Liste de l'atelier"
    assert r["apps"][1]["known_matches"][0]["label"].endswith("« testkey »")
    assert "known_matches" not in r["apps"][2]               # clé de test sur une app système : pas signalée
    assert "3 noms de paquet, 1 SHA-256 d'APK, 2 certificats ; 2 apps trouvées" in r["coverage"]["known_list"]
    assert {s["origin"] for s in r["known_lists"]} == {"livrée", "atelier"}


def test_cli_av_known(fake, capsys):
    assert cli.main(["av-known", "add", "--type", "package", "--value", "com.happymod.apk",
                     "--label", "boutique d'APK modifiés", "--class", "pua"]) == 0
    assert cli.main(["av-known"]) == 0
    out = capsys.readouterr().out
    assert "com.happymod.apk" in out and "Liste de l'atelier" in out
    assert cli.main(["av-known", "add", "--type", "apk_sha256", "--value", "nope", "--label", "x"]) == 2


# ---------- MalwareBazaar (réseau simulé : aucun appel réel) ----------

from berndroid import malwarebazaar as MB  # noqa: E402

KEY = "k" * 48
H1, H2 = "11" * 32, "22" * 32


@pytest.fixture
def mbkey(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.delenv("BERNDROID_MB_KEY", raising=False)
    p = MB.key_path()
    p.parent.mkdir(parents=True)
    p.write_text(KEY + "\n")
    p.chmod(0o600)
    return p


def _fake_post(monkeypatch, answer):
    calls = []

    def post(fields, key):
        calls.append((dict(fields), key))
        return answer(fields) if callable(answer) else answer
    monkeypatch.setattr(MB, "_post", post)
    return calls


def test_cle_protegee(mbkey):
    assert MB.load_key() == KEY
    mbkey.chmod(0o644)
    with pytest.raises(MB.MBError, match="chmod 600"):
        MB.load_key()


def test_sync_liste_apk_et_chargement(mbkey, monkeypatch):
    calls = _fake_post(monkeypatch, {"query_status": "ok", "data": [
        {"sha256_hash": H1.upper(), "signature": "SpyNote", "tags": ["apk", "rat"], "first_seen": "2026-12-10 08:00:00",
         "file_name": "update.apk"},
        {"sha256_hash": "pas-un-hash"}]})
    audit = AuditLog()
    res = MB.sync(5000, audit=audit)
    assert calls[0][0] == {"query": "get_file_type", "file_type": "apk", "limit": "1000"} and calls[0][1] == KEY
    assert res["entries"] == 1
    known = avlist.load()
    e = next(x for x in known["entries"] if x["source"] == MB.SOURCE_ID)
    assert e["value"] == H1 and e["classification"] == "confirmed" and "SpyNote" in e["label"]
    assert any(s["origin"] == "MalwareBazaar" and s["age_days"] == 0 for s in known["sources"])
    from berndroid.audit import state_dir
    log = (state_dir() / "audit.jsonl").read_text()
    assert "av_mb_sync" in log and KEY not in log                   # la clé n'est jamais journalisée


def test_sync_en_echec_garde_la_liste(mbkey, monkeypatch):
    _fake_post(monkeypatch, {"query_status": "ok", "data": [{"sha256_hash": H1}]})
    MB.sync()
    before = MB.feed_path().read_text()
    _fake_post(monkeypatch, {"query_status": "no_results"})
    with pytest.raises(MB.MBError):
        MB.sync(force=True)
    _fake_post(monkeypatch, {"query_status": "ok", "data": []})
    with pytest.raises(MB.MBError, match="précédente gardée"):
        MB.sync(force=True)
    assert MB.feed_path().read_text() == before


def test_recherche_en_direct(mbkey, monkeypatch):
    calls = _fake_post(monkeypatch, lambda f: {"query_status": "ok", "data": [
        {"sha256_hash": H1, "signature": "Hydra", "tags": ["banker"]}]} if f["hash"] == H1
        else {"query_status": "hash_not_found"})
    found = MB.lookup([H1, H2, H1.upper(), "zz"], pause=0)
    assert sorted(c[0]["hash"] for c in calls) == [H1, H2]          # dédoublonnées, invalides jamais envoyées
    assert found[H2] is None and found[H1]["signature"] == "Hydra"
    r = {"coverage": {}, "apps": [{"package": "x.y", "apks": [{"sha256": H1}]}, {"package": "a.b", "apks": [{"sha256": H2}]}]}
    MB.apply_lookup(r, found)
    assert r["apps"][0]["known_matches"][0]["classification"] == "confirmed"
    assert "known_matches" not in r["apps"][1]
    assert r["coverage"]["malwarebazaar"].startswith("2 SHA-256 envoyés")


def test_recherche_limitee(mbkey, monkeypatch):
    _fake_post(monkeypatch, {"query_status": "hash_not_found"})
    with pytest.raises(MB.MBError, match="au plus"):
        MB.lookup([f"{i:064x}" for i in range(MB.MAX_LOOKUPS + 1)], pause=0)


def test_scan_malwarebazaar_sans_empreintes(fake, client, mbkey, monkeypatch, capsys):
    calls = _fake_post(monkeypatch, {"query_status": "hash_not_found"})
    assert cli.main(["scan", SERIAL, "--malwarebazaar"]) == 2
    assert not calls



def test_sync_fusion_intervalle_et_age(mbkey, monkeypatch):
    from datetime import datetime, timezone
    t0 = datetime(2026, 12, 17, 6, 0, tzinfo=timezone.utc)
    _fake_post(monkeypatch, {"query_status": "ok", "data": [
        {"sha256_hash": H1, "first_seen": "2026-12-16 10:00:00"},
        {"sha256_hash": "33" * 32, "first_seen": "2025-11-01 10:00:00"}]})     # plus d'un an : écarté
    assert MB.sync(now=t0)["entries"] == 1
    calls = _fake_post(monkeypatch, {"query_status": "ok", "data": [{"sha256_hash": H2, "first_seen": "2026-12-17"}]})
    res = MB.sync(now=t0.replace(hour=10))                                      # 4 h après : rien demandé
    assert res["skipped"] and not calls
    res = MB.sync(now=t0.replace(day=18))                                      # le lendemain : fusion
    assert (res["received"], res["new"], res["entries"]) == (1, 1, 2)
    assert {e["value"] for e in avlist.load()["entries"] if e["source"] == MB.SOURCE_ID} == {H1, H2}


def test_unites_systemd():
    from pathlib import Path as P
    d = P(__file__).resolve().parent.parent / "contrib" / "systemd"
    svc = (d / "berndroid-mb-sync.service").read_text()
    tim = (d / "berndroid-mb-sync.timer").read_text()
    assert "av-known sync-mb" in svc and "--force" not in svc
    assert "OnCalendar=*-*-* 06:00:00" in tim and "Persistent=true" in tim and "RandomizedDelaySec" in tim
