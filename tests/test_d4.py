"""D4 : applications et fichiers (faux adb ; aucune commande vers un vrai appareil)."""

import json
import struct
from datetime import date, timedelta

import pytest
from conftest import FIX

from berndroid import apps, cli, files, ops
from berndroid import params as P
from berndroid.audit import AuditLog
from berndroid.engines import apps as aparse
from berndroid.engines import files as fparse
from berndroid.levels import Level
from berndroid.registry import Registry
from berndroid.target import Target

SERIAL = "R52TEST0001"
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"}


def _fix(name):
    return "".join(l for l in (FIX / "d4" / name).read_text().splitlines(True) if not l.startswith("# "))


@pytest.fixture
def owned(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "owned", "user")
    return reg


@pytest.fixture
def client(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "client", "Client A", note="autorisation écrite n° 1",
               until=(date.today() + timedelta(days=5)).isoformat())
    return reg


def T(reg, level=Level.ADVANCED):
    return Target(SERIAL, level=level, registry=reg, audit=AuditLog())


def apk(tmp_path, pkg="org.example.test", content="v1"):
    f = tmp_path / f"{pkg}.apk"
    f.write_text(f"package={pkg}\n{content}\n")
    return str(f)


def shell_calls(fake):
    p = fake / "shell-argv.log"
    return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []


# ---------- analyseurs ----------

def test_pm_list_et_dumpsys_reels():
    rows = aparse.parse_pm_list(_fix("pm-list.txt"))                  # second g84, Android 13
    assert len(rows) == 372
    assert rows[0] == {"package": "com.google.android.videos", "version_code": 439025843, "installer": None,
                       "uid": 10236}
    d = aparse.parse_dumpsys_packages(_fix("dumpsys-package.txt"))
    assert set(d) == {"com.android.chrome"}
    c = d["com.android.chrome"]
    assert c["version_name"] == "111.0.5563.116" and c["version_code"] == 556311633
    assert c["min_sdk"] == 29 and c["target_sdk"] == 33 and c["code_path"] == "/product/app/Chrome"
    assert c["first_install"] == "2008-12-31 19:00:00" and c["installed"] is True   # app d'usine
    assert c["signatures"] == ["e3ca78d8"] and c["enabled_state"] == "par défaut"
    assert len(c["requested_permissions"]) == 44 and len(c["install_permissions"]) == 27
    assert c["install_permissions"]["android.permission.INTERNET"] is True
    assert c["runtime_permissions"]["android.permission.CAMERA"] is False
    assert c["runtime_permissions"]["android.permission.ACCESS_FINE_LOCATION"] is True


def test_manifest_binaire():
    from berndroid.engines import axml
    # AXML minimal : <manifest package="org.exemple.app" versionCode="7" versionName="1.0">
    strings = ["manifest", "package", "versionCode", "versionName", "org.exemple.app", "1.0"]
    def pool(strs):
        data = b"".join(bytes([len(x), len(x)]) + x.encode() + b"\0" for x in strs)
        offs, o = [], 0
        for x in strs:
            offs.append(o)
            o += len(x) + 3
        data += b"\0" * (-len(data) % 4)
        hdr = 28
        body = struct.pack(f"<{len(offs)}I", *offs) + data
        return struct.pack("<HHIIIIII", 1, hdr, hdr + len(body), len(strs), 0, 0x100, hdr + 4 * len(offs), 0) + body
    def attr(name, raw, vtype, vdata):
        return struct.pack("<IIIHBBI", 0xFFFFFFFF, name, raw, 8, 0, vtype, vdata)
    attrs = attr(1, 4, 3, 4) + attr(2, 0xFFFFFFFF, 0x10, 7) + attr(3, 5, 3, 5)
    # ligne, commentaire | espace de noms, nom (« manifest »), début/taille/nombre d'attributs, index
    elem_body = struct.pack("<II", 1, 0xFFFFFFFF) + struct.pack("<IIHHHHHH", 0xFFFFFFFF, 0, 20, 20, 3, 0, 0, 0) + attrs
    elem = struct.pack("<HHI", 0x0102, 16, 8 + len(elem_body)) + elem_body
    sp = pool(strings)
    doc = struct.pack("<HHI", 3, 8, 8 + len(sp) + len(elem)) + sp + elem
    assert axml.parse_manifest(doc) == {"package": "org.exemple.app", "version_code": 7, "version_name": "1.0"}
    with pytest.raises(axml.AxmlError):
        axml.parse_manifest(b"PK\x03\x04 pas un manifeste")


def test_ls_du_reels():
    ls = fparse.parse_ls(_fix("ls-sdcard.txt"))
    assert len(ls) == 13 and ls[0]["name"] == "Alarms" and ls[0]["type"] == "dossier"
    du = fparse.parse_du(_fix("du-sdcard.txt"))
    assert du[0] == {"path": "/sdcard", "kb": 342} and du[1]["path"] == "/sdcard/Android"


def test_apksigner_et_resultats():
    s = aparse.parse_apksigner(_fix("apksigner.txt"))
    assert s["verified"] and s["schemes"]["v1"] and s["schemes"]["v2"] and not s["schemes"]["v4"]
    assert s["signers"][0]["dn"].startswith("CN=FDroid")
    assert s["signers"][0]["sha256"] == "d062aaae9baef9d427637e3147055793da1338e72226bb050215894b77072eda"
    assert aparse.install_result("Performing Streamed Install\nSuccess\n") == (True, "Success")
    assert aparse.install_result("", "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: x]")[0] is False
    assert aparse.install_result("Package a.b new state: disabled-user") == (True, "new state: disabled-user")


def test_ls_stat_du_sha():
    ls = fparse.parse_ls("total 8\ndrwxrwx--x  4 root sdcard_rw 3452 2026-12-10 13:00 Download\n"
                         "-rw-rw----  1 u0_a1 media_rw 12 2026-12-10 13:01 mon fichier.txt\n"
                         "lrwxrwxrwx  1 root root 21 2026-12-10 13:02 sdcard -> /storage/self/primary\n")
    assert [x["name"] for x in ls] == ["Download", "mon fichier.txt", "sdcard"]
    assert ls[1]["size"] == 12 and ls[2]["target"] == "/storage/self/primary"
    assert fparse.parse_stat("/sdcard/a|12|1765000000|regular file") == {
        "path": "/sdcard/a", "size": 12, "mtime": 1765000000, "type": "fichier"}
    assert fparse.parse_du("10\t/sdcard/a\n200\t/sdcard/b\n")[0] == {"path": "/sdcard/b", "kb": 200}
    assert fparse.parse_sha256("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  /x") \
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert fparse.denied("ls: /data/data: Permission denied").startswith("accès refusé")


# ---------- validation des paramètres ----------

@pytest.mark.parametrize("bad", ["/data/data/com.x", "/sdcard/../data", "sdcard/x", "/sdcard/a\nb", "/",
                                 "/system/bin", "/storage/emulated/0/./x", ""])
def test_chemins_lecture_refuses(bad):
    with pytest.raises(P.InvalidParam):
        P.remote_path(bad)


def test_chemins_ecriture_strictement_sous_zone():
    assert P.remote_path("/sdcard/Download/a.txt", write=True) == "/sdcard/Download/a.txt"
    for bad in ("/sdcard", "/sdcard/", "/data/local/tmp", "/storage/ABCD-1234/x"):
        with pytest.raises(P.InvalidParam):
            P.remote_path(bad, write=True)
    assert P.remote_path("/storage/ABCD-1234/DCIM") == "/storage/ABCD-1234/DCIM"   # lecture : carte SD


@pytest.mark.parametrize("bad", ["com", "com.x;rm", "com.x y", "-r", "1com.x", "com..x", "$(id).x"])
def test_paquets_invalides(bad):
    with pytest.raises(P.InvalidParam):
        P.package(bad)


# ---------- moteur : refus ----------

def test_ecriture_refusee_sur_appareil_non_enrole(fake, tmp_path):
    with pytest.raises(ops.OperationRefused, match="non enrôlé"):
        ops.execute("adb.install", SERIAL, level=Level.ADVANCED, registry=Registry(), identity=TAB,
                    params={"files": [apk(tmp_path)]})
    assert not (fake / "installed.txt").exists()


def test_niveau_et_parametres(owned, tmp_path, fake):
    t = T(owned, level=Level.NORMAL)
    with pytest.raises(ops.OperationRefused, match="ADVANCED"):
        apps.install(t, [apk(tmp_path)])
    t = T(owned)
    with pytest.raises(ops.OperationRefused, match="paramètres attendus"):
        t.run("adb.ls")
    with pytest.raises(ops.OperationRefused, match="introuvable"):
        apps.install(t, [str(tmp_path / "absent.apk")])
    with pytest.raises(ops.OperationRefused, match="GOD"):
        apps.install(t, [apk(tmp_path)], downgrade=True)


def test_paquets_critiques_lanceur_et_clavier(owned):
    t = T(owned)
    for pkg in ("com.android.systemui", "com.android.launcher3", "com.android.inputmethod.latin"):
        with pytest.raises(ops.OperationRefused, match="critique|lanceur|clavier"):
            apps.set_enabled(t, pkg, False, confirm=pkg)


def test_client_install_copie_et_retrait_d_apps(client, tmp_path, fake):
    """Client (user, 2026-12-16) : installer, copier sans écraser, et retirer des apps (confirmé)."""
    t = T(client)
    apps.install(t, [apk(tmp_path, "org.client.app")])
    src = tmp_path / "doc.txt"
    src.write_text("bonjour")
    files.push(t, str(src), "/sdcard/Download/doc.txt")
    for call in (lambda: apps.install(t, [apk(tmp_path, "org.client.app", "v2")], replace=True),
                 lambda: files.push(t, str(src), "/sdcard/Download/doc.txt", overwrite=True, confirm="doc.txt"),
                 lambda: files.rm(t, "/sdcard/Download/doc.txt", confirm="doc.txt")):
        with pytest.raises(ops.OperationRefused, match="client"):
            call()
    assert (fake / "remote" / "sdcard" / "Download" / "doc.txt").exists()
    # retrait d'apps permis, toujours confirmé, paquets critiques toujours protégés
    with pytest.raises(ops.OperationRefused, match="confirmation"):
        apps.uninstall(t, "org.client.app")
    assert "new state: disabled-user" in apps.set_enabled(t, "org.client.app", False, confirm="org.client.app")
    assert apps.set_enabled(t, "org.client.app", True) == "new state: enabled"
    assert apps.remove_for_user(t, "org.client.app", confirm="org.client.app")
    with pytest.raises(ops.OperationRefused, match="critique"):
        apps.uninstall(t, "com.android.systemui", confirm="com.android.systemui")
    apps.install(t, [apk(tmp_path, "org.client.two")])
    assert apps.uninstall(t, "org.client.two", confirm="org.client.two") == "Success"


def test_confirmation_exigee_par_le_moteur(owned, tmp_path, fake):
    t = T(owned)
    apps.install(t, [apk(tmp_path)])
    for bad in (None, "", "org.example", "oui"):
        with pytest.raises(ops.OperationRefused, match="confirmation"):
            apps.uninstall(t, "org.example.test", confirm=bad)
    assert "org.example.test" in (fake / "installed.txt").read_text()
    assert apps.uninstall(t, "org.example.test", confirm="org.example.test") == "Success"


# ---------- injection ----------

def test_chemins_quotes_un_seul_argument(owned, fake):
    t = T(owned)
    evil = "/sdcard/a; rm -rf $(echo x) `id`"
    (fake / "remote" / "sdcard").mkdir(parents=True)
    (fake / "remote" / "sdcard" / "a; rm -rf $(echo x) `id`").write_text("x")
    (fake / "remote" / "sdcard" / "garder.txt").write_text("à garder")
    assert files.stat(t, evil)["size"] == 1
    files.rm(t, evil, confirm="a; rm -rf $(echo x) `id`")
    assert (fake / "remote" / "sdcard" / "garder.txt").exists()
    rm_calls = [a for a in shell_calls(fake) if a[0] == "rm"]
    assert rm_calls == [["rm", "--", evil]]
    for a in shell_calls(fake):
        if a[0] in ("ls", "stat", "du", "sha256sum", "rm"):
            assert a[-2] == "--"
    # arguments fixes aussi quotés : « %n|%s|%Y|%F » arrive en un seul argument, sans tube
    assert ["stat", "-L", "-c", "%n|%s|%Y|%F", "--", evil] in shell_calls(fake)


# ---------- cycles complets ----------

def test_cycle_app_install_inspection_extraction_desinstallation(owned, tmp_path, fake):
    t = T(owned)
    f = apk(tmp_path)
    assert apps.install(t, [f]) == "Success"
    with pytest.raises(Exception, match="ALREADY_EXISTS"):
        apps.install(t, [f])
    apps.install(t, [apk(tmp_path, content="v2")], replace=True)
    inv = {a["package"]: a for a in apps.inventory(t)}
    assert "org.example.test" in inv and inv["com.android.chrome"]["version_name"] == "111.0.5563.116"
    assert apps.info(t, "com.android.chrome")["runtime_permissions"]["android.permission.CAMERA"] is False
    pulled = apps.apk_pull(t, "org.example.test", str(tmp_path / "out"))
    assert pulled[0]["sha256"] == apps.sha256_file(pulled[0]["local"])
    sig = apps.signature(pulled[0]["local"])
    assert sig["verified"] and sig["signers"]
    assert apps.uninstall(t, "org.example.test", confirm="org.example.test") == "Success"
    assert "org.example.test" not in (fake / "installed.txt").read_text()
    log = [json.loads(l) for l in AuditLog().path.read_text().splitlines()]
    ops_done = [r["data"]["op"] for r in log if r["event"] == "op"]
    assert "adb.install" in ops_done and "adb.uninstall" in ops_done
    assert any(r["data"].get("pkg") == "org.example.test" for r in log if r["event"] == "op")


def test_cycle_fichier_push_pull_sha256_rm(owned, tmp_path, fake):
    t = T(owned)
    src = tmp_path / "essai.bin"
    src.write_bytes(bytes(range(256)) * 40)
    (fake / "remote" / "sdcard" / "Download").mkdir(parents=True)
    r = files.push(t, str(src), "/sdcard/Download")                     # dossier : nom gardé
    assert r["remote"] == "/sdcard/Download/essai.bin" and not r["overwritten"]
    with pytest.raises(Exception, match="existe déjà"):
        files.push(t, str(src), "/sdcard/Download/essai.bin")
    assert files.push(t, str(src), "/sdcard/Download/essai.bin", overwrite=True, confirm="essai.bin")["overwritten"]
    back = files.pull(t, "/sdcard/Download/essai.bin", str(tmp_path / "retour.bin"))
    assert back["sha256"] == apps.sha256_file(str(src))
    assert files.compare_hash(t, "/sdcard/Download/essai.bin", str(src))["same"]
    assert any(x["name"] == "essai.bin" for x in files.ls(t, "/sdcard/Download"))
    assert files.du(t, "/sdcard")[0]["path"] == "/sdcard/Download"
    files.rm(t, "/sdcard/Download/essai.bin", confirm="essai.bin")
    assert files.stat(t, "/sdcard/Download/essai.bin") is None
    with pytest.raises(Exception, match="dossier"):
        files.rm(t, "/sdcard/Download", confirm="Download")


def test_transfert_altere_detecte(owned, tmp_path, fake):
    t = T(owned)
    src = tmp_path / "a.txt"
    src.write_text("contenu")
    files.push(t, str(src), "/sdcard/a.txt")
    (fake / "corrupt").write_text("1")
    with pytest.raises(apps.IntegrityError, match="SHA-256 différent"):
        files.pull(t, "/sdcard/a.txt", str(tmp_path / "b.txt"))
    assert (tmp_path / "b.txt").exists()                                # gardé pour examen
    log = AuditLog().path.read_text()
    assert "integrity_mismatch" in log


def test_donnees_protegees_rapportees(owned, fake):
    t = T(owned)
    with pytest.raises(Exception, match="accès refusé"):
        files.ls(t, "/sdcard/Android/data")
    with pytest.raises(ops.OperationRefused, match="hors zone"):
        files.ls(t, "/data/data")


# ---------- CLI ----------

def test_cli_d4(owned, tmp_path, fake, capsys, monkeypatch):
    f = apk(tmp_path)
    assert cli.main(["install", SERIAL, f]) == 2                         # sans --advanced
    assert "ajoute --advanced" in capsys.readouterr().err
    assert cli.main(["install", SERIAL, f, "--advanced"]) == 0
    capsys.readouterr()
    assert cli.main(["apps", SERIAL, "--json"]) == 0
    assert any(a["package"] == "org.example.test" for a in json.loads(capsys.readouterr().out))
    assert cli.main(["app", SERIAL, "com.android.chrome", "--permissions"]) == 0
    out = capsys.readouterr().out
    assert "refusée   android.permission.CAMERA" in out and "accordée  android.permission.INTERNET" in out
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.main(["uninstall", SERIAL, "org.example.test", "--advanced"]) == 2   # pas de confirmation
    assert "confirmation" in capsys.readouterr().err
    assert cli.main(["uninstall", SERIAL, "org.example.test", "--advanced", "--confirm", "org.example.test"]) == 0
    src = tmp_path / "n.txt"
    src.write_text("note")
    assert cli.main(["push", SERIAL, str(src), "/sdcard/n.txt", "--advanced"]) == 0
    assert cli.main(["hash", SERIAL, "/sdcard/n.txt", str(src)]) == 0
    assert cli.main(["files", SERIAL, "/sdcard"]) == 0
    assert "n.txt" in capsys.readouterr().out
    assert cli.main(["rm", SERIAL, "/sdcard/n.txt", "--advanced", "--confirm", "n.txt"]) == 0
    assert cli.main(["files", SERIAL, "/data/data"]) == 2
    assert cli.main(["apk-sig", f]) == 0
    capsys.readouterr()
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "org.example.test")
    assert cli.main(["install", SERIAL, f, "--advanced"]) == 0
    assert cli.main(["uninstall", SERIAL, "org.example.test", "--advanced"]) == 0
    assert "l'application et ses données seront supprimées" in capsys.readouterr().err
