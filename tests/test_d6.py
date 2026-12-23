"""D6 : firmware officiel (flashfile.xml), flash par le moteur, réinitialisation par le recovery officiel.
B-7 : aucun reverrouillage, aucune partition FRP / antivol, jamais sur client."""

import hashlib

import pytest

from berndroid import cli, firmware, ops
from berndroid.audit import AuditLog, state_dir
from berndroid.levels import Level
from berndroid.registry import Registry
from berndroid.session import Privileges
from berndroid.target import Target

FB = "ZY00TEST01"                      # faux fastboot : moto edge 30 fusion (tundra), S3SJ32.1-15-7
MOTO = {"manufacturer": "motorola", "model": "tundra", "codename": "tundra", "sku": "XT2243-1"}
ADB = "R52TEST0001"
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"}
GOD_PW, ULTRA_PW = "mot-de-passe-god-1", "mot-de-passe-ultra-1"

FLASHFILE = """<?xml version="1.0" ?>
<flashing><header><phone_model model="{model}"/>
<software_version version="tundra_g-user 12 S3SJ32.1-15-7 41ef2-c649d release-keys"/></header>
<steps interface="AP">
<step operation="getvar" var="max-sparse-size"/>
<step operation="oem" var="fb_mode_set"/>
<step MD5="{boot}" filename="boot.img" operation="flash" partition="boot"/>
<step MD5="{super}" filename="super.img_sparsechunk.0" operation="flash" partition="super"/>
{extra}<step operation="erase" partition="carrier"/>
<step operation="erase" partition="userdata"/>
<step operation="erase" partition="metadata"/>
<step operation="oem" var="fb_mode_clear"/>
</steps></flashing>
"""


def make_fw(root, name="tundra-S3SJ32", model="tundra_g", extra="", corrupt=False, service=True):
    d = root / name / "Firmware"
    d.mkdir(parents=True)
    (d / "boot.img").write_bytes(b"boot" * 100)
    (d / "super.img_sparsechunk.0").write_bytes(b"super" * 100)
    md5 = {n: hashlib.md5((d / f).read_bytes()).hexdigest() for n, f in (("boot", "boot.img"), ("super", "super.img_sparsechunk.0"))}
    (d / "flashfile.xml").write_text(FLASHFILE.format(model=model, extra=extra, **md5))
    if service:
        (d / "servicefile.xml").write_text(FLASHFILE.format(model=model, extra=extra, **md5)
                                           .replace('<step operation="erase" partition="userdata"/>\n', "")
                                           .replace('<step operation="erase" partition="metadata"/>\n', ""))
    if corrupt:
        (d / "boot.img").write_bytes(b"modifie")
    return d


@pytest.fixture
def fwroot(tmp_path, monkeypatch, fake):
    r = tmp_path / "firmware"
    r.mkdir()
    monkeypatch.setenv("BERNDROID_FIRMWARE", str(r))
    return r


def enroll(kind="lab", serial=FB, ident=MOTO):
    reg = Registry()
    extra = {"note": "autorisation écrite n° 1", "until": "2099-01-01"} if kind == "client" else {}
    if kind == "client":
        from datetime import date, timedelta
        extra["until"] = (date.today() + timedelta(days=5)).isoformat()
    reg.enroll(serial, ident, kind, "user", **extra)
    return reg


def ultra(reg, serial=FB, ident=MOTO):
    p = Privileges()
    p.setup("god", GOD_PW)
    p.god_on(serial, GOD_PW, reg, ident)
    p.setup("ultra", ULTRA_PW)
    p.ultra_on(ULTRA_PW, "validation D6 sur appareil de test")
    return p


def fbops(fake):
    p = fake / "fastboot-ops.log"
    return p.read_text().splitlines() if p.exists() else []


def test_registre_et_empreintes(fwroot):
    make_fw(fwroot)
    make_fw(fwroot, "avec-lock", extra='<step operation="oem" var="lock"/>\n')
    make_fw(fwroot, "avec-frp", extra='<step operation="erase" partition="frp"/>\n')
    make_fw(fwroot, "corrompu", corrupt=True)
    fws = {f.name: f for f in firmware.find()}
    assert not fws["tundra-S3SJ32"].problems and fws["tundra-S3SJ32"].build == "S3SJ32.1-15-7"
    assert any("reverrouillage" in p for p in fws["avec-lock"].problems)
    assert any("frp" in p for p in fws["avec-frp"].problems)
    assert firmware.verify(fws["tundra-S3SJ32"])["ok"] == 2
    assert firmware.verify(fws["corrompu"])["bad"] == ["boot.img : empreinte différente de flashfile.xml"]
    assert fws["tundra-S3SJ32"].to_dict()["keep_data_possible"]


def test_flash_complet_en_ultra(fwroot, fake):
    make_fw(fwroot)
    reg = enroll()
    t = firmware.FbTarget(FB, privileges=ultra(reg), audit=AuditLog())
    fw = firmware.get("tundra-S3SJ32")
    pre = firmware.preflight(t, fw)
    assert not pre["problems"] and pre["phrase"] == "EFFACER ET FLASHER TUNDRA"
    with pytest.raises(ops.OperationRefused, match="phrase exacte"):
        firmware.flash(t, fw, confirm_serial="ST01", confirm_phrase="FLASHER TUNDRA")
    assert not fbops(fake)
    r = firmware.flash(t, fw, confirm_serial="ST01", confirm_phrase="EFFACER ET FLASHER TUNDRA")
    log = fbops(fake)
    assert log[0] == "oem fb_mode_set" and log[1].startswith("flash boot ") and log[-1] == "reboot"
    assert "erase userdata" in log and not any("lock" in l and "fb_mode" not in l for l in log)
    assert len(r["done"]) == 8                           # 8 étapes du flashfile, puis reboot
    ev = [__import__("json").loads(l) for l in (state_dir() / "audit.jsonl").read_text().splitlines()]
    start = [e for e in ev if e["event"] == "flash_start"][-1]["data"]
    assert set(start["images_sha256"]) == {"boot.img", "super.img_sparsechunk.0"}
    assert [e for e in ev if e["event"] == "flash_done"]


def test_garder_les_donnees_servicefile(fwroot, fake):
    make_fw(fwroot)
    reg = enroll()
    t = firmware.FbTarget(FB, privileges=ultra(reg), audit=AuditLog())
    fw = firmware.get("tundra-S3SJ32")
    pre = firmware.preflight(t, fw, keep_data=True)
    assert pre["phrase"] == "FLASHER TUNDRA" and "userdata" not in pre["erases"]
    firmware.flash(t, fw, confirm_serial="ST01", confirm_phrase="FLASHER TUNDRA", keep_data=True)
    assert "erase userdata" not in fbops(fake)


def test_niveau_ultra_exige(fwroot, fake):
    make_fw(fwroot)
    reg = enroll()
    p = Privileges()
    p.setup("god", GOD_PW)
    p.god_on(FB, GOD_PW, reg, MOTO)                          # GOD seul
    t = firmware.FbTarget(FB, privileges=p, audit=AuditLog())
    with pytest.raises(ops.OperationRefused, match="ULTRA"):
        firmware.flash(t, firmware.get("tundra-S3SJ32"), confirm_serial="ST01",
                       confirm_phrase="EFFACER ET FLASHER TUNDRA")
    assert not fbops(fake)


def test_refus_client_modele_batterie_autre_appareil(fwroot, fake):
    make_fw(fwroot)
    make_fw(fwroot, "autre-modele", model="bangkk")
    reg = enroll("client")
    t = firmware.FbTarget(FB, privileges=Privileges(), audit=AuditLog())
    assert any("client" in p for p in firmware.preflight(t, firmware.get("tundra-S3SJ32"))["problems"])
    with pytest.raises(ops.OperationRefused, match="client"):
        ops.execute("fastboot.erase", FB, level=Level.ADVANCED, registry=reg, identity=MOTO,
                    privileges=type("U", (), {"level_for": lambda s, x: Level.ULTRA})(),
                    params={"partition": "userdata"}, confirm="userdata")
    Registry().unenroll(FB)
    reg = enroll()
    t = firmware.FbTarget(FB, privileges=ultra(reg), audit=AuditLog())
    pre = firmware.preflight(t, firmware.get("autre-modele"))
    assert any("modèle différent" in p for p in pre["problems"])
    with pytest.raises(firmware.FirmwareError, match="modèle différent"):
        firmware.flash(t, firmware.get("autre-modele"), confirm_serial="ST01", confirm_phrase=pre["phrase"])
    gv = fake / "fastboot-getvar.txt"
    gv.write_text(gv.read_text().replace("battery-voltage: 3933", "battery-voltage: 3600"))
    t = firmware.FbTarget(FB, privileges=ultra_again(reg), audit=AuditLog())
    assert any("batterie trop basse" in p for p in firmware.preflight(t, firmware.get("tundra-S3SJ32"))["problems"])
    (fake / "fastboot-devices.txt").write_text("ZY00TEST01             fastboot usb:1-4\nZY00TEST02 fastboot usb:1-5\n")
    t = firmware.FbTarget(FB, privileges=ultra_again(reg), audit=AuditLog())
    assert any("autre(s) appareil(s)" in p for p in firmware.preflight(t, firmware.get("tundra-S3SJ32"))["problems"])
    assert not fbops(fake)


def ultra_again(reg):
    return Privileges()                     # session déjà ouverte par ultra() : même état sur disque


def test_empreinte_fausse_et_echec_au_milieu(fwroot, fake):
    make_fw(fwroot, "corrompu", corrupt=True)
    make_fw(fwroot)
    reg = enroll()
    t = firmware.FbTarget(FB, privileges=ultra(reg), audit=AuditLog())
    with pytest.raises(firmware.FirmwareError, match="empreintes"):
        firmware.flash(t, firmware.get("corrompu"), confirm_serial="ST01", confirm_phrase="EFFACER ET FLASHER TUNDRA")
    assert not fbops(fake)
    (fake / "fastboot-fail").write_text("super")
    with pytest.raises(firmware.FirmwareError, match="arrêt à l'étape 4"):
        firmware.flash(t, firmware.get("tundra-S3SJ32"), confirm_serial="ST01",
                       confirm_phrase="EFFACER ET FLASHER TUNDRA")
    assert "reboot" not in fbops(fake) and "erase userdata" not in fbops(fake)
    (fake / "fastboot-fail").write_text("carrier")          # effacement refusé : on continue (flashfile)
    r = firmware.flash(t, firmware.get("tundra-S3SJ32"), confirm_serial="ST01",
                       confirm_phrase="EFFACER ET FLASHER TUNDRA")
    assert any("carrier" in w for w in r["warnings"]) and fbops(fake)[-1] == "reboot"


def test_validateurs_b7(fwroot):
    from berndroid import params as P
    for bad in ("frp", "devinfo", "persist", "../boot", "BOOT"):
        with pytest.raises(P.InvalidParam):
            P.fb_partition(bad)
    with pytest.raises(P.InvalidParam, match="hors des dossiers"):
        P.fb_image("/etc/passwd")
    with pytest.raises(P.InvalidParam):
        P.oem_var("lock")


def test_reset_par_recovery(fake, tmp_path):
    reg = enroll("lab", ADB, TAB)
    p = ultra(reg, ADB, TAB)
    bat = fake / "g84" / "shell_dumpsys_battery.txt"
    t = Target(ADB, level=Level.ADVANCED, privileges=p, audit=AuditLog())
    pre = firmware.reset_preflight(t)
    assert any("batterie à 42 %" in x for x in pre["problems"])          # fixture réelle : 42 %
    bat.write_text(bat.read_text().replace("level: 42", "level: 80"))
    (fake / "accounts.txt").write_text("Accounts: 1\n    Account {name=x@example.org, type=com.google}\n")
    pre = firmware.reset_preflight(t)
    assert not pre["problems"] and pre["google_accounts"] == 1 and "FRP" in pre["warnings"][0]
    assert pre["phrase"] == "EFFACER GTA2SWIFI"
    with pytest.raises(ops.OperationRefused, match="phrase exacte"):
        firmware.reset_via_recovery(t, confirm_serial="0001", confirm_phrase="oui")
    assert not (fake / "adb-reboot.log").exists()
    r = firmware.reset_via_recovery(t, confirm_serial="0001", confirm_phrase="EFFACER GTA2SWIFI")
    assert (fake / "adb-reboot.log").read_text().strip() == "reboot recovery"
    assert any("Wipe data/factory reset" in s for s in r["steps"]) and r["google"]
    assert "x@example.org" not in (state_dir() / "audit.jsonl").read_text()     # nom du compte jamais gardé


def test_reset_refuse_sans_ultra_ou_sur_client(fake):
    reg = enroll("client", ADB, TAB)
    bat = fake / "g84" / "shell_dumpsys_battery.txt"
    bat.write_text(bat.read_text().replace("level: 42", "level: 80"))
    t = Target(ADB, level=Level.ADVANCED, privileges=Privileges(), audit=AuditLog())
    assert any("client" in x for x in firmware.reset_preflight(t)["problems"])
    with pytest.raises(ops.OperationRefused):
        t.run("adb.reboot_recovery")
    Registry().unenroll(ADB)
    enroll("owned", ADB, TAB)
    t = Target(ADB, level=Level.ADVANCED, privileges=Privileges(), audit=AuditLog())
    with pytest.raises(ops.OperationRefused, match="ULTRA"):
        firmware.reset_via_recovery(t, confirm_serial="0001", confirm_phrase="EFFACER GTA2SWIFI")


def test_cli_firmware_et_guide(fwroot, fake, capsys):
    make_fw(fwroot)
    enroll()
    assert cli.main(["firmware", "list"]) == 0
    assert "tundra-S3SJ32" in capsys.readouterr().out
    assert cli.main(["firmware", "verify", "tundra-S3SJ32"]) == 0
    assert cli.main(["firmware", "check", "tundra-S3SJ32", "--serial", FB]) == 0
    out = capsys.readouterr().out
    assert "Prêt pour le flash" in out and "userdata" in out
    assert cli.main(["flash", FB, "tundra-S3SJ32", "--confirm-serial", "ST01",
                     "--confirm", "EFFACER ET FLASHER TUNDRA"]) != 0       # pas de session ULTRA
    assert not fbops(fake)
    assert cli.main(["google-guide", ADB]) == 0
    assert "Vérifier votre compte" in capsys.readouterr().out
