"""D6.5 étape 5 : retrait guidé. Faux adb, séries fictives, rien de réel."""

import json
import shutil
from datetime import date, timedelta

import pytest
from conftest import FIX

from berndroid import avremove, cli
from berndroid.audit import AuditLog
from berndroid.levels import Level
from berndroid.registry import Registry
from berndroid.target import Target

SERIAL = "R52TEST0001"
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"}
PKG = "org.example.spy"


def _install(fake, pkg=PKG):
    (fake / "installed.txt").write_text(pkg)
    apk = fake / "remote" / "data" / "app" / "~~test==" / f"{pkg}-1==" / "base.apk"
    apk.parent.mkdir(parents=True, exist_ok=True)
    apk.write_bytes(b"APK suspect de test\n")


def _installed(fake):
    p = fake / "installed.txt"
    return p.read_text().split() if p.exists() else []


@pytest.fixture
def owned(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "owned", "Atelier")
    return reg


def _t(reg, level=Level.ADVANCED):
    return Target(SERIAL, registry=reg, level=level, audit=AuditLog())


def test_plan_sans_modification(fake, owned, capsys):
    _install(fake)
    assert cli.main(["av-remove", SERIAL, PKG, "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "Désinstaller org.example.spy" in out and "rien n'a été modifié" in out
    assert _installed(fake) == [PKG]
    log = (fake / "calls.log").read_text()
    assert "uninstall" not in log and "force-stop" not in log


def test_retrait_complet(fake, owned):
    _install(fake)
    rep = avremove.run(_t(owned), PKG, confirm=PKG)
    assert rep["status"] == "retirée", rep
    assert rep["done"] == ["APK copiés sur le PC", "app fermée", "désinstallée", "vérifié : absente de la liste des apps"]
    ev = rep["evidence"][0]
    assert ev["sha256"] and open(ev["file"], "rb").read() == b"APK suspect de test\n"
    assert _installed(fake) == []
    saved = json.loads(open(rep["path"]).read())
    assert saved["schema"] == avremove.SCHEMA and saved["status"] == "retirée"
    assert "av_remove" in AuditLog().path.read_text()


def test_mauvaise_confirmation(fake, owned):
    _install(fake)
    rep = avremove.run(_t(owned), PKG, confirm="org.example")
    assert rep["status"] == "annulé" and _installed(fake) == [PKG]
    assert "force-stop" not in (fake / "calls.log").read_text()


def test_sans_niveau_avance_refuse(fake, owned):
    _install(fake)
    rep = avremove.run(_t(owned, Level.NORMAL), PKG, confirm=PKG, evidence=False)
    assert rep["status"] == "refusé" and _installed(fake) == [PKG]


def test_administrateur_desactive_par_l_utilisateur(fake, owned):
    _install(fake)
    shutil.copy(FIX / "d65" / "device-policy-admins.txt", fake / "d65" / "device-policy.txt")
    asked = []

    def wait(msg):          # l'utilisateur désactive l'administrateur sur le téléphone
        asked.append(msg)
        shutil.copy(FIX / "d65" / "device-policy.txt", fake / "d65" / "device-policy.txt")
        return True

    plan = avremove.inspect(_t(owned), PKG)
    assert any("Applis d'administration" in s for s in plan["steps"])
    rep = avremove.run(_t(owned), PKG, confirm=PKG, wait=wait, plan=plan)
    assert rep["status"] == "retirée" and len(asked) == 1
    assert "administrateur désactivé par l'utilisateur (vérifié)" in rep["done"]


def test_administrateur_toujours_actif_rien_ne_change(fake, owned):
    _install(fake)
    shutil.copy(FIX / "d65" / "device-policy-admins.txt", fake / "d65" / "device-policy.txt")
    rep = avremove.run(_t(owned), PKG, confirm=PKG, wait=lambda m: False)
    assert rep["status"] == "bloqué" and _installed(fake) == [PKG]
    assert "force-stop" not in (fake / "calls.log").read_text()


def test_proprietaire_mdm_refuse(fake, owned, capsys):
    _install(fake, "com.example.mdm")
    shutil.copy(FIX / "d65" / "device-policy-admins.txt", fake / "d65" / "device-policy.txt")
    assert cli.main(["av-remove", SERIAL, "com.example.mdm", "--advanced", "--confirm", "com.example.mdm"]) == 2
    assert "gestion MDM" in capsys.readouterr().err
    assert _installed(fake) == ["com.example.mdm"]


def test_permis_sur_client(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "client", "Client A", note="autorisation écrite n° 1",
               until=(date.today() + timedelta(days=5)).isoformat())
    _install(fake)
    rep = avremove.run(_t(reg), PKG, confirm=PKG)
    assert rep["status"] == "retirée"


def test_app_systeme_retiree_pour_l_utilisateur(fake, owned):
    _install(fake)
    plan = avremove.inspect(_t(owned), PKG)
    plan["system"] = True
    rep = avremove.run(_t(owned), PKG, confirm=PKG, plan=plan, evidence=False)
    assert "retirée pour l'utilisateur (rétablissable : app-restore-user)" in rep["done"]
    assert "pm uninstall --user 0 org.example.spy" in (fake / "calls.log").read_text()


def test_app_absente(fake, owned):
    with pytest.raises(avremove.RemoveError, match="n'est pas installé"):
        avremove.inspect(_t(owned), "org.absent.app")


def test_cli_avec_rapport_bernscan(fake, owned, tmp_path, capsys):
    _install(fake)
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps({"schema": "bernscan.android-report/1", "findings": [
        {"target": PKG, "classification": "suspicious", "rule_id": "BS-AND-H-010", "source": "bernscan-heuristics"},
        {"target": "other.app", "classification": "pua", "rule_id": "X", "source": "y"}]}))
    assert cli.main(["av-remove", SERIAL, PKG, "--advanced", "--report", str(rep), "--confirm", PKG]) == 0
    out = capsys.readouterr().out
    assert "BernScan : suspicious (BS-AND-H-010" in out and "Résultat : retirée" in out
    assert "other.app" not in out
