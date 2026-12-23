import json

from berndroid import cli, discovery
from berndroid.audit import AuditLog


def test_discover_deux_transports(fake):
    devices, warnings = discovery.discover()
    assert warnings == []
    by = {d.serial: d for d in devices}
    moto = by["ZY00TEST01"]
    assert moto.transport == "fastboot"
    assert moto.manufacturer == "motorola" and moto.codename == "tundra"
    assert moto.sku == "XT2243-1"
    assert moto.android_version is None              # fastboot : rien de certain…
    assert moto.fingerprint_android == "12"          # … seulement la version de l'empreinte
    assert moto.system_label() == "Android 12 ? (empreinte)"
    assert moto.bootloader_locked is True and moto.secure_boot is True
    assert moto.current_slot == "a" and moto.slot_count == 2
    assert moto.capabilities["ab_slots"] is True
    assert moto.capabilities["frp_active"] is False
    assert moto.capabilities["root"] is None
    tab = by["R52TEST0001"]
    assert tab.model == "SM-T380" and tab.android_version == "9"
    assert tab.capabilities["adb_shell"] is True
    unauth = by["EMUTEST0002"]
    assert unauth.capabilities["adb_needs_authorization"] is True
    assert unauth.android_version is None


def test_pas_de_getprop_sur_appareil_non_autorise(fake):
    discovery.discover()
    calls = (fake / "calls.log").read_text().splitlines()
    assert "adb -s EMUTEST0002 shell getprop" not in calls
    assert "adb -s R52TEST0001 shell getprop" in calls


def test_aucune_commande_hors_lecture(fake):
    discovery.discover()
    allowed = {"adb devices -l", "fastboot devices -l", "adb -s R52TEST0001 shell getprop",
               "fastboot -s ZY00TEST01 getvar all"}
    assert set((fake / "calls.log").read_text().splitlines()) <= allowed


def test_outil_absent(fake, monkeypatch):
    monkeypatch.setenv("BERNDROID_FASTBOOT", "/nonexistent/fastboot")
    devices, warnings = discovery.discover()
    assert {d.transport for d in devices} == {"adb"}
    assert any("fastboot" in w for w in warnings)


def test_cli_json_masque(fake, capsys):
    assert cli.main(["devices", "--json"]) == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert {d["serial"] for d in data} == {"ZY…01", "R5…01", "EM…02"}
    for secret in ("ZY00TEST01", "R52TEST0001", "350000000000001"):
        assert secret not in out


def test_cli_info_raw_masque(fake, capsys):
    assert cli.main(["info", "R52TEST0001", "--json", "--raw"]) == 0
    out = capsys.readouterr().out
    assert "350000000000003" not in out and "R52TEST0001" not in out
    raw = json.loads(out)["raw"]
    assert raw["persist.radio.imei"] == "[masqué]"
    assert raw["ro.product.machine"] == "arm"     # pas un faux positif « mac »
    assert cli.main(["info", "ZY00TEST01", "--json", "--raw"]) == 0
    out = capsys.readouterr().out
    assert "350000000000001" not in out and "ZY00TEST01" not in out


def test_cli_info_texte(fake, capsys):
    assert cli.main(["info", "ZY00TEST01"]) == 0
    out = capsys.readouterr().out
    assert "motorola tundra" in out and "(tundra)" not in out and "Bootloader verrouillé" in out
    assert cli.main(["info", "INCONNU"]) == 2


def test_audit_trace_les_operations(fake, capsys):
    discovery.discover(AuditLog())
    log = AuditLog()
    ok, n, _ = log.verify()
    assert ok and n == 4
    assert cli.main(["audit-verify"]) == 0


def test_verifiedbootstate(fake):
    from berndroid.device import from_adb
    for state, locked in (("green", True), ("yellow", True), ("orange", False), ("red", None)):
        d = from_adb("S", "device", {}, {"ro.boot.verifiedbootstate": state})
        assert d.bootloader_locked is locked and d.verified_boot == state
        assert d.capabilities["bootloader_unlocked"] is (None if locked is None else not locked)
