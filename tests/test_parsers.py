from conftest import FIX

from berndroid.engines import adb, fastboot


def _text(name):
    return "".join(l for l in (FIX / name).read_text().splitlines(True) if not l.startswith("# "))


def test_getvar_tundra_reel():
    g = fastboot.parse_getvar(_text("fastboot-getvar-tundra.txt"))
    assert g["product"] == "tundra"
    assert g["securestate"] == "flashing_locked"
    assert g["frp-state"] == "no protection (0)"
    assert g["slot-successful:_a"] == "yes"          # clé contenant « : »
    assert g["slot-successful:_b"] == "no"
    assert g["meid"] == ""                           # valeur vide
    assert g["ro.build.fingerprint"] == "motorola/tundra_g/tundra:12/S3SJ32.1-15-7/41ef2-c649d:user/release-keys"
    assert g["kernel.version"].startswith("Linux version 5.4.180-moto-g60916e80b5ea (nobody@android-build)")
    assert "kernel.version[0]" not in g
    assert g["ufs"] == "128GB MICRON   MT128GAXAT2U31   FV=0102 WB=2048"


def test_fastboot_devices():
    assert fastboot.parse_devices("ZY00TEST01             fastboot usb:1-4\n") == [
        {"serial": "ZY00TEST01", "state": "fastboot", "attrs": {"usb": "1-4"}}]
    assert fastboot.parse_devices("") == []
    # sortie réelle de user (2026-12-10) : attribut usb sur une ligne à part
    assert fastboot.parse_devices("ZY00TEST01             fastboot\n usb:1-5\n") == [
        {"serial": "ZY00TEST01", "state": "fastboot", "attrs": {"usb": "1-5"}}]


def test_adb_devices():
    text = ("* daemon not running; starting now at tcp:5037\n* daemon started successfully\n"
            + _text("adb-devices.txt")
            + "ABC no permissions (missing udev rules? user is in the plugdev group); see [http://x] usb:1-9\n")
    devs = adb.parse_devices(text)
    assert [d["serial"] for d in devs] == ["R52TEST0001", "EMUTEST0002", "ABC"]
    assert devs[0]["attrs"]["model"] == "SM_T380"
    assert devs[1]["state"] == "unauthorized"
    assert devs[2]["state"] == "no permissions"
    assert devs[2]["attrs"] == {"usb": "1-9"}


def test_getprop_multiligne():
    p = adb.parse_getprop(_text("adb-getprop-samsung.txt"))
    assert p["ro.product.model"] == "SM-T380"
    assert p["gsm.version.baseband"] == "ligne1\nligne2"
    assert p["ro.build.version.release"] == "9"
