"""D3 : diagnostics, rapports, signalement « débogage inactif »."""

import csv
import io
import json

import pytest
from conftest import FIX

from berndroid import diagnostics, ops, reports, usbscan
from berndroid.audit import AuditLog
from berndroid.engines import diag
from berndroid.levels import Level
from berndroid.registry import Registry


def _g84(name):
    return "".join(l for l in (FIX / "g84" / name).read_text().splitlines(True) if not l.startswith("# "))


# ---------- analyseurs, sorties réelles du moto g84 ----------

def test_batterie_reelle():
    b = diag.parse_battery(_g84("shell_dumpsys_battery.txt"))
    assert b["level_pct"] == 42 and b["temperature_c"] == 20.9 and b["voltage_mv"] == 3922
    assert b["health"] == "bonne" and b["status"] == "en charge" and b["plugged"] == ["usb"]
    assert b["charge_counter_mah"] == 2418
    assert b["design_capacity_mah"] == 5167 and b["full_capacity_mah"] == 5192 and b["capacity_pct"] == 100


def test_thermique_reelle_sans_bcl():
    t = diag.parse_thermal(_g84("shell_dumpsys_thermalservice.txt"))
    names = {x["name"]: x for x in t}
    assert names["battery"]["celsius"] == 20.9          # section HAL, pas le cache (20.0)
    assert names["CPU7"]["celsius"] == 24.3 and names["CPU7"]["type"] == "cpu"
    assert not {"socd", "vbat", "ibat"} & set(names)     # BCL : pas des températures
    assert len(t) == 11


def test_stockage_reel_dedoublonne():
    d = diag.parse_df(_g84("shell_df_-k__data__storage_emulated.txt"))
    assert len(d) == 1 and d[0]["used_pct"] == 4 and d[0]["total_mb"] == 240762860 // 1024


def test_memoire_uptime_cpu_top_reels():
    m = diag.parse_meminfo(_g84("shell_cat__proc_meminfo.txt"))
    assert m["total_mb"] == 11536 and m["available_pct"] == 75
    assert diag.parse_uptime(_g84("shell_cat__proc_uptime.txt"))["days"] == 15.4
    assert diag.parse_cpuinfo(_g84("shell_cat__proc_cpuinfo.txt"))["cores"] == 8
    top = diag.parse_top(_g84("shell_top_-b_-n_1_-m_10.txt"))
    assert top[0]["pid"] == 27484 and top[0]["cpu_pct"] == 3.5     # « top » lui-même exclu
    assert any(x["command"] == "com.example.app" for x in top)


def test_formats_vides_ou_inconnus():
    assert diag.parse_battery("") == {} and diag.parse_thermal("rien") == []
    assert diag.parse_df("Filesystem\n") == [] and diag.parse_top("pas de tableau") == []
    assert diag.parse_uptime("") == {}


def test_plantages():
    c = diag.parse_crashes(_g84("logcat_-d_-b_crash.txt"))
    assert c == {"java_crashes": 1, "native_crashes": 1, "by_process": {"com.example.app": 1}}


# ---------- diagnostic complet avec faux adb ----------

@pytest.fixture
def enrolled(fake, tmp_path):
    reg = Registry()
    reg.enroll("R52TEST0001", {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"},
               "owned", "user")
    return reg


def test_diag_refuse_sur_appareil_non_enrole(fake):
    with pytest.raises(ops.OperationRefused, match="non enrôlé"):
        diagnostics.run("R52TEST0001", audit=AuditLog())


def test_diag_refuse_si_non_autorise_ou_fastboot(fake):
    with pytest.raises(diagnostics.DiagnosticError, match="unauthorized"):
        diagnostics.run("EMUTEST0002")
    with pytest.raises(diagnostics.DiagnosticError, match="fastboot"):
        diagnostics.run("ZY00TEST01")


def test_diag_rapide(enrolled):
    r = diagnostics.run("R52TEST0001", registry=enrolled)
    assert set(r["measures"]) == {"battery", "thermal", "storage", "memory", "uptime"}
    assert r["unavailable"] == {}
    assert r["recommendations"] == []          # g84 en bon état


def test_diag_complet_sans_et_avec_advanced(enrolled, fake):
    r = diagnostics.run("R52TEST0001", full=True, registry=enrolled)
    assert r["measures"]["packages"] == {"total": 248, "system": 212, "user": 36}
    assert "crashes" in r["unavailable"]
    calls = (fake / "calls.log").read_text()
    assert "logcat" not in calls
    r = diagnostics.run("R52TEST0001", full=True, level=Level.ADVANCED, registry=enrolled)
    assert r["measures"]["crashes"]["java_crashes"] == 1
    assert any("Plantages" in x["text"] for x in r["recommendations"])


def test_mesure_indisponible_ne_bloque_pas(enrolled, fake):
    (fake / "g84" / "shell_dumpsys_thermalservice.txt").unlink()
    r = diagnostics.run("R52TEST0001", registry=enrolled)
    assert "thermal" in r["unavailable"] and "battery" in r["measures"]


def test_recommandations_appuyees_sur_mesures():
    rep = {"measures": {"battery": {"health": "surchauffe", "temperature_c": 47.0, "capacity_pct": 71},
                        "storage": [{"mount": "/data", "used_pct": 93, "free_mb": 800, "total_mb": 64000}],
                        "memory": {"available_pct": 6}, "uptime": {"days": 40}},
           "device": {"verified_boot": "orange"}}
    recs = diagnostics.recommend(rep)
    assert len(recs) == 7 and all(x["evidence"] for x in recs)


# ---------- rapports ----------

def test_enregistrement_historique_comparaison_exports(enrolled):
    r1 = diagnostics.run("R52TEST0001", full=True, registry=enrolled)
    p1 = reports.save(r1)
    r2 = json.loads(json.dumps(r1))
    r2["measures"]["battery"]["level_pct"] = 30
    r2["measures"]["packages"]["user"] = 38
    p2 = reports.save(r2)
    assert reports.history("R52TEST0001") == sorted([p1, p2])
    assert oct(p1.stat().st_mode & 0o777) == "0o600"
    diff = {d["metric"]: d for d in reports.compare(reports.load(p1), reports.load(p2))}
    assert diff["battery.level_pct"]["delta"] == -12 and diff["packages.user"]["delta"] == 2
    assert "memory.available_pct" not in diff
    for text in (reports.to_json(r1), reports.to_csv(r1), reports.to_text(r1)):
        assert "R52TEST0001" not in text and "R5…01" in text
    rows = dict(csv.reader(io.StringIO(reports.to_csv(r1))))
    assert rows["battery.level_pct"] == "42" and rows["packages.total"] == "248"


def test_cli_diag_history_compare(enrolled, capsys, tmp_path):
    from berndroid import cli
    assert cli.main(["diag", "R52TEST0001"]) == 0
    out = capsys.readouterr().out
    assert "Batterie   : 42 %" in out and "R52TEST0001" not in out
    out_file = tmp_path / "r.csv"
    assert cli.main(["diag", "R52TEST0001", "--full", "--format", "csv", "--out", str(out_file)]) == 0
    assert "packages.total,248" in out_file.read_text()
    assert cli.main(["history", "R52TEST0001"]) == 0
    assert len([l for l in capsys.readouterr().out.splitlines() if "quick" in l or "full" in l]) == 2
    assert cli.main(["compare", "R52TEST0001"]) == 0
    assert cli.main(["logcat", "R52TEST0001"]) == 2              # sans --advanced
    assert cli.main(["--advanced", "logcat", "R52TEST0001"]) == 0
    assert cli.main(["logcat", "R52TEST0001", "--advanced"]) == 0
    capsys.readouterr()
    assert cli.main(["diag", "R52TEST0001", "--full", "--advanced"]) == 0
    assert "Plantages : 1 Java" in capsys.readouterr().out
    assert cli.main(["diag", "EMUTEST0002"]) == 2


# ---------- débogage inactif ----------

def _sysfs(root, name, vendor, ifaces, serial=None):
    d = root / name
    d.mkdir(parents=True)
    (d / "idVendor").write_text(vendor + "\n")
    (d / "product").write_text("Galaxy\n")
    if serial:
        (d / "serial").write_text(serial + "\n")
    for i, (cls, sub) in enumerate(ifaces):
        it = root / f"{name}:1.{i}"
        it.mkdir()
        (it / "bInterfaceClass").write_text(cls + "\n")
        (it / "bInterfaceSubClass").write_text(sub + "\n")
        (d / f"{name}:1.{i}").symlink_to(it)


def test_debogage_inactif(tmp_path):
    root = tmp_path / "devices"
    _sysfs(root, "1-1", "04e8", [("06", "01")], serial="A6SERIAL")      # Samsung en MTP
    _sysfs(root, "1-2", "22b8", [("ff", "42")], serial="ZT000TEST1")    # Motorola en adb, connu
    _sysfs(root, "1-3", "046d", [("03", "01")])                          # clavier Logitech
    _sysfs(root, "1-4", "04e8", [("08", "06")], serial="SSD")            # disque Samsung
    found = usbscan.debug_off({"ZT000TEST1"}, root)
    assert [d["serial"] for d in found] == ["A6SERIAL"] and found[0]["mtp"]


# ---------- corrections D3 (2026-12-15) ----------

def _g84_props():
    from berndroid.engines import adb
    return adb.parse_getprop(_g84("getprop-lineage.txt"))


def test_rom_lineage_reelle_g84():
    from berndroid.device import detect_rom, from_adb
    r = detect_rom(_g84_props())
    assert r == {"rom": "LineageOS", "version": "23.2", "release_type": "NIGHTLY", "certain": True,
                 "evidence": "ro.lineage.build.version = 23.2"}
    dev = from_adb("ZT00TEST84", "device", {}, _g84_props())
    assert dev.android_version == "16" and dev.fingerprint_android == "15"   # empreinte Motorola d'origine
    assert dev.system_label() == "LineageOS 23.2 NIGHTLY (Android 16)"
    assert dev.bootloader_locked is False


def test_rom_stock_samsung_et_indices():
    from berndroid.device import detect_rom
    from berndroid.engines import adb
    assert detect_rom(adb.parse_getprop((FIX / "adb-getprop-samsung.txt").read_text())) is None
    assert detect_rom({}) is None
    r = detect_rom({"ro.build.type": "userdebug"})
    assert r["rom"] == "ROM custom probable" and r["certain"] is False
    assert detect_rom({"ro.lineage.version": "22.1", "ro.elineage.version": "2.6"})["rom"] == "/e/OS"
    assert detect_rom({"ro.calyxos.version": "6.1"})["certain"] is False
    # yellow sans le format de version GrapheneOS : simple indice
    assert detect_rom({"ro.product.brand": "google", "ro.boot.verifiedbootstate": "yellow",
                       "ro.build.display.id": "CP2A.260705.006"})["rom"] == "ROM custom probable"
    # Pixel stock : green, display.id = identifiant du build
    assert detect_rom({"ro.product.brand": "google", "ro.boot.verifiedbootstate": "green",
                       "ro.build.display.id": "CP2A.260705.006", "ro.build.type": "user"}) is None


def test_rom_grapheneos_reelle_pixel7():
    from berndroid.device import detect_rom, from_adb
    from berndroid.engines import adb
    props = adb.parse_getprop((FIX / "pixel7" / "getprop-grapheneos.txt").read_text())
    r = detect_rom(props)
    assert r["rom"] == "GrapheneOS" and r["version"] == "2026071501" and r["certain"] is True
    dev = from_adb("PX00TEST07", "device", {}, props)
    assert dev.model == "Pixel 7" and dev.codename == "panther" and dev.bootloader_locked is True
    assert dev.system_label() == "GrapheneOS 2026071501 (Android 17)"


def test_diag_signale_rom_et_empreinte(enrolled, fake):
    from berndroid.engines import adb
    props = _g84_props()
    # garder l'identité enrôlée (Samsung) pour passer le registre, ajouter les propriétés ROM du g84
    sam = adb.parse_getprop((FIX / "adb-getprop-samsung.txt").read_text())
    keep = {k: v for k, v in props.items() if k.startswith(("ro.lineage.", "ro.build.", "ro.board.", "ro.soc.", "ro.hardware"))}
    (fake / "adb-getprop.txt").write_text("".join(f"[{k}]: [{v}]\n" for k, v in {**sam, **keep}.items()))
    r = diagnostics.run("R52TEST0001", full=True, registry=enrolled)
    d = r["device"]
    assert d["rom"] == "LineageOS" and d["rom_version"] == "23.2" and d["fingerprint_android"] == "15"
    texts = " ".join(x["text"] for x in r["recommendations"])
    assert "ROM custom : LineageOS 23.2 NIGHTLY (Android 16)" in texts
    assert "Empreinte d'origine conservée" in texts
    assert r["measures"]["cpu"]["soc"] == "QTI holi (qcom)"
    rows = dict(csv.reader(io.StringIO(reports.to_csv(r))))
    assert rows["device.rom"] == "LineageOS" and json.loads(reports.to_json(r))["device"]["rom_version"] == "23.2"
    assert "Processeur : QTI holi (qcom), 8 cœurs" in reports.to_text(r)


def test_stockage_libelle_chemin_demande():
    d = diag.parse_df(_g84("shell_df_-k__data__storage_emulated.txt"), ("/data", "/storage/emulated"))
    assert len(d) == 1 and d[0]["mount"] == "/data"
    assert d[0]["mounted_on"] == "/storage/emulated/0/Android/obb"
    # nombre de lignes inattendu : on garde le point de montage affiché par df
    assert diag.parse_df(_g84("shell_df_-k__data__storage_emulated.txt"), ("/data",))[0]["mount"] \
        == "/storage/emulated/0/Android/obb"


def test_soc_label():
    assert diag.soc_label({"soc_manufacturer": "QTI", "soc_model": "SM7375", "platform": "taro"}) == "QTI SM7375"
    assert diag.soc_label({"hardware": "Qualcomm Technologies, Inc SM6375"}) == "Qualcomm Technologies, Inc SM6375"
    assert diag.soc_label({}) is None


def test_logcat_lines(enrolled, fake, capsys):
    from berndroid import cli
    assert cli.main(["logcat", "R52TEST0001", "--advanced", "--lines", "200"]) == 0
    assert cli.main(["logcat", "R52TEST0001", "--advanced"]) == 0
    calls = (fake / "calls.log").read_text()
    assert "logcat -d -t 200" in calls and "logcat -d -t 5000" in calls
    capsys.readouterr()
    for bad in ("0", "50001", "-3"):
        assert cli.main(["logcat", "R52TEST0001", "--advanced", "--lines", bad]) == 2
        assert "hors bornes" in capsys.readouterr().err
    assert "logcat -d -t 50001" not in (fake / "calls.log").read_text()
    with pytest.raises(ops.OperationRefused, match="pas de paramètre"):
        ops.execute("adb.battery", "R52TEST0001", registry=enrolled, count=3,
                    identity={"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"})


def test_history_en_utc(enrolled, capsys):
    from berndroid import cli
    assert cli.main(["diag", "R52TEST0001"]) == 0
    capsys.readouterr()
    assert cli.main(["history", "R52TEST0001"]) == 0
    line = capsys.readouterr().out.strip().splitlines()[-1]
    stamp, name = line[:20], line.split()[-1]
    assert stamp.endswith("UTC")
    # même instant que le nom du fichier : 2026-12-16 01:05 UTC ↔ 2026-12-16T010507Z-quick.json
    assert name.startswith(stamp[:10] + "T" + stamp[11:13] + stamp[14:16])


def test_ancien_rapport_stockage_renomme(tmp_path):
    old = {"measures": {"storage": [{"mount": "/storage/emulated/0/Android/obb", "used_pct": 4,
                                     "free_mb": 1, "total_mb": 2}]}}
    p = tmp_path / "old.json"
    p.write_text(json.dumps(old))
    st = reports.load(p)["measures"]["storage"][0]
    assert st["mount"] == "/data" and st["mounted_on"] == "/storage/emulated/0/Android/obb"
