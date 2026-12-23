"""Surveillance au repos : sorties réelles du OnePlus IV2201 (owned), relevé B synthétique dérivé."""

import json
from datetime import date, timedelta

import pytest
from conftest import FIX

from berndroid import cli, idle, ops
from berndroid.audit import AuditLog
from berndroid.engines import idle as iparse
from berndroid.registry import Registry
from berndroid.target import Target

SERIAL = "R52TEST0001"
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"}
BS = (FIX / "idle" / "batterystats-c.txt").read_text()
NS = (FIX / "idle" / "netstats-detail.txt").read_text()
BT_A = "9,0,l,bt,1,43435945,1106184,49136514,6806754,1797469019974,43239855,910095,"


def _later(bs=BS, ns=NS, hours=8, reset=False):
    """Relevé B : 8 h sur batterie écran éteint ; Play Store (uid 10101) envoie 2 Mo et se réveille 40 fois."""
    ms = hours * 3600_000
    clock = "1797469019974" if not reset else "1797500000000"
    on = 43435945 + ms if not reset else ms
    off = 43239855 + ms if not reset else ms
    bs = bs.replace(BT_A, f"9,0,l,bt,1,{on},1106184,{49136514 + ms},6806754,{clock},{off},910095,")
    bs = bs.replace("9,10101,l,wua,*walarm*:*job.deadline*,1", "9,10101,l,wua,*walarm*:*job.deadline*,41")
    bs = bs.replace("9,10101,l,cpu,128963,34135,0", "9,10101,l,cpu,158963,34135,0")
    ns = ns.replace("st=1797487200 rb=520973 rp=491 tb=103044", "st=1797487200 rb=1520973 rp=491 tb=2103044", 1)
    return bs, ns


@pytest.fixture
def owned(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "owned", "Atelier")
    return reg


def test_analyse_reelle():
    bs = iparse.parse_batterystats(BS)
    assert bs["battery"]["on_battery_ms"] == 43435945
    assert "com.android.vending" in bs["uids"][10101]["packages"]
    assert bs["uids"][10101]["cpu_ms"] == 128963 + 34135
    job = "*job*/com.android.vending/com.google.android.finsky.scheduler.process.backgroundimpl.PhoneskyJobServiceBackground"
    assert bs["uids"][10101]["wakelocks"][job] == [45845, 8]
    ns = iparse.parse_netstats(NS)
    assert ns[10101]["bg_rx"] > 500_000          # tag 0x0 seulement, sans les sous-totaux étiquetés
    assert "@" not in json.dumps(bs)            # comptes masqués


def test_difference_par_app():
    a = {"taken": "A", "battery": iparse.parse_batterystats(BS)["battery"],
         "uids": {str(k): v for k, v in iparse.parse_batterystats(BS)["uids"].items()},
         "net": {str(k): v for k, v in iparse.parse_netstats(NS).items()}, "uptime_s": 1000.0}
    bs, ns = _later()
    b = {"taken": "B", "battery": iparse.parse_batterystats(bs)["battery"],
         "uids": {str(k): v for k, v in iparse.parse_batterystats(bs)["uids"].items()},
         "net": {str(k): v for k, v in iparse.parse_netstats(ns).items()}, "uptime_s": 30000.0}
    rep = idle.diff(a, b)
    assert rep["schema"] == idle.SCHEMA and rep["on_battery_ms"] == 8 * 3600_000 and rep["screen_on_ms"] == 0
    vend = next(r for r in rep["apps"] if r["uid"] == 10101)
    assert vend["net_bg_tx"] == 2_000_000 and vend["net_bg_rx"] == 1_000_000
    assert vend["alarms"] == 40 and vend["cpu_ms"] == 30000
    assert rep["apps"][0]["uid"] == 10101       # la plus active en premier
    assert not rep["notes"]
    # rien n'a changé ailleurs : aucune autre app utilisateur listée
    assert [r["uid"] for r in rep["apps"] if r["uid"] >= 10000] == [10101]


def test_remise_a_zero_et_redemarrage():
    a = {"battery": iparse.parse_batterystats(BS)["battery"], "uids": {}, "net": {}, "uptime_s": 50000.0}
    bs, ns = _later(reset=True)
    b = {"battery": iparse.parse_batterystats(bs)["battery"],
         "uids": {str(k): v for k, v in iparse.parse_batterystats(bs)["uids"].items()},
         "net": {str(k): v for k, v in iparse.parse_netstats(ns).items()}, "uptime_s": 100.0}
    rep = idle.diff(a, b)
    assert rep["batterystats_reset"] and rep["reboot"] and len(rep["notes"]) == 2


def test_reste_branche_signale():
    snap = {"battery": iparse.parse_batterystats(BS)["battery"], "uids": {}, "net": {}}
    rep = idle.diff(snap, snap)
    assert any("branché" in n for n in rep["notes"]) and rep["apps"] == []


def test_operations_en_lecture_seule():
    for name in ("adb.idle_batterystats", "adb.idle_netstats", "adb.idle_deviceidle"):
        op = ops.REGISTRY[name]
        assert not op.modifies_state and not op.destructive


def test_start_stop_bout_en_bout(fake, owned, capsys):
    assert cli.main(["idle", "stop", SERIAL]) == 1          # pas de départ
    assert cli.main(["idle", "start", SERIAL]) == 0
    start = json.loads((idle._dir(SERIAL) / "start.json").read_text())
    assert start["coverage"] == {k: "lu" for k in ("batterystats", "netstats", "deviceidle", "uptime", "device_time")}
    assert start["doze"]["mCharging"] == "true"
    raw = json.dumps(start)
    assert "@" not in raw and "NetworkStatsHistory" not in raw    # pas de sortie brute
    bs, ns = _later()
    (fake / "idle" / "batterystats-c.txt").write_text(bs)
    (fake / "idle" / "netstats-detail.txt").write_text(ns)
    (fake / "idle" / "uptime.txt").write_text("80800.00 1.0\n")
    capsys.readouterr()
    assert cli.main(["idle", "stop", SERIAL]) == 0
    out = capsys.readouterr().out
    assert "com.android.vending" in out and "2.0 Mo" in out
    assert idle.pending(SERIAL) is None and idle.latest(SERIAL) is not None
    events = [json.loads(l)["event"] for l in (AuditLog().path).read_text().splitlines()]
    assert "idle_start" in events and "idle_stop" in events


def test_client_autorise_en_lecture(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "client", "Client A", note="autorisation écrite n° 1",
               until=(date.today() + timedelta(days=5)).isoformat())
    snap = idle.start(Target(SERIAL, registry=reg, audit=AuditLog()))
    assert snap["coverage"]["batterystats"] == "lu"


def test_attache_a_la_collecte():
    rep = {"apps": [{"uid": 10101, "packages": ["com.android.vending"], "net_bg_rx": 1, "net_bg_tx": 2,
                     "net_mobile": 0, "net_wifi": 3, "cpu_ms": 4, "alarms": 5, "jobs": 6, "wakelock_ms": 7,
                     "wakelocks": 8, "fgs_ms": 0, "top_alarms": []},
                    {"uid": 1000, "packages": ["android"], "net_bg_rx": 9, "net_bg_tx": 9, "net_mobile": 0,
                     "net_wifi": 0, "cpu_ms": 0, "alarms": 0, "jobs": 0, "wakelock_ms": 0, "wakelocks": 0,
                     "fgs_ms": 0, "top_alarms": []}], "start": "A", "stop": "B", "on_battery_ms": 60000}
    r = {"apps": [{"package": "com.android.vending"}, {"package": "android"}], "coverage": {}}
    idle.attach(r, rep)
    assert r["apps"][0]["idle"]["net_bg_tx"] == 2 and "idle" not in r["apps"][1]
    assert "1 apps" in r["coverage"]["idle_watch"]


def test_scan_joint_la_surveillance(fake, owned, capsys):
    from berndroid import antivirus
    r0 = {"coverage": {}, "apps": []}
    assert idle.attach_latest(r0, SERIAL) is None and r0["coverage"]["idle_watch"].startswith("non lu : aucune")
    assert cli.main(["idle", "start", SERIAL]) == 0
    bs, ns = _later()
    (fake / "idle" / "batterystats-c.txt").write_text(bs)
    (fake / "idle" / "netstats-detail.txt").write_text(ns.replace("uid=10101 ", "uid=10236 "))
    assert cli.main(["idle", "stop", SERIAL]) == 0
    r = antivirus.collect(Target(SERIAL, registry=owned, audit=AuditLog()))
    rep = idle.attach_latest(r, SERIAL)
    assert rep is not None and "apps avec activité au repos" in r["coverage"]["idle_watch"]
    vid = next(a for a in r["apps"] if a["package"] == "com.google.android.videos")     # uid 10236 (pm list)
    assert vid["idle"]["net_bg_tx"] > 2_000_000 and vid["idle"]["shared_uid"] is False   # tout son trafic (absent en A)
    assert vid["idle"]["on_battery_ms"] == 8 * 3600_000
    from datetime import datetime, timedelta, timezone
    late = datetime.now(timezone.utc) + timedelta(days=9)
    r2 = {"coverage": {}, "apps": []}
    assert idle.attach_latest(r2, SERIAL, now=late) is None and "trop ancienne" in r2["coverage"]["idle_watch"]
    capsys.readouterr()
    assert cli.main(["scan", SERIAL, "--idle"]) == 0
    assert "Surveillance au repos" in capsys.readouterr().out
