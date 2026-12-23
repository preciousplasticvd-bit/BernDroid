"""Taille des applications (dumpsys diskstats, fixture réelle d'un g84 réduite à 6 apps système)."""

import json

import pytest
from conftest import FIX

from berndroid import apps, cli
from berndroid.audit import AuditLog
from berndroid.engines import apps as aparse
from berndroid.levels import Level
from berndroid.registry import Registry
from berndroid.target import Target

SERIAL = "R52TEST0001"
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"}


def _fix():
    return "".join(l for l in (FIX / "d5" / "diskstats-g84.txt").read_text().splitlines(True)
                   if not l.startswith("# "))


@pytest.fixture
def owned(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "owned", "user")
    return reg


def test_parse_diskstats_reel():
    d = aparse.parse_diskstats(_fix())
    assert len(d) == 6
    g = d["com.google.android.googlequicksearchbox"]
    assert g == {"apk": 342664192, "data": 31461376 - 27131904, "cache": 27131904,
                 "total": 342664192 + 31461376}
    assert aparse.parse_diskstats("Package Names: [\"a.b\"]\nApp Sizes: [1,2]\n") == {}    # tableaux incohérents
    assert aparse.parse_diskstats("rien") == {}


def test_tri_par_taille_et_total(owned, fake):
    t = Target(SERIAL, level=Level.NORMAL, registry=owned, audit=AuditLog())
    rows = apps.attach_sizes(apps.inventory(t), apps.sizes(t))
    top = apps.sort_apps(rows, "size")
    assert top[0]["package"] == "com.google.android.googlequicksearchbox"
    assert top[0]["size_source"] == "diskstats" and top[-1].get("total_bytes") is None   # non mesurées à la fin
    assert apps.mb(top[0]["total_bytes"]) == "356.8"


def test_cli_tailles(owned, fake, capsys):
    assert cli.main(["apps", SERIAL, "--sort", "size"]) == 0
    out = capsys.readouterr().out
    assert "TOTAL Mo" in out and "356.8" in out and "Total :" in out and "apps sans taille" in out
    assert cli.main(["apps", SERIAL, "--sizes", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert any(r.get("total_bytes") for r in rows)
    assert cli.main(["apps", SERIAL, "--sizes", "--csv"]) == 0
    assert "total_bytes" in capsys.readouterr().out.splitlines()[0]
    assert cli.main(["app", SERIAL, "com.android.chrome"]) == 0          # absente du calcul : APK seulement
    out = capsys.readouterr().out
    assert "Taille (Mo)" in out and "pm path" in out
    t = Target(SERIAL, level=Level.NORMAL, registry=owned, audit=AuditLog())
    s = apps.size_of(t, "com.android.settings")
    assert s["total"] == 6794752 + 15099904 and "diskstats" in s["source"]


def test_fiche_sans_diskstats_mesure_l_apk(owned, fake, tmp_path):
    t = Target(SERIAL, level=Level.ADVANCED, registry=owned, audit=AuditLog())
    f = tmp_path / "org.example.size.apk"
    f.write_text("package=org.example.size\n" + "x" * 5000)
    apps.install(t, [str(f)])
    s = apps.size_of(t, "org.example.size")
    assert s["apk"] == f.stat().st_size and s["data"] is None and "pm path" in s["source"]


def test_source_tri_et_filtre(owned, fake, capsys):
    t = Target(SERIAL, level=Level.NORMAL, registry=owned, audit=AuditLog())
    rows = apps.inventory(t)
    kinds = [a["source_kind"] for a in apps.sort_apps(rows, "source")]
    assert kinds == sorted(kinds, key=apps.SOURCE_ORDER.get)
    assert set(kinds) <= set(apps.SOURCE_KINDS)
    for a in ({"installer": "com.android.vending"}, {"installer": "org.fdroid.fdroid"},
              {"installer": "com.google.android.packageinstaller"}, {"installer": None, "system": False},
              {"installer": None, "system": True}, {"installer": "com.sec.android.app.samsungapps"},
              {"installer": "com.example.other"}):
        assert apps.source_kind(a) in apps.SOURCE_KINDS
    assert apps.source_kind({"installer": None, "preinstalled": True}) == "preinstall"
    some = kinds[0]
    assert cli.main(["apps", SERIAL, "--source", some, "--sort", "source", "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert got and {r["source_kind"] for r in got} == {some}
    assert sum(apps.source_counts(rows).values()) == len(rows)
