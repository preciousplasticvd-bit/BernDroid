"""Cache d'une app : pm clear --cache-only (Android 16), su (GOD, lab/owned), sinon cache externe seulement."""

import pytest
from test_d5 import ORIGIN, SERIAL, TAB, TP, _god, client, csrf, events, login, owned, web  # noqa: F401  (fixtures)

from berndroid import apps, cli, ops
from berndroid.levels import Level
from berndroid.session import Privileges
from berndroid.target import TargetError

PKG = "com.android.chrome"


def cleared(fake):
    p = fake / "cache-cleared.log"
    return p.read_text().splitlines() if p.exists() else []


def _caches(fake, pkg=PKG):
    out = []
    for base in (f"data/data/{pkg}/cache", f"data/data/{pkg}/code_cache", f"data/user_de/0/{pkg}/cache",
                 f"sdcard/Android/data/{pkg}/cache"):
        p = fake / "remote" / base
        p.mkdir(parents=True)
        (p / "tmp.bin").write_bytes(b"x" * 4096)
        out.append(p)
    keep = fake / "remote" / f"data/data/{pkg}/databases"
    keep.mkdir(parents=True)
    (keep / "perso.db").write_text("garder")
    return out, keep


def test_android16_pm_clear_cache_only(owned, fake):
    (fake / "pm-cache-only").write_text("")
    t = TP(owned, Privileges())
    with pytest.raises(ops.OperationRefused, match="confirmation"):
        apps.clear_cache(t, PKG, confirm="chrome")
    with pytest.raises(ops.OperationRefused, match="ADVANCED"):
        apps.clear_cache(TP(owned, Privileges(), Level.NORMAL), PKG, confirm=PKG)
    r = apps.clear_cache(t, PKG, confirm=PKG)
    assert "pm clear --cache-only" in r["method"]
    assert cleared(fake)[-2:] == [f"stop:{PKG}", f"pm:{PKG}"]
    assert "adb.app_clear_cache" in [e["data"]["op"] for e in events("op")]


def test_sans_cache_only_ni_root_cache_externe_seulement(owned, fake):
    dirs, keep = _caches(fake)
    r = apps.clear_cache(TP(owned, Privileges()), PKG, confirm=PKG)
    assert "externe seulement" in r["method"] and any("cache interne reste" in n for n in r["notes"])
    assert not list(dirs[3].iterdir()) and dirs[3].is_dir()               # contenu vidé, dossier gardé
    assert list(dirs[0].iterdir())                                         # interne intact
    assert (keep / "perso.db").exists()
    assert not any(l.startswith("pm:") for l in cleared(fake))             # jamais pm clear sans --cache-only


def test_root_en_god_vide_les_caches_internes(owned, fake):
    dirs, keep = _caches(fake)
    (fake / "su").write_text("ok")
    r = apps.clear_cache(TP(owned, _god(owned)), PKG, confirm=PKG)
    assert r["method"].startswith("root") and r["before_kb"] is not None
    assert all(d.is_dir() and not list(d.iterdir()) for d in dirs)
    assert (keep / "perso.db").read_text() == "garder"
    ev = [e["data"] for e in events("op") if e["data"]["op"] == "su.app_clear_cache"]
    assert ev and ev[-1]["via_su"]


def test_client_permis_sans_su(client, fake):
    dirs, _ = _caches(fake)
    (fake / "su").write_text("ok")
    class Ultra:
        def level_for(self, serial):
            return Level.ULTRA
        def state(self):
            return {}
    r = apps.clear_cache(TP(client, Ultra()), PKG, confirm=PKG)
    assert "externe seulement" in r["method"] and list(dirs[0].iterdir())
    with pytest.raises(ops.OperationRefused, match="client"):
        ops.execute("su.app_clear_cache", SERIAL, level=Level.ADVANCED, registry=client, identity=TAB,
                    privileges=Ultra(), params={"cache_all": PKG}, confirm=PKG)


@pytest.mark.parametrize("bad", ["android", "a;reboot", "$(reboot)", "com.x y", "com.x/../../data"])
def test_paquets_refuses(owned, fake, bad):
    with pytest.raises((TargetError, ops.OperationRefused)):
        apps.clear_cache(TP(owned, Privileges()), bad, confirm=bad)
    assert not cleared(fake)


def test_paquet_inexistant(owned, fake):
    with pytest.raises(TargetError, match="pas installé"):
        apps.clear_cache(TP(owned, Privileges()), "org.absent.app", confirm="org.absent.app")
    assert not cleared(fake)


def test_cli_et_trim(owned, fake, capsys):
    (fake / "pm-cache-only").write_text("")
    assert cli.main(["app-clear-cache", SERIAL, PKG, "--advanced", "--confirm", PKG]) == 0
    assert "Cache vidé" in capsys.readouterr().out
    assert cli.main(["trim-caches", SERIAL, "--advanced", "--confirm", "toutes"]) != 0
    assert cli.main(["trim-caches", SERIAL, "--advanced", "--confirm", "TOUTES"]) == 0
    assert cleared(fake)[-1].startswith("trim:")


def test_web_vider_le_cache(fake, web):
    c = web
    (fake / "pm-cache-only").write_text("")
    login(c)
    assert "action=clear_cache" in c.get(f"/device/{SERIAL}/app/{PKG}").text
    page = c.get(f"/device/{SERIAL}/confirm?action=clear_cache&pkg={PKG}")
    assert "aucune donnée personnelle" in page.text and PKG in page.text
    form = {"csrf": csrf(c), "action": "clear_cache", "pkg": PKG, "acknowledged": "1", "advanced": "1"}
    assert c.post(f"/device/{SERIAL}/action", data=form | {"csrf": "x"}, headers=ORIGIN).status_code == 403
    assert c.post(f"/device/{SERIAL}/action", data=form | {"confirm": "chrome"}, headers=ORIGIN).status_code == 403
    r = c.post(f"/device/{SERIAL}/action", data=form | {"confirm": PKG}, headers=ORIGIN)
    assert r.status_code == 200 and "Cache vidé" in r.text
    assert events("web_action")[-1]["data"]["action"] == "clear_cache"


def test_pm_ignore_par_android_repli_et_memorise(owned, fake, monkeypatch):
    """Cas réel du 2026-12-17 (Brave, n-Track) : Android ignore la demande d'adb, pm ne répond pas."""
    from berndroid import tools
    from berndroid.target import Target
    (fake / "pm-cache-only").write_text("")
    dirs, _ = _caches(fake)
    real = Target.run
    calls = []
    def fake_run(self, op, **kw):
        if op == "adb.app_clear_cache":
            calls.append(op)
            return tools.Result(("adb",), mode["rc"], mode["out"], mode["err"], 1.0)
        return real(self, op, **kw)
    monkeypatch.setattr(Target, "run", fake_run)
    mode = {"rc": 0, "out": "", "err": ""}
    with pytest.raises(TargetError, match="aucune sortie"):
        apps.clear_cache(TP(owned, Privileges()), PKG, confirm=PKG)
    mode = {"rc": -1, "out": "", "err": "délai dépassé (30 s)"}
    from berndroid import params as P
    assert P.package("com.ntrack.studio.eight.pro") == "com.ntrack.studio.eight.pro"   # nom accepté
    r = apps.clear_cache(TP(owned, Privileges()), PKG, confirm=PKG)
    assert "externe seulement" in r["method"] and any("INTERNAL_DELETE_CACHE_FILES" in n for n in r["notes"])
    assert any("INTERNAL_DELETE_CACHE_FILES" in n for n in apps.clear_cache(
        TP(owned, Privileges()), PKG, confirm=PKG)["notes"]) is False      # mémorisé : pm n'est plus essayé
    assert len(calls) == 2
    assert not list(dirs[3].iterdir())


def test_root_prioritaire_sur_pm(owned, fake):
    (fake / "pm-cache-only").write_text("")
    dirs, _ = _caches(fake)
    (fake / "su").write_text("ok")
    r = apps.clear_cache(TP(owned, _god(owned)), PKG, confirm=PKG)
    assert r["method"].startswith("root") and not any(l.startswith("pm:") for l in cleared(fake))
