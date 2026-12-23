"""Bloatware : liste android-debloat-list (fixture réduite), sélection, retrait en lot, restauration."""

import json

import pytest
from conftest import FIX
from test_d5 import SERIAL, TAB, TP, ULTRA_PW, _god, client, events, owned, web  # noqa: F401  (fixtures)

from berndroid import cli, debloat, ops
from berndroid.levels import Level
from berndroid.session import Privileges


@pytest.fixture
def listed(fake):
    m = debloat.update(str(FIX / "debloat"), with_b=False)
    assert m["counts"]["misc"] == 1 and m["license"].startswith("AGPL")       # entrées invalides écartées
    return m


def removed(fake):
    p = fake / "removed-user0"
    return p.read_text().split() if p.exists() else []


def test_liste_absente(owned, fake):
    with pytest.raises(debloat.DebloatError, match="debloat-update"):
        debloat.scan(TP(owned, Privileges()))


def test_scan_groupes_niveaux_protection(owned, listed):
    rows = debloat.scan(TP(owned, Privileges()))
    by = {r["package"]: r for r in rows}
    assert "com.absent.carrier.app" not in by
    assert by["com.google.android.videos"]["level"] == "sûr" and by["com.motorola.demo"]["list_label"] == "fabricant"
    assert by["com.android.systemui"]["protected"] and by["com.google.android.gms"]["protected"]
    assert by["com.android.settings"]["protected"]                          # même classée « sûr » par la liste
    assert [r["list"] for r in rows] == sorted((r["list"] for r in rows), key=list(debloat.LISTS).index)


def test_selection_garder_critiques_et_dependances(owned, listed):
    rows = debloat.scan(TP(owned, Privileges()))
    take, kept = debloat.select(rows, levels=["safe"], keep=["com.motorola.demo"])
    names = {r["package"] for r in take}
    assert names == {"com.google.android.videos", "com.android.carrierconfig"}
    reasons = {r["package"]: r["reason"] for r in kept}
    assert reasons["com.motorola.demo"] == "gardée (choix)" and "protégée" in reasons["com.android.settings"]
    assert any("payjoy" in w for w in debloat.dependents(take, rows))
    take, _ = debloat.select(rows, only={"com.android.systemui", "com.google.ar.core"})
    assert [r["package"] for r in take] == ["com.google.ar.core"]           # systemui coché mais bloqué


def test_retrait_confirmation_journal_restauration(owned, listed, fake):
    t = TP(owned, Privileges())
    rows = debloat.scan(t)
    take, _ = debloat.select(rows, levels=["safe", "replace"])
    assert len(take) == 4
    with pytest.raises(ops.OperationRefused, match="« 4 »"):
        debloat.remove(t, take, "3")
    with pytest.raises(ops.OperationRefused, match="ADVANCED"):
        debloat.remove(TP(owned, Privileges(), Level.NORMAL), take, "4")
    assert not removed(fake)
    r = debloat.remove(t, take, "4")
    assert sorted(r["done"]) == sorted(x["package"] for x in take) and not r["failed"]
    assert set(removed(fake)) == set(r["done"])
    assert {x["package"]: x["state"] for x in debloat.scan(t)}["com.google.ar.core"] == "retirée"
    assert set(debloat.journal(SERIAL)) == set(r["done"])
    assert events("debloat")[-1]["data"]["done"] == r["done"]
    back = debloat.restore(t, ["com.google.ar.core"])
    assert back["done"] == ["com.google.ar.core"] and "com.google.ar.core" not in removed(fake)
    debloat.restore(t)
    assert not removed(fake) and debloat.journal(SERIAL) == {}


def test_niveaux_prudence_god_dangereux_ultra(owned, listed, fake):
    rows = debloat.scan(TP(owned, Privileges()))
    caution, _ = debloat.select(rows, only={"com.motorola.spaces"})
    unsafe, _ = debloat.select(rows, only={"com.motorola.setup"})
    with pytest.raises(ops.OperationRefused, match="GOD"):
        debloat.remove(TP(owned, Privileges()), caution, "1")
    god = _god(owned)
    assert debloat.remove(TP(owned, god), caution, "1")["done"] == ["com.motorola.spaces"]
    with pytest.raises(ops.OperationRefused, match="ULTRA"):
        debloat.remove(TP(owned, god), unsafe, "1")
    god.setup("ultra", ULTRA_PW)
    god.ultra_on(ULTRA_PW, "essai debloat dangereux")
    assert debloat.remove(TP(owned, god), unsafe, "1")["done"] == ["com.motorola.setup"]


def test_client_sur_et_remplacer_seulement(client, listed, fake):
    t = TP(client, Privileges())
    rows = debloat.scan(t)
    take, kept = debloat.select(rows, levels=["safe", "caution"], kind="client")
    assert {r["removal"] for r in take} == {"delete"}
    assert any("client" in r["reason"] for r in kept if r["package"] == "com.motorola.spaces")
    assert debloat.remove(t, take, str(len(take)))["done"]
    class Ultra:
        def level_for(self, serial):
            return Level.ULTRA
    with pytest.raises(ops.OperationRefused, match="client"):
        ops.execute("adb.debloat_remove_caution", SERIAL, level=Level.ADVANCED, registry=client, identity=TAB,
                    privileges=Ultra(), params={"pkg": "com.motorola.spaces"}, confirm="com.motorola.spaces")


def test_echec_au_milieu_arret_et_rapport(owned, listed, fake):
    t = TP(owned, Privileges())
    take, _ = debloat.select(debloat.scan(t), levels=["safe", "replace"])
    (fake / "debloat-fail").write_text(take[1]["package"])
    r = debloat.remove(t, take, "4")
    assert r["done"] == [take[0]["package"]] and r["failed"]["package"] == take[1]["package"]
    assert r["remaining"] == [x["package"] for x in take[2:]]
    assert events("debloat")[-1]["data"]["failed"]["package"] == take[1]["package"]


def test_cli_apercu_puis_retrait(owned, listed, fake, capsys, tmp_path):
    assert cli.main(["debloat", SERIAL]) == 0
    out = capsys.readouterr().out
    assert "fabricant · sûr" in out and "[protégée]" in out and "apps reconnues" in out
    sel = tmp_path / "sel.txt"
    sel.write_text("com.google.android.videos\ncom.motorola.demo  # démo\n")
    assert cli.main(["debloat", SERIAL, "--from", str(sel)]) == 0
    assert "Aperçu seulement" in capsys.readouterr().out and not removed(fake)
    assert cli.main(["debloat", SERIAL, "--from", str(sel), "--remove", "--advanced", "--confirm", "2"]) == 0
    assert set(removed(fake)) == {"com.google.android.videos", "com.motorola.demo"}
    assert cli.main(["debloat", SERIAL, "--restore-all", "--advanced"]) == 0 and not removed(fake)
    capsys.readouterr()
    assert cli.main(["debloat", SERIAL, "--level", "safe", "--json"]) == 0
    j = json.loads(capsys.readouterr().out)
    assert j["list"]["license"].startswith("AGPL") and {r["removal"] for r in j["selected"]} == {"delete"}


def test_web_bloatware(fake, listed, web):
    from test_d5 import ORIGIN, csrf, login
    login(web)
    page = web.get(f"/device/{SERIAL}/debloat")
    assert page.status_code == 200 and "AGPL" in page.text and 'value="com.motorola.demo"' in page.text
    assert 'value="com.android.systemui" data-in' in page.text and "disabled" in page.text
    tok = csrf(web)
    sel = {"csrf": tok, "pkg": ["com.motorola.demo", "com.google.android.videos", "com.android.systemui"],
           "advanced": "1", "method": "remove"}
    prev = web.post(f"/device/{SERIAL}/debloat/preview", data=sel, headers=ORIGIN)
    assert prev.status_code == 200 and "2 app(s)" in prev.text and "protégée" in prev.text
    assert web.post(f"/device/{SERIAL}/debloat/apply", data=sel | {"csrf": "x", "confirm": "2"},
                    headers=ORIGIN).status_code == 403
    assert web.post(f"/device/{SERIAL}/debloat/apply", data=sel | {"confirm": "3"}, headers=ORIGIN).status_code == 403
    assert not removed(fake)
    r = web.post(f"/device/{SERIAL}/debloat/apply", data=sel | {"confirm": "2"}, headers=ORIGIN)
    assert r.status_code == 200 and "Fait (2)" in r.text
    assert set(removed(fake)) == {"com.motorola.demo", "com.google.android.videos"}
    assert events("debloat")[-1]["data"]["via"] == "web"
    assert "Tout rétablir" in web.get(f"/device/{SERIAL}/debloat").text
    r = web.post(f"/device/{SERIAL}/debloat/restore", data={"csrf": tok, "all": "1"}, headers=ORIGIN)
    assert r.status_code == 200 and not removed(fake)


def test_fusion_deux_listes_niveau_le_plus_prudent(owned, fake):
    m = debloat.update(str(FIX / "debloat"), str(FIX / "debloat-b"))
    assert m["b"]["count"] == 3 and m["b"]["license"].startswith("MIT")
    rows = {r["package"]: r for r in debloat.scan(TP(owned, Privileges()))}
    demo = rows["com.motorola.demo"]
    assert demo["sources"] == ["A", "B"] and demo["level"] == "prudence" and demo["level_a"] == "sûr"
    assert demo["description_b"] == "Démo (B)" and demo["description"] == "Mode démo en magasin."
    assert rows["com.google.android.videos"]["level"] == "sûr"                       # accord
    b_only = rows["com.motorola.launcherconfig"]
    assert b_only["sources"] == ["B"] and b_only["list"] == "oem" and b_only["description"].endswith("(B seul)")
    take, _ = debloat.select(list(rows.values()), levels=["safe"])
    assert "com.motorola.demo" not in {r["package"] for r in take}                 # devenue « prudence »


def test_liste_b_absente_n_empeche_pas_a(owned, fake, tmp_path):
    m = debloat.update(str(FIX / "debloat"), str(tmp_path))
    assert "error" in m["b"] and debloat.scan(TP(owned, Privileges()))


def test_app_desactivee_peut_etre_retiree_puis_remise_desactivee(owned, listed, fake):
    t = TP(owned, Privileges())
    rows = debloat.scan(t)
    for r in rows:
        if r["package"] == "com.google.ar.core":
            r["state"] = "désactivée"                  # comme une app désactivée sur le téléphone
    take, kept = debloat.select(rows, only={"com.google.ar.core"})
    assert [r["package"] for r in take] == ["com.google.ar.core"]
    _, kept = debloat.select(rows, only={"com.google.ar.core"}, method="disable")
    assert kept[0]["reason"] == "déjà désactivée"
    assert debloat.remove(t, take, "1")["done"] == ["com.google.ar.core"]
    assert debloat.journal(SERIAL)["com.google.ar.core"]["was_disabled"] is True
    r = debloat.restore(t)
    assert r["done"] == ["com.google.ar.core"] and r["redisabled"] == ["com.google.ar.core"]
    assert "adb.app_disable" in [e["data"]["op"] for e in events("op")]


# ---------- apps système : « pm uninstall --user 0 » ; retrait groupé des apps cochées en GOD ----------

def test_retrait_sans_k_meme_si_android_refuse_k(owned, listed, fake):
    """Certains Android refusent « pm uninstall -k --user 0 » sur les apps système ; « --user 0 » passe."""
    for name, op in ops.REGISTRY.items():
        if "uninstall" in op.args and "--user" in op.args:
            assert "-k" not in op.args, name
    (fake / "k-refused").write_text("1")
    t = TP(owned, Privileges())
    take, _ = debloat.select(debloat.scan(t), only={"com.google.ar.core"})
    assert debloat.remove(t, take, "1")["done"] == ["com.google.ar.core"]
    assert removed(fake) == ["com.google.ar.core"]


def test_desinstaller_app_systeme_indique_retrait_pour_utilisateur(owned, fake):
    from berndroid import apps
    from berndroid.target import TargetError
    with pytest.raises(TargetError, match="Retirer pour l'utilisateur"):
        apps.uninstall(TP(owned, Privileges()), "com.google.ar.core", confirm="com.google.ar.core")


def _install_user_app(fake, pkg="org.exemple.perso"):
    p = fake / "installed.txt"
    p.write_text(" ".join((p.read_text().split() if p.exists() else []) + [pkg]))
    return pkg


def test_retrait_groupe_exige_god(owned, fake):
    t = TP(owned, Privileges())
    take, _ = debloat.god_selection(t, ["com.google.ar.core"])
    with pytest.raises(ops.OperationRefused, match="GOD"):
        debloat.god_remove(t, take, "1")
    assert not removed(fake)


def test_retrait_groupe_god_systeme_et_utilisateur(owned, fake):
    user_pkg = _install_user_app(fake)
    t = TP(owned, _god(owned))
    take, kept = debloat.god_selection(t, ["com.google.ar.core", "com.motorola.demo", user_pkg,
                                           "com.android.systemui", "com.google.android.gms", "org.absent.app",
                                           "com.google.ar.core"])
    assert [r["package"] for r in take] == ["com.google.ar.core", "com.motorola.demo", user_pkg]
    assert {r["package"]: r["system"] for r in take} == {"com.google.ar.core": True, "com.motorola.demo": True,
                                                          user_pkg: False}
    reasons = {r["package"]: r["reason"] for r in kept}
    assert "protégée" in reasons["com.android.systemui"] and "protégée" in reasons["com.google.android.gms"]
    assert "absente" in reasons["org.absent.app"]
    with pytest.raises(ops.OperationRefused, match="« 3 »"):
        debloat.god_remove(t, take, "2")
    assert not removed(fake)
    r = debloat.god_remove(t, take, "3")
    assert r["done"] == [x["package"] for x in take] and not r["failed"]
    assert set(removed(fake)) == {"com.google.ar.core", "com.motorola.demo"}
    assert user_pkg not in (fake / "installed.txt").read_text().split()
    assert set(debloat.journal(SERIAL)) == {"com.google.ar.core", "com.motorola.demo"}   # système seulement
    assert events("apps_remove_god")[-1]["data"]["done"] == r["done"]
    assert {e["data"]["op"] for e in events("op") if e["data"].get("pkg") == "com.motorola.demo"} \
        >= {"adb.apps_remove_user_god"}
    assert debloat.restore(t)["done"] and not removed(fake)


def test_retrait_groupe_refuse_sur_client(client, fake):
    class God:
        def level_for(self, serial):
            return Level.GOD
    with pytest.raises(ops.OperationRefused, match="client"):
        ops.execute("adb.apps_remove_user_god", SERIAL, level=Level.ADVANCED, registry=client, identity=TAB,
                    privileges=God(), params={"pkg": "com.google.ar.core"}, confirm="com.google.ar.core")


def test_web_cases_a_cocher_en_god(fake, web, owned):
    from test_d5 import ORIGIN, csrf, login
    login(web)
    page = web.get(f"/device/{SERIAL}/apps?which=system")
    assert page.status_code == 200 and 'data-removal="god"' not in page.text      # sans GOD : pas de cases
    assert "aucune session GOD active" in page.text and 'href="/priv"' in page.text   # mais on dit pourquoi
    assert "action=remove_user&amp;pkg=com.google.ar.core" in page.text           # app système : retrait utilisateur
    tok = csrf(web)
    sel = {"csrf": tok, "pkg": ["com.google.ar.core", "com.motorola.demo", "com.android.systemui"]}
    assert web.post(f"/device/{SERIAL}/apps/remove-preview", data=sel, headers=ORIGIN).status_code == 403
    _god(owned)
    page = web.get(f"/device/{SERIAL}/apps?which=system")
    assert 'name="pkg" value="com.google.ar.core" data-in="apps" data-removal="god"' in page.text
    assert "Sélection multiple" not in page.text
    prev = web.post(f"/device/{SERIAL}/apps/remove-preview", data=sel, headers=ORIGIN)
    assert prev.status_code == 200 and "2 app(s)" in prev.text and "protégée" in prev.text
    assert not removed(fake)
    assert web.post(f"/device/{SERIAL}/apps/remove-apply", data=sel | {"confirm": "3"},
                    headers=ORIGIN).status_code == 403
    assert web.post(f"/device/{SERIAL}/apps/remove-apply", data=sel | {"csrf": "x", "confirm": "2"},
                    headers=ORIGIN).status_code == 403
    assert not removed(fake)
    r = web.post(f"/device/{SERIAL}/apps/remove-apply", data=sel | {"confirm": "2"}, headers=ORIGIN)
    assert r.status_code == 200 and "Retirées (2)" in r.text
    assert set(removed(fake)) == {"com.google.ar.core", "com.motorola.demo"}
    assert events("apps_remove_god")[-1]["data"]["via"] == "web"
