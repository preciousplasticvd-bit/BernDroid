"""Enrôlement et retrait depuis l'interface web : mêmes règles que « berndroid enroll »."""

from datetime import date, timedelta

import pytest
from test_d5 import ORIGIN, SERIAL, csrf, events, login, web, owned  # noqa: F401  (fixtures)

from berndroid.registry import Registry


@pytest.fixture
def free(web):
    """L'appareil factice est branché mais pas enrôlé."""
    Registry().unenroll(SERIAL)
    return web


def _form(c, **kw):
    page = c.get(f"/enroll/{SERIAL}")
    assert page.status_code == 200, page.text
    import re
    fp = re.search(r'name="fp" value="([^"]+)"', page.text).group(1)
    return {"csrf": csrf(c), "fp": fp, "kind": "lab", "owner": "user", "note": "", "until": "",
            "confirm": SERIAL[-4:]} | kw


def test_non_connecte_refuse(free):
    assert free.get(f"/enroll/{SERIAL}").status_code in (303, 403)
    r = free.post(f"/enroll/{SERIAL}", data={"kind": "lab", "owner": "x", "confirm": SERIAL[-4:]}, headers=ORIGIN)
    assert r.status_code in (303, 403) and SERIAL not in Registry().entries


def test_enroler_et_retirer(free):
    login(free)
    assert f"/enroll/{SERIAL}" in free.get("/").text
    form = _form(free)
    assert free.post(f"/enroll/{SERIAL}", data=form | {"csrf": "faux"}, headers=ORIGIN).status_code == 403   # CSRF
    assert free.post(f"/enroll/{SERIAL}", data=form | {"confirm": "0000"}, headers=ORIGIN).status_code == 400
    assert SERIAL not in Registry().entries
    assert free.post(f"/enroll/{SERIAL}", data=form, headers=ORIGIN).status_code == 303
    e = Registry().entries[SERIAL]
    assert e.kind.value == "lab" and e.identity["model"] == "SM-T380"
    ev = events("enroll")[-1]["data"]
    assert ev["via"] == "web" and ev["user"] == "user"
    assert free.get(f"/enroll/{SERIAL}").status_code == 400                          # déjà enrôlé
    assert "Retirer" in free.get(f"/device/{SERIAL}").text
    tok = csrf(free)
    assert free.post(f"/unenroll/{SERIAL}", data={"csrf": tok, "confirm": "zzzz"}, headers=ORIGIN).status_code == 400
    assert free.post(f"/unenroll/{SERIAL}", data={"csrf": tok, "confirm": SERIAL[-4:]}, headers=ORIGIN).status_code == 303
    assert SERIAL not in Registry().entries and events("unenroll")[-1]["data"]["via"] == "web"


def test_client_regles_du_moteur(free):
    login(free)
    soon = (date.today() + timedelta(days=10)).isoformat()
    r = free.post(f"/enroll/{SERIAL}", data=_form(free, kind="client", until=soon), headers=ORIGIN)
    assert r.status_code == 400 and "autorisation écrite" in r.text                  # note obligatoire
    far = (date.today() + timedelta(days=40)).isoformat()
    r = free.post(f"/enroll/{SERIAL}", data=_form(free, kind="client", until=far, note="Bon n° 12"), headers=ORIGIN)
    assert r.status_code == 400 and "30 jours" in r.text
    assert SERIAL not in Registry().entries
    r = free.post(f"/enroll/{SERIAL}", data=_form(free, kind="client", until=soon, note="Bon n° 12"), headers=ORIGIN)
    assert r.status_code == 303 and Registry().entries[SERIAL].kind.value == "client"


def test_identite_comparee(free):
    login(free)
    form = _form(free, fp="0" * 16)                    # autre appareil que celui affiché
    r = free.post(f"/enroll/{SERIAL}", data=form, headers=ORIGIN)
    assert r.status_code == 400 and "plus celui affiché" in r.text and SERIAL not in Registry().entries
