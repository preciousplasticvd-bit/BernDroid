from test_d5 import SERIAL, login, owned, web  # noqa: F401  (fixtures)


def test_web_tri_et_filtre_par_source(web):
    login(web)
    r = web.get(f"/device/{SERIAL}/apps?which=all&sort=source")
    assert r.status_code == 200 and "sort=source" in r.text and "toutes les sources" in r.text
    r = web.get(f"/device/{SERIAL}/apps?which=all&source=factory")
    assert r.status_code == 200 and 'value="factory" selected' in r.text
    assert web.get(f"/device/{SERIAL}/apps?source=n%27importe").status_code == 200    # valeur inconnue ignorée
