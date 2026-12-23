"""D2 : registre d'appareils (B-5), niveaux (B-6), protections (B-7)."""

import json
from datetime import date, datetime, timedelta, timezone

import pytest
from argon2 import PasswordHasher

from berndroid import ops, protections
from berndroid.audit import AuditLog
from berndroid.levels import Level
from berndroid.registry import EnrollmentError, Kind, Registry
from berndroid.session import Privileges, SessionError

MOTO = {"manufacturer": "motorola", "model": "tundra", "codename": "tundra", "sku": "XT2243-1"}
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi", "sku": None}
GOD_PW, ULTRA_PW = "mot-de-passe-god-1", "mot-de-passe-ultra-2"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
FAST = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)  # tests rapides, toujours argon2id


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("BERNDROID_STATE", str(tmp_path))
    audit = AuditLog(tmp_path / "audit.jsonl")
    reg = Registry(tmp_path / "registry.json")
    priv = Privileges(tmp_path, audit=audit, hasher=FAST)
    return reg, priv, audit


@pytest.fixture
def test_ops(monkeypatch):
    """Opérations factices (jamais lancées : on teste authorize)."""
    extra = {
        "t.read": ops.Operation("t.read", "adb", ("x",)),
        "t.adv": ops.Operation("t.adv", "adb", ("x",), level=Level.ADVANCED),
        "t.god": ops.Operation("t.god", "adb", ("x",), level=Level.GOD, modifies_state=True),
        "t.ultra": ops.Operation("t.ultra", "adb", ("x",), level=Level.ULTRA, experimental=True),
        "t.wipe": ops.Operation("t.wipe", "fastboot", ("x",), modifies_state=True, destructive=True),
    }
    for k, v in extra.items():
        monkeypatch.setitem(ops.REGISTRY, k, v)


def _last(audit):
    return json.loads(audit.path.read_text().splitlines()[-1])


def _god(priv, reg, serial="ZY", ident=MOTO, days=1):
    priv.setup("god", GOD_PW, now=NOW)
    return priv.god_on(serial, GOD_PW, reg, ident, days=days, now=NOW)


# ---------- registre ----------

def test_enrolement_et_relecture(env):
    reg, _, _ = env
    reg.enroll("ZY", MOTO, "lab", "user")
    again = Registry(reg.path)
    assert again.get("ZY").kind is Kind.LAB
    assert oct(reg.path.stat().st_mode & 0o777) == "0o600"


def test_client_exige_note_et_date(env):
    reg, _, _ = env
    today = date(2026, 12, 10)
    with pytest.raises(EnrollmentError):
        reg.enroll("C", MOTO, "client", "Client X", today=today)
    with pytest.raises(EnrollmentError):
        reg.enroll("C", MOTO, "client", "Client X", note="bon 42", until="2027-02-01", today=today)
    reg.enroll("C", MOTO, "client", "Client X", note="bon 42", until="2026-12-31", today=today)


def test_identite_inconnue_refusee(env):
    reg, _, _ = env
    with pytest.raises(EnrollmentError):
        reg.enroll("U", {"manufacturer": None, "model": None}, "lab", "user")


def test_non_enrole_identification_seulement_meme_en_ultra(env, test_ops):
    reg, priv, audit = env
    # identification : toujours permise
    assert ops.authorize("adb.getprop", "X", registry=reg, privileges=priv).name == "adb.getprop"
    # le reste : refusé, même si on demande ULTRA
    for name in ("t.read", "t.ultra", "t.wipe"):
        with pytest.raises(ops.OperationRefused, match="non enrôlé"):
            ops.authorize(name, "X", level=Level.ULTRA, registry=reg, identity=MOTO,
                          privileges=priv, audit=audit)
    assert _last(audit)["event"] == "refused"


def test_identite_changee_refusee(env, test_ops):
    reg, _, _ = env
    reg.enroll("ZY", MOTO, "lab", "user")
    ops.authorize("t.read", "ZY", registry=reg, identity=MOTO)
    with pytest.raises(ops.OperationRefused, match="identité"):
        ops.authorize("t.read", "ZY", registry=reg, identity=TAB)
    with pytest.raises(ops.OperationRefused, match="identité"):
        ops.authorize("t.read", "ZY", registry=reg, identity=None)


def test_client_expire_refuse(env, test_ops):
    reg, _, _ = env
    reg.enroll("C", MOTO, "client", "X", note="bon", until=date.today().isoformat())
    ops.authorize("t.read", "C", registry=reg, identity=MOTO)
    reg.entries["C"].until = (date.today() - timedelta(days=1)).isoformat()
    with pytest.raises(ops.OperationRefused, match="expiré"):
        ops.authorize("t.read", "C", registry=reg, identity=MOTO)


def test_destructif_interdit_sur_client(env, test_ops):
    reg, _, _ = env
    reg.enroll("C", MOTO, "client", "X", note="bon", until=date.today().isoformat())
    reg.enroll("L", TAB, "lab", "user")
    with pytest.raises(ops.OperationRefused, match="client"):
        ops.authorize("t.wipe", "C", level=Level.ADVANCED, registry=reg, identity=MOTO)
    ops.authorize("t.wipe", "L", registry=reg, identity=TAB)


# ---------- niveaux ----------

def test_advanced_sur_demande_god_jamais_sur_demande(env, test_ops):
    reg, priv, _ = env
    reg.enroll("ZY", MOTO, "lab", "user")
    with pytest.raises(ops.OperationRefused):
        ops.authorize("t.adv", "ZY", registry=reg, identity=MOTO)
    ops.authorize("t.adv", "ZY", level=Level.ADVANCED, registry=reg, identity=MOTO)
    # demander GOD ou ULTRA sans session ne donne que ADVANCED
    with pytest.raises(ops.OperationRefused, match="niveau"):
        ops.authorize("t.god", "ZY", level=Level.ULTRA, registry=reg, identity=MOTO, privileges=priv)


def test_god_lie_a_un_seul_appareil(env, test_ops):
    reg, priv, _ = env
    reg.enroll("ZY", MOTO, "lab", "user")
    reg.enroll("TB", TAB, "lab", "user")
    priv.setup("god", GOD_PW)
    priv.god_on("ZY", GOD_PW, reg, MOTO)
    ops.authorize("t.god", "ZY", registry=reg, identity=MOTO, privileges=priv)
    with pytest.raises(ops.OperationRefused):
        ops.authorize("t.god", "TB", registry=reg, identity=TAB, privileges=priv)
    with pytest.raises(ops.OperationRefused):
        ops.authorize("t.ultra", "ZY", registry=reg, identity=MOTO, privileges=priv)


def test_god_refuse_sur_client_et_non_enrole(env):
    reg, priv, _ = env
    reg.enroll("C", MOTO, "client", "X", note="bon", until=NOW.date().isoformat(), today=NOW.date())
    priv.setup("god", GOD_PW, now=NOW)
    with pytest.raises(SessionError, match="lab"):
        priv.god_on("C", GOD_PW, reg, MOTO, now=NOW)
    with pytest.raises(SessionError, match="non enrôlé"):
        priv.god_on("ZZ", GOD_PW, reg, MOTO, now=NOW)


def test_god_duree(env):
    reg, priv, _ = env
    reg.enroll("ZY", MOTO, "owned", "user")
    priv.setup("god", GOD_PW, now=NOW)
    with pytest.raises(SessionError, match="durée"):
        priv.god_on("ZY", GOD_PW, reg, MOTO, days=8, now=NOW)
    god = priv.god_on("ZY", GOD_PW, reg, MOTO, days=7, now=NOW)
    assert priv.level_for("ZY", NOW + timedelta(days=6)) is Level.GOD
    assert priv.level_for("ZY", NOW + timedelta(days=7, seconds=1)) is Level.NORMAL
    assert god["serial"] == "ZY"


def test_ultra_exige_god_motif_et_mot_de_passe_distinct(env):
    reg, priv, audit = env
    reg.enroll("ZY", MOTO, "lab", "user")
    priv.setup("god", GOD_PW, now=NOW)
    with pytest.raises(SessionError, match="différents"):
        priv.setup("ultra", GOD_PW, now=NOW)
    priv.setup("ultra", ULTRA_PW, now=NOW)
    with pytest.raises(SessionError, match="GOD"):
        priv.ultra_on(ULTRA_PW, "essai de restauration", now=NOW)
    priv.god_on("ZY", GOD_PW, reg, MOTO, days=1, now=NOW)
    with pytest.raises(SessionError, match="motif"):
        priv.ultra_on(ULTRA_PW, "court", now=NOW)
    with pytest.raises(SessionError, match="8 h"):
        priv.ultra_on(ULTRA_PW, "essai de restauration", hours=9, now=NOW)
    with pytest.raises(SessionError, match="incorrect"):
        priv.ultra_on(GOD_PW, "essai de restauration", now=NOW)
    u = priv.ultra_on(ULTRA_PW, "essai de restauration", hours=8, now=NOW)
    assert priv.level_for("ZY", NOW + timedelta(hours=7)) is Level.ULTRA
    assert priv.level_for("ZY", NOW + timedelta(hours=8, seconds=1)) is Level.GOD
    rec = [json.loads(l) for l in audit.path.read_text().splitlines()]
    assert any(r["event"] == "ultra_on" and r["data"]["reason"] == "essai de restauration" for r in rec)
    assert u["serial"] == "ZY"


def test_ultra_ne_depasse_pas_god(env):
    reg, priv, _ = env
    reg.enroll("ZY", MOTO, "lab", "user")
    _god(priv, reg)
    priv.setup("ultra", ULTRA_PW, now=NOW)
    late = NOW + timedelta(hours=20)  # GOD finit à NOW + 24 h
    u = priv.ultra_on(ULTRA_PW, "essai tardif ok", hours=8, now=late)
    assert datetime.fromisoformat(u["until"]) == NOW + timedelta(days=1)


def test_cinq_erreurs_bloquent(env):
    reg, priv, _ = env
    reg.enroll("ZY", MOTO, "lab", "user")
    priv.setup("god", GOD_PW, now=NOW)
    for _ in range(5):
        with pytest.raises(SessionError, match="incorrect"):
            priv.god_on("ZY", "mauvais-mot-de-passe", reg, MOTO, now=NOW)
    with pytest.raises(SessionError, match="bloqué"):
        priv.god_on("ZY", GOD_PW, reg, MOTO, now=NOW)
    priv.god_on("ZY", GOD_PW, reg, MOTO, now=NOW + timedelta(hours=1, seconds=1))


def test_verrouillage_urgence(env, test_ops):
    reg, priv, _ = env
    reg.enroll("ZY", MOTO, "lab", "user")
    _god(priv, reg)
    priv.emergency_lock()
    assert priv.level_for("ZY") is Level.NORMAL
    with pytest.raises(SessionError, match="urgence"):
        priv.god_on("ZY", GOD_PW, reg, MOTO)
    with pytest.raises(SessionError):
        priv.unlock("faux-mot-de-passe-x")
    priv.unlock(GOD_PW)
    priv.god_on("ZY", GOD_PW, reg, MOTO)


def test_mots_de_passe_stockes_en_argon2id(env):
    _, priv, _ = env
    priv.setup("god", GOD_PW)
    data = json.loads(priv.secrets_path.read_text())
    assert data["god_hash"].startswith("$argon2id$") and GOD_PW not in priv.secrets_path.read_text()
    assert oct(priv.secrets_path.stat().st_mode & 0o777) == "0o600"
    with pytest.raises(SessionError, match="ancien"):
        priv.setup("god", "autre-mot-de-passe")


# ---------- protections ----------

def test_etiquette_interdite_refusee_a_tous_niveaux(env, monkeypatch):
    reg, priv, audit = env
    reg.enroll("ZY", MOTO, "lab", "user")
    _god(priv, reg, days=1)
    bad = ops.Operation("t.frp", "adb", ("x",), tags=frozenset({"frp_bypass"}))
    monkeypatch.setitem(ops.REGISTRY, "t.frp", bad)
    with pytest.raises(ops.OperationRefused, match="interdit"):
        ops.authorize("t.frp", "ZY", level=Level.ULTRA, registry=reg, identity=MOTO,
                      privileges=priv, audit=audit)
    with pytest.raises(protections.ForbiddenOperation):
        protections.check_registry(ops.REGISTRY)


def test_registre_reel_sans_etiquette_interdite():
    protections.check_registry(ops.REGISTRY)


# ---------- CLI ----------

def test_cli_enroll_registry_god(fake, capsys, monkeypatch):
    from berndroid import cli, session
    monkeypatch.setattr(session, "PasswordHasher", lambda: FAST)
    assert cli.main(["enroll", "ZY00TEST01", "--kind", "lab", "--owner", "user"]) == 0
    assert cli.main(["enroll", "EMUTEST0002", "--kind", "lab", "--owner", "user"]) == 2  # non autorisé
    assert cli.main(["enroll", "R52TEST0001", "--kind", "client", "--owner", "X"]) == 2    # sans note
    capsys.readouterr()
    assert cli.main(["devices"]) == 0
    out = capsys.readouterr().out
    assert "lab" in out.splitlines()[[i for i, l in enumerate(out.splitlines()) if "ZY00TEST01" in l][0]]
    answers = iter([GOD_PW, GOD_PW, GOD_PW])
    monkeypatch.setattr(cli, "_ask", lambda prompt: next(answers))
    assert cli.main(["god", "setup"]) == 0
    assert cli.main(["god", "on", "ZY00TEST01"]) == 0
    capsys.readouterr()
    assert cli.main(["god", "status"]) == 0
    io = capsys.readouterr()
    assert "GOD" in io.out and "*** GOD actif" in io.err
    assert cli.main(["lock"]) == 0
    assert cli.main(["god", "status"]) == 0
    assert "NORMAL" in capsys.readouterr().out
    assert cli.main(["audit-verify"]) == 0


def test_cli_ultra_en_une_commande_et_refus_avant_mot_de_passe(fake, capsys, monkeypatch):
    from berndroid import cli, session
    monkeypatch.setattr(session, "PasswordHasher", lambda: FAST)
    asked = []
    pw = {"Mot de passe GOD : ": GOD_PW, "Mot de passe ULTRA : ": ULTRA_PW}

    def ask(prompt):
        asked.append(prompt)
        return pw[prompt]

    monkeypatch.setattr(cli, "_ask", ask)
    priv = session.Privileges(hasher=FAST)
    priv.setup("god", GOD_PW)
    priv.setup("ultra", ULTRA_PW)
    assert cli.main(["enroll", "ZY00TEST01", "--kind", "lab", "--owner", "user"]) == 0
    # verrou d'urgence : refus immédiat, sans demander de mot de passe
    priv.emergency_lock()
    asked.clear()
    assert cli.main(["god", "ultra", "ZY00TEST01", "--reason", "validation D2"]) == 2
    assert asked == []
    priv.unlock(GOD_PW)
    # appareil non enrôlé : refus immédiat aussi
    assert cli.main(["god", "on", "R52TEST0001"]) == 2
    assert asked == []
    # une seule commande : GOD puis ULTRA
    assert cli.main(["god", "ultra", "ZY00TEST01", "--reason", "validation D2"]) == 0
    assert asked == ["Mot de passe GOD : ", "Mot de passe ULTRA : "]
    assert session.Privileges().level_for("ZY00TEST01").name == "ULTRA"
    # GOD déjà actif : « god on » ne redemande rien
    asked.clear()
    assert cli.main(["god", "on", "ZY00TEST01"]) == 0
    assert asked == [] and "déjà actif" in capsys.readouterr().out
