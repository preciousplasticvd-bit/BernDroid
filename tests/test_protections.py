import json

import pytest

from berndroid import ops
from berndroid.audit import AuditLog
from berndroid.levels import Level


D4_WRITES = {"adb.install", "adb.install_replace", "adb.install_downgrade", "adb.uninstall_keep",
             "adb.uninstall", "adb.app_disable", "adb.app_enable", "adb.app_remove_for_user",
             "adb.app_restore_for_user", "adb.push", "adb.push_overwrite", "adb.rm", "adb.rm_recursive",
             # D5 : scrcpy copie un serveur temporaire ; le shell libre peut tout modifier
             "scrcpy.mirror", "scrcpy.control", "scrcpy.record", "adb.shell_free",
             # root (B-8, 2026-12-16) : écritures par su en GOD + ULTRA, nettoyage du fichier temporaire
             "su.cp", "su.rm", "su.rm_recursive", "adb.rm_staging",
             # cache d'une app (2026-12-17) : données gardées ; trim-caches pour toutes les apps
             "adb.app_force_stop", "adb.app_clear_cache", "adb.app_clear_ext_cache", "su.app_clear_cache",
             "adb.trim_caches",
             # bloatware en lot (2026-12-17) : retrait pour l'utilisateur 0 ou désactivation, réversibles
             *(f"adb.debloat_{v}_{l}" for v in ("remove", "disable") for l in ("safe", "caution", "unsafe")),
             # retrait groupé des apps cochées (user, 2026-12-20) : pm uninstall --user 0, session GOD
             "adb.apps_remove_user_god",
             # D6 (2026-12-19) : firmware officiel et recovery ; aucun reverrouillage, aucune partition FRP
             "fastboot.oem_fb_mode", "fastboot.flash", "fastboot.erase", "fastboot.reboot",
             "adb.reboot_bootloader", "adb.reboot_recovery"}
ROOT_OPS = {"su.ls", "su.stat", "su.du", "su.sha256", "su.cat", "su.cp", "su.rm", "su.rm_recursive",
            "su.magisk_policies", "su.app_clear_cache", "su.net_sockets"}       # D6.5 : lecture de la base de Magisk (apps qui ont le root)


def test_registre_ecritures_limitees_aux_operations_d4():
    for op in ops.REGISTRY.values():
        assert not op.needs_bootloader, op.name
        assert op.needs_root == (op.name in ROOT_OPS), op.name
        if op.su:                       # root : jamais sur client, GOD au moins (sauf la détection)
            assert not op.client_allowed and (op.level >= Level.GOD or op.name == "su.id"), op.name
            if op.modifies_state:      # exception : cache d'une app, chemins fixes, en GOD
                assert op.level == (Level.GOD if op.name == "su.app_clear_cache" else Level.ULTRA), op.name
        if op.name not in D4_WRITES:
            assert not op.modifies_state and not op.destructive, op.name
            assert op.level <= Level.ADVANCED or op.name in ROOT_OPS, op.name
        else:
            assert op.modifies_state and op.tool in ("adb", "scrcpy", "fastboot") and op.level >= Level.ADVANCED, op.name
    assert {n for n, op in ops.REGISTRY.items() if op.modifies_state} == D4_WRITES


def test_destructives_d4_confirmees_et_interdites_aux_clients():
    for op in ops.REGISTRY.values():
        if op.destructive and op.name != "adb.install_downgrade":
            assert op.confirm, op.name
    # client : installation, copie sans écrasement (D4) et retrait d'apps (user, 2026-12-16)
    client_writes = {n for n, op in ops.REGISTRY.items() if op.modifies_state and op.client_allowed
                     and (not op.destructive or op.client_app_removal)}
    assert client_writes == {"adb.install", "adb.push", "adb.uninstall", "adb.uninstall_keep",
                             "adb.app_disable", "adb.app_enable", "adb.app_remove_for_user",
                             "adb.app_restore_for_user", "scrcpy.mirror", "scrcpy.control", "scrcpy.record",
                             "adb.app_force_stop", "adb.app_clear_cache", "adb.app_clear_ext_cache",
                             "adb.trim_caches", "adb.debloat_remove_safe", "adb.debloat_disable_safe",
                             "fastboot.reboot", "adb.reboot_bootloader"}
    assert not ops.REGISTRY["adb.shell_free"].client_allowed       # shell libre jamais sur client
    for op in ops.REGISTRY.values():   # jamais sur client : fichiers détruits, downgrade, bootloader
        if op.name in ("adb.rm", "adb.rm_recursive", "adb.push_overwrite", "adb.install_downgrade") \
                or op.needs_bootloader or op.name in ("fastboot.flash", "fastboot.erase"):
            assert op.destructive and not op.client_app_removal, op.name
        if op.tool == "fastboot" and op.modifies_state and op.name != "fastboot.reboot":
            assert not op.client_allowed and op.level == Level.ULTRA, op.name


def test_aucun_reverrouillage_ni_frp_au_registre():
    """D6, B-7 : aucune commande de verrouillage du bootloader, aucune partition FRP / antivol."""
    from berndroid import params as P
    for op in ops.REGISTRY.values():
        words = [a.lower() for a in op.args]
        assert not ("lock" in words or "lock_critical" in words or any(w.startswith("frp") for w in words)), op.name
        assert not (op.tool == "fastboot" and ("flashing" in words or "oem" in words and "{oemvar}" not in words)), op.name
    for bad in ("frp", "persist", "devinfo", "config", "misc"):
        with pytest.raises(P.InvalidParam):
            P.fb_partition(bad)
    for bad in ("lock", "unlock", "fb_mode_lock", "config carrier"):
        with pytest.raises(P.InvalidParam):
            P.oem_var(bad)


def test_operation_inconnue_refusee_et_auditee(fake):
    log = AuditLog()
    with pytest.raises(ops.OperationRefused):
        ops.execute("fastboot.flash_boot", "ZY00TEST01", level=Level.ULTRA, audit=log)
    rec = json.loads(log.path.read_text().splitlines()[-1])
    assert rec["event"] == "refused" and rec["data"]["op"] == "fastboot.flash_boot"
    assert not (fake / "calls.log").exists()        # rien n'a été lancé


def test_niveau_insuffisant_refuse(fake, monkeypatch):
    monkeypatch.setitem(ops.REGISTRY, "test.god", ops.Operation("test.god", "adb", ("get-state",), level=Level.GOD))
    with pytest.raises(ops.OperationRefused):
        ops.execute("test.god", "X", level=Level.ADVANCED)
    assert not (fake / "calls.log").exists()


def test_serie_obligatoire():
    with pytest.raises(ops.OperationRefused):
        ops.execute("adb.getprop")


def test_audit_chaine_detecte_modification(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(3):
        log.append("op", {"i": i})
    assert log.verify()[0]
    lines = log.path.read_text().splitlines()
    lines[1] = lines[1].replace('"i": 1', '"i": 9')
    log.path.write_text("\n".join(lines) + "\n")
    ok, n, msg = log.verify()
    assert not ok and n == 2
