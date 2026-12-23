from berndroid import watch


def test_diff():
    a = {("adb", "S1"): "device", ("fastboot", "F1"): "fastboot"}
    b = {("adb", "S1"): "unauthorized", ("adb", "S2"): "device"}
    ev = {(e["event"], e["serial"]) for e in watch.diff(a, b)}
    assert ev == {("state", "S1"), ("connected", "S2"), ("disconnected", "F1")}


def test_watch_sequence(tmp_path):
    from berndroid.audit import AuditLog
    snaps = iter([{}, {("adb", "S1"): "device"}, {}])
    log = AuditLog(tmp_path / "a.jsonl")
    events = _take(watch.watch(interval=0, snap=lambda: next(snaps), audit=log), 2)
    assert [e["event"] for e in events] == ["connected", "disconnected"]
    assert log.verify() == (True, 2, "chaîne intacte")


def _take(it, n):
    out = []
    for e in it:
        out.append(e)
        if len(out) == n:
            break
    return out


def test_watch_reel_avec_faux_outils(fake):
    events = list(watch.watch(interval=0.05, duration=0.2))
    present = {(e["transport"], e["serial"]) for e in events if e["event"] == "present"}
    assert ("fastboot", "ZY00TEST01") in present and ("adb", "R52TEST0001") in present
    (fake / "fastboot-devices.txt").unlink()
    events = list(watch.watch(interval=0.05, duration=0.2))
    assert all(e["serial"] != "ZY00TEST01" for e in events)
