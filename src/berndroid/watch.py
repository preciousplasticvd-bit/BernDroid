"""Surveillance des branchements et débranchements par sondage (adb et fastboot).

Sondage plutôt que `adb track-devices` : un seul mécanisme pour les deux transports,
plus simple à tester. Intervalle par défaut : 1 s.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator

from .audit import AuditLog
from .discovery import list_raw

Key = tuple[str, str]  # (transport, série)


def snapshot(audit: AuditLog | None = None) -> dict[Key, str]:
    raw, _ = list_raw(audit)
    return {(d["transport"], d["serial"]): d["state"] for d in raw}


def diff(before: dict[Key, str], after: dict[Key, str]) -> list[dict]:
    events = []
    for key in after.keys() - before.keys():
        events.append({"event": "connected", "transport": key[0], "serial": key[1], "state": after[key]})
    for key in before.keys() - after.keys():
        events.append({"event": "disconnected", "transport": key[0], "serial": key[1], "state": before[key]})
    for key in before.keys() & after.keys():
        if before[key] != after[key]:
            events.append({"event": "state", "transport": key[0], "serial": key[1],
                           "from": before[key], "state": after[key]})
    return sorted(events, key=lambda e: (e["serial"], e["event"]))


def watch(interval: float = 1.0, duration: float | None = None,
          snap: Callable[[], dict[Key, str]] | None = None,
          audit: AuditLog | None = None) -> Iterator[dict]:
    # le sondage n'est pas audité à chaque tour (trop bruyant) ; les événements le sont
    take = snap or (lambda: snapshot(None))
    current = take()
    for key, state in sorted(current.items()):
        yield {"event": "present", "transport": key[0], "serial": key[1], "state": state}
    end = None if duration is None else time.monotonic() + duration
    while end is None or time.monotonic() < end:
        time.sleep(interval)
        new = take()
        for ev in diff(current, new):
            if audit is not None:
                audit.append("device_" + ev["event"], ev)
            yield ev
        current = new
