"""A short server-side cache of the comparison of one cluster that the pages read (review 1.46 K9).

Every visit of the DNS page and of *Network > Compare* (and every reload after a change) read BOTH nodes of the pair live: the interfaces, the DHCP services, the Kea
HA state. For a banner that only says "N rows wait for a sync" that is a lot of requests to two firewalls, and several open tabs multiply it. So the answer of one
cluster is kept for ``TTL_SECONDS`` and shared by everybody who asks. It never outlives a change made through OPNexus: every audit entry of a network change or sync
calls ``bump()``, which drops everything (``audit_service.persist``), so the reload right after a change or a sync reads the firewalls again. A change made on a
firewall itself shows up after at most ``TTL_SECONDS``. Nothing but the rows the page shows is kept (keys and signatures, the same as the uncached answer), in memory only.
"""
from __future__ import annotations

import time

TTL_SECONDS = 45
_MAX_ENTRIES = 64
_entries: dict[tuple, tuple[float, int, dict]] = {}
_generation = 0


def generation() -> int:
    """Read BEFORE the firewalls are read and given to ``put``: a change that happens meanwhile makes the entry stale on arrival."""
    return _generation


def get(key: tuple) -> dict | None:
    hit = _entries.get(key)
    if hit is None:
        return None
    stored_at, generation_at, value = hit
    if generation_at != _generation or time.monotonic() - stored_at >= TTL_SECONDS:
        _entries.pop(key, None)
        return None
    return value


def put(key: tuple, value: dict, generation_at: int) -> None:
    if generation_at != _generation:
        return
    if len(_entries) >= _MAX_ENTRIES:
        _entries.pop(next(iter(_entries)), None)
    _entries[key] = (time.monotonic(), generation_at, value)


def bump() -> None:
    """A network change or a sync was written (or is about to be): forget everything."""
    global _generation
    _generation += 1
    _entries.clear()


def clear() -> None:
    _entries.clear()
