"""The read-only firmware reads of the Update Center (``core/firmware/info`` + ``core/firmware/status``), without piling up work on the firewall (1.47, RV21a B1/U6).

Why: on a firewall that reaches no package server, each of these reads makes the firewall start a package query (``launcher.sh ... query`` with two ``pkg update``)
that hangs for minutes. Every page load, every 20-second re-read of a busy card and every second tab started another stack of four processes (seen live: 74-78 processes).

What this does for the ONE caller that only looks (``GET /maintenance``; every read that decides about an action keeps asking the firewall itself):

* one read per firewall at a time: while one is under way a second one is not started; the caller gets the last known values (or waits for the running read when
  there are none yet);
* a good, fast read is reused for ``FRESH`` seconds;
* after a read that was slow, hung or failed, nothing new is started for ``BACKOFF`` seconds (the last known values are shown);
* the reads are bounded (``READ_BOUND``): a hung read neither holds the page nor the worker;
* what the firewall answers without a value it normally has (during a running check it leaves out the installed version and the time of the last check) is filled in
  from the last good read, and the answer says so (``stale`` and the time of that read), so the card does not fall back to "unknown / Not checked yet".

A change that OPNexus itself causes (a started check, update, upgrade, reboot) calls ``invalidate``: the next read asks the firewall again. A firewall that was busy
at the last read and is ready now has finished something: that read is not held back either. The record lives in the memory of the process, like the check registry.
"""
import asyncio
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Awaitable, Callable

from app.services.opnsense_client import OpnsenseAPIError

FRESH = 20.0          # seconds a good, fast read is reused
BACKOFF = 5 * 60.0    # seconds nothing new is started after a slow, hung or failed read
SLOW = 4.0            # seconds: a read that took longer than this counts as slow (the firewall is waiting for a package server)
READ_BOUND = 12.0     # seconds the caller waits for a read at most

_KEEP = ("last_check", "product_version")      # what the status carries and a running check leaves out
_GROUP = ("status", "status_msg", "status_reboot", "all_packages", "all_sets", "product_latest")     # what goes with it: the package changes and what is on offer
CHECK_HOLD = 5 * 60.0                          # seconds: while OPNexus' own check keeps the firewall busy nothing else is asked (the last known values are shown)


@dataclass
class _Entry:
    firmware: dict | None = None        # last good answer of firmware/status
    info: dict | None = None            # last good answer of firmware/info ({} when it did not answer)
    at: float = 0.0                     # when it was read (monotonic)
    at_iso: str | None = None
    hold_until: float = 0.0             # no new read before this (monotonic)
    running_at_read: str | None = None  # what `firmware/running` said when it was read
    inflight: "asyncio.Task | None" = None
    inflight_at: float = 0.0            # when the running read was started (monotonic)
    last_group: dict | None = None      # the _GROUP values of the last COMPLETE status (it had every _KEEP value)
    last_good: dict | None = None       # the _KEEP values of the last status that had them
    version: str | None = None
    group_version: str | None = None    # the installed version the package changes of ``last_group`` were read with


_entries: dict[uuid.UUID, _Entry] = {}


def _now() -> float:
    return time.monotonic()


def invalidate(host_id: uuid.UUID, *, installs: bool = False) -> None:
    """OPNexus changed something on this firewall (check, update, upgrade, reboot): the next read asks again. The last known values stay for the display -
    except after ``installs`` (update, upgrade, rollback, reboot): the package changes and "reboot required" read before are then no longer true."""
    entry = _entries.get(host_id)
    if entry is not None:
        entry.at, entry.hold_until = 0.0, 0.0
        if installs:
            _drop_old(entry)


def _drop_old(entry: _Entry) -> None:
    """Forget what describes the firewall as it was before an installation: nothing of it is filled into a later answer or shown again."""
    entry.last_group = entry.last_good = entry.version = entry.group_version = None
    if entry.firmware is not None:
        entry.firmware = {key: value for key, value in entry.firmware.items() if key not in _GROUP and key not in _KEEP}


def reading(host_id: uuid.UUID) -> bool:
    """A read of this firewall that was started less than ``CHECK_HOLD`` ago is still under way (by whichever code path started it)."""
    entry = _entries.get(host_id)
    return entry is not None and entry.inflight is not None and not entry.inflight.done() and _now() - entry.inflight_at < CHECK_HOLD


def backing_off(host_id: uuid.UUID) -> bool:
    """The last read was slow, hung or failed: nothing new is started yet (the automatic check does not add a second package query on top)."""
    entry = _entries.get(host_id)
    return entry is not None and _now() < entry.hold_until


def forget(host_id: uuid.UUID) -> None:
    _entries.pop(host_id, None)


def clear() -> None:
    _entries.clear()


def _filled(entry: _Entry, firmware: dict, info: dict) -> tuple[dict, dict, bool]:
    """The answers with what the firewall left out put back from the last good read; the flag says whether anything was."""
    filled = False
    firmware = dict(firmware or {})
    degraded = any(not firmware.get(key) for key in _KEEP)
    if entry.last_good:
        for key in _KEEP:
            if not firmware.get(key) and entry.last_good.get(key):
                firmware[key], filled = entry.last_good[key], True
    # A read that left out what a COMPLETE one has (the firewall is in the middle of a package query) says nothing about the package changes either: those come from
    # the last complete read too, not "no changes / nothing available" (RV23).
    if entry.last_group and degraded:
        for key in _GROUP:
            if key in entry.last_group:
                firmware[key] = entry.last_group[key]
        filled = True
    info = dict(info or {})
    if not info.get("product_version") and not firmware.get("product_version") and entry.version:
        info["product_version"], filled = entry.version, True
    return firmware, info, filled


def _check_running(host_id: uuid.UUID) -> bool:
    from app.services import firmware_check_registry
    seconds = firmware_check_registry.age(host_id)
    return seconds is not None and seconds < CHECK_HOLD


def _known(entry: _Entry) -> tuple[dict, dict] | None:
    return None if entry.firmware is None else (dict(entry.firmware), dict(entry.info or {}))


async def _fetch(host_id: uuid.UUID, entry: _Entry, fetch_info: Callable[[], Awaitable[dict]], fetch_status: Callable[[], Awaitable[dict]], running: str | None) -> tuple[dict, dict]:
    started = _now()
    if running in (None, "ready"):
        from app.services import firmware_check_registry
        firmware_check_registry.mark_query(host_id)     # the busy state the firewall shows from now on is caused by this read, not by an update
    info, firmware = await asyncio.gather(fetch_info(), fetch_status(), return_exceptions=True)
    took = _now() - started
    if isinstance(info, BaseException):
        if not isinstance(info, OpnsenseAPIError):
            raise info
        info = {}
    if isinstance(firmware, BaseException):
        entry.hold_until, entry.running_at_read = _now() + BACKOFF, running
        raise firmware
    installed = str(info.get("product_version") or "")
    if installed and entry.group_version and installed != entry.group_version:
        _drop_old(entry)        # updated outside of OPNexus (or finished since): "102 updates available" of the old version must not be filled in
    entry.hold_until = _now() + BACKOFF if took >= SLOW or not info else 0.0      # a slow read or an unanswered package list: do not ask again at once
    entry.firmware, entry.info, entry.at, entry.running_at_read = firmware, info, _now(), running
    entry.at_iso = datetime.now(timezone.utc).isoformat()
    kept = {k: firmware.get(k) for k in _KEEP if firmware.get(k)}
    if kept:
        entry.last_good = {**(entry.last_good or {}), **kept}
    if all(firmware.get(k) for k in _KEEP):
        entry.last_group = {k: firmware[k] for k in _GROUP if k in firmware}
        entry.group_version = installed or str(firmware.get("product_version"))
    if info.get("product_version") or firmware.get("product_version"):
        entry.version = str(info.get("product_version") or firmware.get("product_version"))
    return firmware, info


async def read(host_id: uuid.UUID, fetch_info: Callable[[], Awaitable[dict]], fetch_status: Callable[[], Awaitable[dict]], running: str | None = None) -> dict:
    """``{"firmware", "info", "stale", "read_at"}``. Raises ``OpnsenseAPIError`` only when there is nothing known to show instead."""
    entry = _entries.setdefault(host_id, _Entry())
    now = _now()
    finished_something = entry.running_at_read not in (None, "ready") and running == "ready"
    known = _known(entry)

    def answer(pair: tuple[dict, dict], stale: bool) -> dict:
        firmware, info, filled = _filled(entry, *pair)
        return {"firmware": firmware, "info": info, "stale": stale or filled, "read_at": entry.at_iso}

    if known is not None and not finished_something:
        if running not in (None, "ready") and _check_running(host_id) and (entry.inflight is None or entry.inflight.done()):
            return answer(known, True)          # OPNexus' own check keeps the firewall busy: a second package query on top would only pile up
        if entry.at and now - entry.at < FRESH:
            return answer(known, False)
        if now < entry.hold_until or (entry.inflight is not None and not entry.inflight.done()):
            return answer(known, True)
    if entry.inflight is None or entry.inflight.done():
        entry.inflight_at = _now()
        entry.inflight = asyncio.ensure_future(_fetch(host_id, entry, fetch_info, fetch_status, running))
        entry.inflight.add_done_callback(lambda t: t.cancelled() or t.exception())      # a failure nobody waits for is not "never retrieved"
    try:
        # With values to show instead the wait is bounded; without any, the read itself is (by the timeouts of the request).
        pair = await asyncio.wait_for(asyncio.shield(entry.inflight), READ_BOUND if known is not None else None)
    except (asyncio.TimeoutError, OpnsenseAPIError):
        entry.hold_until = _now() + BACKOFF
        if known is None:
            raise
        return answer(known, True)
    return answer(pair, False)
