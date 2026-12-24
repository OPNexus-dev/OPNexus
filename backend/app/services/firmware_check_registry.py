"""Which update checks (``POST core/firmware/check``) OPNexus started on which firewall, and when (1.47, RV19 F-U1).

Why: on a firewall without internet access ``pkg update`` hangs, and every Update Center page load started another check, so the processes piled up and the
firewall reported "busy" for good (which then also refused "Switch CARP to partner"). With the start time of OPNexus' own check on record:

* a second check request while the first one is still running (or was started a moment ago) answers with the running state instead of starting another one;
* a check that was started automatically is not repeated before ``AUTO_MIN_INTERVAL`` has passed;
* a check that OPNexus started and that has been "busy" for longer than ``STALE_AFTER`` is told apart from a real update/upgrade (which has an operation or a log
  row of its own) and no longer counts as a firmware job for the CARP switch.

The record lives in the memory of the process (one backend process, the leader does the writes): after a restart nothing is known, and a busy firewall counts as
a real job again, which is the safe side. Nothing is stored on the firewall.
"""
import time
import uuid
from datetime import datetime, timezone

DEBOUNCE = 10.0                  # seconds: a second request of the same check (double click, two tabs) is answered with the running state
AUTO_MIN_INTERVAL = 30 * 60.0    # seconds: the automatic check of the Update Center asks a firewall at most this often
STALE_AFTER = 3 * 60.0           # seconds: a check (or status read) that is still "busy" after this long is hung, it is not an update (RV23: was 10 minutes)

_started: dict[uuid.UUID, float] = {}
_queried: dict[uuid.UUID, float] = {}      # when OPNexus' own status read made a ready firewall start its package query (the read causes the "busy" it then sees)


def _now() -> float:
    return time.time()


def mark_started(host_id: uuid.UUID) -> None:
    _started[host_id] = _now()
    from app.services import firmware_read_cache
    firmware_read_cache.invalidate(host_id)      # the firewall is about to change what it reports: the next status read asks it again


def mark_query(host_id: uuid.UUID) -> None:
    """The read-only status read of the Update Center asked a READY firewall: its package query is what makes the firewall report "busy" for a while (RV23)."""
    _queried[host_id] = _now()


def forget(host_id: uuid.UUID) -> None:
    _started.pop(host_id, None)
    _queried.pop(host_id, None)


def started_at(host_id: uuid.UUID) -> float | None:
    return _started.get(host_id)


def age(host_id: uuid.UUID) -> float | None:
    """Seconds since OPNexus started the last check on this firewall; None when it did not (since the process started)."""
    at = _started.get(host_id)
    return None if at is None else max(0.0, _now() - at)


def work_age(host_id: uuid.UUID) -> float | None:
    """Seconds since the youngest thing OPNexus itself did that makes a firewall look busy (its check or its status read); None when nothing is known."""
    ages = [a for a in (age(host_id), None if host_id not in _queried else max(0.0, _now() - _queried[host_id])) if a is not None]
    return min(ages) if ages else None


def requested_at_iso(host_id: uuid.UUID) -> str | None:
    at = _started.get(host_id)
    return None if at is None else datetime.fromtimestamp(at, timezone.utc).isoformat()


def classify_busy(host_id: uuid.UUID, has_real_job: bool) -> str:
    """What a firewall that answers "not ready" is busy with, as far as OPNexus knows: ``job`` (an update/upgrade/plugin job, or nothing known: the safe side),
    ``check`` (its own check, younger than ``STALE_AFTER``) or ``stale_check`` (its own check, older: hung)."""
    seconds = work_age(host_id)
    if has_real_job or seconds is None:
        return "job"
    return "check" if seconds < STALE_AFTER else "stale_check"


async def has_real_job(db, host_id: uuid.UUID) -> bool:
    """OPNexus itself has a firmware action under way on this firewall: an open maintenance operation, an open update log row or a running job step."""
    from sqlalchemy import select
    from app.models.firmware_run_log import FirmwareRunLog
    from app.models.fleet_job import FleetJobItem
    from app.models.host_operation import HostOperation
    if await db.scalar(select(HostOperation.id).where(HostOperation.host_id == host_id, HostOperation.status.in_(("starting", "submitted", "unknown"))).limit(1)):
        return True
    if await db.scalar(select(FirmwareRunLog.id).where(FirmwareRunLog.host_id == host_id, FirmwareRunLog.finished_at.is_(None)).limit(1)):
        return True
    return await db.scalar(select(FleetJobItem.id).where(FleetJobItem.host_id == host_id, FleetJobItem.status.in_(("running", "verifying", "unclear"))).limit(1)) is not None
