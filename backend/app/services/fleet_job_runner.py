"""The runner of the fleet jobs (1.47, B-4; shared with the settings roll-out A-13): one job for a fixed set of firewalls, carried out in waves,
firewall after firewall, one small step per round.

Kind-independent part. What a step DOES (plugin install, setting roll-out ...) is registered by the kind (``register``); this module decides
WHICH item is next, when the job pauses and how it ends. The rules are those of ``scheduled_maintenance_service`` and ``rollout_engine``:

* One step per job and round of the leader loop (main.py "fleet-jobs"); the steps of different jobs run side by side (a task per job), so one slow firewall holds only its own job. The state of the job is in its rows, so a failover continues where the
  old leader stopped. A second process (briefly possible during a web update) cannot step the same job: every step holds a session lock per job
  and per firewall (``deploy_lease.resource_lease``, it never waits, it skips).
* Items run in order of (wave, position). A wave starts only when the one before is finished. Inside one job nothing runs in parallel: easy to explain, easy to stop.
* The first item that did not end well (failed, not started, unclear, blocked) PAUSES the job. A person looks and resumes (``resume_job``: the item
  is tried again, which is safe because every step reads the firewall first) or cancels. Nothing is ever repeated by the runner itself.
* Cancelling never writes: a step that is already under way on the firewall is watched to its end, everything not started is skipped.
* A step that was cut off (the process died between "marked" and "answered") is not guessed: after ``INTERRUPTED_AFTER`` it is ``unclear``.
* A kind that wants a decision after each wave (the settings roll-out, A-13) leaves its written items ``pending_confirm``. When no item of the wave is left to do, the job
  becomes ``awaiting_confirm`` (the runner takes no step of it) until a person confirms, reverts or cancels, or the kind's sweeper reverts the wave when its deadline passes.
"""
from __future__ import annotations

import asyncio
import logging
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Awaitable, Callable

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.fleet_job import FleetJob, FleetJobItem
from app.services import audit_service
from app.services.deploy_lease import resource_lease

logger = logging.getLogger(__name__)

MAX_WAVES = 10
MAX_HOSTS = 100
INTERRUPTED_AFTER = timedelta(minutes=15)

# item states
FINISHED_OK = ("done", "unchanged", "skipped", "confirmed")
ATTENTION = ("failed", "not_started", "unclear", "blocked", "revert_failed")
OPEN = ("queued", "waiting", "running", "verifying", "pending_confirm")
HELD = ("pending_confirm",)                             # written, waits for the decision of a person: the runner neither repeats nor skips it
IN_FLIGHT_PHASES = ("consume", "sent", "verify")       # the firewall may already be working on it
# job states
LIVE_JOB = ("running", "awaiting_confirm", "paused")    # a job that still holds its firewalls

Stepper = Callable[[AsyncSession, FleetJob, FleetJobItem], Awaitable[None]]
_STEPPERS: dict[str, Stepper] = {}
_ON_INTERRUPTED: dict[str, Callable[[AsyncSession, FleetJob, FleetJobItem], Awaitable[None]]] = {}
_ON_WAVE_END: dict[str, Callable[[AsyncSession, FleetJob, list[FleetJobItem]], Awaitable[None]]] = {}


def register(prefix: str, stepper: Stepper, on_interrupted=None, on_wave_end=None) -> None:
    """The kinds that start with ``prefix`` ("plugin_") are stepped by ``stepper``; ``on_interrupted`` closes what a cut-off step left open; ``on_wave_end`` is called
    with the items that wait for a decision when the job becomes ``awaiting_confirm`` (the kind sets its deadline there)."""
    _STEPPERS[prefix] = stepper
    if on_interrupted is not None:
        _ON_INTERRUPTED[prefix] = on_interrupted
    if on_wave_end is not None:
        _ON_WAVE_END[prefix] = on_wave_end


def _for(kind: str, table: dict):
    return next((fn for prefix, fn in table.items() if kind.startswith(prefix)), None)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def public_status(job: FleetJob) -> str:
    """The status a person sees: a job whose cancel was asked for but is not carried out yet is ``cancelling`` (the stored status stays ``running`` / ``paused`` until the
    runner has finished it)."""
    return "cancelling" if job.pause_reason == "cancel_requested" and job.status in LIVE_JOB else job.status


def end_job(job: FleetJob, status: str, reason: str | None = None) -> None:
    """The job is over. ``reason`` (``cancelled`` | ``reverted`` | ``expired``) says why for the jobs that end as ``cancelled``: a person who stopped it, a wave a person took
    back and a wave nobody confirmed in time are three different stories (the live test of 1.47 found them all called "cancelled")."""
    job.status, job.finished_at, job.pause_reason, job.pause_detail = status, _now(), None, None
    job.end_reason = reason if status == "cancelled" else None


def pause(job: FleetJob, reason: str, detail: dict | None = None) -> None:
    job.status, job.pause_reason, job.pause_detail = "paused", reason[:40], detail or {}


async def items_of(db: AsyncSession, job_id: uuid.UUID) -> list[FleetJobItem]:
    return list((await db.scalars(select(FleetJobItem).where(FleetJobItem.job_id == job_id)
                                  .order_by(FleetJobItem.wave, FleetJobItem.position, FleetJobItem.id))).all())


def in_flight(item: FleetJobItem) -> bool:
    return item.status in ("running", "verifying") and item.phase in IN_FLIGHT_PHASES


def fingerprint_of(job: FleetJob, items: list[FleetJobItem]) -> str:
    """What the job is about, in one hash: its kind and subject, the options that shape the run, and every item's firewall, action and place. Computed when the draft
    is made and compared again at the start and at every resume: the targets are frozen."""
    from app.services.approval_fingerprints import digest
    return digest(job.kind, job.subject, {k: job.options.get(k) for k in ("canary_host_id", "wave_size", "confirm_minutes", "pause_after_wave")},
                  sorted((str(i.host_id), i.action, i.wave, i.position, i.target_uuid) for i in items))


@asynccontextmanager
async def _try_lease(kind: str, resource_id: uuid.UUID):
    """Yields True with the lock held, or False when somebody else holds it (never waits)."""
    lease = resource_lease(kind, resource_id)
    try:
        await lease.__aenter__()
    except HTTPException:
        yield False
        return
    try:
        yield True
    except BaseException:
        if not await lease.__aexit__(*sys.exc_info()):
            raise
    else:
        await lease.__aexit__(None, None, None)


def _actor(job: FleetJob) -> dict:
    return {"actor": f"{job.started_by or job.created_by} (job)"[:150], "id": str(job.id)}


async def audit(job: FleetJob, action: str, status: str, *, item: FleetJobItem | None = None, message: str | None = None, **details) -> None:
    await audit_service.persist(kind="plugin_job" if job.kind.startswith("plugin_") else "setting_rollout" if job.kind.startswith("setting_") else "ids_rollout" if job.kind.startswith("ids_") else "fleet_job",
                                action=action, status=status, entity_id=str(job.id), entity_name=(job.subject or {}).get("plugin") or (job.subject or {}).get("profile_name") or job.kind,
                                host_id=str(item.host_id) if item is not None and item.host_id else None,
                                host_name=item.host_name if item is not None else None, message=message,
                                details={"job_id": str(job.id), "kind": job.kind, **details})


def finish_item(item: FleetJobItem, status: str, code: str, **params) -> None:
    item.status, item.phase, item.finished_at, item.phase_since = status, None, _now(), _now()
    item.result = {**(item.result or {}), "code": code, "params": params}


# ── the step ───────────────────────────────────────────────────────────────────────────────────────────────────

def _next_item(items: list[FleetJobItem]) -> FleetJobItem | None:
    return next((i for i in items if i.status not in FINISHED_OK and i.status not in HELD), None)


async def _await_confirm(db: AsyncSession, job: FleetJob, pending: list[FleetJobItem]) -> None:
    """The wave is written and waits for a person: the job leaves the runner's rounds until it is confirmed, reverted or cancelled."""
    wave = min(i.wave for i in pending)
    job.status, job.pause_reason, job.pause_detail = "awaiting_confirm", None, {"wave": wave}
    job.revision += 1
    hook = _for(job.kind, _ON_WAVE_END)
    if hook is not None:
        await hook(db, job, pending)
    await db.commit()
    await audit(job, "wave", "awaiting_confirm", wave=wave, hosts=[i.host_name for i in pending])


async def _cancel_came_in(db: AsyncSession, job: FleetJob, cancelling: bool, *, lock: bool = True) -> bool:
    """A cancel that was asked for after this round read the job (1.47 review L2). The row is read again and, for a decision of this round (pause, wait for a decision,
    done), LOCKED until the commit that follows, so the decision cannot overwrite the cancel; before a step it is only read again (the lock would be held for the whole
    step), so no step starts after a cancel that is already in. The next round carries the cancel out."""
    if cancelling:
        return False
    await db.refresh(job, attribute_names=["status", "pause_reason", "pause_detail"], with_for_update=lock)
    if job.pause_reason == "cancel_requested":
        await db.commit()
        return True
    if not lock:
        await db.commit()
    return False


async def _step(db: AsyncSession, job: FleetJob) -> None:
    items = await items_of(db, job.id)
    stepper, interrupted = _for(job.kind, _STEPPERS), _for(job.kind, _ON_INTERRUPTED)
    if stepper is None:
        pause(job, "no_stepper")
        await db.commit()
        return
    item = _next_item(items)
    cancelling = job.pause_reason == "cancel_requested"
    if item is not None and item.status in ATTENTION:
        if cancelling:                                           # nothing under way: the job ends as cancelled
            await _cancel_rest(db, job, items)
            return
        if await _cancel_came_in(db, job, cancelling):
            return
        pause(job, "item_failed", {"item_id": str(item.id), "host": item.host_name, "status": item.status, "code": (item.result or {}).get("code")})
        await db.commit()
        await audit(job, "pause", "paused", item=item, reason="item_failed", item_status=item.status)
        return
    pending = [i for i in items if i.status in HELD]
    if item is None and pending:
        if cancelling:
            await _cancel_rest(db, job, items)
        elif not await _cancel_came_in(db, job, cancelling):
            await _await_confirm(db, job, pending)
        return
    if item is None:
        if await _cancel_came_in(db, job, cancelling):
            return
        job.status, job.finished_at, job.pause_reason, job.pause_detail = "done", _now(), None, None
        job.revision += 1
        await db.commit()
        await audit(job, "finish", "success", items=len(items))
        return
    if cancelling and not in_flight(item):                      # not started on the firewall: stop here, write nothing more
        await _cancel_rest(db, job, items)
        return
    if pending and item.wave > min(i.wave for i in pending):      # the wave before is written: a person decides before the next one starts
        if not await _cancel_came_in(db, job, cancelling):
            await _await_confirm(db, job, pending)
        return
    if item.wave > job.current_wave:                            # the wave before is finished
        before = job.current_wave
        job.current_wave = item.wave
        job.revision += 1
        if job.options.get("pause_after_wave") and not cancelling:
            pause(job, "wave_done", {"wave": before})
            await db.commit()
            await audit(job, "pause", "paused", reason="wave_done", wave=before)
            return
    if item.status == "running" and item.phase in (None, "consume", "revert") and item.phase_since and _now() - item.phase_since > INTERRUPTED_AFTER:
        # cut off between "marked" and "answered": whether the call went out is unknown, so nothing is guessed and nothing repeated
        if interrupted is not None:
            await interrupted(db, job, item)
        finish_item(item, "unclear", "interrupted")
        await db.commit()
        await audit(job, "item", "unclear", item=item, code="interrupted")
        return
    if await _cancel_came_in(db, job, cancelling, lock=False):   # not started yet: nothing more is written after the cancel
        return
    await stepper(db, job, item)
    job.step_at = _now()
    job.revision += 1
    await db.commit()


async def _cancel_rest(db: AsyncSession, job: FleetJob, items: list[FleetJobItem]) -> None:
    for item in items:
        if item.status in HELD:                                  # cancelling never writes: what was written stays, nobody reverted it (the person chose "cancel", not "revert")
            finish_item(item, "confirmed", "kept_on_cancel")
        elif item.status in OPEN and not in_flight(item):
            finish_item(item, "skipped", "cancelled")
    end_job(job, "cancelled", "cancelled")
    job.revision += 1
    await db.commit()
    await audit(job, "cancel", "cancelled")


_TASKS: dict[uuid.UUID, asyncio.Task] = {}               # the step of a job that is under way (one per job): a slow firewall holds only ITS job (live test D2)
_WAKE = asyncio.Event()


def wake() -> None:
    """Ask the leader loop for a round now (a job was started, confirmed or resumed). Call AFTER the commit that changed the job."""
    _WAKE.set()


async def sleep(seconds: float) -> None:
    """The pause of the leader loop between two rounds; ``wake`` ends it early (after a short moment, so the commit of the caller is visible)."""
    try:
        await asyncio.wait_for(_WAKE.wait(), seconds)
        await asyncio.sleep(0.3)
    except asyncio.TimeoutError:
        pass
    _WAKE.clear()


async def advance(db: AsyncSession, *, wait: bool = True) -> int:
    """One round of the leader loop: every running job takes one step, each in a task of its own with its own session, so a step that takes minutes (a firewall without
    internet) never holds up the other jobs. A job whose step is still under way is skipped. ``wait`` (tests, and a caller that wants the round finished) waits for the
    steps this round started; the leader loop does not. Returns how many jobs are still running afterwards (the loop is quick while there are some)."""
    ids = list((await db.scalars(select(FleetJob.id).where(FleetJob.status == "running").order_by(FleetJob.step_at.asc().nullsfirst(), FleetJob.created_at))).all())
    await db.commit()
    started = []
    for job_id in ids:
        task = _TASKS.get(job_id)
        if task is not None and not task.done():
            continue
        task = asyncio.create_task(_run_job(job_id))
        _TASKS[job_id] = task
        task.add_done_callback(lambda t, j=job_id: _TASKS.pop(j, None) if _TASKS.get(j) is t else None)
        started.append(task)
    if wait and started:
        await asyncio.gather(*started)
    return len(list((await db.scalars(select(FleetJob.id).where(FleetJob.status == "running"))).all()))


async def _run_job(job_id: uuid.UUID) -> None:
    from app.database import SessionLocal
    try:
        async with SessionLocal() as db:
            async with _try_lease("fleet-job", job_id) as got:
                if not got:
                    return
                job = await db.get(FleetJob, job_id, populate_existing=True)
                if job is None or job.status != "running":
                    await db.commit()
                    return
                token = audit_service.context.set(_actor(job))
                try:
                    await _step_with_host_lease(db, job)
                finally:
                    audit_service.context.reset(token)
    except Exception:  # noqa: BLE001 - one job must not stop the others
        logger.exception("Fleet job %s: step failed", job_id)


async def _step_with_host_lease(db: AsyncSession, job: FleetJob) -> None:
    """The step holds the lock of the firewall it works on, so two jobs (or a job and another deploy flow that takes the same lock) never write one firewall at the same time."""
    items = await items_of(db, job.id)
    item = _next_item(items)
    host_id = item.host_id if item is not None and item.status not in ATTENTION else None
    if host_id is None:
        await _step(db, job)
        return
    async with _try_lease("fleet", host_id) as got:
        if got:
            await _step(db, job)
        else:
            await db.commit()


# ── what the API does with a job ───────────────────────────────────────────────────────────────────────────────

async def hosts_in_other_jobs(db: AsyncSession, host_ids, exclude_job: uuid.UUID | None = None) -> list[str]:
    """The names of the firewalls among ``host_ids`` that another job that is not over still holds (one live job per firewall)."""
    ids = [h for h in host_ids if h is not None]
    if not ids:
        return []
    query = (select(FleetJobItem.host_name).join(FleetJob, FleetJob.id == FleetJobItem.job_id)
             .where(FleetJobItem.host_id.in_(ids), FleetJob.status.in_(LIVE_JOB), FleetJobItem.status.not_in(FINISHED_OK)))
    if exclude_job is not None:
        query = query.where(FleetJob.id != exclude_job)
    return sorted(set((await db.scalars(query)).all()))


async def host_in_any_job(db: AsyncSession, host_id: uuid.UUID) -> bool:
    """The firewall is the target of a job step that is under way or unresolved: it must not be deleted."""
    return await db.scalar(select(FleetJobItem.id).where(
        FleetJobItem.host_id == host_id, FleetJobItem.status.in_(("running", "verifying", "unclear"))).limit(1)) is not None


async def cancel(db: AsyncSession, job: FleetJob) -> FleetJob:
    """Stop a job; the answer says so at once. A draft, and a job that waits for a person (paused, awaiting a decision) with no step under way on a firewall, is
    ``cancelled`` right here; a job the runner is stepping gets the request and shows ``cancelling`` until the runner has finished it (never a step cut in half).
    The caller has checked that the job is in a state that can be cancelled."""
    if job.status == "draft":
        end_job(job, "cancelled", "cancelled")
        job.revision += 1
        await db.commit()
        await audit(job, "cancel", "cancelled")
        return job
    items = await items_of(db, job.id)
    if job.status != "running" and not any(in_flight(i) for i in items):
        async with _try_lease("fleet-job", job.id) as got:
            if got:
                await db.refresh(job)
                if job.status in ("paused", "awaiting_confirm"):
                    await _cancel_rest(db, job, items)
                    return job
    request_cancel(job)
    await db.commit()
    await audit(job, "cancel", "requested")
    return job


def request_cancel(job: FleetJob) -> None:
    """Stop a job that is running or paused. Nothing that was not started is started; a step under way is watched to its end (the runner finishes the cancel)."""
    job.pause_reason, job.pause_detail = "cancel_requested", None
    job.status = "running"
    job.revision += 1


async def resume_job(db: AsyncSession, job: FleetJob) -> list[FleetJobItem]:
    """Put a paused job back to running. An item that did not end well is queued again (every step reads the firewall first, so a step that had in fact
    worked ends as "unchanged"). Returns the items that were queued again."""
    again = []
    for item in await items_of(db, job.id):
        if item.status in ATTENTION:
            item.result = {"previous": {k: v for k, v in (item.result or {}).items() if k in ("code", "params")}, "attempts": int((item.result or {}).get("attempts", 0)) + 1}
            item.status, item.phase, item.finished_at, item.phase_since, item.host_operation_id = "queued", None, None, None, None
            again.append(item)
    job.status, job.pause_reason, job.pause_detail = "running", None, None
    job.revision += 1
    return again
