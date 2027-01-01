"""The shared write path of every "push to a firewall, then confirm or auto-revert"
feature (rules, aliases, port forwards, 1:1 NAT, outbound NAT, hierarchy rules).

Safety property: from the moment OPNexus may have changed something on a
firewall, a durable record exists that lets the revert sweeper (or an operator)
find and undo it — even if the reply is lost, the apply fails or the process
dies in between.

1. *Intent* is committed BEFORE the first remote call:
   - existing deployment: status "pending" with the revert deadline armed and
     the previous payload as rollback target (a crash leaves a normal,
     sweepable pending change);
   - first deployment (no remote UUID known yet): status "revert_failed" =
     "outcome unknown, check the firewall" — the state that already blocks
     retries/edits and raises a notification; "Rollback wiederholen" just
     forgets the row when no UUID was ever recorded.
2. The write. A refusal the firewall answered restores the previous state; a
   lost/ambiguous reply keeps the intent record (existing: deadline stays armed,
   new: stays "unknown").
3. After a confirmed write the UUID is committed at once and the row becomes a
   normal armed "pending" change. If applying it fails the row is "error" but
   keeps its deadline, so the sweeper still reverts a possibly live change.
4. Only after a successful apply the confirmation window starts.

policy_lock (a transaction-scoped advisory lock) is released by the intermediate
commits and taken again right away; the intent row itself keeps other deploys
and the sweeper away in the gap (pending/unknown rows are never re-deployed).

Several firewalls at once (1.48, rules and aliases; ``push_hosts`` with the setting
``deploy_parallel_firewalls`` above 1 and at least two firewalls to write):

* one coordinator owns the database session, one worker per firewall only talks to
  the firewall. The intent rows of ALL firewalls are committed in one commit before
  any worker starts (1).
* a worker reports the UUID and waits for the coordinator to have committed it
  before it applies (3 stays literally true).
* for the whole writing phase the lock is held as a SESSION lock (``write_lock``),
  because the commits of the coordinator would give up ``policy_lock`` while other
  firewalls are still being written. The coordinator's session works on that lock
  connection (not the pool): waiters cannot starve it, and a lost lock fails its
  next commit, so nothing further is applied. In the gap between the intent commit and
  taking it, the intent rows are read again: a row somebody else changed there is
  not written.
* when the last firewall is done, the still-open confirmation windows start again,
  so the fast firewalls lose nothing while the slow one worked.

Several objects on one firewall (1.48, the bulk rollout of rules; ``push_jobs``): the worker of a firewall writes them one after
the other, each UUID committed before the next write, and then applies ONCE. A failed apply marks every written row of that firewall
"error" with the deadline armed (3). A write whose answer is lost stops the further writes of that firewall (they are "not sent").
When not every write of a firewall went through, ``recheck`` decides whether the rest may be applied without them.

Changes without a row of intent (deleting, the revert sweep; ``change_hosts``): the existing row is the record, it is changed or
removed only after the firewall confirmed the change and the apply.
"""
import asyncio
import logging
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

from fastapi import HTTPException
from sqlalchemy import and_, inspect, or_, select, text
from sqlalchemy.orm.attributes import flag_modified
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.config import settings
from app.services import audit_service, opnsense_client, write_lock
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError
from app.services.guarded_change import gate as guarded_change_gate

logger = logging.getLogger(__name__)

UNKNOWN_OUTCOME = (
    "Ausgang unklar: Die Firewall hat die Anfrage möglicherweise ausgeführt. Stand dort prüfen; "
    "„Rollback wiederholen“ entfernt diesen Eintrag, ohne die Firewall anzusprechen."
)

# A refused change that is still in the firewall's configuration (not applied, and it could not be taken back at once). The next apply on that
# firewall, of anybody, would load it: while a row says this, nothing else is applied there (``host_maintenance_service.ensure_nothing_held_back``).
HELD_PREFIX = "Noch in der Firewall-Konfiguration, nicht angewendet: "
HELD_WAY_OUT = "OPNexus nimmt die Änderung automatisch zurück. Schlägt das fehl, bei dieser Regel „Rollback wiederholen“ wählen."

# A moved rule could not be put back where it was: the stored order is wrong, and no apply may load it. No sweep reverts such a firewall
# (it would apply); a person corrects the order there and asks for the rollback again.
HELD_ORDER = ("Die Reihenfolge der Regeln konnte nicht wiederhergestellt werden. Bitte die Reihenfolge auf der Firewall prüfen und "
              "korrigieren, danach bei dieser Regel „Rollback wiederholen“ wählen.")
POSITION_REFUSED = ("Nicht angewendet: Eine Regel ließ sich auf der Firewall nicht an die erste Stelle setzen. Die Änderungen wurden "
                    "zurückgenommen, bitte erneut ausrollen.")

HELD_BLOCKS_RELOAD = ("Nicht angewendet: Auf dieser Firewall steht noch eine abgelehnte Regeländerung in der Konfiguration, die jedes Anwenden "
                      "mit laden würde. Zuerst bei dieser Regel „Rollback wiederholen“ wählen.")
RULE_GONE = ("Die Regel ist auf der Firewall nicht mehr vorhanden, es wurde nichts zurückgeschrieben. Stand dort prüfen; "
             "„Rollback wiederholen“ entfernt diesen Eintrag.")

# The rows whose held-back state the apply in this block takes care of (a rollback of exactly those, or the delete that marked them). An
# apply loads everything stored on the firewall; any other one is refused while a row there is held (``host_maintenance_service``).
releasing_held: ContextVar[frozenset] = ContextVar("releasing_held", default=frozenset())


@contextmanager
def releasing(row_ids):
    token = releasing_held.set(releasing_held.get() | frozenset(row_ids))
    try:
        yield
    finally:
        releasing_held.reset(token)


# Shown on a deployment whose change was taken back by the sweeper because nobody confirmed it in time (German source text; serverMessages.ts has English).
REVERTED_MESSAGE = "Automatisch zurückgenommen, weil nicht rechtzeitig bestätigt"

_FIELDS = ("status", "message", "last_payload", "previous_payload", "revert_deadline", "deployed_at")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def is_unsettled(row) -> bool:
    """A change that may still be live and whose rollback is not yet done: pending, outcome unknown, or an
    "error" row whose revert deadline is still armed (written but apply/ordering not confirmed)."""
    return row.status in ("pending", "revert_failed") or (row.status == "error" and row.revert_deadline is not None)


def is_held_back(row) -> bool:
    return row.status in ("error", "revert_failed") and str(row.message or "").startswith(HELD_PREFIX)


def is_order_held(row) -> bool:
    return is_held_back(row) and str(row.message).startswith(HELD_PREFIX + HELD_ORDER)


def unsettled(model):
    """``is_unsettled`` as a SQL condition for the deployment model."""
    return or_(
        model.status.in_(("pending", "revert_failed")),
        and_(model.status == "error", model.revert_deadline.isnot(None)),
    )


async def checkpoint(db: AsyncSession) -> None:
    from app.services.policy_service import policy_lock

    await db.commit()
    await db.pin()      # the lock is free for a moment: taking it again must not also need a pool connection (the waiters keep those)
    await policy_lock(db)


async def _ensure_alive(db: AsyncSession) -> None:
    """The session of a parallel push works on the connection that holds the lock: an answer on it means the lock is still ours."""
    await db.execute(text("SELECT 1"))
    await db.commit()


# ── the management guard, asked again right before the first write (1.48 review E4) ────────────────────────────

# Every push asks the guard before its intent commit, and that commit gives the lock up: another push can get in, pass its own check
# (nothing of ours is on the firewall yet) and the two together close the way in. So the question is asked once more under the retaken lock.
REFUSED_LATE = "Nicht geschrieben: Zusammen mit einer gleichzeitigen Änderung hätte dies den Verwaltungsweg zur Firewall unterbrochen."


@dataclass
class _FirstWriteCheck:
    check: Callable[[list], Awaitable[Any]]      # raises the refusal (HTTPException) for the firewalls given
    prefetch: Callable[[Any], Awaitable[Any]] | None = None       # reads what ``check`` will ask one firewall
    wrote: bool = False                          # this operation has written to a firewall already


_first_write: ContextVar["_FirstWriteCheck | None"] = ContextVar("guard_before_write", default=None)


@contextmanager
def guard_before_write(check: Callable[[list], Awaitable[Any]] | None, prefetch: Callable[[Any], Awaitable[Any]] | None = None):
    """The pushes inside the block call ``check(hosts)`` under the lock before they write, unless the operation watches the write
    sequence (``write_lock.watching``) and nobody else did anything since its first reading. None: no second question (a person
    acknowledged the risk, or there is no guard for this kind)."""
    token = _first_write.set(_FirstWriteCheck(check, prefetch) if check is not None else None)
    try:
        yield
    finally:
        _first_write.reset(token)


async def _ask_again(guard: _FirstWriteCheck, hosts: list) -> None:
    if await write_lock.nobody_else_wrote():
        return                                                  # the first verdict stands
    with opnsense_client.operation_reads(False):
        if guard.prefetch is None or len(hosts) < 2 or parallel_limit() < 2:
            await guard.check(hosts)
            return
        with opnsense_client.operation_reads(True):             # a fresh memo: all firewalls are read at once, then judged
            slots = asyncio.Semaphore(parallel_limit())

            async def one(host) -> None:
                async with slots:
                    await guard.prefetch(host)

            # a read that fails here is asked again by the check, which reports it its own way
            await asyncio.gather(*(one(host) for host in hosts), return_exceptions=True)
            await guard.check(hosts)


# ── the state changes of one deployment row (one set, used by the sequential and the parallel push) ─────────────

def _window() -> timedelta:
    return timedelta(seconds=runtime_settings.value("deploy_confirm_window_seconds"))


def _record_intent(db, *, existing, make, uuid_attr, prior_live_payload, payload, window):
    """``(row, before, rollback_target)``: the row carries the durable intent; the caller commits it (with ``row._skip_audit``)."""
    before = {name: getattr(existing, name) for name in _FIELDS} if existing else None
    # An armed "error" row (written, apply not confirmed) holds the UNCONFIRMED payload as last_payload: a retry must
    # keep the original rollback target instead of promoting that payload to it.
    armed = existing is not None and existing.status == "error" and existing.revert_deadline is not None
    rollback_target = existing.previous_payload if armed else prior_live_payload

    if existing is not None:
        row = existing
        row.status, row.message = "pending", None
        row.previous_payload, row.last_payload = rollback_target, payload
        row.revert_deadline, row.deployed_at = _now() + window, _now()
    else:
        row = make(
            status="revert_failed", message=UNKNOWN_OUTCOME, last_payload=payload, previous_payload=None,
            revert_deadline=None, deployed_at=_now(), **{uuid_attr: None},
        )
        db.add(row)
    # The intent is a technical safety record, not a state change worth a history
    # entry of its own (the request itself is already audited as "requested").
    row._skip_audit = True
    return row, before, rollback_target


def _always_write_status(row) -> None:
    """Write the status even if the session already reads it so: another request may have changed the row in the database while
    the lock was free between two commits (a confirmation), and an armed deadline on a "success" row is never reverted. Only
    when nothing changed, else the flag would take the old value away from the history entry."""
    if not inspect(row).attrs.status.history.has_changes():
        flag_modified(row, "status")


def _record_written(row, *, existing, uuid_attr, new_uuid, rollback_target, payload, window) -> None:
    setattr(row, uuid_attr, new_uuid)
    row.status, row.message = "pending", None
    _always_write_status(row)
    row.previous_payload = rollback_target if existing is not None else None
    row.last_payload, row.revert_deadline, row.deployed_at = payload, _now() + window, _now()


def _record_failure(row, exc: OpnsenseAPIError, *, existing, before, wrote: bool, window) -> None:
    ambiguous = isinstance(exc, OpnsenseAmbiguousError)
    if wrote:
        # written, apply unconfirmed: possibly live — status "error" but the deadline stays armed
        row.status, row.message = "error", str(exc)
        row.revert_deadline, row.deployed_at = _now() + window, _now()
    elif existing is not None and ambiguous:
        # the update may or may not have been applied: keep the armed rollback
        row.status, row.message = "error", f"{exc} (Ausgang unklar, wird zurückgesetzt)"
        row.deployed_at = _now()
    elif existing is not None:
        # a refusal the firewall answered: nothing changed, restore what was there
        for name, value in before.items():
            setattr(row, name, value)
        row.status, row.message, row.deployed_at = "error", str(exc), _now()
    elif ambiguous:
        row.status, row.message = "revert_failed", f"{exc} — {UNKNOWN_OUTCOME}"
    else:
        row.status, row.message = "error", str(exc)
        row.last_payload, row.revert_deadline = None, None


def _record_confirmed(row, window) -> None:
    """Applied: the confirmation window starts now. Only the window moves (the state is "pending" since the write was recorded, whose history entry carries the
    payloads and the state before): the caller writes it with the audit skipped, or the commit would add a second, identical "deploy pending" entry."""
    row.status, row.message = "pending", None
    _always_write_status(row)
    row.revert_deadline, row.deployed_at = _now() + window, _now()
    row._skip_audit = True


async def may_write(db: AsyncSession, host, row, before: dict | None) -> bool:
    """For a push that has committed its intent on ``row`` (``before``: what the row held, None = it is new) and holds the lock again:
    ask the guard once more. False = refused after another firewall was written already, the row says so. The first write of an
    operation refused: the intent is withdrawn and the refusal is raised."""
    guard = _first_write.get()
    if guard is None:
        return True
    item = _Running(job=None, row=row, before=before)
    try:
        await _ask_again(guard, [host])
    except HTTPException:
        if not guard.wrote:
            await _withdraw_intent(db, [item])      # nothing of this operation is on a firewall: the answer is the refusal
            raise
        _restore_unsent(db, item, REFUSED_LATE)     # other firewalls have it already: this one says why it has not
        if before is not None and "revert_deadline" in before:
            row.revert_deadline = before["revert_deadline"]
        await db.flush()
        return False
    except BaseException:
        await _withdraw_intent(db, [item])
        raise
    guard.wrote = True
    return True


async def push_to_host(
    db: AsyncSession,
    *,
    existing: Any | None,
    make: Callable[..., Any],
    uuid_attr: str,
    prior_uuid: str | None,
    prior_live_payload: dict | None,
    payload: dict,
    write: Callable[[str | None], Awaitable[str]],
    apply: Callable[[], Awaitable[Any]],
    host: Any = None,
) -> Any:
    window = _window()

    # 1. durable intent
    row, before, rollback_target = _record_intent(
        db, existing=existing, make=make, uuid_attr=uuid_attr, prior_live_payload=prior_live_payload, payload=payload, window=window)
    await checkpoint(db)
    row._skip_audit = False

    if host is not None and not await may_write(db, host, row, before):
        return row

    wrote = False
    try:
        new_uuid = await write(prior_uuid)
        wrote = True
        # 3. recoverable by UUID from here on
        _record_written(row, existing=existing, uuid_attr=uuid_attr, new_uuid=new_uuid, rollback_target=rollback_target, payload=payload, window=window)
        await checkpoint(db)
        await apply()
    except OpnsenseAPIError as exc:
        _record_failure(row, exc, existing=existing, before=before, wrote=wrote, window=window)
        return row

    # 4. confirmed
    _record_confirmed(row, window)
    await db.flush()
    row._skip_audit = False
    return row


# ── several firewalls (1.48) ────────────────────────────────────────────────────────────────────────────────

@dataclass
class HostPush:
    """What one firewall needs. ``prepare`` may use the database and runs in the coordinator; ``write`` and ``apply``
    only talk to the firewall (they run in a worker) and must not touch the database."""
    host: Any
    existing: Any | None
    make: Callable[..., Any]
    uuid_attr: str
    prior_uuid: str | None
    prior_live_payload: dict | None
    payload: dict
    prepare: Callable[[], Awaitable[dict]]
    write: Callable[[str | None, dict], Awaitable[str]]
    apply: Callable[[], Awaitable[Any]]                 # makes everything written to the firewall live: ONE call for all jobs of a firewall
    before_apply: Callable[[], Awaitable[Any]] | None = None      # per object, after its UUID is committed (the position of a rule)
    # Puts what ``before_apply`` moved back (no-op when it moved nothing), ``known`` = the objects there were before the first write.
    unplace: Callable[[set[str]], Awaitable[Any]] | None = None
    order: Callable[[], Awaitable[list[str]]] | None = None       # set when ``before_apply`` moves an existing object: the firewall's order
    samples: bool = True                                # the apply reloads the firewall: read the rule counters first
    tag: Any = None                                     # for the caller (which object this is)
    # Takes this write back without an apply: ``await undo(previous payload or None for a new object)`` (may use the database) returns
    # ``async (uuid)`` that only talks to the firewall. Needed where a written change may be held back (``push_jobs`` with ``recheck``).
    undo: Callable[[dict | None], Awaitable[Callable[[str], Awaitable[Any]]]] | None = None
    note: str | None = None                             # message of the row when the push went through (e.g. "re-linked")

    async def push(self, db: AsyncSession) -> Any:
        """The sequential way: exactly ``push_to_host`` (``prepare`` runs inside the write, after the intent)."""
        async def write(uuid_):
            return await self.write(uuid_, await self.prepare())

        async def apply():
            if self.before_apply is not None:
                await self.before_apply()
            await self.apply()

        row = await push_to_host(db, existing=self.existing, make=self.make, uuid_attr=self.uuid_attr, prior_uuid=self.prior_uuid,
                                 prior_live_payload=self.prior_live_payload, payload=self.payload, write=write, apply=apply, host=self.host)
        if self.note is not None and row.status == "pending":
            row.message = self.note
        return row


# (the firewall, the jobs that were written, the jobs whose write was lost) -> None: apply, or the sentence why not
Recheck = Callable[[Any, list, list], Awaitable[str | None]]

NOT_SENT = "Nicht geschrieben: Eine frühere Änderung auf dieser Firewall blieb unbeantwortet. Bitte erneut ausrollen."


def parallel_limit() -> int:
    return max(1, int(runtime_settings.value("deploy_parallel_firewalls")))


@asynccontextmanager
async def push_hosts(db: AsyncSession, hosts: list, plan: Callable[[Any], Awaitable[Any]],
                     prefetch: Callable[[Any], Awaitable[Any]] | None = None):
    """Push to ``hosts``. ``plan(host)`` returns a ``HostPush``, or the finished deployment when nothing has to be written there.
    Yields the deployments in the order of the hosts; the caller does what comes after the push (hierarchy order, commit) INSIDE
    the block, where the write lock is still held. With the setting at 1, or with fewer than two firewalls to write, the hosts are
    pushed one after the other through ``push_to_host``, as they always were. ``prefetch(host)`` reads what ``plan`` will ask the
    firewall for, for all firewalls at once (only reads)."""
    async def pushed(item):
        if not isinstance(item, HostPush):
            return item
        await audit_service.planned_written(db)      # the push commits what was planned
        return await item.push(db)

    limit = parallel_limit()
    if limit <= 1:
        results = []
        audit_service.planning_starts(db)
        try:
            for host in hosts:
                results.append(await pushed(await plan(host)))
            await audit_service.planned_written(db)
        finally:
            audit_service.planning_ends(db)
        yield results
        return

    planned = []
    audit_service.planning_starts(db)
    try:
        with opnsense_client.operation_reads(True):
            if prefetch is not None:
                await asyncio.gather(*(prefetch(host) for host in hosts), return_exceptions=True)
            for host in hosts:
                planned.append(await plan(host))
        await audit_service.planned_written(db)      # every firewall is planned
    finally:
        audit_service.planning_ends(db)
    jobs = [item for item in planned if isinstance(item, HostPush)]
    if len(jobs) < 2:
        yield [await pushed(item) for item in planned]
        return

    async with push_jobs(db, jobs, limit=limit) as rows:
        done = [rows[id(item)] if isinstance(item, HostPush) else item for item in planned]
        yield [row for row in done if row is not None]


@asynccontextmanager
async def push_jobs(db: AsyncSession, jobs: list[HostPush], *, limit: int | None = None, recheck: Recheck | None = None):
    """The parallel push of ``jobs`` (several may name the same firewall: written one after the other, applied once). Yields
    ``{id(job): row}``; a row is None when it disappeared before the write. The caller commits inside the block, the open
    confirmation windows start again afterwards."""
    async with _parallel(db, jobs, limit or parallel_limit(), recheck) as rows:
        yield rows
        # The caller has committed. A firewall that was fast has used up part of its window while the others worked: start the
        # open windows again. Not the "error" rows: a change that may be live and is not confirmed keeps its earlier deadline.
        fresh = [rows[id(job)] for job in jobs if rows[id(job)] is not None]
        fresh = [row for row in fresh if row.status == "pending" and row.revert_deadline is not None]
        deadline = _now() + _window()
        for row in fresh:
            row.revert_deadline, row._skip_audit = deadline, True
        await db.commit()
        for row in fresh:
            row._skip_audit = False


@dataclass
class _Running:
    job: HostPush
    row: Any = None
    before: dict | None = None
    rollback_target: dict | None = None
    intent: tuple = ()
    wire: dict | None = None
    refusal: OpnsenseAPIError | None = None      # ``prepare`` said no: the worker reports it as the refusal of the write
    uuid: str | None = None                      # what the write answered
    take_back: Callable[[str], Awaitable[Any]] | None = None


@asynccontextmanager
async def _parallel(db: AsyncSession, jobs: list[HostPush], limit: int, recheck: Recheck | None = None):
    from app.services.host_maintenance_service import ensure_no_maintenance

    window = _window()
    running = [_Running(job) for job in jobs]
    # 2. everything that needs the database, before anything is written (and before the lock goes away)
    with opnsense_client.operation_reads(True):
        # the category lists of all firewalls at once; a list that cannot be read is reported by ``prepare`` of its firewall
        await asyncio.gather(*(opnsense_client.search_categories(job.host) for job in jobs if "categories" in job.payload),
                             return_exceptions=True)
        for item in running:
            try:
                item.wire = await item.job.prepare()
            except OpnsenseAPIError as exc:
                item.refusal = exc

    # 1. durable intent for all of them, ONE commit
    for item in running:
        job = item.job
        item.row, item.before, item.rollback_target = _record_intent(
            db, existing=job.existing, make=job.make, uuid_attr=job.uuid_attr, prior_live_payload=job.prior_live_payload,
            payload=job.payload, window=window)
    await db.flush()
    for item in running:
        item.intent = (item.row.status, item.row.last_payload, item.row.revert_deadline, getattr(item.row, item.job.uuid_attr))
    await db.commit()          # gives up policy_lock: the session lock below takes over
    for item in running:
        item.row._skip_audit = False

    async with write_lock.held(db):
        live = await _still_ours(db, running)
        try:
            await ensure_no_maintenance(db, [item.job.host for item in live])
            guard = _first_write.get()
            if guard is not None and live:
                await _ask_again(guard, list({item.job.host.id: item.job.host for item in live}.values()))
        except Exception:
            await _withdraw_intent(db, live)      # nothing has been written yet
            raise
        await db.commit()
        short = {item.job.host.id for item in running if not any(item is other for other in live)}
        if recheck is not None:
            await _prepare_take_back(live)
        await _run_workers(db, live, limit, window, recheck, short)
        yield {id(item.job): item.row for item in running}


async def _prepare_take_back(running: list[_Running]) -> None:
    """What a worker needs to take its write back, fetched while the database is still the coordinator's alone."""
    for item in running:
        previous = item.rollback_target if item.job.existing is not None else None
        if item.job.undo is None or (item.job.existing is not None and not previous):       # nothing known to write back
            continue
        try:
            item.take_back = await item.job.undo(previous)
        except OpnsenseAPIError:
            logger.warning("A change on %s cannot be prepared for being taken back", item.job.host.name, exc_info=True)


def _record_taken_back(item: _Running, reason: str) -> None:
    """The refused change is off the firewall's configuration again: the row is what it was, with the reason."""
    armed = bool(item.before and item.before["revert_deadline"])      # an earlier unconfirmed change: the sweeper still owes it a revert
    _restore_unsent(None, item, reason)
    if item.before is None:
        setattr(item.row, item.job.uuid_attr, None)
    elif armed:
        item.row.previous_payload = item.row.last_payload = item.rollback_target
        item.row.revert_deadline = _now()


def _record_held(item: _Running) -> None:
    """The change stays in the configuration: due at once (the sweeper takes it back), and marked so that nothing else is applied meanwhile."""
    if item.row.status == "revert_failed":                      # a lost write of a new object: nothing to address it by
        item.row.message = f"{HELD_PREFIX}{UNKNOWN_OUTCOME}"
        return
    item.row.status, item.row.message = "error", f"{HELD_PREFIX}{HELD_WAY_OUT}"
    _always_write_status(item.row)
    item.row.revert_deadline, item.row.deployed_at = _now(), _now()


def _record_misplaced(item: _Running) -> None:
    """A moved rule is still where it was moved to. Nothing reverts this by itself: the rollback ends with an apply."""
    item.row.status, item.row.message = "revert_failed", f"{HELD_PREFIX}{HELD_ORDER}"
    _always_write_status(item.row)
    item.row.revert_deadline, item.row.deployed_at = None, _now()


async def _still_ours(db: AsyncSession, running: list[_Running]) -> list[_Running]:
    """Read the intent rows again under the lock. What somebody else changed (or removed) since the intent commit is not written."""
    live = []
    for item in running:
        model = type(item.row)
        row = await db.scalar(select(model).where(model.id == item.row.id).execution_options(populate_existing=True))
        if row is None:
            logger.warning("Deployment row for %s disappeared before the write; nothing is written there", item.job.host.name)
            db.expunge(item.row)
            item.row = None
        elif (row.status, row.last_payload, row.revert_deadline, getattr(row, item.job.uuid_attr)) != item.intent:
            logger.warning("Deployment row for %s was changed before the write; nothing is written there", item.job.host.name)
            # A confirmation that came in between confirmed a change that was never sent: the row must not say so.
            if row.status == "success" and row.last_payload == item.job.payload:
                _restore_unsent(db, item, "Nicht geschrieben: Der Eintrag wurde während des Ausrollens geändert. Bitte erneut ausrollen.")
        else:
            live.append(item)
    await db.flush()
    return live


def _restore_unsent(db: AsyncSession, item: _Running, message: str) -> None:
    for name, value in (item.before or {}).items():
        setattr(item.row, name, value)
    if item.before is None:
        item.row.status, item.row.last_payload, item.row.revert_deadline = "error", None, None
    else:
        item.row.status = "error"
    item.row.message = message


async def _withdraw_intent(db: AsyncSession, running: list[_Running]) -> None:
    for item in running:
        item.row._skip_audit = True
        if item.before is None:
            await db.delete(item.row)
        else:
            for name, value in item.before.items():
                setattr(item.row, name, value)
    await db.commit()
    for item in running:
        item.row._skip_audit = False


def _lost(exc: BaseException) -> bool:
    """No answer (or a bug): the firewall may or may not have done it, and it is not worth asking it for more."""
    return isinstance(exc, OpnsenseAmbiguousError) or not isinstance(exc, OpnsenseAPIError)


async def _run_workers(db: AsyncSession, running: list[_Running], limit: int, window: timedelta, recheck: Recheck | None, short: set) -> None:
    """The writes and applies, at most ``limit`` firewalls at once. Only this function (the coordinator) uses ``db``.
    An error of one firewall stays with it. An error that is no answer of a firewall (a bug) leaves its row as the record says
    and is raised after the others are done. If the coordinator itself fails (database, cancelled), no worker goes on."""
    if not running:
        return
    events: asyncio.Queue = asyncio.Queue()
    slots = asyncio.Semaphore(limit)
    loop = asyncio.get_running_loop()
    firewalls: dict[Any, list[_Running]] = {}
    for item in running:
        firewalls.setdefault(item.job.host.id, []).append(item)

    @guarded_change_gate.taking_back
    async def take_back(written: list[_Running], lost: list[_Running], reason: str, read_order, first_order: list[str]) -> None:
        """Not applied, and not left in the configuration for the next apply of anybody to load: taken back now, still under the lock."""
        misplaced = set()
        for item in reversed(written):          # the places first, newest move first, while every rule is still there
            if item.job.unplace is not None and item.job.existing is not None:       # a new rule is deleted: its place does not matter
                try:
                    await item.job.unplace(set(first_order))
                except Exception:  # noqa: BLE001
                    logger.warning("A moved rule on %s could not be put back", item.job.host.name, exc_info=True)
                    misplaced.add(id(item))
        undone: list[tuple[_Running, bool]] = []
        for item in reversed([*written, *lost]):
            uuid_ = item.uuid or item.job.prior_uuid
            try:
                if item.take_back is None or not uuid_:
                    raise OpnsenseAPIError("not possible")
                await item.take_back(uuid_)
            except Exception:  # noqa: BLE001 - whatever it was: the change counts as still there
                undone.append((item, False))
            else:
                undone.append((item, True))
        if read_order is not None:      # are the rules that were there before still in the order they were in?
            try:
                now = await read_order()
                same = [u for u in first_order if u in set(now)] == [u for u in now if u in set(first_order)]
            except Exception:  # noqa: BLE001 - not known is not restored
                logger.warning("The rule order on %s could not be read back", (written or lost)[0].job.host.name, exc_info=True)
                same = False
            if not same:
                misplaced.update(id(item) for item in [*written, *lost] if item.job.order is not None)
        for item, done in undone:
            if id(item) in misplaced:
                events.put_nowait(("misplaced", item))
            else:
                events.put_nowait(("taken_back", item, reason) if done else ("held_back", item))

    async def work(items: list[_Running]) -> None:
        host = items[0].job.host
        async with slots:
            # The rule counters must be read before the apply zeroes them (B11); that need not hold up the write.
            sample = asyncio.ensure_future(opnsense_client._before_reload(host)) if items[0].job.samples else None  # noqa: SLF001
            try:
                written: list[_Running] = []
                lost: list[_Running] = []
                # The order of the rules before the first write, where this operation moves one that exists: what a take-back has to restore.
                read_order = next((i.job.order for i in items if i.job.order is not None), None) if recheck is not None else None
                first_order: list[str] = []
                if read_order is not None:
                    try:
                        first_order = await read_order()
                    except Exception as exc:  # noqa: BLE001 - without it nothing is written to this firewall
                        read_order = None
                        for item in items:
                            item.refusal = item.refusal or exc
                for position, item in enumerate(items):
                    job = item.job
                    try:
                        if item.refusal is not None:
                            raise item.refusal
                        new_uuid = await job.write(job.prior_uuid, item.wire)
                    except Exception as exc:  # noqa: BLE001 - the coordinator decides what it means
                        events.put_nowait(("failed", item, False, exc))
                        if _lost(exc):
                            lost.append(item)
                            for rest in items[position + 1:]:
                                events.put_nowait(("failed", rest, False, OpnsenseAPIError(NOT_SENT)))
                            break
                        continue
                    recorded = loop.create_future()
                    events.put_nowait(("written", item, new_uuid, recorded))
                    await recorded                       # S2: the UUID is committed before anything is applied
                    item.uuid = new_uuid
                    written.append(item)
                if not written and not lost:
                    return
                if (len(written) < len(items) or host.id in short) and recheck is not None:
                    verdict = loop.create_future()
                    events.put_nowait(("recheck", host, written, lost, verdict))
                    refused = await verdict
                    if refused is not None:
                        await take_back(written, lost, refused, read_order, first_order)
                        return
                if not written:
                    return
                if sample is not None:
                    await sample
                try:
                    with opnsense_client.counters_already_sampled():
                        try:
                            for item in written:
                                if item.job.before_apply is not None:
                                    await item.job.before_apply()
                        except Exception:  # noqa: BLE001 - refused or unanswered: the rules stand where nobody judged them
                            if recheck is None:
                                raise
                            logger.warning("A rule on %s could not be put in place", host.name, exc_info=True)
                            await take_back(written, lost, POSITION_REFUSED, read_order, first_order)
                            return
                        await written[0].job.apply()
                except Exception as exc:  # noqa: BLE001
                    for item in written:
                        events.put_nowait(("failed", item, True, exc))
                    return
                for item in written:
                    events.put_nowait(("applied", item))
            finally:
                if sample is not None and not sample.done():
                    await asyncio.wait([sample])

    unexpected: list[BaseException] = []
    with opnsense_client.operation_reads(False):        # the workers read what is there now
        tasks = [asyncio.ensure_future(work(items)) for items in firewalls.values()]
    for task in tasks:
        task.add_done_callback(lambda done: events.put_nowait(("ended", done)))
    try:
        open_tasks = len(tasks)
        while open_tasks:
            batch = [await events.get()]
            while not events.empty():
                batch.append(events.get_nowait())
            recorded, quiet, rechecks = [], [], []
            for event in batch:
                kind = event[0]
                if kind == "written":
                    _, item, new_uuid, waiting = event
                    _record_written(item.row, existing=item.job.existing, uuid_attr=item.job.uuid_attr, new_uuid=new_uuid,
                                    rollback_target=item.rollback_target, payload=item.job.payload, window=window)
                    recorded.append(waiting)
                elif kind == "applied":
                    _record_confirmed(event[1].row, window)
                    if event[1].job.note is not None:
                        event[1].row.message = event[1].job.note
                    quiet.append(event[1].row)
                elif kind == "held_back":
                    _record_held(event[1])
                elif kind == "misplaced":
                    _record_misplaced(event[1])
                elif kind == "taken_back":
                    _record_taken_back(event[1], event[2])
                elif kind == "recheck":
                    rechecks.append(event)
                elif kind == "failed":
                    _, item, wrote, exc = event
                    if isinstance(exc, OpnsenseAPIError):
                        _record_failure(item.row, exc, existing=item.job.existing, before=item.before, wrote=wrote, window=window)
                    else:
                        logger.error("Push to %s failed unexpectedly", item.job.host.name, exc_info=exc)
                        unexpected.append(exc)          # the row stays what was committed last
                else:
                    open_tasks -= 1
                    task = event[1]
                    if task.cancelled():
                        unexpected.append(asyncio.CancelledError())
                    elif task.exception() is not None:
                        unexpected.append(task.exception())
            await db.commit()
            for row in quiet:
                row._skip_audit = False
            for waiting in recorded:
                if not waiting.done():
                    waiting.set_result(None)
            for _, host, written, lost, verdict in rechecks:
                try:
                    refused = await recheck(host, [i.job for i in written], [i.job for i in lost])
                except Exception:  # noqa: BLE001 - a check that fails must not release the apply
                    logger.exception("Check before the apply on %s failed", host.name)
                    refused = "Nicht angewendet: Die Prüfung des Verwaltungswegs ohne die fehlgeschlagenen Änderungen war nicht möglich."
                await _ensure_alive(db)          # the check took its time: release the apply only while the lock is still ours
                if not verdict.done():
                    verdict.set_result(refused)
    finally:
        # Reached with tasks still running only when the coordinator failed or was cancelled: stop them BEFORE the lock is freed.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    if unexpected:
        raise unexpected[0]


# ── changes that need no intent: delete, revert sweep (1.48) ────────────────────────────────────────────────

@dataclass
class HostChange:
    """One removal or restore on one firewall. ``run`` and ``apply`` only talk to the firewall (they run in a worker);
    ``run`` returns False when there was nothing to change (then no apply is due for it)."""
    host: Any
    run: Callable[[], Awaitable[Any]]
    apply: Callable[[], Awaitable[Any]]
    tag: Any = None
    samples: bool = True
    # A change that must be reversible (deleting several objects of one firewall): ``prepare`` takes the object out of effect (switches the
    # rule off), ``undo`` puts it back. Both only talk to the firewall. Then ``run`` is the point of no return.
    prepare: Callable[[], Awaitable[Any]] | None = None
    undo: Callable[[], Awaitable[Any]] | None = None


class HeldBack(OpnsenseAPIError):
    """Prepared, refused, and ``undo`` failed: the change is still in the firewall's configuration."""


SWITCHED_OFF = "(die Regel ist auf der Firewall abgeschaltet, aber nicht gelöscht)"


async def change_hosts(changes: list[HostChange], *, limit: int | None = None, stop_on_lost: bool = False,
                       recheck: Recheck | None = None, alive: Callable[[], Awaitable[Any]] | None = None,
                       committed: Callable[[Any, list], Awaitable[Any]] | None = None) -> dict[int, Exception | None]:
    """Run ``changes``: at most ``limit`` firewalls at once, per firewall one after the other, ONE apply per firewall.
    ``{id(change): None}`` = the firewall confirmed the change AND the apply; else the exception, and the caller must keep its
    record of the object. Nothing here touches the database (``recheck``, ``alive`` and ``committed`` may; they are called for one
    firewall at a time). ``stop_on_lost``: a lost answer ends the changes of that firewall (a person is waiting). ``alive``: asked before
    every apply, raises when the write lock is no longer ours.

    With ``HostChange.prepare`` a firewall is done in two steps: everything is prepared, ``recheck`` decides about an incomplete set (refused:
    everything is undone, nothing applied), then ``committed(host, prepared)`` is told and the changes run. From there on the firewall is
    applied: what was prepared is what was judged, whether or not every ``run`` went through."""
    firewalls: dict[Any, list[HostChange]] = {}
    for change in changes:
        firewalls.setdefault(change.host.id, []).append(change)
    slots = asyncio.Semaphore(limit or parallel_limit())
    one_at_a_time = asyncio.Lock()
    outcome: dict[int, Exception | None] = {}

    async def locked(call, *args):
        async with one_at_a_time:
            return await call(*args)

    async def still_locked() -> None:
        if alive is not None:
            await locked(alive)

    async def attempt(items: list[HostChange], step: str) -> tuple[list, list]:
        """``prepare`` or ``run`` for every change: ``(confirmed, lost)``; refusals and lost answers are recorded in ``outcome``."""
        done, lost = [], []
        for position, change in enumerate(items):
            try:
                if await getattr(change, step)() is False and step == "run":
                    outcome[id(change)] = None
                    continue
            except OpnsenseAPIError as exc:
                outcome[id(change)] = exc
                if isinstance(exc, OpnsenseAmbiguousError):
                    lost.append(change)
                    if stop_on_lost:
                        for rest in items[position + 1:]:
                            outcome[id(rest)] = OpnsenseAPIError(NOT_SENT_CHANGE)
                        break
                continue
            done.append(change)
        return done, lost

    async def two_steps(host, items: list[HostChange], sample) -> None:
        done, lost = await attempt(items, "prepare")
        refused = await locked(recheck, host, done, lost) if len(done) < len(items) and recheck is not None and (done or lost) else None
        if refused is not None:
            for change in reversed([*done, *lost]):
                await still_locked()
                try:
                    await change.undo()
                except Exception:  # noqa: BLE001 - whatever it was: the change counts as still there
                    outcome[id(change)] = HeldBack(refused)
                else:
                    outcome[id(change)] = OpnsenseAPIError(refused)
            return
        if not done:
            return
        await still_locked()
        if committed is not None:
            await locked(committed, host, done)
        for change in done:
            try:
                await change.run()
                outcome[id(change)] = None
            except OpnsenseAPIError as exc:
                outcome[id(change)] = OpnsenseAPIError(f"{exc} {SWITCHED_OFF}")
        if sample is not None:
            await sample
        await still_locked()
        try:
            with opnsense_client.counters_already_sampled():
                await done[0].apply()
        except OpnsenseAPIError as exc:
            for change in done:
                outcome[id(change)] = exc

    async def one(items: list[HostChange]) -> None:
        host = items[0].host
        async with slots:
            sample = asyncio.ensure_future(opnsense_client._before_reload(host)) if items[0].samples else None  # noqa: SLF001
            try:
                if items[0].prepare is not None:
                    await two_steps(host, items, sample)
                    return
                done: list[HostChange] = []
                lost: list[HostChange] = []
                due = False
                for position, change in enumerate(items):
                    try:
                        due = (await change.run()) is not False or due
                    except OpnsenseAPIError as exc:
                        outcome[id(change)] = exc
                        if isinstance(exc, OpnsenseAmbiguousError):
                            lost.append(change)
                            if stop_on_lost:
                                for rest in items[position + 1:]:
                                    outcome[id(rest)] = OpnsenseAPIError(NOT_SENT_CHANGE)
                                break
                        continue
                    done.append(change)
                if not done:
                    return
                if len(done) < len(items) and recheck is not None:
                    refused = await locked(recheck, host, done, lost)
                    if refused is not None:
                        for change in done:
                            outcome[id(change)] = OpnsenseAPIError(refused)
                        return
                if due:
                    if sample is not None:
                        await sample
                    await still_locked()
                    try:
                        with opnsense_client.counters_already_sampled():
                            await done[0].apply()
                    except OpnsenseAPIError as exc:
                        for change in done:
                            outcome[id(change)] = exc
                        return
                for change in done:
                    outcome[id(change)] = None
            finally:
                if sample is not None and not sample.done():
                    await asyncio.wait([sample])

    tasks = [asyncio.ensure_future(one(items)) for items in firewalls.values()]
    try:
        results = await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        # Cancelled or failed: nothing of this goes on writing after the caller has given the lock up.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    for result in results:
        if isinstance(result, BaseException):
            raise result
    return outcome


NOT_SENT_CHANGE = "Nicht ausgeführt: Eine frühere Änderung auf dieser Firewall blieb unbeantwortet. Bitte wiederholen."


# ── 1.47 A-12: write the stored state to a firewall that has been changed by hand ─────────────────────────────────────────────

class ReassertRefused(Exception):
    """Nothing was written. ``reason`` is a machine-readable code (the page translates it), ``details`` the extra facts (reasons of the translation)."""

    def __init__(self, reason: str, details: dict | None = None):
        super().__init__(reason)
        self.reason, self.details = reason, details or {}


async def reassert_push(
    db: AsyncSession,
    *,
    kind: str,
    existing: Any | None,
    uuid_attr: str,
    host: Any,
    set_item: Callable[[str, dict], Awaitable[Any]],
    apply: Callable[[], Awaitable[Any]],
) -> tuple[Any, bool]:
    """``(deployment, written)``: puts what OPNexus rolled out last (``existing.last_payload``) back on the firewall, even though that equals what the
    ``_deploy_to_host`` of the kind would consider "unchanged" (it skips the write when ``last_payload`` is what it would send; a hand change on the firewall
    does not show there). The firewall is READ first (one search call): when the object there already says what ``last_payload`` says, nothing is written
    (``written`` False). Otherwise the write goes through ``push_to_host``, so the usual safety applies (durable intent first, confirmation window, revert
    sweeper), with ONE difference that is the point of this function: the rollback target is what the firewall had a moment ago (the hand state), not
    ``last_payload``; so an unconfirmed repair takes the firewall back to what it was.

    Only a settled deployment of an object that is on the firewall is repaired. Raises ``ReassertRefused`` (nothing written) for: no deployment or no
    identifier (``not_deployed``), a deployment that is not ``success`` (``deployment_not_settled``), an object that is no longer on the firewall
    (``not_on_firewall``), an object whose state cannot be put into OPNexus's words without distortion (``live_not_translatable``)."""
    from app.services import baseline_live, baseline_map                  # lazily: they import the deploy services that import this module

    uuid_ = getattr(existing, uuid_attr, None) if existing is not None else None
    if existing is None or not uuid_:
        raise ReassertRefused("not_deployed")
    if existing.status != "success" or not isinstance(existing.last_payload, dict):
        raise ReassertRefused("deployment_not_settled")
    desired = dict(existing.last_payload)
    live = await baseline_live.live_payload(kind, host, uuid_)
    wanted = baseline_map.clean_payload(desired)
    if baseline_map.aligned(kind, live, wanted) == wanted:
        return existing, False

    refused: list[OpnsenseAPIError] = []

    async def write(prior_uuid):
        try:
            await set_item(prior_uuid, desired)
        except OpnsenseAPIError as exc:
            if not isinstance(exc, OpnsenseAmbiguousError):      # an answer that refuses: the firewall did not change (a lost answer keeps its armed rollback in push_to_host)
                refused.append(exc)
            raise
        return prior_uuid

    before = {name: getattr(existing, name) for name in _FIELDS}
    row = await push_to_host(
        db, existing=existing, make=lambda **fields: None, uuid_attr=uuid_attr, prior_uuid=uuid_, prior_live_payload=live, payload=desired,
        write=write, apply=apply, host=host)
    if refused:
        # Nothing was written (the central category is missing on the firewall, or the firewall said no to the first call): a settled deployment must stay what it was and the
        # caller must hear "refused", not "written" (1.47 review L4). ``push_to_host`` had turned the row into an "error" row; the intent it committed is undone here.
        for name, value in before.items():
            setattr(row, name, value)
        await db.commit()
        raise ReassertRefused("write_refused", {"reasons": [str(refused[0])[:200]]})
    return row, True
