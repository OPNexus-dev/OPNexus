"""The one lock every change to a firewall is serialised with (``policy_service.policy_lock``), and its session-level form.

``policy_lock`` is a transaction-scoped advisory lock: every commit gives it up. A push that works on several firewalls at once
commits while other firewalls are still being written, so for that time it takes the SAME key as a session-level lock
(``held``). Session and transaction locks on one key exclude each other, so none of the modules that call ``policy_lock`` had
to change.

The session-level lock is taken on the very connection the holder's database session then works on (outside the request
pool, ``database.AppSession.pin``). So the holder never waits for a pool connection that a waiter keeps, and if the lock
connection dies, the holder's next commit fails with it: nothing further is released to the firewalls without the lock.

The task that holds the session lock must never wait for the transaction lock (it would wait for itself, and PostgreSQL cannot
see that cycle): ``policy_lock`` asks ``held_by_current_task`` and does nothing then. The exclusivity it asks for is already there.

**Did anybody else write meanwhile?** A push asks the management-path guard, gives the lock up to commit its intent and takes it
again. Asking the guard a second time means reading every firewall again, so it is skipped when it is certain that nobody else
acted in between (``watching`` / ``nobody_else_wrote``). The sequence ``firewall_write_epoch`` advances

* on every acquisition of the lock (here and in ``policy_lock``): catches changes of the central records, and
* before AND after every request that may change a firewall (``opnsense_client._do_request``, whoever sends it): a writer that
  does not hold the lock is seen all the same, and one that was already under way is seen when it ends.

A watch counts the steps of its own operation; the sequence having moved by exactly those means nobody else did anything.
Anything in doubt (the sequence cannot be read, a write could not be counted, a gap) means "somebody did".
"""
import asyncio
import functools
import logging
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar

from sqlalchemy import Sequence, event, text

from app.database import Base, side_engine, write_lock_taken

logger = logging.getLogger(__name__)

KEY = 728194031
EPOCH = Sequence("firewall_write_epoch", metadata=Base.metadata)
_NEXT = text("SELECT nextval('firewall_write_epoch')")

_holder: ContextVar["asyncio.Task | None"] = ContextVar("write_lock_holder", default=None)


class _Watch:
    def __init__(self, start: int):
        self.start, self.own, self.unrecorded, self.broken = start, 0, _unrecorded, False


_watches: ContextVar[tuple] = ContextVar("write_epoch_watches", default=())     # the tasks an operation starts share them
_quiet: ContextVar[bool] = ContextVar("write_epoch_quiet", default=False)
_unrecorded = 0      # writes of this process the sequence does not know about


def _count() -> None:
    """One step of the sequence was taken by the operations watching here."""
    for watch in _watches.get():
        watch.own += 1


async def _next() -> int:
    # A connection of its own: no transaction of the caller is begun or needed (nextval is never rolled back).
    async with side_engine.connect() as conn:
        return await conn.scalar(_NEXT)


async def acquired(db) -> None:
    """The caller has just taken the lock on ``db`` (session or connection)."""
    if _quiet.get():
        return
    await db.execute(_NEXT)
    _count()


async def record_write() -> None:
    """A request that may change a firewall starts or has ended. Never fails the request; a step that could not be taken makes
    every watch of this process answer "somebody wrote"."""
    global _unrecorded
    try:
        await _next()
    except BaseException as exc:
        _unrecorded += 1
        if not isinstance(exc, Exception):
            raise
        logger.warning("A firewall write could not be counted", exc_info=True)
        return
    _count()


@contextmanager
def quiet():
    """For the periodic background loops, which take the lock every few seconds mostly to find nothing to do: their
    acquisitions do not count. What they write to a firewall counts like every write."""
    token = _quiet.set(True)
    try:
        yield
    finally:
        _quiet.reset(token)


@asynccontextmanager
async def watching():
    """Around one operation, started before it reads its first firewall."""
    value = await _next()
    _count()                                   # a step of the operations around this one
    token = _watches.set((*_watches.get(), _Watch(value)))
    try:
        yield
    finally:
        _watches.reset(token)


def watched(function):
    """``watching`` around one operation (a coroutine function)."""
    @functools.wraps(function)
    async def wrapped(*args, **kwargs):
        async with watching():
            return await function(*args, **kwargs)
    return wrapped


async def nobody_else_wrote() -> bool:
    """True only if it is certain that since ``watching`` began nobody but this operation has taken the lock or written to a
    firewall. Ask while holding the lock. Without a watch: False."""
    watches = _watches.get()
    if not watches:
        return False
    watch = watches[-1]
    if watch.broken:
        return False
    try:
        value = await _next()
    except Exception:  # noqa: BLE001 - not known is not "nobody"
        logger.warning("The firewall write sequence cannot be read", exc_info=True)
        watch.broken = True
        return False
    alone = value == watch.start + watch.own + 1 and watch.unrecorded == _unrecorded
    _count()
    watch.broken = not alone
    return alone


class WriteLockLost(RuntimeError):
    """The connection that held the lock is gone; a new one does not hold it."""


def held_by_current_task() -> bool:
    holder = _holder.get()
    return holder is not None and holder is asyncio.current_task()


@asynccontextmanager
async def held(db):
    """Wait for the lock, hold it until the block ends; ``db`` works on the lock's connection from here on. The caller must have
    COMMITTED first (no transaction lock of its own). At the end of the block an open transaction is committed (rolled back
    after an error)."""
    conn = await db.pin()
    token, lost_guard, failed = None, None, True
    try:
        # Committed at once: the lock belongs to the connection, no transaction stays open for the minutes a push can take.
        await conn.execute(text("SELECT pg_advisory_lock(:key)"), {"key": KEY})
        await acquired(conn)
        await conn.commit()
        original = (await conn.get_raw_connection()).driver_connection

        def lost_guard(session, transaction, connection):
            # SQLAlchemy reconnects a dropped connection quietly after a rollback. The new one has no lock.
            if connection.connection.driver_connection is not original:
                raise WriteLockLost("The database connection that held the write lock was lost")

        event.listen(db.sync_session, "after_begin", lost_guard)
        write_lock_taken.set(True)
        token = _holder.set(asyncio.current_task())
        yield
        failed = False
    finally:
        if token is not None:
            _holder.reset(token)
            event.remove(db.sync_session, "after_begin", lost_guard)
        try:
            if db.in_transaction():
                await (db.rollback() if failed else db.commit())
        finally:
            try:
                await conn.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": KEY})
                await conn.commit()
            except Exception:  # noqa: BLE001 - never hand a connection that may still hold the lock back to the pool: closing it frees the lock
                await conn.invalidate()
            except BaseException:  # cancelled while unlocking
                await conn.invalidate()
                raise
