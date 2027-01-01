"""The server-side write lock of a firewall while a Guarded Change operation holds it.

Binding for every OPNexus write path, independent of the UI, of the number of backend processes and of restarts:

* The lock is a ROW: ``guarded_change_operations.holds_lock`` (one holder per firewall, partial unique index). It lives as
  long as the operation is open or needs a person (conflict, failed rollback, unknown outcome) and survives restarts.
  r6: an uncleared blocking late alarm (``guarded_change_alerts.blocks``) holds it as well.
* Every write request to a firewall (opnsense_client._do_request, and the GUI gateway via /internal/gui/write-check)
  takes a SHARED advisory lock on the firewall for the duration of the request, looks for that row and refuses when it
  exists - before anything is sent.
* Creating an operation takes the EXCLUSIVE advisory lock in its transaction: it gets it only when every write that
  was already on its way has finished (it tries again until then, ``service.claim_slots``), then inserts the row. A write can therefore never overlap the start of a guarded
  change, and every write that starts afterwards sees the row. Several backend processes share PostgreSQL, so the
  same holds across workers; a dead process frees its advisory locks with its connection, the row stays.
* A self-test of the plugin can take minutes. It does NOT keep the exclusive lock: it takes it only long enough to set a
  marker of its own (``selftest_marked``, a session-level advisory lock that dies with its process), and every writer that
  finds the marker is refused at once - nobody waits for the firewall while holding the global write lock. The way back of
  an unconfirmed change (``reverting``) passes the marker: a self-test never stops an automatic revert.
* Requests to the Guarded Change plugin itself (/guarded-change/...) are the guarded change and are not gated.

Reads are never blocked. What counts as a read among POST requests is an explicit allow list: deny by default.
"""
import uuid
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from functools import wraps
from types import SimpleNamespace

from sqlalchemy import text

from app.database import side_engine

LOCK_NS = 728194040            # next to policy_lock (728194031..33) and the deploy leases
SELFTEST_NS = 728194041        # the marker of a running self-test (``selftest_marked``)
SELFTEST = "selftest"          # ``state`` of the holder while it is set
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# POST requests that only read (or start a diagnostic that changes no configuration)
READ_ONLY_POSTS = ("/firewall/alias_util/findReferences", "/core/firmware/check",
                   "/unbound/diagnostics/test_blocklist", "/ids/settings/searchInstalledRules")
LOG_PREFIX = "/diagnostics/log/"     # reading a log is a POST too; its ".../clear" is a write
READ_ONLY_POST_PREFIXES = ("/diagnostics/ping/", "/diagnostics/traceroute/set", "/diagnostics/portprobe/set",
                           "/diagnostics/dns_diagnostics/set")
GUARDED_CHANGE_PREFIX = "/guardedchange/"
LOCK_WAIT = "60s"
# r6: an uncleared BLOCKING late alarm of the firewall (services/guarded_change/alerts.py) holds the lock like an operation
HOLDER_SQL = ("SELECT id, state FROM guarded_change_operations WHERE host_id = :h AND holds_lock "
              "UNION ALL SELECT id, 'late_alarm' FROM guarded_change_alerts WHERE host_id = :h AND blocks AND cleared_at IS NULL "
              "LIMIT 1")
# ... except against the way back of an unconfirmed deploy (``taking_back``): only an open operation refuses that
OPERATION_SQL = "SELECT id, state FROM guarded_change_operations WHERE host_id = :h AND holds_lock LIMIT 1"

# True while OPNexus takes back a change of its own that nobody has confirmed. An alarm that arrives after that change was written
# must not keep it on the firewall: taking it back is not a new change. Tasks started inside inherit it (parallel firewalls).
_taking_back: ContextVar[bool] = ContextVar("guarded_change_taking_back", default=False)


@contextmanager
def reverting():
    token = _taking_back.set(True)
    try:
        yield
    finally:
        _taking_back.reset(token)


def taking_back(function):
    """``reverting`` around a coroutine function that only takes unconfirmed changes back."""
    @wraps(function)
    async def wrapped(*args, **kwargs):
        with reverting():
            return await function(*args, **kwargs)
    return wrapped


def key(host_id: uuid.UUID) -> dict:
    return {"a": LOCK_NS, "b": host_id.int & 0x7FFFFFFF}


def is_write(method: str, path: str) -> bool:
    if method.upper() in SAFE_METHODS:
        return False
    if path in READ_ONLY_POSTS or path.startswith(READ_ONLY_POST_PREFIXES):
        return False
    if path.startswith(LOG_PREFIX) and not path.endswith("/clear"):
        return False
    return True


def needs_gate(method: str, path: str) -> bool:
    return is_write(method, path) and not path.startswith(GUARDED_CHANGE_PREFIX)


@asynccontextmanager
async def write_slot(host_id: uuid.UUID):
    """Hold the shared lock for one write. Yields the holding operation row (id, state) or None. Inside ``reverting`` a late
    alarm does not count, an open operation does."""
    params = key(host_id)
    # Not the request pool: the holder of the global write lock (and every worker of a parallel push) writes through here and
    # must never wait for a connection that a request waiting for that lock keeps (database.side_engine).
    async with side_engine.connect() as conn:
        await conn.execute(text(f"SET LOCAL lock_timeout = '{LOCK_WAIT}'"))
        await conn.execute(text("SELECT pg_advisory_lock_shared(:a, :b)"), params)
        try:
            sql = OPERATION_SQL if _taking_back.get() else HOLDER_SQL
            row = (await conn.execute(text(sql), {"h": host_id})).first()
            if row is None and not _taking_back.get() and await selftest_running(conn, host_id):
                row = _selftest_holder()
            await conn.commit()
            yield row
        finally:
            try:
                await conn.execute(text("SELECT pg_advisory_unlock_shared(:a, :b)"), params)
                await conn.commit()
            except BaseException:
                await conn.invalidate()     # never return a connection that may still hold the lock to the pool
                raise


async def holder(db, host_id: uuid.UUID):
    row = (await db.execute(text(HOLDER_SQL), {"h": host_id})).first()
    if row is None and await selftest_running(db, host_id):
        row = _selftest_holder()
    return row


async def try_take_exclusive(db, host_id: uuid.UUID) -> bool:
    """The EXCLUSIVE slot for the rest of this transaction, without waiting: False while a write to the firewall is under
    way. Never waited for: who asks holds the global write lock or is the engine loop (``service.claim_slots`` asks again)."""
    return bool(await db.scalar(text("SELECT pg_try_advisory_xact_lock(:a, :b)"), key(host_id)))


def _selftest_holder():
    return SimpleNamespace(id=None, state=SELFTEST)


def _selftest_key(host_id: uuid.UUID) -> dict:
    return {"a": SELFTEST_NS, "b": key(host_id)["b"]}


async def selftest_running(db, host_id: uuid.UUID) -> bool:
    """Read from the lock table: asking takes no lock, so it can never get in the way of a self-test that is about to start."""
    return bool(await db.scalar(text(
        "SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND classid = :a AND objid = :b AND objsubid = 2 AND granted "
        "AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) LIMIT 1"), _selftest_key(host_id)))


@asynccontextmanager
async def selftest_marked(host_id: uuid.UUID):
    """Set the marker for the whole block. Enter it while holding the EXCLUSIVE slot of the firewall (no write is under way
    then, and every later one looks for the marker); the slot can be given up right after."""
    params = _selftest_key(host_id)
    async with side_engine.connect() as conn:
        got = await conn.scalar(text("SELECT pg_try_advisory_lock(:a, :b)"), params)
        await conn.commit()
        if not got:
            raise RuntimeError("a self-test of this firewall is already marked")     # not reachable under the exclusive slot
        try:
            yield
        finally:
            try:
                await conn.execute(text("SELECT pg_advisory_unlock(:a, :b)"), params)
                await conn.commit()
            except BaseException:
                await conn.invalidate()     # closing the connection frees the marker
                raise


def lock_params(holding) -> dict:
    """r7 (review R6R-09): what holds the lock - an operation or a blocking alarm (never an alarm id as op_id)."""
    if holding.state == "late_alarm":
        return {"kind": "alarm", "alert_id": str(holding.id), "state": holding.state}
    if holding.state == SELFTEST:
        return {"kind": "selftest", "state": holding.state}
    return {"kind": "operation", "op_id": str(holding.id), "state": holding.state}


def lock_message(path: str, host_name: str, holding) -> str:
    if holding.state == "late_alarm":
        return (f"{path}: Ein sperrender Guarded-Change-Alarm ({holding.id}) liegt für {host_name} vor. OPNexus schreibt "
                "nichts auf diese Firewall, bis die Firewall den Schutzzustand geprüft und bestätigt hat.")
    if holding.state == SELFTEST:
        return (f"{path}: Auf {host_name} läuft der Guarded-Change-Selbsttest. OPNexus schreibt nichts auf diese Firewall, "
                "bis er beendet ist.")
    return (f"{path}: Guarded-Change-Vorgang {holding.id} ist auf {host_name} offen ({holding.state}). OPNexus "
            "schreibt nichts auf diese Firewall, bis der Vorgang abgeschlossen oder quittiert ist.")


async def take_shared_xact(db, host_id: uuid.UUID) -> None:
    """r6: the shared slot for the rest of this transaction (GUI write check: registering a write in flight)."""
    await db.execute(text(f"SET LOCAL lock_timeout = '{LOCK_WAIT}'"))
    await db.execute(text("SELECT pg_advisory_xact_lock_shared(:a, :b)"), key(host_id))
