"""Round 6, item 4: mechanism of the sporadic failure of
test_leader.py::test_a_terminated_lock_session_stops_the_loops_and_the_other_takes_over_without_overlap (r5 tag suite).

Original failure: `InterfaceError: cannot perform operation: another operation is in progress` raised by asyncpg on the
TEST's own `SELECT pg_backend_pid()` against `a._conn`, the gate's private lock connection.

Mechanism (established in round 6, see docs/BERICHT_R6.md): the gate uses that connection for its own check
(`SELECT pg_is_in_recovery()` + `COMMIT`, every 0.2 s in the test and from `checkpoint()`), always under
`gate._conn_lock`. The test does not take that lock. SQLAlchemy's asyncpg adapter serialises *executes* on one
connection with an internal mutex, but not `commit()`; when the test's execute meets the gate's commit, asyncpg itself
refuses the second operation. A plain overlap of two executes or a cancelled query give other errors (checked in the
exploration), so the commit overlap is the path that matches the original traceback.

The collision window is a commit (well under a millisecond), so it is rare in the original test. Here the gate's real
check pattern runs in a tight loop against the test's unguarded call: the original error appears reliably; with the
gate's lock taken it does not appear at all. No Guarded Change code is involved (only app/leader.py and the database).
"""
import asyncio

import pytest
from sqlalchemy import text

from app import leader

from tests.test_leader import Tracker, _gate, _stop, _until

ROUNDS = 400


def _msg(exc) -> str:
    text_ = str(exc)
    key = "another operation is in progress"
    return key if key in text_ else text_[:90]


async def _gate_check_pattern(gate, stop: asyncio.Event, seen: list):
    """What LeaderGate.check() does, as fast as possible."""
    while not stop.is_set():
        try:
            async with gate._conn_lock:
                await gate._conn.scalar(text("SELECT pg_is_in_recovery()"))
                await gate._conn.commit()
        except Exception as exc:  # noqa: BLE001
            seen.append(f"gate side: {type(exc).__name__}: {_msg(exc)}")
            return
        await asyncio.sleep(0)


async def _race(guarded: bool) -> dict:
    tracker = Tracker()
    a = _gate(tracker, "a")
    ta = asyncio.create_task(a.run())
    errors, ok = [], 0
    try:
        await _until(lambda: a.role == leader.LEADER)
        stop = asyncio.Event()
        gate_side: list = []
        checker = asyncio.create_task(_gate_check_pattern(a, stop, gate_side))
        for _ in range(ROUNDS):
            try:
                if guarded:
                    async with a._conn_lock:
                        await a._conn.scalar(text("SELECT pg_backend_pid()"))
                        await a._conn.commit()
                else:                                        # exactly what the original test does
                    await a._conn.scalar(text("SELECT pg_backend_pid()"))
                    await a._conn.commit()
                ok += 1
            except Exception as exc:  # noqa: BLE001
                errors.append(f"test side: {type(exc).__name__}: {_msg(exc)}")
                try:
                    await a._conn.rollback()
                except Exception:  # noqa: BLE001
                    pass
            await asyncio.sleep(0)
        stop.set()
        await asyncio.gather(checker, return_exceptions=True)
    finally:
        await _stop((a, ta))
    return {"ok": ok, "errors": gate_side + errors}


@pytest.mark.asyncio
async def test_unguarded_use_of_the_gate_connection_reproduces_the_original_error():
    r = await _race(guarded=False)
    first = [e for e in r["errors"] if "NoneType" not in e]
    print("UNGUARDED", r["ok"], len(r["errors"]), first[:4])
    # the collision hits whichever side is second (in the r5 suite: the test; often here: the gate's own check, which
    # then drops its lock connection - later rounds find no connection at all)
    assert any("another operation is in progress" in e for e in first), first[:5]


@pytest.mark.asyncio
async def test_the_same_query_under_the_gates_connection_lock_never_fails():
    r = await _race(guarded=True)
    print("GUARDED", r["ok"], len(r["errors"]))
    assert r["errors"] == [] and r["ok"] == ROUNDS
