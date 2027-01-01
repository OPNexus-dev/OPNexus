"""1.48: the pacing of the Guarded Change engine loop - faster, never faster than TICK against a firewall that fails."""
import asyncio
import uuid

import pytest

from app.services.guarded_change import engine, service


def delay(before, after, change=None):
    return engine.next_delay((before, after, change or {"op": "add"}))


def test_a_phase_change_is_followed_at_once_and_waiting_pauses():
    assert delay("queued", "preflight") == 0
    assert delay("posttest_wait", "confirming") == 0
    assert delay("pretest_wait", "pretest_wait") == engine.PROBE_PAUSE
    assert delay("linked_wait", "linked_wait") == engine.PARTNER_PAUSE
    assert delay("preflight", "preflight") == engine.TICK          # e.g. the firewall did not answer
    for slow in engine.SLOW_STATES:                                # never hammer a firewall that does not answer
        assert delay("applying", slow) == engine.TICK and delay(slow, slow) == engine.TICK


@pytest.mark.parametrize("change,settles", [
    ({"op": "add"}, False), ({"type": "rule"}, False), ({"type": "alias"}, False), ({"type": "route"}, True),
    ({"type": "gateway"}, True), ({"type": "vip"}, True), ({"type": "changeset", "parts": [{"type": "rule"}, {"type": "alias"}]}, False),
    ({"type": "changeset", "parts": [{"type": "rule"}, {"type": "vlan_interface"}]}, True)])
def test_network_changes_settle_before_the_post_tests(change, settles):
    assert delay("applying", "posttest", change) == (engine.SETTLE_NETWORK if settles else 0)


async def test_a_new_operation_wakes_the_loop(monkeypatch):
    looks = []

    async def tick(wait=True):
        looks.append(asyncio.get_running_loop().time())
        return 0
    monkeypatch.setattr(engine, "tick", tick)
    engine._not_before.clear()
    task = asyncio.create_task(engine.run_loop())
    try:
        await asyncio.sleep(0.3)                      # idle: the next look would be in TICK seconds
        seen, t0 = len(looks), asyncio.get_running_loop().time()
        service.notify_engine()
        await asyncio.sleep(0.2)
        assert len(looks) > seen and looks[seen] - t0 < 0.2
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert not service.operation_listeners


async def test_the_loop_respects_the_pause_of_an_operation_but_tick_does_not(monkeypatch):
    op_id, calls = uuid.uuid4(), []

    async def process(i):
        calls.append(i)
        return "preflight", "preflight", {}          # nothing moved: TICK

    class Ids:
        def all(self):
            return [op_id]

    class Db:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            pass

        async def scalars(self, q):
            return Ids()

    async def nothing():
        pass
    monkeypatch.setattr(engine, "process", process)
    monkeypatch.setattr(engine, "SessionLocal", Db)
    monkeypatch.setattr(engine, "advance_finished_steps", nothing)
    engine._not_before.clear()
    await engine.tick()
    await engine.tick(wait=False)
    await asyncio.sleep(0.05)
    assert len(calls) == 1
    await engine.tick()
    assert len(calls) == 2
    engine._not_before.clear()


async def test_the_loop_does_not_spin_while_its_query_fails(monkeypatch):
    """Review 2, N7: an operation was open before (its due time is past), then the database fails."""
    looks = []

    def broken():
        looks.append(1)
        raise ConnectionError("database down")

    async def leading():
        pass
    monkeypatch.setattr(engine, "SessionLocal", broken)
    monkeypatch.setattr(engine.leader, "checkpoint", leading)
    task = asyncio.create_task(engine.run_loop())
    await asyncio.sleep(0)                             # run_loop clears old due times when it starts
    engine._not_before[uuid.uuid4()] = 0.0
    try:
        await asyncio.sleep(2.5)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        engine._not_before.clear()
    assert 1 <= len(looks) <= 3
