"""The Guarded Change write lock on the write paths 1.48 added: several firewalls at once, several rules as one operation, the batched
sweeper and the bulk delete (``services/deploy_flow.py``). A firewall that Guarded Change holds gets NOT ONE write request from any of
them, the other firewalls are served (S4), and the rows say why. Without the gate in ``opnsense_client._do_request`` every test of
the first three sections fails: the writes simply arrive.

The other direction: a guarded change cannot start while such an operation is still under way (``create_operation`` takes the global
write lock first), and neither lock needs the request pool."""
import asyncio
import uuid

import pytest
from sqlalchemy import select

from app.database import SessionLocal, engine
from app.models.host import OpnsenseHost
from app.models.guarded_change import GuardedChangeAlert, GuardedChangeOperation, GuardedChangeProfile, GuardedChangeRollout
from app.services import opnsense_client, write_lock
from app.services.guarded_change import engine as gc_engine, gate, service
from app.services.rule_deploy_service import sweep_expired_deployments
from tests import test_bulk_together as bulk
from tests.test_deploy_parallel import RULE, KINDS, backdate, gate as hold_until, limit as parallel_limit, rows, setup
from tests.test_guarded_change import ADD, FakePlugin, make_host, make_profile, run


async def host_named(name):
    async with SessionLocal() as db:
        return await db.scalar(select(OpnsenseHost).where(OpnsenseHost.name == name))


async def hold(name, how):
    """Put Guarded Change's lock on the firewall: an operation that holds it, or a blocking late alarm."""
    host = await host_named(name)
    async with SessionLocal() as db:
        if how == "operation":
            db.add(GuardedChangeOperation(id=uuid.uuid4(), host_id=host.id, host_name=host.name, profile={"name": "p"}, change={},
                                       window_seconds=300, state="queued", change_state="not_applied", holds_lock=True,
                                       events=[], created_by="t"))
        else:
            db.add(GuardedChangeAlert(host_id=host.id, host_name=host.name, fw_alert_id="s:1", alert="rollback_failed",
                                   phase="late", blocks=True))
        await db.commit()


HOW = ["operation", "alarm"]


def changing(fleet, name):
    """Every request to the firewall that changes something (also the ones ``Fleet.writes`` does not name, e.g. switching a rule off)."""
    return [(m, p) for h, m, p in fleet.calls if h == name and gate.is_write(m, p.removeprefix("/api"))]


def assert_locked(row):
    assert "Guarded-Change" in row.message, row.message
    assert row.status in ("error", "revert_failed"), row.status


# ── what the lock costs a firewall without Guarded Change ───────────────────────────────────────────────────────────────

async def test_a_push_asks_each_firewall_once_about_another_installation(client, respx_mock):
    """The only extra request the lock sends to a firewall: with no plugin there it is remembered, not repeated per write."""
    fleet, ids = await bulk.setup(client, respx_mock)
    await bulk.deploy(client, ids)
    assert sorted(fleet.foreign_checks) == ["fw1", "fw2"]                # three rules and an apply each, one question


# ── one object, several firewalls at once ───────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("kind", KINDS)
async def test_a_parallel_push_writes_nothing_to_a_held_firewall(client, respx_mock, kind, how):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)
    await hold("fw2", how)
    resp = await client.post(f"{kind.url}/{object_id}/deploy")
    assert resp.status_code in (200, 423), resp.text
    assert changing(fleet, "fw2") == []                                   # not one request that changes something
    assert fleet.writes("fw1") and fleet.writes("fw3")                 # S4: the others are served
    found = await rows(kind, object_id)
    assert_locked(found["fw2"])
    assert found["fw2"].revert_deadline is None and not getattr(found["fw2"], kind.uuid_attr)     # refused, not "unknown"
    assert {found["fw1"].status, found["fw3"].status} == {"pending"}


async def test_the_change_of_a_deployed_rule_leaves_the_held_firewall_as_it_was(client, respx_mock):
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/rules/{object_id}/confirm")).status_code in (200, 204)
    before = (await rows(RULE, object_id))["fw2"].last_payload
    async with SessionLocal() as db:
        (await db.get(RULE.model, object_id)).destination_port = "2222"
        await db.commit()
    await hold("fw2", "operation")
    fleet.calls.clear()
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code in (200, 423)
    assert changing(fleet, "fw2") == [] and fleet.writes("fw1")
    after = (await rows(RULE, object_id))["fw2"]
    assert_locked(after)
    assert after.last_payload == before and after.revert_deadline is None


# ── several rules as one operation: rollout, delete ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("how", HOW)
async def test_a_bulk_rollout_writes_nothing_to_a_held_firewall(client, respx_mock, how):
    fleet, ids = await bulk.setup(client, respx_mock)
    await hold("fw2", how)
    await bulk.deploy(client, ids)
    assert changing(fleet, "fw2") == []
    assert bulk.acts(fleet, "fw1") == ["add", "add", "add", "apply"]
    found = await bulk.rows()
    for rule in "123":
        assert_locked(found[(rule, "fw2")])
        assert found[(rule, "fw2")].revert_deadline is None
        assert found[(rule, "fw1")].status == "pending"


@pytest.mark.parametrize("how", HOW)
async def test_a_bulk_delete_writes_nothing_to_a_held_firewall_and_keeps_the_rules(client, respx_mock, how):
    fleet, ids = await bulk.setup(client, respx_mock)
    await bulk.deploy(client, ids)
    assert (await client.post("/api/rules/bulk/confirm", json={"rule_ids": ids})).json()["confirmed"] == 6
    await hold("fw2", how)
    fleet.calls.clear()
    await bulk.delete(client, ids)
    assert changing(fleet, "fw2") == [] and "apply" in bulk.acts(fleet, "fw1")
    found = await bulk.rows()
    assert sorted(found) == [(r, "fw2") for r in "123"]               # deleted where the firewall confirmed, kept where it is held
    for dep in found.values():
        assert_locked(dep)
        assert dep.revert_deadline is None and dep.opnsense_rule_uuid       # no sweeper order to write later, nothing forgotten
    assert await bulk.central() == ["1", "2", "3"]


async def test_the_delete_of_one_rule_on_several_firewalls_skips_the_held_one(client, respx_mock):
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/rules/{object_id}/confirm")).status_code in (200, 204)
    await hold("fw2", "operation")
    fleet.calls.clear()
    resp = await client.delete(f"/api/rules/{object_id}")
    assert resp.status_code >= 400, resp.text
    assert changing(fleet, "fw2") == [] and fleet.writes("fw1")
    found = await rows(RULE, object_id)
    assert list(found) == ["fw2"]
    assert_locked(found["fw2"])


# ── the automatic revert ────────────────────────────────────────────────────────────────────────────────────────────

async def test_the_batched_revert_writes_nothing_to_a_firewall_with_an_open_operation(client, respx_mock):
    """S5. A guarded change cannot start while a confirmation is open (busy check); this is the case of a row another
    installation left. The sweeper must not fight it: the held row is kept and shown, the others are reverted."""
    fleet, ids = await bulk.setup(client, respx_mock)
    await bulk.deploy(client, ids)
    await backdate(RULE)
    await hold("fw2", "operation")
    fleet.calls.clear()
    async with SessionLocal() as db:
        await sweep_expired_deployments(db)
    assert changing(fleet, "fw2") == []
    assert bulk.acts(fleet, "fw1") == ["del", "del", "del", "apply"]
    found = await bulk.rows()
    assert sorted(found) == [(r, "fw2") for r in "123"]
    for dep in found.values():
        assert_locked(dep)
        assert dep.status == "revert_failed" and dep.opnsense_rule_uuid        # visible, with "retry rollback"


# A blocking alarm that arrives AFTER an unconfirmed deploy was written must not keep that change on the firewall: taking it
# back is not a new change. New changes stay refused (the tests above), and so does everything while an operation is open.

@pytest.mark.parametrize("way", ["time is up", "roll back in the bar"])
@pytest.mark.parametrize("parallel", [1, 4])
@pytest.mark.parametrize("kind", KINDS)
async def test_a_late_alarm_does_not_stop_the_automatic_revert_of_an_unconfirmed_deploy(client, respx_mock, monkeypatch, kind, parallel, way):
    parallel_limit(monkeypatch, parallel)
    fleet, _ids, object_id = await setup(client, respx_mock, kind)
    assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
    if way == "time is up":
        await backdate(kind)
    await hold("fw2", "alarm")
    fleet.calls.clear()
    if way == "roll back in the bar":                                      # 1.48 A1: only moves the deadline, the sweeper writes
        resp = await client.post(f"/api/pending-confirmations/policy/{kind.name}/{object_id}/revert")
        assert resp.status_code == 200 and resp.json()["count"] >= 2 and not fleet.calls
    async with SessionLocal() as db:
        await kind.sweep(db)
    assert [a for _h, a in fleet.writes("fw2")] == ["del", "apply"]
    assert await rows(kind, object_id) == {}                              # taken back everywhere: a first deploy leaves no row
    fleet.calls.clear()
    await client.post(f"{kind.url}/{object_id}/deploy")                   # a NEW change is still refused
    assert changing(fleet, "fw2") == [] and fleet.writes("fw1")


async def test_a_late_alarm_does_not_stop_the_batched_revert_of_an_unconfirmed_rollout(client, respx_mock):
    fleet, ids = await bulk.setup(client, respx_mock)
    await bulk.deploy(client, ids)
    await backdate(RULE)
    await hold("fw2", "alarm")
    fleet.calls.clear()
    async with SessionLocal() as db:
        await sweep_expired_deployments(db)
    assert bulk.acts(fleet, "fw2") == ["del", "del", "del", "apply"]
    assert await bulk.rows() == {}


async def test_the_way_back_still_stops_at_an_open_operation_next_to_an_alarm(client, respx_mock):
    await bulk.setup(client, respx_mock)
    host = await host_named("fw2")
    await hold("fw2", "alarm")
    with gate.reverting():
        async with gate.write_slot(host.id) as holding:
            assert holding is None
    async with gate.write_slot(host.id) as holding:                       # outside of a way back the alarm holds as before
        assert holding.state == "late_alarm"
    await hold("fw2", "operation")
    with gate.reverting():
        async with gate.write_slot(host.id) as holding:
            assert holding.state == "queued"


# ── the other direction: a guarded change waits for what is under way ───────────────────────────────────────────────

async def _starts(profile):
    async with SessionLocal() as db:
        return await service.create_operation(db, profile=profile, change=ADD, actor="tester")


async def test_a_guarded_change_waits_for_a_delete_that_is_still_under_way(client, respx_mock):
    """The firewall the delete is finished with has no request in flight and no open row: only the global write lock keeps a
    guarded change from starting while OPNexus is still working."""
    fleet, _ids, object_id = await setup(client, respx_mock, RULE, count=2)
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/rules/{object_id}/confirm")).status_code in (200, 204)
    profile = await make_profile(await host_named("fw2"))
    slow = hold_until(1)
    fleet.hooks[("fw1", "del")] = slow
    fleet.calls.clear()
    deleting = asyncio.create_task(client.delete(f"/api/rules/{object_id}"))
    await asyncio.wait_for(slow.all_in.wait(), 10)
    for _ in range(100):
        if ("fw2", "apply") in fleet.writes("fw2"):
            break
        await asyncio.sleep(0.05)
    assert ("fw2", "apply") in fleet.writes("fw2")                       # fw2 is done, fw1 is not
    starting = asyncio.create_task(_starts(profile))
    await asyncio.sleep(1)
    assert not starting.done()
    slow.release()
    assert (await deleting).status_code == 204
    op = await asyncio.wait_for(starting, 10)
    assert op.holds_lock


async def test_a_rollout_step_waits_for_the_write_lock_without_blocking_the_engine(respx_mock):
    FakePlugin(respx_mock, host="fw1")
    FakePlugin(respx_mock, host="fw2")
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    p1, p2 = await make_profile(h1), await make_profile(h2)
    async with SessionLocal() as db:
        rollout = await service.create_rollout(db, name="two", actor="admin", request_key=None, steps=[
            {"profile_id": str(p1.id), "change": ADD}, {"profile_id": str(p2.id), "change": ADD}])
    async with SessionLocal() as db:
        first = await db.scalar(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == rollout.id))

    async def steps():
        async with SessionLocal() as db:
            ro = await db.get(GuardedChangeRollout, rollout.id)
            ops = (await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == rollout.id))).all()
        return ro, ops

    async with SessionLocal() as db:
        await db.commit()
        async with write_lock.held(db):                              # a push is under way
            done = await asyncio.wait_for(asyncio.create_task(run(first.id)), 30)    # the engine (a task of its own) is not stuck
            assert done.outcome == "confirmed"
            ro, ops = await steps()
            assert (ro.status, ro.current, len(ops)) == ("running", 0, 1)
    async with SessionLocal() as db:
        op = await db.get(GuardedChangeOperation, first.id)
        await asyncio.wait_for(gc_engine.advance_rollout(db, op), 30)
    ro, ops = await steps()
    assert (ro.status, ro.current, len(ops)) == ("running", 1, 2), ro.stop_reason


# ── the locks do not need the request pool ──────────────────────────────────────────────────────────────────────────

async def test_the_write_slot_does_not_need_a_request_pool_connection(respx_mock):
    host = await make_host()
    from app.services.guarded_change import remote_lock
    remote_lock._installation = None                    # the first write of a process also looks up the installation id
    taken = []
    try:
        for _ in range(engine.pool.size() + engine.pool._max_overflow):
            taken.append(await engine.connect())

        async def write():
            async with gate.write_slot(host.id) as holding:
                assert holding is None
                assert await remote_lock.installation_id()

        await asyncio.wait_for(write(), 10)
    finally:
        for conn in taken:
            await conn.close()
