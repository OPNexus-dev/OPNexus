"""The write lock and the request pool (1.48 review D1, D4, D5).

Requests that wait in ``policy_lock`` keep their pool connection (5 + 10). The holder of the lock must get through without the pool,
must stop when its lock connection is gone, and a confirmation must wait for it and judge what is there afterwards."""
import asyncio
import contextvars
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text

from app.database import AppSession, SessionLocal, engine
from app.models.host import OpnsenseHost
from app.services import audit_service, baseline_fix_service
from app.services.policy_service import policy_lock
from app.services.rule_deploy_service import sweep_expired_deployments
from tests.test_deploy_parallel import RULE, change, gate, limit, lock_is_free, rows, setup

WAITERS = 18      # more than the pool holds


async def _queue_of_waiters(client, object_id):
    """Previews take ``policy_lock``: each one holds a pool connection while it waits. (A context of its own, as a request of a server has.)"""
    tasks = [asyncio.create_task(client.get(f"/api/rules/{object_id}/preview"), context=contextvars.Context()) for _ in range(WAITERS)]
    for _ in range(100):
        await asyncio.sleep(0.1)
        if engine.pool.checkedout() >= engine.pool.size() + engine.pool._max_overflow:  # noqa: SLF001
            return tasks
    raise AssertionError("the pool did not fill up")


@pytest.mark.parametrize("phase", ["add", "apply"])
@pytest.mark.parametrize("value", [8, 1])
async def test_a_full_queue_at_the_lock_does_not_starve_a_rollout(client, respx_mock, monkeypatch, value, phase):
    limit(monkeypatch, value)
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    g = gate(3 if value > 1 else 1)
    for name in fleet.names:
        fleet.hooks[(name, phase)] = g
    run = asyncio.create_task(client.post(f"/api/rules/{object_id}/deploy"))
    await asyncio.wait_for(g.all_in.wait(), 10)
    previews = await _queue_of_waiters(client, object_id)
    g.release()
    response = await asyncio.wait_for(run, 20)          # the pool timeout is 30 s
    assert response.status_code == 200, response.text
    state = await rows(RULE, object_id)
    assert {(r.status, r.opnsense_rule_uuid is not None, r.revert_deadline is not None) for r in state.values()} == {("pending", True, True)}
    assert sorted(w for w in fleet.writes() if w[1] == "apply") == [(n, "apply") for n in fleet.names]
    assert {r.status_code for r in await asyncio.wait_for(asyncio.gather(*previews), 20)} == {200}


@pytest.mark.parametrize("value", [8, 1])
async def test_a_full_queue_at_the_lock_does_not_starve_the_revert_sweep(client, respx_mock, monkeypatch, value):
    limit(monkeypatch, value)
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    async with SessionLocal() as db:
        await db.execute(text("UPDATE rule_deployments SET revert_deadline = now() - interval '1 minute'"))
        await db.commit()
    g = gate(3 if value > 1 else 1)
    for name in fleet.names:
        fleet.hooks[(name, "del")] = g

    async def sweep():
        async with SessionLocal() as db:
            await sweep_expired_deployments(db)

    run = asyncio.create_task(sweep(), context=contextvars.Context())
    await asyncio.wait_for(g.all_in.wait(), 10)
    previews = await _queue_of_waiters(client, object_id)
    g.release()
    await asyncio.wait_for(run, 20)
    assert await rows(RULE, object_id) == {}
    await asyncio.wait_for(asyncio.gather(*previews), 20)


async def test_a_lost_lock_connection_stops_the_push_before_anything_is_applied(client, respx_mock, monkeypatch):
    limit(monkeypatch, 8)
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    g = gate(3)
    for name in fleet.names:
        fleet.hooks[(name, "add")] = g
    run = asyncio.create_task(client.post(f"/api/rules/{object_id}/deploy"))
    await asyncio.wait_for(g.all_in.wait(), 10)
    async with engine.connect() as conn:
        killed = (await conn.execute(text("SELECT pg_terminate_backend(pid) FROM pg_locks "
                                          "WHERE locktype = 'advisory' AND objid = 728194031 AND granted "
                                          "AND database = (SELECT oid FROM pg_database WHERE datname = current_database())"))).all()
    assert len(killed) == 1
    g.release()
    result = (await asyncio.gather(asyncio.wait_for(run, 20), return_exceptions=True))[0]
    assert isinstance(result, BaseException) or result.status_code >= 500
    assert not [w for w in fleet.writes() if w[1] == "apply"]
    state = await rows(RULE, object_id)
    assert {r.status for r in state.values()} == {"revert_failed"}      # the intent: "outcome unknown, check the firewall"
    assert await lock_is_free()


async def _fix_of(dep, *, deployed_at=...):
    """The audit entry a baseline fix writes about the deployment ``dep`` as it is now."""
    fix_id = str(uuid.uuid4())
    action = {"kind": "rule", "deployment_id": str(dep.id)}
    if deployed_at is not ...:
        action["deployed_at"] = deployed_at
    await audit_service.persist(kind="backup", action="baseline.fix", status="ok", entity_id=fix_id, host_id=str(dep.host_id), host_name="fw1",
                                details={"actions": [action]})
    return fix_id


async def _confirm(host_id, fix_id):
    async with SessionLocal() as db:
        return await baseline_fix_service.confirm(db, await db.get(OpnsenseHost, host_id), fix_id)


@pytest.mark.parametrize("recorded", [True, False], ids=["time-recorded", "old-entry"])
@pytest.mark.parametrize("value", [8, 1])
async def test_an_old_fix_does_not_confirm_a_rollout_that_is_running(client, respx_mock, monkeypatch, value, recorded):
    limit(monkeypatch, value)
    fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    dep = (await rows(RULE, object_id))["fw1"]
    fix_id = await _fix_of(dep, **({"deployed_at": dep.deployed_at.isoformat()} if recorded else {}))
    assert (await client.post(f"/api/rules/{object_id}/confirm")).status_code == 200
    await change(RULE, object_id)
    g = gate(1)
    fleet.hooks[("fw1", "set")] = g
    run = asyncio.create_task(client.post(f"/api/rules/{object_id}/deploy"))
    await asyncio.wait_for(g.all_in.wait(), 10)
    confirm = asyncio.create_task(_confirm(dep.host_id, fix_id), context=contextvars.Context())
    await asyncio.sleep(0.5)
    assert not confirm.done()           # it waits for the lock
    g.release()
    assert (await asyncio.wait_for(run, 20)).status_code == 200
    assert (await asyncio.wait_for(confirm, 10))["confirmed"] == 0
    row = (await rows(RULE, object_id))["fw1"]
    assert row.status == "pending" and row.revert_deadline is not None


@pytest.mark.parametrize("recorded", [True, False], ids=["time-recorded", "old-entry"])
async def test_a_fix_confirms_the_write_it_made(client, respx_mock, recorded):
    _fleet, _ids, object_id = await setup(client, respx_mock, RULE)
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    dep = (await rows(RULE, object_id))["fw1"]
    fix_id = await _fix_of(dep, **({"deployed_at": dep.deployed_at.isoformat()} if recorded else {}))
    assert (await _confirm(dep.host_id, fix_id))["confirmed"] == 1


async def test_a_confirmation_between_two_commits_of_a_sequential_push_does_not_disarm_the_revert(client, respx_mock, monkeypatch):
    limit(monkeypatch, 1)
    _fleet, _ids, object_id = await setup(client, respx_mock, RULE, count=1)
    real, done = AppSession.pin, []

    async def pin(db):
        conn = await real(db)
        if not done:                                    # after the intent commit, before the lock is taken again
            done.append(True)
            async with SessionLocal() as other:
                await other.execute(text("UPDATE rule_deployments SET status = 'success', revert_deadline = NULL"))
                await other.commit()
        return conn

    monkeypatch.setattr(AppSession, "pin", pin)
    assert (await client.post(f"/api/rules/{object_id}/deploy")).status_code == 200
    assert done
    row = (await rows(RULE, object_id))["fw1"]
    assert row.status == "pending" and row.revert_deadline is not None
