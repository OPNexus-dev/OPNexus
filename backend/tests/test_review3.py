"""Third review of 1.48 (REVIEW-3, 2026-12-27): F1 an expired block leaves every firewall, F2 nobody waits for one firewall
while holding everybody up, F3 a self-test disturbs no automatic revert."""
import asyncio
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select, text, update

from app.database import SessionLocal
from app.models.alias_deployment import AliasDeployment
from app.models.blocklist import BlocklistSettings
from app.models.guarded_change import GuardedChangeGuiWrite, GuardedChangeOperation, GuardedChangeRollout
from app.models.user import AdminUser
from app.services import blocklist_service, notification_checks, write_lock
from app.services.alias_deploy_service import lift_on_host, sweep_expired_alias_deployments
from app.services.guarded_change import engine as gc_engine, gate, service
from tests import test_blocklist as bl
from tests.test_blocklist import _no_wait  # noqa: F401
from tests.test_deploy_parallel import KINDS, backdate, limit as parallel_limit, rows, setup
from tests.test_guarded_change import ADD, FakePlugin, make_host, make_profile, run, start
from tests.test_guarded_change_parallel_gate import changing, hold, host_named
from tests.test_rules import _create_host

OTHER = "8.8.4.4"
SET_URL, APPLY_URL = f"{bl.FW}/api/firewall/alias/setItem/u-1", f"{bl.FW}/api/firewall/alias/reconfigure"


# ── F1: an expired block ────────────────────────────────────────────────────────────────────────────────────────────────

async def _pause_over():
    async with SessionLocal() as db:
        row = await db.get(BlocklistSettings, 1)
        past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        row.failures = {host: {**entry, "retry_after": past} for host, entry in row.failures.items()}
        await db.commit()


async def _sweep():
    """Every open confirmation window is over."""
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).where(AliasDeployment.revert_deadline.is_not(None))
                         .values(revert_deadline=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
    async with SessionLocal() as db:
        await sweep_expired_alias_deployments(db)


async def _settings():
    async with SessionLocal() as db:
        return await db.get(BlocklistSettings, 1)


async def _told():
    async with SessionLocal() as db:
        return await notification_checks.check_blocklist_expiry(db)


async def _one_firewall(client, respx_mock):
    bl._firewall(respx_mock)
    _, alias_id = await bl._setup(client)
    fw = bl._Alias(respx_mock)
    await bl._block(client)
    await bl._block(client, OTHER, hours=None)
    await bl._roll_out(client, alias_id)
    return fw, alias_id


def _break(respx_mock, how):
    if how == "http500":
        respx_mock.post(SET_URL).mock(return_value=httpx.Response(500, json={}))
    elif how == "refused":
        respx_mock.post(SET_URL).mock(return_value=httpx.Response(200, json={"result": "failed"}))
    elif how == "connect":
        respx_mock.post(SET_URL).mock(side_effect=httpx.ConnectTimeout("down"))
    elif how == "lost":
        respx_mock.post(SET_URL).mock(side_effect=httpx.ReadTimeout("no answer"))
    elif how == "apply500":
        respx_mock.post(APPLY_URL).mock(return_value=httpx.Response(500, json={}))


@pytest.mark.parametrize("how", ["http500", "refused", "connect", "lost", "apply500", "gc_operation", "gc_alarm"])
async def test_an_expired_block_leaves_the_firewall_after_failed_tries(client, respx_mock, how):
    fw, _alias_id = await _one_firewall(client, respx_mock)
    _break(respx_mock, how)
    if how.startswith("gc_"):
        await hold("fw1", "operation" if how == "gc_operation" else "alarm")
    await bl._make_due(bl.BAD)
    for attempt in range(1, blocklist_service.NOTIFY_AFTER + 1):
        assert await bl._run_job() == ({"expired": [bl.BAD]} if attempt == 1 else {}), attempt
        assert bool(await _told()) is (attempt == blocklist_service.NOTIFY_AFTER), attempt        # after repeated failure, not before
        assert await bl._run_job() == {}                       # paused
        await _sweep()                                         # nothing is armed: the sweeper writes nothing back
        await _pause_over()
    (problem,) = (await _told()).values()
    assert problem["host_name"] == "fw1" and problem["adressen"] == [bl.BAD] and problem["versuche"] == 3
    body = (await client.get("/api/blocklist")).json()
    assert body["hosts"][0]["extra"] == [bl.BAD]               # the page still says the address is blocked there
    # everything is fine again
    fw.set = respx_mock.post(SET_URL).mock(side_effect=fw._write(None))
    respx_mock.post(APPLY_URL).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    async with SessionLocal() as db:
        await db.execute(text("DELETE FROM guarded_change_operations"))
        await db.execute(text("DELETE FROM guarded_change_alerts"))
        await db.commit()
    assert await bl._run_job() == {"hosts": ["fw1"]}
    assert fw.writes[-1] == OTHER
    row = await _settings()
    assert row.expired == [] and row.failures == {} and await _told() == {}
    async with SessionLocal() as db:
        deployment = await db.scalar(select(AliasDeployment))
    assert (deployment.status, deployment.revert_deadline, deployment.last_payload["content"]) == ("success", None, OTHER)


async def _two_firewalls(client, respx_mock):
    bl._firewall(respx_mock)
    hosts = [await _create_host(client, n, f"https://{n}.test") for n in ("fw1", "fw2")]
    content, down, hooks = {}, set(), {}

    def handler(name):
        def answer(request):
            path = request.url.path
            if name in down:
                raise httpx.ConnectTimeout("down", request=request)
            hooked = hooks.get((name, path.rsplit("/", 2)[-2] if "setItem" in path else path.rsplit("/", 1)[-1]))
            if hooked is not None:
                return hooked(request)
            if "/alias/addItem" in path or "/alias/setItem" in path:
                content.setdefault(name, []).append(json.loads(request.content)["alias"]["content"])
                return httpx.Response(200, json={"result": "saved", "uuid": "u-1"})
            if "/alias/reconfigure" in path:
                return httpx.Response(200, json={"status": "ok"})
            if "/alias/searchItem" in path:
                return httpx.Response(200, json={"rows": [{"uuid": "u-1", "name": bl.NAME, "content": content[name][-1]}] if name in content else []})
            if "/alias/getItem" in path:
                return httpx.Response(200, json={"alias": {}})
            return httpx.Response(404, json={})
        return answer
    for n in ("fw1", "fw2"):
        respx_mock.route(url__startswith=f"https://{n}.test/").mock(side_effect=handler(n))
    r = await client.post("/api/blocklist/setup", json={"target_host_ids": [h["id"] for h in hosts]})
    assert r.status_code == 201, r.text
    alias_id = r.json()["alias_id"]
    await bl._block(client)
    await bl._block(client, OTHER, hours=None)
    await bl._roll_out(client, alias_id)
    return content, down, hooks, alias_id, {h["name"]: h["id"] for h in hosts}


async def test_one_unreachable_firewall_does_not_keep_an_expired_block_on_the_others(client, respx_mock):
    content, down, _hooks, _alias_id, ids = await _two_firewalls(client, respx_mock)
    down.add("fw2")
    await bl._make_due(bl.BAD)
    assert await bl._run_job() == {"expired": [bl.BAD], "hosts": ["fw1"]}
    await _sweep()                                              # nobody confirms anything by hand: fw1 keeps it off
    assert content["fw1"][-1] == OTHER
    for _ in range(3):
        await _pause_over()
        assert await bl._run_job() == {}
    assert list(await _told()) == [ids["fw2"]]                  # only the firewall it did not work on
    down.clear()
    await _pause_over()
    assert await bl._run_job() == {"hosts": ["fw2"]}
    assert content["fw1"][-1] == content["fw2"][-1] == OTHER
    assert content["fw1"].count(OTHER) == 1                     # lifted once, never written again, never put back
    assert await _told() == {} and (await _settings()).expired == []


async def test_a_failed_rollout_of_a_person_on_one_firewall_stops_only_that_one(client, respx_mock):
    """A rollback that needs a person used to block the expiry on EVERY firewall."""
    content, _down, _hooks, alias_id, ids = await _two_firewalls(client, respx_mock)
    async with SessionLocal() as db:
        d = await db.scalar(select(AliasDeployment).where(AliasDeployment.host_id == uuid.UUID(ids["fw2"])))
        d.status, d.message, d.previous_payload = "revert_failed", "nope", {**d.last_payload, "content": "192.0.2.9"}
        await db.commit()
    await bl._make_due(bl.BAD)
    for n in range(3):
        assert await bl._run_job() == ({"expired": [bl.BAD], "hosts": ["fw1"]} if n == 0 else {}), n
        await _pause_over()
    assert content["fw1"][-1] == OTHER and content["fw2"] == [f"{bl.BAD}\n{OTHER}"]      # the person's case is not touched
    assert list(await _told()) == [ids["fw2"]] and (await _settings()).expired == [bl.BAD]


async def test_a_lift_that_was_interrupted_is_completed_never_taken_back(client, respx_mock):
    """The process ends between the write and the confirmation: the armed row's way back is the lifted content."""
    fw, alias_id = await _one_firewall(client, respx_mock)
    await bl._make_due(bl.BAD)
    original = blocklist_service._firewall_alias
    calls = []

    async def dies(host):
        calls.append(host)
        if len(calls) == 3:                                     # the read-back after the write (two reads before it)
            raise asyncio.CancelledError()
        return await original(host)
    blocklist_service._firewall_alias = dies
    try:
        with pytest.raises(asyncio.CancelledError):
            await bl._run_job()
    finally:
        blocklist_service._firewall_alias = original
    async with SessionLocal() as db:
        d = await db.scalar(select(AliasDeployment))
    assert d.status == "pending" and d.previous_payload == d.last_payload and d.last_payload["content"] == OTHER
    before = len(fw.writes)
    respx_mock.post(SET_URL).mock(side_effect=httpx.ConnectTimeout("down"))
    await _sweep()                                              # the way back fails too: nothing is known about the firewall
    assert (await _settings()).expired == [bl.BAD]
    fw.set = respx_mock.post(SET_URL).mock(side_effect=fw._write(None))
    assert await bl._run_job() == {"hosts": ["fw1"]}
    assert fw.writes[before:] == [OTHER] and (await _settings()).expired == []


async def test_a_lift_never_adds_anything(client, respx_mock):
    _fw, _alias_id = await _one_firewall(client, respx_mock)
    async with SessionLocal() as db:
        d = await db.scalar(select(AliasDeployment))
        for payload in ({**d.last_payload, "content": d.last_payload["content"] + "\n192.0.2.1"}, {**d.last_payload, "enabled": "0"}):
            with pytest.raises(ValueError):
                await lift_on_host(db, None, d, None, payload)


# ── F2: a start that waits for one firewall ────────────────────────────────────────────────────────────────────────────

async def _gui_write(host_id, seconds=180):
    async with SessionLocal() as db:
        # no GUI session needed for this row. LOCAL: it ends with the commit. A plain SET stayed on the pooled connection (the
        # one that reset it was another), and later tests deleted hosts there without their ON DELETE rules.
        await db.execute(text("SET LOCAL session_replication_role = replica"))
        db.add(GuardedChangeGuiWrite(id=uuid.uuid4(), host_id=host_id, gui_session_id=uuid.uuid4(), method="POST", path="/x",
                                     expires_at=datetime.now(timezone.utc) + timedelta(seconds=seconds)))
        await db.commit()


async def _gui_done():
    async with SessionLocal() as db:
        await db.execute(text("DELETE FROM guarded_change_gui_writes"))
        await db.commit()


async def test_the_engine_loop_goes_on_while_a_rollout_step_cannot_start_yet(respx_mock):
    FakePlugin(respx_mock, host="fw1"); FakePlugin(respx_mock, host="fw2")
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    p1, p2 = await make_profile(h1), await make_profile(h2)
    async with SessionLocal() as db:
        ro = await service.create_rollout(db, name="two", actor="admin", request_key=None, steps=[
            {"profile_id": str(p1.id), "change": ADD}, {"profile_id": str(p2.id), "change": ADD}])
    async with SessionLocal() as db:
        first = await db.scalar(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == ro.id))

    async def state():
        async with SessionLocal() as db:
            found = await db.get(GuardedChangeRollout, ro.id)
            count = len((await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == ro.id))).all())
        return found.status, found.current, count

    async with SessionLocal() as db:                             # the person who started it still exists (step_refusal)
        if not await db.scalar(select(AdminUser).where(AdminUser.username == "admin")):
            db.add(AdminUser(username="admin", password_hash="x", role="admin"))
            await db.commit()
    await _gui_write(h2.id)
    assert (await run(first.id)).outcome == "confirmed"         # the step's own advance does not wait either
    took = time.monotonic()
    await asyncio.wait_for(gc_engine.advance_finished_steps(), 10)
    assert time.monotonic() - took < 2
    assert await state() == ("running", 0, 1)
    await _gui_done()
    async with gate.write_slot(h2.id):                            # a write to the next firewall is under way
        await asyncio.wait_for(gc_engine.advance_finished_steps(), 2)
        assert await state() == ("running", 0, 1)
    async with gate.selftest_marked(h2.id):
        await asyncio.wait_for(gc_engine.advance_finished_steps(), 2)
        assert await state() == ("running", 0, 1)
    await gc_engine.advance_finished_steps()
    assert await state() == ("running", 1, 2)


@pytest.mark.parametrize("what", ["gui write", "gate write", "self-test"])
@pytest.mark.parametrize("kind", KINDS[1:])
async def test_the_revert_of_other_firewalls_does_not_wait_for_a_start_that_waits(client, respx_mock, kind, what):
    fleet, _ids, object_id = await setup(client, respx_mock, kind)
    assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
    await backdate(kind)
    other = await make_host("other")
    FakePlugin(respx_mock, host="other")
    prof = await make_profile(other)
    release = asyncio.Event()

    async def busy():
        if what == "gui write":
            await _gui_write(other.id)
            await release.wait()
            await _gui_done()
        else:
            async with (gate.write_slot(other.id) if what == "gate write" else gate.selftest_marked(other.id)):
                await release.wait()
    holding = asyncio.create_task(busy())
    await asyncio.sleep(0.3)
    starting = asyncio.create_task(start(prof))
    await asyncio.sleep(0.7)
    assert not starting.done()                                   # it waits for its firewall ...

    async def sweep():
        async with SessionLocal() as db:
            await kind.sweep(db)
    await asyncio.wait_for(sweep(), 3)                           # ... and holds nobody else up
    assert await rows(kind, object_id) == {}
    release.set()
    await holding
    assert (await asyncio.wait_for(starting, 10)).holds_lock


async def test_a_linked_start_waits_without_the_write_lock(respx_mock, gc_experimental):
    FakePlugin(respx_mock, host="fw1"); FakePlugin(respx_mock, host="fw2")
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    p1, p2 = await make_profile(h1), await make_profile(h2)
    async with gate.write_slot(h2.id):
        async def both():
            async with SessionLocal() as db:
                return await service.create_rollout(db, name="pair", actor="admin", request_key=None, mode="linked", steps=[
                    {"profile_id": str(p1.id), "change": ADD}, {"profile_id": str(p2.id), "change": ADD}])
        starting = asyncio.create_task(both())
        await asyncio.sleep(0.7)
        assert not starting.done()
        async with SessionLocal() as db:
            async with write_lock.held(db):                      # free: the waiting start does not keep it
                pass
    assert (await asyncio.wait_for(starting, 10)).status == "running"


# ── F3: the self-test ──────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("parallel", [1, 4])
@pytest.mark.parametrize("kind", KINDS)
async def test_an_automatic_revert_passes_a_running_selftest(client, respx_mock, monkeypatch, kind, parallel):
    parallel_limit(monkeypatch, parallel)
    fleet, _ids, object_id = await setup(client, respx_mock, kind)
    assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
    host = await host_named("fw2")
    refused = await client.post(f"/api/guarded-change/hosts/{host.id}/selftest", json={"source_iface": "vtnet1"})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "GUARDED_CHANGE_HOST_BUSY", refused.text    # a confirmation is open
    await backdate(kind)
    fleet.calls.clear()
    async with gate.selftest_marked(host.id):                    # should one run all the same: the way back passes it
        async with SessionLocal() as db:
            await asyncio.wait_for(kind.sweep(db), 10)
        assert await rows(kind, object_id) == {}
        assert [a for _h, a in fleet.writes("fw2")] == ["del", "apply"]
        fleet.calls.clear()                                      # a NEW change is refused at once, the others get it
        resp = await asyncio.wait_for(client.post(f"{kind.url}/{object_id}/deploy"), 10)
        assert resp.status_code in (200, 423), resp.text
        assert changing(fleet, "fw2") == [] and fleet.writes("fw1")
        found = await rows(kind, object_id)
        assert "Selbsttest" in found["fw2"].message and found["fw2"].revert_deadline is None


async def test_a_selftest_holds_neither_the_slot_nor_the_write_lock(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    running, release = asyncio.Event(), asyncio.Event()

    async def selftest(req):
        running.set()
        await release.wait()
        return httpx.Response(200, json={"status": "ok", "selftest": {"passed": True}})
    respx_mock.post("https://fw1.test/api/guardedchange/service/selftest").mock(side_effect=selftest)
    url = f"/api/guarded-change/hosts/{host.id}/selftest"
    test = asyncio.create_task(client.post(url, json={"source_iface": "vtnet1"}))
    await asyncio.wait_for(running.wait(), 10)
    async with SessionLocal() as db:
        assert await gate.try_take_exclusive(db, host.id)        # not held for the minutes the test takes
        assert (await gate.holder(db, host.id)).state == "selftest"
        await db.rollback()
    async with SessionLocal() as db:
        async with write_lock.held(db):
            async with gate.write_slot(host.id) as holding:      # refused at once, nobody waits
                assert holding.state == "selftest" and gate.lock_params(holding)["kind"] == "selftest"
            with gate.reverting():
                async with gate.write_slot(host.id) as holding:
                    assert holding is None
    release.set()
    assert (await test).status_code == 200
    async with gate.write_slot(host.id) as holding:
        assert holding is None
