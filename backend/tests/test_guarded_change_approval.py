"""Guarded Change Beta B5.2: starting a guarded change is under the four-eyes duty of 1.43 like every other change of a firewall.

The start is host-scoped (POST /api/guarded-change/hosts/{host_id}/operations) and in the approval register as ``guarded_change.start``: with
the duty on, an account that may not decide gets APPROVAL_REQUIRED and can file the call as a request; the approver's run of the stored
call starts the operation. The approval is bound to the profile's test content and the change (a profile edited afterwards makes it
stale). A rollout over several firewalls cannot be one request: it is refused with can_request false while the duty applies."""
import uuid

import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.guarded_change import GuardedChangeOperation, GuardedChangeProfile
from tests.approval_flow_support import ask, ask_ok, code_of, login, make_user, row_of
from tests.approval_support import set_mode
from tests.test_guarded_change import ADD, FakePlugin, make_host, make_profile


@pytest.fixture
async def world(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    prof = await make_profile(host)
    return {"host": host, "profile": prof}


@pytest.fixture
async def op(client):
    await make_user(client, "scop1", "operator")
    return await login("scop1")


def _call(world, change=ADD, key=None):
    return {"method": "POST", "path": f"/api/guarded-change/hosts/{world['host'].id}/operations",
            "body": {"profile_id": str(world["profile"].id), "change": change, **({"request_key": key} if key else {})}}


async def _ops():
    async with SessionLocal() as db:
        return list((await db.scalars(select(GuardedChangeOperation))).all())


@pytest.mark.asyncio
async def test_without_the_duty_the_operation_starts_at_once(client, op, world):
    await set_mode("off")
    r = await op.post(_call(world)["path"], json=_call(world)["body"])
    assert r.status_code == 200, r.text
    assert r.json()["host_name"] == "fw1" and len(await _ops()) == 1


@pytest.mark.asyncio
async def test_with_the_duty_the_start_is_refused_requested_and_started_by_the_approver(client, op, world):
    await set_mode("all")
    r = await op.post(_call(world)["path"], json=_call(world)["body"])
    assert r.status_code == 409 and code_of(r) == "APPROVAL_REQUIRED", r.text
    params = r.json()["detail"]["params"]
    assert params["route_key"] == "guarded_change.start" and params["can_request"] is True and await _ops() == []
    made = await ask_ok(op, _call(world))
    row = await row_of(made["id"])
    assert row.call_body["profile_id"] == str(world["profile"].id) and row.call_body["change"]["op"] == "add"
    done = await client.post(f"/api/approvals/{made['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed", done.text
    ops = await _ops()
    assert len(ops) == 1 and ops[0].host_id == world["host"].id and ops[0].change["op"] == "add"


@pytest.mark.asyncio
async def test_a_profile_edited_after_the_request_makes_the_approval_stale(client, op, world):
    await set_mode("all")
    made = await ask_ok(op, _call(world))
    async with SessionLocal() as db:
        p = await db.get(GuardedChangeProfile, world["profile"].id)
        p.window_seconds = 600                                   # other test content than what was approved
        await db.commit()
    r = await client.post(f"/api/approvals/{made['id']}/approve")
    assert r.status_code == 409 and code_of(r) == "APPROVAL_STALE" and await _ops() == []


@pytest.mark.asyncio
async def test_a_request_validates_the_change_like_the_endpoint(client, op, world):
    await set_mode("all")
    for change in ({"op": "explode"}, {"type": "route", "op": "add", "route": {"network": "0.0.0.0/0", "gateway": "G"}}, "x"):
        r = await ask(op, _call(world, change=change))
        assert r.status_code == 422 and code_of(r) == "APPROVAL_CALL_INVALID", (change, r.text)


@pytest.mark.asyncio
async def test_a_rollout_cannot_be_one_request_and_is_refused_while_the_duty_applies(client, op, world):
    await set_mode("all")
    r = await op.post("/api/guarded-change/rollouts", json={"name": "r", "steps": [{"profile_id": str(world["profile"].id), "change": ADD}]})
    assert r.status_code == 409 and code_of(r) == "APPROVAL_REQUIRED"
    assert r.json()["detail"]["params"]["can_request"] is False and await _ops() == []


@pytest.mark.asyncio
async def test_a_profile_of_another_firewall_is_refused(client, world):
    other = await make_host("fw2")
    await set_mode("off")
    r = await client.post(f"/api/guarded-change/hosts/{other.id}/operations", json={"profile_id": str(world["profile"].id), "change": ADD})
    assert r.status_code == 404 and await _ops() == []


@pytest.mark.asyncio
async def test_the_old_unscoped_start_route_is_gone(client, world):
    r = await client.post("/api/guarded-change/operations", json={"profile_id": str(world["profile"].id), "change": ADD})
    assert r.status_code in (404, 405) and await _ops() == []
