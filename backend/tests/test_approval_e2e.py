"""R18 integration check (chk2): the whole four-eyes path through the REAL gate lines of the routers (A3), the approval service and the
in-process executor (A4), without the ``gate_rules`` stand-in of the package tests.

Duty on for everyone -> an operator deploys a rule -> 409 APPROVAL_REQUIRED -> the operator asks -> the admin approves (the call runs in the
same act with the approver's session) -> the rule is ``pending`` -> the requester confirms -> ``success``; the audit chain is complete.
Variants: the draft changes after the request (``stale``) and self-approval with a second admin around (403)."""
import uuid

import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.rule_deployment import RuleDeployment
from tests.approval_flow_support import (ask_ok, audit_of, code_of, demote_other_admins, deploy_call, edit_rule, login, make_user, mock_deploy,
                                         preview_token, row_of, simple_world)
from tests.approval_support import set_mode


@pytest.fixture
async def world(client, respx_mock):
    await demote_other_admins(client)
    yield await simple_world(client, respx_mock)
    await set_mode("off")


@pytest.fixture
async def op(client):
    await make_user(client, "e2e-op", "operator")
    return await login("e2e-op")


async def _deployments(rule_id):
    async with SessionLocal() as db:
        return list((await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == uuid.UUID(rule_id)))).all())


@pytest.mark.asyncio
async def test_gate_request_approve_pending_confirm_success_and_the_audit_chain(client, op, world, respx_mock):
    add, apply = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")

    # 1. the direct way is refused by the gate that is built into the route, nothing reaches the firewall
    direct = await op.post(f"/api/rules/{world['rule']}/deploy", json={"preview_token": await preview_token(op, world["rule"])})
    assert direct.status_code == 409 and code_of(direct) == "APPROVAL_REQUIRED"
    assert add.call_count == 0 and not await _deployments(world["rule"])

    # 2. the operator asks
    made = await ask_ok(op, deploy_call(world["rule"], await preview_token(op, world["rule"])))
    assert made["status"] == "open" and made["requested_by_name"] == "e2e-op"

    # 3. the admin approves: the stored call runs in the same act, with the session of the approver
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"comment": "ok"})
    assert done.status_code == 200, done.text
    assert done.json()["request"]["status"] == "executed" and done.json()["request"]["self_approved"] is False
    assert add.call_count == 1 and apply.call_count == 1
    (dep,) = await _deployments(world["rule"])
    assert dep.status == "pending" and dep.revert_deadline is not None

    # 4. the requester confirms inside the window
    confirmed = await op.post(f"/api/rules/{world['rule']}/confirm")
    assert confirmed.status_code == 200 and confirmed.json()["deployments"][0]["status"] == "success"
    assert (await _deployments(world["rule"]))[0].status == "success"

    # 5. the audit chain: required (refused) -> request -> approve started -> approve executed; the deployment names both people
    stages = [(e.action, e.status) for e in await audit_of(kind="approval") if e.details.get("route_key")]
    assert stages == [("required", "refused"), ("request", "success"), ("approve", "started"), ("approve", "executed")]
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "rule").order_by(AuditEvent.created_at))).all()
    deployed = [e for e in events if e.details.get("approval")]
    assert deployed, [(e.action, e.status, e.details) for e in events]
    assert all(e.details["approval"] == {"id": made["id"], "requested_by": "e2e-op", "approved_by": "admin", "self_approved": False} for e in deployed)
    assert {e.status for e in deployed} >= {"pending"}
    row = await row_of(made["id"])
    assert row.status == "executed" and row.nonce_hash is None


@pytest.mark.asyncio
async def test_a_draft_changed_after_the_request_is_stale_and_nothing_is_rolled_out(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"], await preview_token(op, world["rule"])))
    await edit_rule(client, world["rule"], destination_port="2222")

    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_STALE"
    assert (await row_of(made["id"])).status == "stale"
    assert add.call_count == 0 and not await _deployments(world["rule"])
    assert [(e.action, e.status) for e in await audit_of("stale")] == [("stale", "refused")]
    again = await client.post(f"/api/approvals/{made['id']}/approve")
    assert again.status_code == 409 and code_of(again) == "APPROVAL_NOT_OPEN"


@pytest.mark.asyncio
async def test_self_approval_is_refused_while_a_second_admin_exists(client, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    await make_user(client, "e2e-adm2", "admin")
    adm2 = await login("e2e-adm2")
    try:
        made = await ask_ok(adm2, deploy_call(world["rule"], await preview_token(adm2, world["rule"])))
        resp = await adm2.post(f"/api/approvals/{made['id']}/approve")
        assert resp.status_code == 403 and code_of(resp) == "APPROVAL_SELF_FORBIDDEN"
        assert (await row_of(made["id"])).status == "open" and add.call_count == 0 and not await _deployments(world["rule"])

        # the other admin may approve it
        other = await client.post(f"/api/approvals/{made['id']}/approve")
        assert other.status_code == 200 and other.json()["request"]["decided_by_name"] == "admin"
        assert add.call_count == 1
    finally:
        for u in (await client.get("/api/users")).json():
            if u["username"] == "e2e-adm2":
                await client.delete(f"/api/users/{u['id']}")
