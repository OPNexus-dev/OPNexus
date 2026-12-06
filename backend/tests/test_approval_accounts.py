"""R18 (A4): who may decide, and what happens to open requests when an account changes: T13 and T14 of DESIGN-APPROVAL 11."""
import uuid

import pytest
from sqlalchemy import select, update

from app.database import SessionLocal
from app.models.approval import ApprovalItem, ApprovalRequest
from app.models.user import AdminUser
from tests.approval_support import set_mode
from tests.approval_flow_support import (PW, ask, ask_ok, audit_of, code_of, demote_other_admins, deploy_call, gate_rules, login, login_with_token,
                                         make_user, mock_deploy, preview_token, row_of, simple_world, user_id)
from tests.test_approval_execute import _deployments


@pytest.fixture
async def world(client, respx_mock, monkeypatch):
    gate_rules(monkeypatch)
    await demote_other_admins(client)
    return await simple_world(client, respx_mock)


@pytest.fixture
async def op(client):
    await make_user(client, "op1", "operator")
    return await login("op1")


async def _set_self(allow: bool):
    await set_mode("all", allow_self_approval=allow)


# ── T13: nobody approves their own request ───────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_self_approval_refused(client, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    made = await ask_ok(client, deploy_call(world["rule"]))                         # everyone asks, administrators too
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 403 and code_of(resp) == "APPROVAL_SELF_FORBIDDEN"
    assert (await row_of(made["id"])).status == "open" and add.call_count == 0 and not await _deployments(world["rule"])
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert detail["can_decide"] is False and detail["cannot_decide"] == "own_request"
    assert (await client.get("/api/approvals/summary")).json()["waiting_for_me"] == 0


@pytest.mark.asyncio
async def test_self_approval_single_approver_needs_setting(client, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await _set_self(False)
    off = await ask_ok(client, deploy_call(world["rule"]))
    assert (await client.post(f"/api/approvals/{off['id']}/approve")).status_code == 403          # the only approver, setting off
    await _set_self(True)
    detail = (await client.get(f"/api/approvals/{off['id']}")).json()
    assert detail["can_decide"] is True
    assert (await client.get("/api/approvals/summary")).json()["waiting_for_me"] == 1
    done = await client.post(f"/api/approvals/{off['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["self_approved"] is True and add.call_count == 1
    assert [e.details["self_approved"] for e in await audit_of("approve", status="started")] == [True]
    async with SessionLocal() as db:
        from app.models.audit import AuditEvent
        pending = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "rule", AuditEvent.status == "pending"))).all()
    assert pending[0].details["approval"]["self_approved"] is True and pending[0].details["approval"]["requested_by"] == "admin"


@pytest.mark.asyncio
async def test_self_approval_stops_with_second_approver(client, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await _set_self(True)
    made = await ask_ok(client, deploy_call(world["rule"]))
    second = await make_user(client, "boss2", "admin")                                 # a second account that may decide: the exception is over
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 403 and code_of(resp) == "APPROVAL_SELF_FORBIDDEN" and add.call_count == 0
    assert (await client.get("/api/settings/approvals")).json()["approver_accounts"] == 2
    assert (await client.delete(f"/api/users/{second}")).status_code == 204                 # and back again when the second one is gone
    assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200


@pytest.mark.asyncio
async def test_an_account_of_a_custom_role_that_may_decide_counts_as_a_second_approver(client, world):
    await _set_self(True)
    made = await ask_ok(client, deploy_call(world["rule"]))
    role = await client.post("/api/roles", json={"name": "deciders", "permissions": ["approvals.read", "approvals.decide", "policy.read", "policy.deploy"]})
    await make_user(client, "decider", role.json()["key"])
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 403 and code_of(resp) == "APPROVAL_SELF_FORBIDDEN"


@pytest.mark.asyncio
async def test_token_request_counts_as_own(client, world, respx_mock):
    """A request made with a token is the account's own: the account cannot approve it by sitting in a browser (accounts are compared, not tokens)."""
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await _set_self(False)
    await make_user(client, "boss2", "admin")
    browser, api, _ = await login_with_token("boss2", "admin")
    made = await api.post("/api/approvals", json={"call": deploy_call(world["rule"]), "comment": "from a script"})
    assert made.status_code == 201 and made.json()["requested_via_token"] is True
    resp = await browser.post(f"/api/approvals/{made.json()['id']}/approve")
    assert resp.status_code == 403 and code_of(resp) == "APPROVAL_SELF_FORBIDDEN" and add.call_count == 0
    assert (await client.post(f"/api/approvals/{made.json()['id']}/approve")).status_code == 200      # the other administrator may


@pytest.mark.asyncio
async def test_rejecting_your_own_request_is_allowed(client, world):
    await _set_self(False)
    made = await ask_ok(client, deploy_call(world["rule"]))
    assert (await client.post(f"/api/approvals/{made['id']}/reject", json={"comment": "changed my mind"})).status_code == 200


# ── T14: the account changed between the request and the decision ────────────────────────────────────────────────────────────

async def _open_ids():
    async with SessionLocal() as db:
        return [str(i) for i in (await db.scalars(select(ApprovalRequest.id).where(ApprovalRequest.status == "open"))).all()]


@pytest.mark.asyncio
async def test_requester_deleted_withdraws(client, op, world):
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    assert (await client.delete(f"/api/users/{await user_id('op1')}")).status_code == 204
    row = await row_of(made["id"])
    assert row.status == "withdrawn" and row.close_reason == "requester_changed"
    assert [e.status for e in await audit_of("withdraw") if e.entity_id == made["id"]] == ["success"]
    async with SessionLocal() as db:
        assert not (await db.scalars(select(ApprovalItem).where(ApprovalItem.active))).all()


@pytest.mark.asyncio
async def test_a_request_whose_requester_vanished_without_the_hook_is_refused_and_withdrawn(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    async with SessionLocal() as db:
        await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(made["id"])).values(requested_by_id=None))
        await db.commit()                                                                  # what the foreign key does on a delete behind our back
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_REQUESTER_INVALID"
    row = await row_of(made["id"])
    assert row.status == "withdrawn" and row.close_reason == "requester_changed" and add.call_count == 0


@pytest.mark.asyncio
async def test_requester_reset_withdraws(client, op, world):
    await set_mode("all")
    for what, body in (("reset-password", {"new_password": "a-completely-new-pass-1"}), ("reset-2fa", None)):
        await make_user(client, "op1", "operator")
        made = await ask_ok(await login("op1"), deploy_call(world["rule"]))
        resp = await client.post(f"/api/users/{await user_id('op1')}/{what}", **({"json": body} if body else {}))
        assert resp.status_code == 200, resp.text
        row = await row_of(made["id"])
        assert row.status == "withdrawn" and row.close_reason == "account_reset", what


@pytest.mark.asyncio
async def test_requester_reset_on_the_command_line_withdraws(client, op, world):
    from app import reset_2fa, reset_password
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    assert await reset_2fa.main("op1") == 0
    assert (await row_of(made["id"])).close_reason == "account_reset"
    await make_user(client, "op1", "operator")
    made = await ask_ok(await login("op1"), deploy_call(world["rule"]))
    assert await reset_password.main("op1") == 0
    assert (await row_of(made["id"])).close_reason == "account_reset"
    assert (await audit_of("withdraw"))[-1].actor == "system:accounts"


@pytest.mark.asyncio
async def test_requester_role_lost_withdraws(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    # a change that keeps the rights keeps the request
    assert (await client.patch(f"/api/users/{await user_id('op1')}/role", json={"role": "admin"})).status_code == 200
    assert (await row_of(made["id"])).status == "open"
    assert (await client.patch(f"/api/users/{await user_id('op1')}/role", json={"role": "read_only"})).status_code == 200
    row = await row_of(made["id"])
    assert row.status == "withdrawn" and row.close_reason == "requester_changed" and add.call_count == 0


@pytest.mark.asyncio
async def test_requester_who_lost_the_write_right_through_a_custom_role_is_refused_and_withdrawn(client, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    role = await client.post("/api/roles", json={"name": "writers", "permissions": ["approvals.read", "approvals.request", "policy.read", "policy.write"]})
    key = role.json()["key"]
    await make_user(client, "writer", key)
    made = await ask_ok(await login("writer"), deploy_call(world["rule"]))
    changed = await client.put(f"/api/roles/{key}", json={"name": "writers", "description": "", "permissions": ["approvals.read", "approvals.request", "policy.read"]})
    assert changed.status_code == 200, changed.text
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_REQUESTER_INVALID"
    assert (await row_of(made["id"])).close_reason == "requester_changed" and add.call_count == 0


@pytest.mark.asyncio
async def test_token_revoked_withdraws(client, world):
    await set_mode("all")
    await make_user(client, "op1", "operator")
    browser, api, token_id = await login_with_token("op1", "deploy")
    by_token = (await api.post("/api/approvals", json={"call": deploy_call(world["rule"]), "comment": "script"})).json()
    assert (await browser.delete(f"/api/tokens/{token_id}")).status_code == 204
    row = await row_of(by_token["id"])
    assert row.status == "withdrawn" and row.close_reason == "token_revoked"


@pytest.mark.asyncio
async def test_revoking_a_token_leaves_the_requests_made_in_the_browser(client, world, respx_mock):
    await set_mode("all")
    second = await simple_world(client, respx_mock, host_name="fw2")
    await make_user(client, "op1", "operator")
    browser, api, token_id = await login_with_token("op1", "deploy")
    by_token = (await api.post("/api/approvals", json={"call": deploy_call(world["rule"]), "comment": "script"})).json()
    by_browser = (await browser.post("/api/approvals", json={"call": deploy_call(second["rule"]), "comment": "me"})).json()
    assert (await browser.delete(f"/api/tokens/{token_id}")).status_code == 204
    assert (await row_of(by_token["id"])).status == "withdrawn" and (await row_of(by_browser["id"])).status == "open"


@pytest.mark.asyncio
async def test_a_changed_password_revokes_the_tokens_and_what_they_asked_for(client, world):
    await set_mode("all")
    await make_user(client, "op1", "operator")
    browser, api, _ = await login_with_token("op1", "deploy")
    made = (await api.post("/api/approvals", json={"call": deploy_call(world["rule"]), "comment": "script"})).json()
    changed = await browser.post("/api/auth/change-password", json={"current_password": PW, "new_password": "another-password-9876"})
    assert changed.status_code == 200, changed.text
    row = await row_of(made["id"])
    assert row.status == "withdrawn" and row.close_reason == "token_revoked"


@pytest.mark.asyncio
async def test_a_token_that_vanished_without_the_hook_is_refused_at_approval(client, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    await make_user(client, "op1", "operator")
    browser, api, token_id = await login_with_token("op1", "deploy")
    made = (await api.post("/api/approvals", json={"call": deploy_call(world["rule"]), "comment": "script"})).json()
    async with SessionLocal() as db:
        from app.models.api_token import ApiToken
        await db.delete(await db.get(ApiToken, uuid.UUID(token_id)))
        await db.commit()
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_REQUESTER_INVALID"
    assert (await row_of(made["id"])).close_reason == "token_revoked" and add.call_count == 0


@pytest.mark.asyncio
async def test_approver_demoted_before_click(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    await make_user(client, "boss2", "admin")
    boss = await login("boss2")
    assert (await boss.get(f"/api/approvals/{made['id']}")).json()["can_decide"] is True
    assert (await client.patch(f"/api/users/{await user_id('boss2')}/role", json={"role": "operator"})).status_code == 200
    resp = await boss.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 403
    assert (await row_of(made["id"])).status == "open" and add.call_count == 0
    assert (await boss.get(f"/api/approvals/{made['id']}")).json()["can_decide"] is False


@pytest.mark.asyncio
async def test_the_sweeper_withdraws_when_the_requester_lost_the_right_without_a_hook(client, op, world):
    from app.services import approval_service
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    async with SessionLocal() as db:
        await db.execute(update(AdminUser).where(AdminUser.username == "op1").values(role="read_only"))
        await db.commit()
    async with SessionLocal() as db:
        assert (await approval_service.sweep(db, force=True))["withdrawn"] == 1
    assert (await row_of(made["id"])).close_reason == "requester_changed"
