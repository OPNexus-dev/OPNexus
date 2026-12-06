"""R18 (A4): the threat model of DESIGN-APPROVAL 11 for the requests: T7-T12, T15, T17-T19, T21-T23 (T13/T14 are in test_approval_accounts.py).

Every attack is tried against the real path: a request, an approval and the in-process call with the gate in front of the rule routes."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from app.database import SessionLocal
from app.models.approval import ApprovalRequest
from app.models.audit import AuditEvent
from app.services import approval_service
from tests.approval_support import set_mode
from tests.approval_flow_support import (Tap, ask, ask_ok, audit_of, code_of, deploy_call, gate_rules, login, login_with_token, make_user,
                                         mock_deploy, preview_token, row_of, simple_world, tap, user_id)


@pytest.fixture
async def world(client, respx_mock, monkeypatch):
    gate_rules(monkeypatch)
    return await simple_world(client, respx_mock, rules=2)


@pytest.fixture
async def op(client):
    await make_user(client, "op1", "operator")
    return await login("op1")


async def _asked(client, op, world, index=0) -> dict:
    await set_mode("all")
    rule = world["rules"][index]
    return await ask_ok(op, deploy_call(rule, await preview_token(client, rule)))


def _claim(value: str) -> dict:
    return {"X-OPNexus-Approval": value}


# ── T7: one approval is one roll-out ───────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_approve_twice_second_refused(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200
    again = await client.post(f"/api/approvals/{made['id']}/approve")
    assert again.status_code == 409 and code_of(again) == "APPROVAL_NOT_OPEN" and again.json()["detail"]["params"]["status"] == "executed"
    assert add.call_count == 1


@pytest.mark.asyncio
async def test_claim_reused_after_execution_refused(client, op, world, respx_mock, tap):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200
    replay = await client.post(f"/api/rules/{world['rules'][0]}/deploy", headers=_claim(tap.claim))
    assert replay.status_code == 403 and code_of(replay) == "APPROVAL_CLAIM_INVALID"
    assert add.call_count == 1
    denied = await audit_of("approve", status="denied")
    assert denied and denied[-1].details["reason"] == "not_approved"


@pytest.mark.asyncio
async def test_a_claim_after_the_request_ended_in_any_other_way_is_worthless(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    for end in ("rejected", "withdrawn", "failed", "expired", "stale", "open"):
        async with SessionLocal() as db:
            await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(made["id"])).values(status=end))
            await db.commit()
        resp = await client.post(f"/api/rules/{world['rules'][0]}/deploy", headers=_claim(f"{made['id']}.{'n' * 43}"))
        assert resp.status_code == 403 and code_of(resp) == "APPROVAL_CLAIM_INVALID", end
    assert add.call_count == 0


@pytest.mark.asyncio
async def test_forged_claim_header_refused(client, op, world, respx_mock, tap):
    """While a request is being executed its id is no secret (the approver's own browser knows it): the key is."""
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    refused = []

    async def forge(call, claim, cookie):
        rule = world["rules"][0]
        for header in (f"{made['id']}.{'x' * 43}", f"{made['id']}.", f"{made['id']}", "garbage", f"{uuid.uuid4()}.{claim.split('.')[1]}",
                       f"{made['id']}.{claim.split('.')[1]}.extra", f"{made['id']}.{'y' * 500}"):
            resp = await client.post(f"/api/rules/{rule}/deploy", headers=_claim(header))
            refused.append((resp.status_code, code_of(resp)))
    tap.before = forge
    assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200
    assert refused and set(refused) == {(403, "APPROVAL_CLAIM_INVALID")}
    assert add.call_count == 1                                       # only the real call went out
    assert {e.details["reason"] for e in await audit_of("approve", status="denied")} >= {"wrong_key", "malformed", "not_approved"}


@pytest.mark.asyncio
async def test_a_claim_header_on_the_approve_call_itself_gives_nothing(client, op, world, respx_mock):
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    resp = await client.post(f"/api/approvals/{made['id']}/approve", headers=_claim(f"{made['id']}.{'x' * 43}"))
    assert resp.status_code == 200 and resp.json()["request"]["status"] == "executed"


@pytest.mark.asyncio
async def test_every_approval_gets_its_own_long_random_key(client, op, world, respx_mock, tap):
    mock_deploy(respx_mock, world["base_url"])
    keys = []
    for index in (0, 1):
        made = await _asked(client, op, world, index)
        assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200
        keys.append(tap.claim.split(".")[1])
    assert keys[0] != keys[1] and all(len(k) >= 43 for k in keys)


# ── T8, T9: the claim is for one object and one person ───────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_claim_for_other_object_refused(client, op, world, respx_mock, tap):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world, 0)
    seen = {}

    async def other_rule(call, claim, cookie):
        resp = await client.post(f"/api/rules/{world['rules'][1]}/deploy", headers=_claim(claim))
        seen["code"] = (resp.status_code, code_of(resp))
    tap.before = other_rule
    assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200
    assert seen["code"] == (403, "APPROVAL_CLAIM_INVALID") and add.call_count == 1
    from tests.test_approval_execute import _deployments
    assert await _deployments(world["rules"][1]) == []
    assert (await audit_of("approve", status="denied"))[-1].details["reason"] == "other_object"


@pytest.mark.asyncio
async def test_a_stored_call_swapped_for_another_object_cannot_be_rolled_out(client, op, world, respx_mock, tap):
    """The stored path is read from the database: a call that is not the approved one fails at the gate (the item names the object)."""
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world, 0)
    tap.replace = lambda call: type(call)(call.method, f"/api/rules/{world['rules'][1]}/deploy", call.query, call.body)
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 200 and resp.json()["request"]["status"] == "failed"
    assert resp.json()["result"]["error"]["code"] == "APPROVAL_CLAIM_INVALID" and add.call_count == 0


@pytest.mark.asyncio
async def test_claim_by_other_user_refused(client, op, world, respx_mock, tap):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    await make_user(client, "boss2", "admin")
    other = await login("boss2")
    seen = {}

    async def steal(call, claim, cookie):
        for who, c in (("admin2", other), ("operator", op)):
            resp = await c.post(f"/api/rules/{world['rules'][0]}/deploy", headers=_claim(claim))
            seen[who] = (resp.status_code, code_of(resp))
    tap.before = steal
    assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200
    assert seen == {"admin2": (403, "APPROVAL_CLAIM_INVALID"), "operator": (403, "APPROVAL_CLAIM_INVALID")} and add.call_count == 1


@pytest.mark.asyncio
async def test_nothing_else_can_decide_an_approved_request_while_it_runs(client, op, world, respx_mock, tap):
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    seen = {}

    async def meanwhile(call, claim, cookie):
        reject = await client.post(f"/api/approvals/{made['id']}/reject", json={"comment": "no"})
        approve = await client.post(f"/api/approvals/{made['id']}/approve")
        seen["codes"] = (reject.status_code, code_of(reject), approve.status_code, code_of(approve))
    tap.before = meanwhile
    assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200
    assert seen["codes"] == (409, "APPROVAL_NOT_OPEN", 409, "APPROVAL_NOT_OPEN")


# ── T10: a stored call is not a way to run anything else ─────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_request_for_non_registry_route_refused(client, op, world):
    await set_mode("all")
    for method, path, body in (("PUT", "/api/settings/governance", {"operators_may_deploy": True, "require_deploy_comment": False}),
                               ("POST", "/api/users", {"username": "x", "password": "y" * 12, "role": "admin"}),
                               ("POST", "/api/approvals", {"call": {}}), ("DELETE", f"/api/hosts/{world['host_id']}", None),
                               ("POST", f"/api/approvals/{uuid.uuid4()}/approve", None)):
        resp = await op.post("/api/approvals", json={"call": {"method": method, "path": path, "body": body}, "comment": "x"})
        assert resp.status_code in (422,), (method, path, resp.text)
    assert (await _count()) == 0


async def _count() -> int:
    async with SessionLocal() as db:
        return len((await db.scalars(select(ApprovalRequest.id))).all())


@pytest.mark.asyncio
async def test_request_body_unknown_fields_dropped(client, op, world):
    await set_mode("all")
    call = deploy_call(world["rules"][0], await preview_token(client, world["rules"][0]), acknowledge_management_risk=True,
                       target_host_ids=["x"], __proto__={"a": 1}, comment="mine")
    row = await row_of((await ask_ok(op, call, "the comment"))["id"])
    assert set(row.call_body) == {"preview_token", "comment"} and row.call_body["comment"] == "the comment"


@pytest.mark.asyncio
async def test_a_tampered_stored_call_is_refused_at_approval(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    for values in ({"call_path": f"/api/rules/{world['rules'][0]}/confirm"}, {"call_path": f"/api/rules/{world['rules'][1]}/deploy"},
                   {"route_key": "rules.delete"}, {"call_method": "DELETE"}):
        async with SessionLocal() as db:
            await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(made["id"])).values(**values))
            await db.commit()
        resp = await client.post(f"/api/approvals/{made['id']}/approve")
        assert resp.status_code in (409, 422) and add.call_count == 0, values
        async with SessionLocal() as db:
            await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(made["id"])).values(
                status="open", route_key="rules.deploy", call_method="POST", call_path=f"/api/rules/{world['rules'][0]}/deploy"))
            await db.commit()


# ── T11: no rights by the side door ──────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_requester_needs_area_write(client, op, world):
    await set_mode("all")
    role = await client.post("/api/roles", json={"name": "no-write", "permissions": ["approvals.read", "approvals.request", "policy.read"]})
    await make_user(client, "nowrite", role.json()["key"])
    resp = await ask(await login("nowrite"), deploy_call(world["rules"][0]))
    assert resp.status_code == 403 and resp.json()["detail"]["params"]["permission"] == "policy.write"
    role = await client.post("/api/roles", json={"name": "no-ask", "permissions": ["approvals.read", "policy.read", "policy.write"]})
    await make_user(client, "noask", role.json()["key"])
    resp = await ask(await login("noask"), deploy_call(world["rules"][0]))
    assert resp.status_code == 403 and code_of(resp) in ("PERMISSION_MISSING", "APPROVAL_PERMISSION_MISSING")


@pytest.mark.asyncio
async def test_decide_without_route_permission_refused(client, op, world, respx_mock):
    """A role that may decide but may not roll out what was asked for cannot approve it (the call's own right, 7.1)."""
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    role = await client.post("/api/roles", json={"name": "decide-only", "permissions": ["approvals.read", "approvals.decide", "policy.read"]})
    assert role.status_code == 201, role.text
    await make_user(client, "decideonly", role.json()["key"])
    boss = await login("decideonly")
    resp = await boss.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 403 and code_of(resp) == "APPROVAL_PERMISSION_MISSING" and resp.json()["detail"]["params"]["permission"] == "policy.deploy"
    detail = (await boss.get(f"/api/approvals/{made['id']}")).json()
    assert detail["can_decide"] is False and detail["cannot_decide"] == "permission" and detail["missing_permission"] == "policy.deploy"
    assert (await row_of(made["id"])).status == "open" and add.call_count == 0


# ── T12: deciding is for a person in a browser ───────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_approve_and_reject_session_only(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    await make_user(client, "boss3", "admin")
    browser, api, _ = await login_with_token("boss3", "admin")
    for what, body in (("approve", None), ("reject", {"comment": "no"})):
        resp = await api.post(f"/api/approvals/{made['id']}/{what}", **({"json": body} if body else {}))
        assert resp.status_code == 403 and code_of(resp) == "API_TOKEN_SCOPE_FORBIDDEN", what
    assert (await row_of(made["id"])).status == "open" and add.call_count == 0
    assert (await browser.post(f"/api/approvals/{made['id']}/approve")).status_code == 200      # the same account with a browser may


@pytest.mark.asyncio
async def test_a_token_may_ask_and_withdraw_but_the_duty_holds_for_it(client, op, world):
    await set_mode("all")
    browser, api, _ = await login_with_token("op1", "deploy")
    direct = await api.post(f"/api/rules/{world['rules'][0]}/deploy")
    assert direct.status_code == 409 and code_of(direct) == "APPROVAL_REQUIRED"
    made = await api.post("/api/approvals", json={"call": deploy_call(world["rules"][0]), "comment": "from CI"})
    assert made.status_code == 201 and made.json()["requested_via_token"] is True
    assert (await api.post(f"/api/approvals/{made.json()['id']}/withdraw")).status_code == 200
    reader = await login_with_token("op1", "read")
    assert (await reader[1].post("/api/approvals", json={"call": deploy_call(world["rules"][0]), "comment": "x"})).status_code == 403


def code_of_error(exc) -> str:
    return exc.detail["code"]


@pytest.mark.asyncio
async def test_the_route_table_keeps_approve_and_reject_away_from_tokens_before_the_service_runs(client, op, world, monkeypatch):
    """The first lock (the route table flag ``s``) holds on its own: a token never reaches the service."""
    made = await _asked(client, op, world)
    await make_user(client, "boss4", "admin")
    _, api, _ = await login_with_token("boss4", "admin")
    reached = []

    async def spy(*args, **kwargs):
        reached.append(args)
        raise AssertionError("a token reached the service")
    monkeypatch.setattr(approval_service, "approve", spy)
    monkeypatch.setattr(approval_service, "reject", spy)
    for what, body in (("approve", None), ("reject", {"comment": "no"})):
        resp = await api.post(f"/api/approvals/{made['id']}/{what}", **({"json": body} if body else {}))
        assert resp.status_code == 403, what
    assert reached == []


@pytest.mark.asyncio
async def test_the_service_itself_refuses_a_token_or_a_missing_session(client, op, world, tap):
    made = await _asked(client, op, world)
    async with SessionLocal() as db:
        from app.models.user import AdminUser
        from app.main import app
        admin = await db.get(AdminUser, await user_id("admin"))
        for kwargs in ({"api_token": True, "cookie": "opnexus-session=x"}, {"api_token": False, "cookie": ""}):
            with pytest.raises(Exception) as err:
                await approval_service.approve(db, uuid.UUID(made["id"]), admin, frozenset({"approvals.decide"}), app=app, comment="",
                                               acknowledge_management=False, acknowledge_network=False, **kwargs)
            assert err.value.status_code == 403 and code_of_error(err.value) == "API_TOKEN_SCOPE_FORBIDDEN"
    assert (await row_of(made["id"])).status == "open" and tap.calls == []      # refused before anything was decided or sent


# ── T19: ended or outdated requests cannot be approved ───────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_expired_cannot_be_approved(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    async with SessionLocal() as db:
        await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(made["id"])).values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()                                              # the sweeper has not run: the approval checks by itself
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_EXPIRED"
    assert (await row_of(made["id"])).status == "expired" and add.call_count == 0
    assert [e.action for e in await audit_of("expire")] == ["expire"]


@pytest.mark.asyncio
async def test_stale_cannot_be_approved(client, op, world, respx_mock):
    from tests.approval_flow_support import edit_rule
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    await edit_rule(client, world["rules"][0], description="something else")
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_STALE" and add.call_count == 0


@pytest.mark.asyncio
async def test_a_deleted_object_makes_the_request_stale(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.delete(f"/api/rules/{world['rules'][0]}")).status_code == 204
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_STALE" and add.call_count == 0


# ── T22: only the leader sweeps ──────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_sweeper_leader_only(monkeypatch):
    import asyncio
    from app import leader, main
    calls = []

    async def fake(db, force=False):
        calls.append(1)
        return {}
    monkeypatch.setattr(main.approval_service, "sweep", fake)

    class Follower:
        async def checkpoint(self):
            raise leader.LeadershipLost()
    monkeypatch.setattr(leader, "gate", Follower())

    async def stop(_seconds):
        raise asyncio.CancelledError
    monkeypatch.setattr(main.asyncio, "sleep", stop)      # a loop that does not stop at the gate ends here, not never
    with pytest.raises(leader.LeadershipLost):
        await main._deploy_revert_sweep_loop()
    assert calls == []

    monkeypatch.setattr(leader, "gate", None)           # no gate: a single node or a test, the loop runs
    with pytest.raises(asyncio.CancelledError):
        await main._deploy_revert_sweep_loop()
    assert calls == [1]


@pytest.mark.asyncio
async def test_the_sweeper_does_not_run_more_often_than_every_half_minute(client, op, world):
    await set_mode("all")
    async with SessionLocal() as db:
        first = await approval_service.sweep(db)
        second = await approval_service.sweep(db)
    assert first and not second


# ── T23: every transition is in the audit log ────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_every_transition_audited(client, op, world, respx_mock, monkeypatch):
    from app.services import checked_deploy as rules   # the push of a rule is called from the checked deploy (R22-0)
    mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")

    async def entries(request_id):
        return [(e.action, e.status) for e in await audit_of(kind="approval") if e.entity_id == request_id and e.details.get("route_key")]

    withdrawn = await ask_ok(op, deploy_call(world["rules"][0]))
    await op.post(f"/api/approvals/{withdrawn['id']}/withdraw")
    assert await entries(withdrawn["id"]) == [("request", "success"), ("withdraw", "success")]

    rejected = await ask_ok(op, deploy_call(world["rules"][0]))
    await client.post(f"/api/approvals/{rejected['id']}/reject", json={"comment": "no"})
    assert await entries(rejected["id"]) == [("request", "success"), ("reject", "success")]

    expired = await ask_ok(op, deploy_call(world["rules"][0]))
    async with SessionLocal() as db:
        await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(expired["id"])).values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
    async with SessionLocal() as db:
        await approval_service.sweep(db, force=True)
    assert await entries(expired["id"]) == [("request", "success"), ("expire", "success")]

    refused = await ask_ok(op, deploy_call(world["rules"][0]))
    async with SessionLocal() as db:
        await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(refused["id"])).values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
    await client.post(f"/api/approvals/{refused['id']}/approve")
    assert await entries(refused["id"]) == [("request", "success"), ("expire", "refused")]

    failed = await ask_ok(op, deploy_call(world["rules"][0]))
    real = rules.deploy_rule

    async def boom(*args, **kwargs):
        raise RuntimeError("x")
    monkeypatch.setattr(rules, "deploy_rule", boom)
    await client.post(f"/api/approvals/{failed['id']}/approve")
    monkeypatch.setattr(rules, "deploy_rule", real)
    assert await entries(failed["id"]) == [("request", "success"), ("approve", "started"), ("approve", "failed")]

    stale = await ask_ok(op, deploy_call(world["rules"][0]))
    from tests.approval_flow_support import edit_rule
    await edit_rule(client, world["rules"][0], description="changed")
    await client.post(f"/api/approvals/{stale['id']}/approve")
    assert await entries(stale["id"]) == [("request", "success"), ("stale", "refused")]

    open_again = await ask_ok(op, deploy_call(world["rules"][0]))
    async with SessionLocal() as db:
        from app.models.host_operation import HostOperation
        db.add(HostOperation(host_id=uuid.UUID(world["host_id"]), host_name="fw1", actor="a", action="reboot", status="submitted",
                             expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="x", snapshot={}))
        await db.commit()
    await client.post(f"/api/approvals/{open_again['id']}/approve")
    assert await entries(open_again["id"]) == [("request", "success"), ("approve", "started"), ("approve", "refused")]
    await op.post(f"/api/approvals/{open_again['id']}/withdraw")

    # the off switch (approval_policy.withdraw_open_requests) writes its own entry too
    last = await ask_ok(op, deploy_call(world["rules"][1]))
    assert (await client.put("/api/settings/approvals", json={"mode": "off"})).status_code == 200
    assert await entries(last["id"]) == [("request", "success"), ("withdraw", "accepted")]
