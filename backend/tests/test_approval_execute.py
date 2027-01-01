"""R18 (A4): approving rolls the stored call out, in the same act, with the approver's session (DESIGN-APPROVAL 4).

The gate lines of the routers are package A3's; here ``gate_rules`` / ``gate_network`` put the gate in front of the same code
(tests/approval_flow_support.py), so the whole path is real: request, approval, in-process call, gate, deploy, confirmation window."""
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select, update

from app.database import SessionLocal
from app.models.approval import ApprovalItem, ApprovalRequest
from app.models.audit import AuditEvent
from app.models.host_operation import HostOperation
from app.models.rule_deployment import RuleDeployment
from app.services import approval_executor as executor, approval_secret_store
from app.services.rule_deploy_service import sweep_expired_deployments
from tests.approval_support import set_mode
from tests.approval_flow_support import (PW, Tap, ask, ask_ok, audit_of, code_of, deploy_call, edit_rule, gate_network, gate_rules, login,
                                         make_user, mock_deploy, preview_token, row_of, simple_world, tap, user_id)


@pytest.fixture
async def world(client, respx_mock, monkeypatch):
    gate_rules(monkeypatch)
    return await simple_world(client, respx_mock)


@pytest.fixture
async def op(client):
    await make_user(client, "op1", "operator")
    return await login("op1")


async def _deployments(rule_id):
    async with SessionLocal() as db:
        return list((await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == uuid.UUID(rule_id)))).all())


async def _asked(client, op, world) -> dict:
    await set_mode("all")
    return await ask_ok(op, deploy_call(world["rule"], await preview_token(client, world["rule"])))


# ── The acceptance flow of the roadmap ───────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_operator_asks_admin_approves_the_rule_is_pending_and_confirming_makes_it_permanent(client, op, world, respx_mock):
    add, apply = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    direct = await op.post(f"/api/rules/{world['rule']}/deploy")
    assert direct.status_code == 409 and code_of(direct) == "APPROVAL_REQUIRED" and add.call_count == 0     # the duty holds for the direct way
    made = await ask_ok(op, deploy_call(world["rule"], await preview_token(client, world["rule"])))

    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"comment": "looks fine"})
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["request"]["status"] == "executed" and body["request"]["decided_by_name"] == "admin" and body["request"]["decision_comment"] == "looks fine"
    assert body["request"]["self_approved"] is False and body["result"]["status_code"] == 200
    assert body["result"]["summary"]["deployments"][0]["status"] == "pending"
    assert add.call_count == 1 and apply.call_count == 1
    (dep,) = await _deployments(world["rule"])
    assert dep.status == "pending" and dep.revert_deadline is not None                               # the confirmation window runs as always

    confirmed = await op.post(f"/api/rules/{world['rule']}/confirm")                                # the requester may confirm
    assert confirmed.status_code == 200 and confirmed.json()["deployments"][0]["status"] == "success"

    row = await row_of(made["id"])
    assert row.status == "executed" and row.nonce_hash is None and row.result["status_code"] == 200
    async with SessionLocal() as db:
        assert not (await db.scalars(select(ApprovalItem).where(ApprovalItem.active))).all()

    # every stage is in the audit log, and the deployment entries say who asked and who approved
    stages = [(e.action, e.status) for e in await audit_of(kind="approval") if e.details.get("route_key")]
    assert stages == [("required", "refused"), ("request", "success"), ("approve", "started"), ("approve", "executed")]
    async with SessionLocal() as db:
        pending = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "rule", AuditEvent.status == "pending"))).all()
    assert pending and pending[0].actor == "admin"
    assert pending[0].details["approval"] == {"id": made["id"], "requested_by": "op1", "approved_by": "admin", "self_approved": False}


@pytest.mark.asyncio
async def test_the_detail_of_an_executed_request_follows_the_confirmation_window(client, op, world, respx_mock):
    """V-01: the stored result says "pending" for ever; what the page reads must say "success" after the confirmation (and again "pending" before)."""
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve", json={})).status_code == 200
    before = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert before["status"] == "executed" and before["result"]["summary"]["deployments"][0]["status"] == "pending"
    assert before["result"]["summary"]["deployments"][0]["revert_deadline"]
    assert (await op.post(f"/api/rules/{world['rule']}/confirm")).status_code == 200
    after = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert after["result"]["summary"]["deployments"][0]["status"] == "success"
    assert after["result"]["status_code"] == 200                                  # the rest of the stored result is untouched
    assert (await row_of(made["id"])).result["summary"]["deployments"][0]["status"] == "success"   # RV23: what the read found out is kept (the rest stays as written)


@pytest.mark.asyncio
async def test_without_the_approval_route_the_stored_call_is_the_same_endpoint(client, op, world, respx_mock, tap):
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200
    call, claim = tap.calls[0]
    assert (call.method, call.path) == ("POST", f"/api/rules/{world['rule']}/deploy")
    assert call.body["comment"] == "please roll this out" and len(call.body["preview_token"]) == 64
    assert claim.startswith(made["id"] + ".") and len(claim.split(".")[1]) >= 40


@pytest.mark.asyncio
async def test_the_key_is_never_stored_and_never_in_the_answer(client, op, world, respx_mock, tap):
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    nonce = tap.claim.split(".")[1]
    assert nonce not in resp.text
    async with SessionLocal() as db:
        dumped = json.dumps((await db.get(ApprovalRequest, uuid.UUID(made["id"]))).__dict__, default=str)
        events = json.dumps([e.details for e in (await db.scalars(select(AuditEvent))).all()], default=str)
    assert nonce not in dumped and nonce not in events
    assert hashlib.sha256(nonce.encode()).hexdigest() not in events


@pytest.mark.asyncio
async def test_a_changed_draft_makes_the_request_stale_and_nothing_reaches_the_firewall(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    await edit_rule(client, world["rule"], destination_port="2222")
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_STALE"
    assert (await row_of(made["id"])).status == "stale" and add.call_count == 0 and not await _deployments(world["rule"])
    assert [e.action for e in await audit_of("stale")] == ["stale"]
    again = await client.post(f"/api/approvals/{made['id']}/approve")
    assert again.status_code == 409 and code_of(again) == "APPROVAL_NOT_OPEN"


@pytest.mark.asyncio
async def test_a_change_between_the_approval_and_the_write_is_caught_by_the_gate_inside_the_endpoint(client, op, world, respx_mock, tap):
    """The fingerprint is checked twice: by the approval and again by the gate under the endpoint's own lock (T6)."""
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)

    async def sneak(call, claim, cookie):
        await edit_rule(client, world["rule"], destination_port="2222")
    tap.before = sneak
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_STALE"
    assert (await row_of(made["id"])).status == "stale" and add.call_count == 0
    assert [(e.action, e.status) for e in await audit_of("stale")] == [("stale", "refused")]


# ── Mapping the answer (table 4.4) ───────────────────────────────────────────────────────────────────────────────────────

def _response(status: int, body=None) -> httpx.Response:
    return httpx.Response(status, json=body) if body is not None else httpx.Response(status)


@pytest.mark.parametrize("status,body,expected", [
    (200, {"deployments": []}, "executed"), (201, {}, "executed"), (204, None, "executed"),
    (409, {"detail": {"code": "APPROVAL_STALE", "params": {}}}, "stale"),
    *[(409, {"detail": {"code": code, "params": {}}}, "open") for code in sorted(executor.RETRYABLE)],
    *[(code, {"detail": {"code": name, "params": {}}}, "open") for code in (401, 403) for name in sorted(executor.MIDDLEWARE_DENIALS)],
    (403, {"detail": {"code": "APPROVAL_CLAIM_INVALID", "params": {}}}, "failed"),          # the gate's own 403 is not a refusal of the middleware
    (409, {"detail": {"code": "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN", "params": {}}}, "failed"),
    (409, {"detail": {"code": "NETWORK_CHANGE_BLOCKED", "params": {}}}, "failed"),
    (422, {"detail": [{"loc": ["body"], "msg": "x"}]}, "failed"), (400, {"detail": "no"}, "failed"),
    (500, {"detail": {"code": "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY", "params": {}}}, "failed"),     # only a 409 is a retry
    (502, None, "failed"),
])
def test_the_answer_of_the_endpoint_decides_the_state_of_the_request(status, body, expected):
    assert executor.classify(_response(status, body)).status == expected


def test_the_result_of_an_approved_baseline_fix_carries_the_fix_id_so_it_can_be_confirmed():
    """live test C, finding 10: the id of the fix was only in the audit entry."""
    body = {"fix_id": "7c2f6a52-0d0f-4c37-9a3a-111111111111", "status": "ok", "results": [{"id": "a1", "kind": "alias", "title": "x", "status": "pending", "deployment_id": "d"}],
            "failed": None, "needs_confirmation": True, "revert_deadline": "2026-12-19T20:00:00+00:00"}
    out = executor.summarise(body)
    assert out["fix_id"] == body["fix_id"] and out["needs_confirmation"] is True and out["revert_deadline"] == body["revert_deadline"]
    assert out["results"] == [{"status": "pending"}] and "deployment_id" not in str(out)


def test_the_retryable_refusals_are_exactly_the_documented_ones():
    """A refusal that is not on this list must never put a request back to open (it may have written something), and one that is must."""
    assert executor.RETRYABLE == {
        "MANAGEMENT_PATH_AT_RISK", "NETWORK_ACK_REQUIRED", "NETWORK_ACK_STALE", "NETWORK_CHANGE_RUNNING", "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY", "OPEN_RESTORE_BLOCKS_DEPLOY",
        "OPEN_CLEANUP_BLOCKS_DEPLOY", "OPEN_ORDER_CHANGE_BLOCKS_DEPLOY", "FIREWALL_HOLDS_UNAPPLIED_CHANGE", "OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN"}


def test_a_bulk_call_in_which_every_rule_was_refused_before_a_write_is_not_executed():
    def results(*codes):
        return {"results": [{"rule_id": str(i), "status": "failed", "error": {"code": c, "params": {}}} for i, c in enumerate(codes)],
                "deployed": 0, "attention": 0, "failed": len(codes), "skipped": 0}
    assert executor.classify(_response(200, results("OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY", "MANAGEMENT_PATH_AT_RISK"))).status == "open"
    assert executor.classify(_response(200, results("APPROVAL_STALE", "APPROVAL_STALE"))).status == "stale"
    assert executor.classify(_response(200, results("OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY", "APPROVAL_STALE"))).status == "executed"
    mixed = results("MANAGEMENT_PATH_AT_RISK")
    mixed["results"].append({"rule_id": "x", "status": "deployed"})
    assert executor.classify(_response(200, mixed)).status == "executed"
    assert executor.classify(_response(200, results("HOST_REQUEST_FAILED"))).status == "executed"          # a failure of one rule is its own result


# ── Nothing is written before a retryable refusal; the request is open again ────────────────────────────────────────────────

async def _open_again(client, resp, made, add, code):
    assert resp.status_code == 409 and code_of(resp) == code, resp.text
    row = await row_of(made["id"])
    assert row.status == "open" and row.nonce_hash is None and row.decided_by_id is None and row.decided_by_name is None
    assert row.result["error"]["code"] == code
    assert add.call_count == 0 and not await _deployments(made["rule"])
    refusals = [e for e in await audit_of("approve", status="refused")]
    assert refusals and refusals[-1].details["code"] == code and refusals[-1].actor == "admin"


@pytest.mark.asyncio
async def test_an_open_host_maintenance_leaves_the_request_open_and_it_can_be_approved_afterwards(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = {**await _asked(client, op, world), "rule": world["rule"]}
    async with SessionLocal() as db:
        operation = HostOperation(host_id=uuid.UUID(world["host_id"]), host_name="fw1", actor="admin", action="reboot", status="submitted",
                                  expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="x", snapshot={})
        db.add(operation)
        await db.commit()
        op_id = operation.id
    await _open_again(client, await client.post(f"/api/approvals/{made['id']}/approve"), made, add, "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY")
    async with SessionLocal() as db:
        await db.execute(update(HostOperation).where(HostOperation.id == op_id).values(status="done"))
        await db.commit()
    done = await client.post(f"/api/approvals/{made['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed" and add.call_count == 1


@pytest.mark.asyncio
async def test_an_open_restore_blocks_the_roll_out_and_leaves_the_request_open(client, op, world, respx_mock):
    from app.models.restore_operation import RestoreOperation
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = {**await _asked(client, op, world), "rule": world["rule"]}
    async with SessionLocal() as db:
        columns = {c.name: c for c in RestoreOperation.__table__.columns}
        values = {"host_id": uuid.UUID(world["host_id"]), "status": "handed_off"}
        for name, column in columns.items():
            if name not in values and not column.nullable and column.default is None and column.server_default is None:
                values[name] = {"String": "x", "JSON": {}, "DateTime": datetime.now(timezone.utc), "Integer": 0, "Boolean": False,
                                "UUID": uuid.uuid4(), "Text": "x"}.get(type(column.type).__name__, "x")
        db.add(RestoreOperation(**values))
        await db.commit()
    await _open_again(client, await client.post(f"/api/approvals/{made['id']}/approve"), made, add, "OPEN_RESTORE_BLOCKS_DEPLOY")


@pytest.mark.asyncio
async def test_an_unsettled_deployment_blocks_the_roll_out_and_leaves_the_request_open(client, op, world, respx_mock):
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = {**await _asked(client, op, world), "rule": world["rule"]}
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=uuid.UUID(world["rule"]), host_id=uuid.UUID(world["host_id"]), status="revert_failed", last_payload={}))
        await db.commit()
    # the fingerprint covers the deployment state, so this is outdated rather than blocked: the request says so and nothing is written
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_STALE" and add.call_count == 0


@pytest.mark.asyncio
async def test_an_open_rule_cleanup_and_an_open_order_change_leave_the_request_open(client, op, world, respx_mock, monkeypatch):
    from app.services import rule_cleanup_service, rule_order_service
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = {**await _asked(client, op, world), "rule": world["rule"]}

    async def yes(*args, **kwargs):
        return True
    monkeypatch.setattr(rule_cleanup_service, "has_open_cleanup", yes)
    await _open_again(client, await client.post(f"/api/approvals/{made['id']}/approve"), made, add, "OPEN_CLEANUP_BLOCKS_DEPLOY")
    monkeypatch.undo()
    gate_rules(monkeypatch)
    monkeypatch.setattr(rule_order_service, "has_open_change", yes)
    await _open_again(client, await client.post(f"/api/approvals/{made['id']}/approve"), made, add, "OPEN_ORDER_CHANGE_BLOCKS_DEPLOY")


# ── R12: the approver gives the acknowledgement ──────────────────────────────────────────────────────────────────────────────

def _blocking_guard(host_name="fw1"):
    async def check(db, rule, hosts, fresh=False):
        return {"risk": "blocks", "hosts": [{"host_id": str(hosts[0].id), "host_name": host_name, "status": "ok", "risk": "blocks", "findings": [
            {"sure": True, "who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "reason": "rule"}]}]}
    return check


@pytest.mark.asyncio
async def test_a_sure_finding_needs_the_acknowledgement_of_the_approver(client, op, world, respx_mock, monkeypatch, tap):
    from app.services import rule_management_guard_service
    add, _ = mock_deploy(respx_mock, world["base_url"])
    monkeypatch.setattr(rule_management_guard_service, "check_rule", _blocking_guard())
    await set_mode("all")
    call = deploy_call(world["rule"], await preview_token(client, world["rule"]), acknowledge_management_risk=True)
    made = {**await ask_ok(op, call), "rule": world["rule"]}
    assert "acknowledge_management_risk" not in (await row_of(made["id"])).call_body                    # the requester cannot give it
    await _open_again(client, await client.post(f"/api/approvals/{made['id']}/approve", json={}), made, add, "MANAGEMENT_PATH_AT_RISK")
    assert tap.calls[-1][0].body.get("acknowledge_management_risk") is None
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"acknowledge_management_risk": True})
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed" and add.call_count == 1
    assert tap.calls[-1][0].body["acknowledge_management_risk"] is True
    async with SessionLocal() as db:
        entries = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "rule", AuditEvent.status == "pending"))).all()
    assert entries[0].details["management_ack"][0]["host"] == "fw1" and entries[0].details["approval"]["approved_by"] == "admin"


# ── Failures and unclear outcomes ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_failure_of_one_firewall_is_a_result_of_the_executed_request(client, op, world, respx_mock):
    respx_mock.post(f"{world['base_url']}/api/firewall/filter/addRule").mock(return_value=httpx.Response(500, json={"result": "failed"}))
    made = await _asked(client, op, world)
    done = await client.post(f"/api/approvals/{made['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed"
    assert done.json()["result"]["summary"]["deployments"][0]["status"] in ("error", "revert_failed")     # the state of the deployment, as always
    assert done.json()["result"]["summary"]["deployments"][0]["message"]                                  # V-03: and the reason the firewall gave, not only "Error"
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert detail["result"]["summary"]["deployments"][0]["message"]


@pytest.mark.asyncio
async def test_another_4xx_makes_the_request_failed_with_the_code_stored(client, op, world, respx_mock, monkeypatch):
    from app.errors import ErrorCode, api_error
    from app.services import checked_deploy as rules   # the push of a rule is called from the checked deploy (R22-0)
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)

    async def refuse(*args, **kwargs):
        raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons="x")
    monkeypatch.setattr(rules, "deploy_rule", refuse)
    done = await client.post(f"/api/approvals/{made['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["status"] == "failed"
    assert done.json()["result"] == {"status_code": 409, "error": {"code": "NETWORK_CHANGE_BLOCKED", "params": {"reasons": "x"}}}
    row = await row_of(made["id"])
    assert row.status == "failed" and row.nonce_hash is None
    (failed,) = await audit_of("approve", status="failed")
    assert failed.details["code"] == "NETWORK_CHANGE_BLOCKED"
    assert (await ask(op, deploy_call(world["rule"]))).status_code == 201                                  # failed frees the object


@pytest.mark.asyncio
async def test_an_error_inside_the_call_is_an_unclear_outcome(client, op, world, respx_mock, monkeypatch):
    from app.services import checked_deploy as rules
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)

    async def boom(*args, **kwargs):
        raise RuntimeError("database gone")
    monkeypatch.setattr(rules, "deploy_rule", boom)
    done = await client.post(f"/api/approvals/{made['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["status"] == "failed"
    assert done.json()["result"]["error"]["code"] == "APPROVAL_OUTCOME_UNKNOWN"


@pytest.mark.asyncio
async def test_the_approvers_session_is_checked_again_when_the_call_is_made(client, op, world, respx_mock, tap):
    """The approver loses the right between the click and the call: the middleware answers 403, the request stays open."""
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = {**await _asked(client, op, world), "rule": world["rule"]}

    async def demote(call, claim, cookie):
        async with SessionLocal() as db:
            from app.models.user import AdminUser
            await db.execute(update(AdminUser).where(AdminUser.username == "admin").values(role="read_only"))
            await db.commit()
    tap.before = demote
    try:
        resp = await client.post(f"/api/approvals/{made['id']}/approve")
        assert resp.status_code == 403
        row = await row_of(made["id"])
        assert row.status == "open" and add.call_count == 0 and row.result["status_code"] == 403
    finally:
        async with SessionLocal() as db:
            from app.models.user import AdminUser
            await db.execute(update(AdminUser).where(AdminUser.username == "admin").values(role="admin"))
            await db.commit()


# ── The way back stays as it was ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_unconfirmed_approved_change_is_reverted_by_the_sweeper_without_any_request(client, op, world, respx_mock):
    mock_deploy(respx_mock, world["base_url"], uuid_="abc-123")
    delete = respx_mock.post(f"{world['base_url']}/api/firewall/filter/delRule/abc-123").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve")).status_code == 200
    async with SessionLocal() as db:
        (dep,) = (await db.scalars(select(RuleDeployment))).all()
        dep.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()
    async with SessionLocal() as db:
        await sweep_expired_deployments(db)
    assert delete.call_count == 1 and not await _deployments(world["rule"])
    assert [r.status for r in (await _all_requests())] == ["executed"]                                    # nothing was asked for the way back


@pytest.mark.asyncio
async def test_retrying_a_rollback_and_confirming_never_need_a_request(client, op, world, respx_mock):
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    await client.post(f"/api/approvals/{made['id']}/approve")
    assert (await op.post(f"/api/rules/{world['rule']}/confirm")).status_code == 200


async def _all_requests():
    async with SessionLocal() as db:
        return list((await db.scalars(select(ApprovalRequest))).all())


# ── Other kinds of call ──────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_bulk_request_rolls_out_every_rule_and_binds_each_one(client, op, respx_mock, monkeypatch):
    gate_rules(monkeypatch)
    world = await simple_world(client, respx_mock, rules=2)
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    tokens = [await preview_token(client, r) for r in world["rules"]]
    call = {"method": "POST", "path": "/api/rules/bulk/deploy", "body": {"items": [{"rule_id": r, "preview_token": t} for r, t in zip(world["rules"], tokens)]}}
    made = await ask_ok(op, call, "both rules, one window")
    assert made["route_key"] == "rules.bulk_deploy" and made["summary"]["params"]["count"] == 2
    assert [(i["object_kind"], i["object_id"], i["action"]) for i in made["items"]] == [("rule", r, "deploy") for r in world["rules"]]
    assert (await row_of(made["id"])).call_body["comment"] == "both rules, one window"
    done = await client.post(f"/api/approvals/{made['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed", done.text
    assert [r["status"] for r in done.json()["result"]["summary"]["results"]] == ["deployed", "deployed"] or add.call_count == 2
    assert add.call_count == 2
    for rule_id in world["rules"]:
        assert [d.status for d in await _deployments(rule_id)] == ["pending"]


@pytest.mark.asyncio
async def test_a_bulk_request_is_stale_when_one_of_its_rules_changed(client, op, respx_mock, monkeypatch):
    gate_rules(monkeypatch)
    world = await simple_world(client, respx_mock, rules=2)
    add, _ = mock_deploy(respx_mock, world["base_url"])
    await set_mode("all")
    call = {"method": "POST", "path": "/api/rules/bulk/deploy", "body": {"items": [{"rule_id": r} for r in world["rules"]]}}
    made = await ask_ok(op, call)
    await edit_rule(client, world["rules"][1], destination_port="2222")
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_STALE" and add.call_count == 0


@pytest.mark.asyncio
async def test_a_bulk_request_may_not_name_a_rule_twice_or_too_many(client, op, respx_mock, monkeypatch):
    gate_rules(monkeypatch)
    world = await simple_world(client, respx_mock, rules=1)
    await set_mode("all")
    twice = {"method": "POST", "path": "/api/rules/bulk/deploy", "body": {"items": [{"rule_id": world["rule"]}, {"rule_id": world["rule"]}]}}
    assert (await ask(op, twice)).status_code == 422
    none = {"method": "POST", "path": "/api/rules/bulk/deploy", "body": {"items": []}}
    assert (await ask(op, none)).status_code == 422
    many = {"method": "POST", "path": "/api/rules/bulk/deploy", "body": {"items": [{"rule_id": str(uuid.uuid4())} for _ in range(51)]}}
    assert (await ask(op, many)).status_code == 422


@pytest.mark.asyncio
async def test_deleting_a_rule_that_is_on_the_firewall_goes_through_the_request(client, op, world, respx_mock):
    mock_deploy(respx_mock, world["base_url"], uuid_="abc-123")
    assert (await client.post(f"/api/rules/{world['rule']}/deploy")).status_code == 200
    assert (await client.post(f"/api/rules/{world['rule']}/confirm")).status_code == 200
    delete = respx_mock.post(f"{world['base_url']}/api/firewall/filter/delRule/abc-123").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    await set_mode("all")
    direct = await op.delete(f"/api/rules/{world['rule']}")
    assert direct.status_code == 409 and code_of(direct) == "APPROVAL_REQUIRED" and delete.call_count == 0
    made = await ask_ok(op, {"method": "DELETE", "path": f"/api/rules/{world['rule']}"})
    assert made["items"][0]["action"] == "delete"
    done = await client.post(f"/api/approvals/{made['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed" and done.json()["result"]["status_code"] == 204
    assert delete.call_count == 1
    assert not [r for r in (await client.get("/api/rules")).json() if r["id"] == world["rule"]]


@pytest.mark.asyncio
async def test_deleting_a_rule_that_is_not_on_any_firewall_needs_no_approval(client, op, world):
    await set_mode("all")
    resp = await ask(op, {"method": "DELETE", "path": f"/api/rules/{world['rule']}"})
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_NOT_APPLICABLE"


# ── A network change: the secret stays out of the database ─────────────────────────────────────────────────────────────────────

NETWORK_FIELDS = {"interface": "lan", "vhid": "7", "password": "carp-secret-pw", "subnet": "10.9.9.1"}


def _network_call(host_id: str) -> dict:
    return {"method": "POST", "path": f"/api/hosts/{host_id}/network/changes", "body": {"kind": "vip", "action": "add", "fields": dict(NETWORK_FIELDS)}}


@pytest.mark.asyncio
async def test_a_network_secret_is_kept_in_a_file_not_in_the_database_and_reaches_the_firewall_call(client, op, world, monkeypatch, tap):
    executed = gate_network(monkeypatch)
    await set_mode("all")
    direct = await op.post(f"/api/hosts/{world['host_id']}/network/changes", json={**_network_call(world["host_id"])["body"], "preview_token": "0" * 64})
    assert direct.status_code == 409 and code_of(direct) == "APPROVAL_REQUIRED"
    made = await ask_ok(op, _network_call(world["host_id"]))
    request_id = uuid.UUID(made["id"])
    row = await row_of(made["id"])
    assert row.call_body["fields"] == {"interface": "lan", "vhid": "7", "subnet": "10.9.9.1"}
    async with SessionLocal() as db:   # nowhere in the database, not in the audit log, not in the preview picture
        dump = json.dumps({"request": (await db.get(ApprovalRequest, request_id)).__dict__, "audit": [e.details for e in (await db.scalars(select(AuditEvent))).all()]}, default=str)
    assert "carp-secret-pw" not in dump and "carp-secret-pw" not in json.dumps(made)
    assert "carp-secret-pw" not in json.dumps((await client.get(f"/api/approvals/{made['id']}")).json())
    assert approval_secret_store.load(request_id) == {"fields": {"password": "carp-secret-pw"}}
    assert oct((approval_secret_store._path(request_id)).stat().st_mode & 0o777) == "0o600"

    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"acknowledge_network_risk": True})
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed", done.text
    assert executed == [{"host": "fw1", "kind": "vip", "action": "add", "fields": NETWORK_FIELDS, "token": executed[0]["token"], "acknowledged": True,
                         "acknowledged_risks": []}]
    assert approval_secret_store.load(request_id) is None                      # gone with the end of the request


@pytest.mark.asyncio
async def test_an_approved_network_change_that_meets_a_running_apply_leaves_the_request_open(client, op, world, monkeypatch):
    """P2-18 review M-A: a blocklist apply on the same firewall holds the lease; the approval is refused before anything is written and the request is
    open again, not failed. (The fake execute takes the real lease first, like ``network_change_service.execute``.)"""
    from types import SimpleNamespace
    from app.services import network_change_service as svc
    executed = gate_network(monkeypatch)
    fake = svc.execute

    async def leased(db, host, *args, **kwargs):
        async with svc.network_lease(host):
            return await fake(db, host, *args, **kwargs)
    monkeypatch.setattr(svc, "execute", leased)
    await set_mode("all")
    made = await ask_ok(op, _network_call(world["host_id"]))
    async with svc.network_lease(SimpleNamespace(id=uuid.UUID(world["host_id"]))):
        busy = await client.post(f"/api/approvals/{made['id']}/approve", json={"acknowledge_network_risk": True})
    assert busy.status_code == 409 and code_of(busy) == "NETWORK_CHANGE_RUNNING", busy.text
    row = await row_of(made["id"])
    assert row.status == "open" and row.nonce_hash is None and row.result["error"]["code"] == "NETWORK_CHANGE_RUNNING" and executed == []
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"acknowledge_network_risk": True})
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed", done.text
    assert len(executed) == 1


@pytest.mark.asyncio
async def test_approved_request_carries_the_approvers_risk_list(client, op, world, monkeypatch):
    """Q7-03: with the network acknowledgement the approver confirms the risks the preview shows NOW; the stored call never holds a list."""
    executed = gate_network(monkeypatch, risks=("hostname_dns", "dhcp_managed_host"))
    await set_mode("all")
    sent = {**_network_call(world["host_id"]), "body": {**_network_call(world["host_id"])["body"], "acknowledge": True, "acknowledged_risks": ["tunable_change"]}}
    made = await ask_ok(op, sent)
    row = await row_of(made["id"])
    assert "acknowledged_risks" not in row.call_body and "acknowledge" not in row.call_body, "the requester cannot give a confirmation"
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"acknowledge_network_risk": True})
    assert done.status_code == 200, done.text
    assert executed[0]["acknowledged"] is True and executed[0]["acknowledged_risks"] == ["dhcp_managed_host", "hostname_dns"]


@pytest.mark.asyncio
async def test_without_the_network_acknowledgement_the_approver_confirms_no_risk(client, op, world, monkeypatch):
    executed = gate_network(monkeypatch, risks=("hostname_dns",))
    await set_mode("all")
    made = await ask_ok(op, _network_call(world["host_id"]))
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={})
    assert done.status_code == 200, done.text
    assert executed[0]["acknowledged"] is False and executed[0]["acknowledged_risks"] is None


def test_build_call_gives_the_risk_list_only_with_the_acknowledgement_and_only_to_a_route_that_takes_it():
    from types import SimpleNamespace

    from app.services import approval_registry as registry
    row = SimpleNamespace(call_body={"kind": "vlan", "action": "add", "fields": {}}, call_query={}, call_method="POST", call_path="/x")
    route = registry.BY_KEY["network.execute"]
    asked = dict(acknowledge_management=False, tokens={0: "t" * 64}, secrets=None, risks={0: ["b_risk", "a_risk"]})
    assert executor.build_call(route, row, acknowledge_network=True, **asked).body["acknowledged_risks"] == ["b_risk", "a_risk"]
    assert "acknowledged_risks" not in executor.build_call(route, row, acknowledge_network=False, **asked).body
    assert "acknowledged_risks" not in executor.build_call(route, row, acknowledge_network=True, **{**asked, "risks": None}).body
    assert executor.build_call(route, row, acknowledge_network=True, **{**asked, "risks": {0: []}}).body["acknowledged_risks"] == []
    other = registry.BY_KEY["rules.deploy"]
    assert "acknowledged_risks" not in (executor.build_call(other, SimpleNamespace(call_body={}, call_query={}, call_method="POST", call_path="/y"),
                                                           acknowledge_network=True, **asked).body or {})


@pytest.mark.asyncio
async def test_a_network_change_without_its_secret_file_fails_instead_of_going_out_without_the_password(client, op, world, monkeypatch):
    executed = gate_network(monkeypatch)
    await set_mode("all")
    made = await ask_ok(op, _network_call(world["host_id"]))
    approval_secret_store.delete(uuid.UUID(made["id"]))
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_SECRET_MISSING"
    row = await row_of(made["id"])
    assert row.status == "failed" and row.result["error"]["code"] == "APPROVAL_SECRET_MISSING" and executed == []


@pytest.mark.asyncio
async def test_a_network_change_that_changed_on_the_firewall_is_stale(client, op, world, monkeypatch):
    executed = gate_network(monkeypatch)
    await set_mode("all")
    made = await ask_ok(op, _network_call(world["host_id"]))
    async with SessionLocal() as db:
        from app.models.host import OpnsenseHost
        await db.execute(update(OpnsenseHost).where(OpnsenseHost.id == uuid.UUID(world["host_id"])).values(base_url="https://fw1-moved.test"))
        await db.commit()
    resp = await client.post(f"/api/approvals/{made['id']}/approve")
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_STALE" and executed == []
    assert approval_secret_store.load(uuid.UUID(made["id"])) is None


@pytest.mark.asyncio
async def test_a_network_request_validates_the_body_like_the_endpoint(client, op, world, monkeypatch):
    gate_network(monkeypatch)
    await set_mode("all")
    for body in ({"kind": "nonsense", "action": "add", "fields": {}}, {"kind": "vip", "action": "add", "fields": "x"},
                 {"kind": "vip", "action": "add", "uuid": "../../etc", "fields": {}}):
        resp = await ask(op, {"method": "POST", "path": f"/api/hosts/{world['host_id']}/network/changes", "body": body})
        assert resp.status_code == 422 and code_of(resp) == "APPROVAL_CALL_INVALID", body


# ── Nothing is locked while the call runs; one approval is one roll-out ──────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_approve_holds_no_lock_during_execution(client, op, world, respx_mock, tap):
    """T21: the approval is committed before the call, so the call (and everything that wants the request) is never blocked by it."""
    from sqlalchemy import text
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    seen = {}

    async def probe(call, claim, cookie):
        async with SessionLocal() as db:
            await db.execute(text("SET LOCAL lock_timeout = '1s'"))
            row = (await db.execute(text("SELECT status, nonce_hash FROM approval_requests WHERE id = :i FOR UPDATE NOWAIT"), {"i": made["id"]})).one()
            seen["row"] = tuple(row)
            await db.rollback()
        seen["withdraw"] = (await op.post(f"/api/approvals/{made['id']}/withdraw")).status_code
    tap.before = probe
    import asyncio
    assert (await asyncio.wait_for(client.post(f"/api/approvals/{made['id']}/approve"), 60)).status_code == 200      # a lock held by it would hang here
    assert seen["row"][0] == "approved" and seen["row"][1] and seen["withdraw"] == 409       # visible, not locked, and not open any more


@pytest.mark.asyncio
async def test_two_simultaneous_approvals_roll_out_once(client, op, world, respx_mock):
    import asyncio
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    first, second = await asyncio.gather(client.post(f"/api/approvals/{made['id']}/approve"), client.post(f"/api/approvals/{made['id']}/approve"))
    assert sorted([first.status_code, second.status_code]) == [200, 409]
    loser = first if first.status_code == 409 else second
    assert code_of(loser) == "APPROVAL_NOT_OPEN" and add.call_count == 1


@pytest.mark.asyncio
async def test_a_decision_waits_for_whoever_holds_the_row_and_then_sees_what_it_did(client, op, world, respx_mock):
    """The decision reads the request under FOR UPDATE: while another transaction holds the row (here: the requester withdraws it),
    approving waits and then sees the new state, instead of deciding on what it read before."""
    import asyncio
    add, _ = mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    async with SessionLocal() as holder:
        await holder.scalar(select(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(made["id"])).with_for_update())
        task = asyncio.ensure_future(client.post(f"/api/approvals/{made['id']}/approve"))
        await asyncio.sleep(1.0)
        assert not task.done()
        await holder.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(made["id"])).values(status="withdrawn"))
        await holder.commit()
        resp = await asyncio.wait_for(task, 30)
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_NOT_OPEN" and add.call_count == 0
    assert (await row_of(made["id"])).status == "withdrawn"


@pytest.mark.asyncio
async def test_the_roll_out_finishes_and_is_recorded_when_the_browser_goes_away(client, op, world, respx_mock, tap):
    import asyncio
    from app.services import approval_service
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    started, release = asyncio.Event(), asyncio.Event()

    async def slow(call, claim, cookie):
        started.set()
        await release.wait()
    tap.before = slow
    task = asyncio.ensure_future(client.post(f"/api/approvals/{made['id']}/approve"))
    await started.wait()
    task.cancel()                                      # the browser is gone
    release.set()
    for _ in range(100):
        if (await row_of(made["id"])).status == "executed":
            break
        await asyncio.sleep(0.1)
    assert (await row_of(made["id"])).status == "executed"
    assert [d.status for d in await _deployments(world["rule"])] == ["pending"]


# ── RV21a C1/C2: an object created by the roll-out is gone from the deployments after the automatic revert ──────────────────────────

@pytest.mark.asyncio
async def test_a_created_object_taken_back_by_the_window_reads_as_reverted_in_the_detail_and_in_the_list(client, op, world, respx_mock):
    """The rollback of a CREATED object deletes its deployment row (nothing to go back to). The stored result still says "pending"; both reads must say "reverted"."""
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve", json={})).status_code == 200
    listed = [r for r in (await client.get("/api/approvals")).json() if r["id"] == made["id"]][0]
    assert listed["result"]["summary"]["deployments"][0]["status"] == "pending"           # window still open: pending in both
    async with SessionLocal() as db:                                                       # what rule_deploy_service.revert_deployment does for a created rule
        for dep in await _deployments(world["rule"]):
            await db.delete(await db.get(RuleDeployment, dep.id))
        await db.commit()
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert detail["result"]["summary"]["deployments"][0]["status"] == "reverted" and detail["result"]["summary"]["deployments"][0]["revert_deadline"] is None
    listed = [r for r in (await client.get("/api/approvals")).json() if r["id"] == made["id"]][0]
    assert listed["result"]["summary"]["deployments"][0]["status"] == "reverted"
    assert (await row_of(made["id"])).result["summary"]["deployments"][0]["status"] == "reverted"     # RV23: what the read found out is kept


async def _remove_rule(rule_id):
    from app.models.rule import FirewallRule
    async with SessionLocal() as db:
        await db.execute(RuleDeployment.__table__.delete().where(RuleDeployment.rule_id == uuid.UUID(rule_id)))
        await db.delete(await db.get(FirewallRule, uuid.UUID(rule_id)))
        await db.commit()


@pytest.mark.asyncio
async def test_a_taken_back_request_stays_taken_back_when_the_object_is_deleted_afterwards(client, op, world, respx_mock):
    """RV23 (RV22 B-1): roll out a new object, the window runs out, delete the object: the request must not turn back into "Rolled out"."""
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve", json={})).status_code == 200
    async with SessionLocal() as db:                       # the revert of a created rule: deployment rows gone
        for dep in await _deployments(world["rule"]):
            await db.delete(await db.get(RuleDeployment, dep.id))
        await db.commit()
    # the sweep (leader loop) settles the request while the rule still exists, no person has to look at it
    from app.services import approval_service
    async with SessionLocal() as db:
        await approval_service.sweep(db, force=True)
    assert (await row_of(made["id"])).result["summary"]["deployments"][0]["status"] == "reverted"
    await _remove_rule(world["rule"])
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert detail["result"]["summary"]["deployments"][0]["status"] == "reverted"
    listed = [r for r in (await client.get("/api/approvals")).json() if r["id"] == made["id"]][0]
    assert listed["result"]["summary"]["deployments"][0]["status"] == "reverted"


@pytest.mark.asyncio
async def test_a_taken_back_request_stays_taken_back_when_the_object_is_deleted_right_after_the_revert_without_any_read_or_sweep(client, op, world, respx_mock):
    """RV25 (RV24 B-1): the automatic revert is recorded in the audit log; the object is deleted at once, nobody read the request and no sweep ran: the first read
    afterwards finds the object gone and must still say "taken back" (from the audit entry of the revert), and keeps it."""
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve", json={})).status_code == 200
    async with SessionLocal() as db:                       # the automatic revert of a created rule: deployment rows gone, written as a "rollback" entry
        for dep in await _deployments(world["rule"]):
            await db.delete(await db.get(RuleDeployment, dep.id))
        await db.commit()
    await _remove_rule(world["rule"])                      # no read, no sweep in between
    assert (await row_of(made["id"])).result["summary"]["deployments"][0]["status"] == "pending"
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert detail["result"]["summary"]["deployments"][0]["status"] == "reverted" and detail["result"]["summary"]["deployments"][0]["revert_deadline"] is None
    listed = [r for r in (await client.get("/api/approvals")).json() if r["id"] == made["id"]][0]
    assert listed["result"]["summary"]["deployments"][0]["status"] == "reverted"
    assert (await row_of(made["id"])).result["summary"]["deployments"][0]["status"] == "reverted"


@pytest.mark.asyncio
async def test_a_delete_of_the_object_is_no_evidence_of_a_take_back(client, op, world, respx_mock):
    """The audit entries of a DELETE (action "delete") must not count: only the revert (action "rollback") does."""
    from app.services import audit_service
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve", json={})).status_code == 200
    token = audit_service.context.set({"actor": "someone", "id": str(uuid.uuid4()), "action": "delete"})
    try:
        async with SessionLocal() as db:
            for dep in await _deployments(world["rule"]):
                await db.delete(await db.get(RuleDeployment, dep.id))
            await db.commit()
    finally:
        audit_service.context.reset(token)
    await _remove_rule(world["rule"])
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert detail["result"]["summary"]["deployments"][0]["status"] == "pending"


@pytest.mark.asyncio
async def test_the_detail_says_when_the_object_of_the_request_is_gone(client, op, world, respx_mock):
    """RV27 F-1: the page offers "Open the object" only while the object exists; the flag comes from the detail (a deleted rule -> object_gone)."""
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve", json={})).status_code == 200
    assert (await client.get(f"/api/approvals/{made['id']}")).json()["object_gone"] is False
    await _remove_rule(world["rule"])
    assert (await client.get(f"/api/approvals/{made['id']}")).json()["object_gone"] is True


@pytest.mark.asyncio
async def test_a_read_after_the_object_is_gone_keeps_the_stored_result_untouched(client, op, world, respx_mock):
    """An object that cannot be looked up is not guessed at: a still pending entry stays as stored (it may have been confirmed)."""
    mock_deploy(respx_mock, world["base_url"])
    made = await _asked(client, op, world)
    assert (await client.post(f"/api/approvals/{made['id']}/approve", json={})).status_code == 200
    await _remove_rule(world["rule"])
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert detail["result"]["summary"]["deployments"][0]["status"] == "pending"


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["rule", "alias", "port_forward", "one_to_one", "npt", "outbound_nat", "category", "hierarchy_rule"])
async def test_every_policy_kind_keeps_deployment_rows_so_a_missing_row_means_taken_back(kind, monkeypatch):
    from types import SimpleNamespace
    from app.services import approval_registry as registry, approval_service as service
    model = registry._resolve(registry.KINDS[kind].model)
    assert hasattr(model, "deployments"), f"{kind}: no deployments relation, current_result could not tell a taken-back change"
    entry = {"host_id": "h1", "host_name": "fw", "status": "pending", "revert_deadline": "2026-12-22T10:00:00+00:00"}
    row = SimpleNamespace(status="executed", result={"summary": {"deployments": [dict(entry)]}})
    async def targets(db, r, secret):
        return None, [SimpleNamespace(obj=SimpleNamespace(deployments=[]))]
    monkeypatch.setattr(service, "_row_targets", targets)
    out = await service.current_result(None, row)
    assert out["summary"]["deployments"][0]["status"] == "reverted"
    # an object that still has its row stays as the row says; an object without deployment rows at all (a firewall) is not guessed at
    live = SimpleNamespace(host_id="h1", status="pending", revert_deadline=None, message=None)
    async def kept(db, r, secret):
        return None, [SimpleNamespace(obj=SimpleNamespace(deployments=[live]))]
    monkeypatch.setattr(service, "_row_targets", kept)
    assert (await service.current_result(None, row))["summary"]["deployments"][0]["status"] == "pending"
    async def host(db, r, secret):
        return None, [SimpleNamespace(obj=SimpleNamespace())]
    monkeypatch.setattr(service, "_row_targets", host)
    assert (await service.current_result(None, row))["summary"]["deployments"][0]["status"] == "pending"
