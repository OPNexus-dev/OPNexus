"""R18 (A4): asking, withdrawing, rejecting, the lists and the sweeper. Rolling out is in test_approval_execute.py."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from app.database import SessionLocal
from app.models.approval import ApprovalItem, ApprovalRequest
from app.services import approval_secret_store, approval_service
from tests.approval_support import make_request, set_mode
from tests.approval_flow_support import (PW, ask, ask_ok, audit_of, code_of, demote_other_admins, deploy_call, edit_rule, gate_rules, login, make_user,
                                         mock_deploy, preview_token, row_of, simple_world, user_id)


@pytest.fixture
async def world(client, respx_mock):
    return await simple_world(client, respx_mock)


@pytest.fixture
async def op(client):
    await make_user(client, "op1", "operator")
    return await login("op1")


# ── Asking ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_operator_can_ask_and_the_request_is_stored_with_its_fingerprint(client, op, world):
    await set_mode("all")
    token = await preview_token(client, world["rule"])
    made = await ask_ok(op, deploy_call(world["rule"], token), "opening ssh for the audit team")
    assert made["status"] == "open" and made["route_key"] == "rules.deploy"
    assert made["requested_by_name"] == "op1" and made["comment"] == "opening ssh for the audit team"
    assert made["host_ids"] == [world["host_id"]] and made["summary"]["code"] == "approvals.summary.rules.deploy"
    assert [(i["object_kind"], i["object_id"], i["action"]) for i in made["items"]] == [("rule", world["rule"], "deploy")]
    expires = datetime.fromisoformat(made["expires_at"])
    assert timedelta(hours=71) < expires - datetime.now(timezone.utc) <= timedelta(hours=72)
    row = await row_of(made["id"])
    assert row.call_path == f"/api/rules/{world['rule']}/deploy" and row.call_body["comment"] == "opening ssh for the audit team"
    assert row.nonce_hash is None and row.preview["hosts"] and "token" not in str(row.preview.get("token", "")).replace("[redacted]", "")
    async with SessionLocal() as db:
        item = (await db.scalars(select(ApprovalItem).where(ApprovalItem.request_id == row.id))).one()
    assert len(item.fingerprint) == 64 and item.active
    (entry,) = await audit_of("request", status="success")
    assert entry.status == "success" and entry.actor == "op1" and entry.details["hosts"] == ["fw1"] and entry.details["route_key"] == "rules.deploy"


@pytest.mark.asyncio
async def test_asking_while_the_duty_is_off_is_not_applicable(op, world):
    resp = await ask(op, deploy_call(world["rule"]))
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_NOT_APPLICABLE"


@pytest.mark.asyncio
async def test_asking_for_a_firewall_that_needs_no_approval_is_not_applicable(client, op, world, respx_mock):
    from tests.approval_flow_support import simple_world as make
    other = await make(client, respx_mock, host_name="fw2")
    await set_mode("selected", host_ids=[other["host_id"]])
    resp = await ask(op, deploy_call(world["rule"]))
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_NOT_APPLICABLE"
    assert (await ask(op, deploy_call(other["rule"]))).status_code == 201


@pytest.mark.asyncio
async def test_an_administrator_who_may_decide_need_not_ask_when_the_duty_applies_to_non_approvers(client, world):
    await set_mode("all", applies_to="non_approvers")
    resp = await ask(client, deploy_call(world["rule"]))
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_NOT_APPLICABLE"


@pytest.mark.asyncio
@pytest.mark.parametrize("path", [
    "/api/settings/governance",                                      # not a route of the register (T10)
    "/api/rules/{rule}",                                             # a route of the register with another method
    "/api/rules/{rule}/deploy/",                                     # trailing slash
    "/api//rules/{rule}/deploy",
    "/api/rules/{rule}/deploy?acknowledge_management_risk=true",     # a query part smuggled into the path
    "/api/rules/{rule_upper}/deploy",                                # upper case id
    "/api/rules/../rules/{rule}/deploy",
    "/api/rules/{rule}/confirm",                                     # a way back
    "/api/rules/{rule}/deploy\n",
])
async def test_request_for_a_call_outside_the_register_is_refused(client, op, world, path):
    await set_mode("all")
    path = path.format(rule=world["rule"], rule_upper=world["rule"].upper())
    resp = await op.post("/api/approvals", json={"call": {"method": "POST", "path": path}, "comment": "x"})
    assert resp.status_code == 422 and code_of(resp) == "APPROVAL_CALL_INVALID", resp.text
    assert (await row_count()) == 0


@pytest.mark.asyncio
async def test_a_register_path_with_the_wrong_method_is_refused(client, op, world):
    await set_mode("all")
    resp = await op.post("/api/approvals", json={"call": {"method": "GET", "path": f"/api/rules/{world['rule']}/deploy"}, "comment": "x"})
    assert resp.status_code == 422 and code_of(resp) == "APPROVAL_CALL_INVALID"


async def row_count() -> int:
    async with SessionLocal() as db:
        return len((await db.scalars(select(ApprovalRequest.id))).all())


@pytest.mark.asyncio
async def test_unknown_fields_are_dropped_and_acknowledgements_are_taken_out(client, op, world):
    await set_mode("all")
    call = deploy_call(world["rule"], await preview_token(client, world["rule"]), acknowledge_management_risk=True, evil="x", extra={"a": 1})
    call["query"] = {"acknowledge_management_risk": "true", "other": "1"}
    row = await row_of((await ask_ok(op, call))["id"])
    assert set(row.call_body) == {"preview_token", "comment"} and row.call_query == {}


@pytest.mark.asyncio
async def test_a_preview_token_the_requester_did_not_see_is_refused(client, op, world):
    await set_mode("all")
    resp = await ask(op, deploy_call(world["rule"], "0" * 64))
    assert resp.status_code == 409 and code_of(resp) == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"
    resp = await ask(op, deploy_call(world["rule"], "short"))
    assert resp.status_code == 422 and code_of(resp) == "APPROVAL_CALL_INVALID"


@pytest.mark.asyncio
async def test_a_required_deploy_comment_is_needed_for_the_request(client, op, world):
    await set_mode("all")
    assert (await client.put("/api/settings/governance", json={"operators_may_deploy": True, "require_deploy_comment": True})).status_code == 200
    resp = await ask(op, deploy_call(world["rule"]), comment="   ")
    assert resp.status_code == 422 and code_of(resp) == "APPROVAL_COMMENT_REQUIRED"
    assert (await ask(op, deploy_call(world["rule"]), comment="because")).status_code == 201


@pytest.mark.asyncio
async def test_one_open_request_per_object_and_action(client, op, world):
    await set_mode("all")
    first = await ask_ok(op, deploy_call(world["rule"]))
    again = await ask(client, deploy_call(world["rule"]))
    assert again.status_code == 409 and code_of(again) == "APPROVAL_ALREADY_OPEN" and again.json()["detail"]["params"]["id"] == first["id"]
    assert (await op.post(f"/api/approvals/{first['id']}/withdraw")).status_code == 200
    assert (await ask(client, deploy_call(world["rule"]))).status_code == 201     # the object is free again


@pytest.mark.asyncio
async def test_an_account_has_at_most_50_open_requests(client, op, world):
    await set_mode("all")
    me = await user_id("op1")
    for n in range(50):
        await make_request(requested_by_id=me, items=[{"object_kind": "rule", "object_id": str(uuid.uuid4()), "action": "deploy", "fingerprint": "f" * 64}])
    resp = await ask(op, deploy_call(world["rule"]))
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_TOO_MANY_OPEN" and resp.json()["detail"]["params"]["limit"] == 50


@pytest.mark.asyncio
async def test_a_read_only_account_cannot_ask_and_neither_can_one_without_the_write_right_of_the_area(client, world):
    await set_mode("all")
    await make_user(client, "reader", "read_only")
    assert (await ask(await login("reader"), deploy_call(world["rule"]))).status_code == 403
    role = await client.post("/api/roles", json={"name": "ask-only", "permissions": ["approvals.read", "approvals.request", "policy.read"]})
    assert role.status_code == 201, role.text
    await make_user(client, "askonly", role.json()["key"])
    resp = await ask(await login("askonly"), deploy_call(world["rule"]))
    assert resp.status_code == 403 and code_of(resp) == "APPROVAL_PERMISSION_MISSING" and resp.json()["detail"]["params"]["permission"] == "policy.write"


@pytest.mark.asyncio
async def test_an_object_that_does_not_exist_is_refused(client, op, world):
    await set_mode("all")
    resp = await ask(op, deploy_call(str(uuid.uuid4())))
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_a_rule_with_an_open_confirmation_cannot_be_asked_for(client, op, world, respx_mock):
    mock_deploy(respx_mock, world["base_url"])
    assert (await client.post(f"/api/rules/{world['rule']}/deploy")).status_code == 200      # pending (the duty is still off: the route has its gate)
    await set_mode("all")
    resp = await ask(op, deploy_call(world["rule"]))
    assert resp.status_code == 409 and code_of(resp) == "OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN"


@pytest.mark.asyncio
async def test_a_comment_is_kept_as_plain_text_and_limited(client, op, world):
    await set_mode("all")
    text = "<script>alert(1)</script> [link](http://x) ‮"
    made = await ask_ok(op, deploy_call(world["rule"]), text)
    assert (await client.get(f"/api/approvals/{made['id']}")).json()["comment"] == text.strip()
    resp = await ask(op, deploy_call(world["rule"]), "x" * 2001)
    assert resp.status_code == 422


# ── Withdrawing and rejecting ──────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_only_the_requester_can_withdraw_and_only_once(client, op, world):
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    other = await make_user(client, "op2", "operator")
    refused = await (await login("op2")).post(f"/api/approvals/{made['id']}/withdraw")
    assert refused.status_code == 403 and code_of(refused) == "APPROVAL_NOT_REQUESTER"
    assert (await client.post(f"/api/approvals/{made['id']}/withdraw")).status_code == 403       # not even an administrator
    done = await op.post(f"/api/approvals/{made['id']}/withdraw")
    assert done.status_code == 200 and done.json()["status"] == "withdrawn" and done.json()["close_reason"] == "by_requester"
    again = await op.post(f"/api/approvals/{made['id']}/withdraw")
    assert again.status_code == 409 and code_of(again) == "APPROVAL_NOT_OPEN"
    (entry,) = await audit_of("withdraw", status="success")
    assert entry.status == "success" and entry.details["close_reason"] == "by_requester"
    async with SessionLocal() as db:
        assert not (await db.scalars(select(ApprovalItem).where(ApprovalItem.active))).all()


@pytest.mark.asyncio
async def test_reject_needs_a_comment_and_closes_the_request(client, op, world):
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    blank = await client.post(f"/api/approvals/{made['id']}/reject", json={"comment": "  "})
    assert blank.status_code == 422 and code_of(blank) == "APPROVAL_COMMENT_REQUIRED"
    done = await client.post(f"/api/approvals/{made['id']}/reject", json={"comment": "not this week"})
    assert done.status_code == 200 and done.json()["status"] == "rejected" and done.json()["decided_by_name"] == "admin"
    assert done.json()["decision_comment"] == "not this week"
    again = await client.post(f"/api/approvals/{made['id']}/reject", json={"comment": "x"})
    assert again.status_code == 409 and code_of(again) == "APPROVAL_NOT_OPEN"
    (entry,) = await audit_of("reject", status="success")
    assert entry.actor == "admin" and entry.details["decision_comment"] == "not this week"


@pytest.mark.asyncio
async def test_an_operator_cannot_reject(client, op, world):
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    resp = await op.post(f"/api/approvals/{made['id']}/reject", json={"comment": "no"})
    assert resp.status_code == 403
    assert (await row_of(made["id"])).status == "open"


# ── Looking ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_list_filters_and_summary(client, op, world, respx_mock):
    await set_mode("all")
    other = await simple_world(client, respx_mock, host_name="fw2")
    first = await ask_ok(op, deploy_call(world["rule"]))
    second = await ask_ok(client, deploy_call(other["rule"]))
    await op.post(f"/api/approvals/{first['id']}/withdraw")
    third = await ask_ok(op, deploy_call(world["rule"]))
    everything = (await client.get("/api/approvals")).json()
    assert [r["id"] for r in everything] == [third["id"], second["id"], first["id"]]              # newest first
    assert [r["id"] for r in (await client.get("/api/approvals?status=open")).json()] == [third["id"], second["id"]]
    assert [r["id"] for r in (await op.get("/api/approvals?mine=true")).json()] == [third["id"], first["id"]]
    by_object = (await client.get(f"/api/approvals?object_kind=rule&object_id={other['rule']}")).json()
    assert [r["id"] for r in by_object] == [second["id"]]
    assert (await client.get("/api/approvals?limit=1")).json()[0]["id"] == third["id"]
    s = (await client.get("/api/approvals/summary")).json()
    assert s == {"enabled": True, "mode": "all", "applies_to": "everyone", "exempt": False, "host_ids": [],
                 "areas": ["policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids"], "open": 2, "waiting_for_me": 1, "mine_open": 1}
    s = (await op.get("/api/approvals/summary")).json()
    assert s["open"] == 2 and s["mine_open"] == 1 and s["waiting_for_me"] == 0


@pytest.mark.asyncio
async def test_the_summary_while_the_duty_is_off(client, op):
    s = (await op.get("/api/approvals/summary")).json()
    assert s["enabled"] is False and s["mode"] == "off" and s["open"] == s["waiting_for_me"] == s["mine_open"] == 0


@pytest.mark.asyncio
async def test_the_summary_names_the_picked_firewalls_and_the_exemption(client, world):
    await set_mode("selected", applies_to="non_approvers", host_ids=[world["host_id"]])
    s = (await client.get("/api/approvals/summary")).json()
    assert s["host_ids"] == [world["host_id"]] and s["exempt"] is True and s["applies_to"] == "non_approvers"


@pytest.mark.asyncio
async def test_the_detail_shows_what_would_change_now_and_whether_it_is_outdated(client, op, world):
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert detail["stale"] is False and detail["live_preview"]["hosts"][0]["host_name"] == "fw1" and detail["live_error"] is None
    assert detail["can_decide"] is True and detail["cannot_decide"] is None and detail["can_withdraw"] is False
    assert detail["call_body"]["comment"] == "please roll this out" and detail["preview"]["hosts"]
    own = (await op.get(f"/api/approvals/{made['id']}")).json()
    assert own["can_withdraw"] is True and own["can_decide"] is False and own["cannot_decide"] == "permission"
    await edit_rule(client, world["rule"], destination_port="2222")
    outdated = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert outdated["stale"] is True and outdated["can_decide"] is False and outdated["cannot_decide"] == "stale"


@pytest.mark.asyncio
async def test_the_detail_of_an_ended_request_is_not_recomputed(client, op, world):
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    await op.post(f"/api/approvals/{made['id']}/withdraw")
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert detail["live_preview"] is None and detail["cannot_decide"] == "not_open" and detail["preview"]


@pytest.mark.asyncio
async def test_an_unknown_request_is_404(client):
    resp = await client.get(f"/api/approvals/{uuid.uuid4()}")
    assert resp.status_code == 404 and code_of(resp) == "APPROVAL_NOT_FOUND"


@pytest.mark.asyncio
async def test_the_list_and_detail_are_limited_to_the_areas_the_caller_may_read(client, op, world, respx_mock):
    """T15: the queue is no way to read what the caller's role may not read."""
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    role = await client.post("/api/roles", json={"name": "vpn-only", "permissions": ["approvals.read", "vpn.read"]})
    await make_user(client, "vpnreader", role.json()["key"])
    narrow = await login("vpnreader")
    assert (await narrow.get("/api/approvals")).json() == []
    assert (await narrow.get(f"/api/approvals/{made['id']}")).status_code == 404
    assert (await narrow.get("/api/approvals/summary")).json()["open"] == 0
    wide = await client.post("/api/roles", json={"name": "policy-reader", "permissions": ["approvals.read", "policy.read"]})
    await make_user(client, "policyreader", wide.json()["key"])
    assert [r["id"] for r in (await (await login("policyreader")).get("/api/approvals")).json()] == [made["id"]]


@pytest.mark.asyncio
async def test_the_stored_preview_is_scrubbed_of_secrets():
    from app.services import redaction
    picture = redaction.scrub({"hosts": [{"changes": [{"field": "psk", "before": "old-secret", "after": "new-secret"},
                                                      {"field": "description", "before": "a", "after": "b"}]}],
                               "token": "t", "private_key": "-----BEGIN", "name": "x"})
    text = str(picture)
    assert "old-secret" not in text and "new-secret" not in text and "BEGIN" not in text
    assert picture["hosts"][0]["changes"][1] == {"field": "description", "before": "a", "after": "b"} and picture["name"] == "x"


# ── The sweeper ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _age(approval_id, **values):
    async with SessionLocal() as db:
        await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(str(approval_id))).values(**values))
        await db.commit()


async def _sweep() -> dict:
    async with SessionLocal() as db:
        return await approval_service.sweep(db, force=True)


@pytest.mark.asyncio
async def test_an_open_request_expires(client, op, world):
    await set_mode("all", expiry_hours=1)
    made = await ask_ok(op, deploy_call(world["rule"]))
    assert await _sweep() == {"expired": 0, "unclear": 0, "withdrawn": 0, "stale": 0, "secrets": 0}
    await _age(made["id"], expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert (await _sweep())["expired"] == 1
    row = await row_of(made["id"])
    assert row.status == "expired"
    assert (await audit_of("expire"))[0].entity_id == made["id"]
    assert (await ask(op, deploy_call(world["rule"]))).status_code == 201       # the object is free again


@pytest.mark.asyncio
async def test_the_sweeper_marks_an_outdated_request_stale_and_keeps_a_current_one(client, op, world, respx_mock):
    await set_mode("all")
    other = await simple_world(client, respx_mock, host_name="fw2")
    fresh = await ask_ok(op, deploy_call(other["rule"]))
    outdated = await ask_ok(op, deploy_call(world["rule"]))
    await edit_rule(client, world["rule"], destination_port="2222")
    assert (await _sweep())["stale"] == 1
    assert (await row_of(outdated["id"])).status == "stale" and (await row_of(fresh["id"])).status == "open"
    assert (await audit_of("stale"))[0].entity_id == outdated["id"]


@pytest.mark.asyncio
async def test_a_request_stuck_in_approved_becomes_failed_after_an_hour(client, op, world):
    await set_mode("all")
    me = await user_id("admin")
    stuck = await make_request(status="approved", requested_by_id=me, decided_by_id=me, nonce="n" * 43,
                               items=[{"object_kind": "rule", "object_id": "x", "action": "deploy", "fingerprint": "f" * 64}])
    await _age(stuck, decided_at=datetime.now(timezone.utc) - timedelta(minutes=59))
    assert (await _sweep())["unclear"] == 0 and (await row_of(stuck)).status == "approved"
    await _age(stuck, decided_at=datetime.now(timezone.utc) - timedelta(minutes=61))
    assert (await _sweep())["unclear"] == 1
    row = await row_of(stuck)
    assert row.status == "failed" and row.close_reason == "outcome_unknown" and row.nonce_hash is None
    assert row.result["error"]["code"] == "APPROVAL_OUTCOME_UNKNOWN"
    assert (await audit_of("approve", status="failed"))[0].entity_id == str(stuck)


@pytest.mark.asyncio
async def test_the_sweeper_withdraws_requests_of_an_account_that_is_gone_and_removes_orphan_secrets(client, op, world):
    await set_mode("all")
    made = await ask_ok(op, deploy_call(world["rule"]))
    async with SessionLocal() as db:
        await db.execute(update(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(made["id"])).values(requested_by_id=None))
        await db.commit()
    ghost = uuid.uuid4()
    approval_secret_store.save(ghost, {"fields": {"password": "x"}})
    counts = await _sweep()
    assert counts["withdrawn"] == 1 and counts["secrets"] == 1
    assert (await row_of(made["id"])).close_reason == "requester_changed" and approval_secret_store.load(ghost) is None
