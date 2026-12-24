"""1.43 fix round "fixa": the findings of the security review of the approval duty (R18).

F1  the duty's own switch is for a person at a browser: no token may change it, mute its messages or make a second approver
F2  a duty that is "de facto off" or weakened is never silent: audit entry, message (not behind the approval-messages switch)
F3  an approval claim is verified even when the caller is exempt (the second fingerprint check and ``details.approval``)
F7  approving and rejecting need the read right of the request's area (and rejecting the right of the stored call)
F9  the rule cleanup stays exempt from the gate, but not for tokens while the duty applies, and the audit entry says so
"""
import uuid

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app import route_permissions
from app.database import SessionLocal
from app.models.approval import ApprovalRequest
from app.models.audit import AuditEvent
from app.models.user import AdminUser
from app.services import approval_gate, approval_policy, approval_service, rule_cleanup_service
from app.services import approval_registry as registry
from tests.approval_flow_support import PW, code_of, login_with_token, make_user, simple_world
from tests.approval_support import ADMIN_PERMISSIONS, OPERATOR_PERMISSIONS, caller, load_object, make_request, make_world, set_mode
from tests.test_approval_gate import APPROVER, OPERATOR, _approved, _code, _enforce, _refused
from tests.test_approval_notifications import _cycle, _fw, _only_approval_checks, _request, _sent, _webhook


async def _settings(client, **body):
    return await client.put("/api/settings/approvals", json=body)


async def _settings_audit() -> list[AuditEvent]:
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings").order_by(AuditEvent.created_at))).all())


# ── F1: nothing of the duty for a token ───────────────────────────────────────────────────────────────────────────────────────

def test_the_duty_settings_are_session_only_in_the_route_table():
    row = next(r for r in route_permissions.ROUTES if (r[0], r[1]) == ("PUT", "/api/settings/approvals"))
    assert "s" in row[3]


@pytest.mark.asyncio
async def test_an_admin_token_cannot_weaken_the_duty_but_may_read_it(client):
    await make_user(client, "tokadmin", "admin")
    browser, api, _ = await login_with_token("tokadmin", scope="admin")
    assert (await _settings(browser, mode="all")).status_code == 200
    for body in ({"mode": "off"}, {"mode": "selected", "host_ids": []}, {"applies_to": "non_approvers"}, {"allow_self_approval": True}):
        resp = await _settings(api, **body)
        assert resp.status_code == 403 and code_of(resp) == "API_TOKEN_SCOPE_FORBIDDEN", body
    assert (await api.get("/api/settings/approvals")).json()["mode"] == "all"
    assert (await _settings(browser, mode="off")).status_code == 200            # the person still can


@pytest.mark.asyncio
async def test_a_token_cannot_mute_the_approval_messages_but_may_send_other_settings(client):
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    await set_mode("all")          # with the duty off the switch is an ordinary setting (fixd), so it is the duty that makes it a person's
    assert (await client.put("/api/notifications/settings", json={"approval_requests_enabled": True})).status_code == 200
    resp = await api.put("/api/notifications/settings", json={"approval_requests_enabled": False})
    assert resp.status_code == 403 and code_of(resp) == "API_TOKEN_SCOPE_FORBIDDEN"
    assert (await client.get("/api/notifications/settings")).json()["approval_requests_enabled"] is True
    assert (await api.put("/api/notifications/settings", json={"approval_requests_enabled": True, "poll_interval_seconds": 600})).status_code == 200
    assert (await api.put("/api/notifications/settings", json={"poll_interval_seconds": 300})).status_code == 200
    assert (await client.put("/api/notifications/settings", json={"approval_requests_enabled": False})).status_code == 200   # a person may


@pytest.mark.asyncio
async def test_a_token_cannot_make_a_second_approver_while_the_duty_is_on(client):
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    victim = await make_user(client, "victim", "read_only")
    role = await client.post("/api/roles", json={"name": "Checker", "permissions": ["policy.read", "approvals.read"]})
    assert role.status_code == 201, role.text
    deciders = ["policy.read", "approvals.read", "approvals.decide"]

    # duty off: a token behaves as before
    assert (await api.post("/api/users", json={"username": "approver-off", "password": PW, "role": "admin"})).status_code == 201

    await set_mode("all")
    for attempt in (
        await api.post("/api/users", json={"username": "approver-on", "password": PW, "role": "admin"}),
        await api.patch(f"/api/users/{victim}/role", json={"role": "admin"}),
        await api.post("/api/roles", json={"name": "Second pair", "permissions": deciders}),
        await api.put("/api/roles/checker", json={"name": "Checker", "description": "", "permissions": deciders}),
    ):
        assert attempt.status_code == 403 and code_of(attempt) == "API_TOKEN_SCOPE_FORBIDDEN", attempt.text
    # what grants no decision stays possible for the token, and the person may do everything
    assert (await api.post("/api/users", json={"username": "plain-op", "password": PW, "role": "operator"})).status_code == 201
    assert (await api.patch(f"/api/users/{victim}/role", json={"role": "operator"})).status_code == 200
    assert (await api.put("/api/roles/checker", json={"name": "Checker", "description": "x", "permissions": ["policy.read"]})).status_code == 200
    assert (await client.post("/api/users", json={"username": "approver-by-hand", "password": PW, "role": "admin"})).status_code == 201
    assert (await client.put("/api/roles/checker", json={"name": "Checker", "description": "", "permissions": deciders})).status_code == 200
    # a role that already holds the right may be renamed with a token (nothing is granted)
    assert (await api.put("/api/roles/checker", json={"name": "Checkers", "description": "", "permissions": deciders})).status_code == 200


# ── F2: a duty that requires nothing, or less, is said out loud ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("old, new, expected", [
    (dict(mode="all", hosts=[]), dict(mode="off", hosts=[]), ["switched_off"]),
    (dict(mode="selected", hosts=["a"]), dict(mode="off", hosts=[]), ["switched_off"]),
    (dict(mode="all", hosts=[]), dict(mode="selected", hosts=[]), ["switched_off"]),                       # nothing picked = nothing required
    (dict(mode="selected", hosts=["a"]), dict(mode="selected", hosts=[]), ["switched_off"]),
    (dict(mode="all", hosts=[]), dict(mode="selected", hosts=["a"]), ["mode_lowered"]),
    (dict(mode="selected", hosts=["a", "b"]), dict(mode="selected", hosts=["a"]), ["hosts_removed"]),
    (dict(mode="all", hosts=[]), dict(mode="all", hosts=[], applies_to="non_approvers"), ["non_approvers"]),
    (dict(mode="all", hosts=[]), dict(mode="all", hosts=[], allow_self_approval=True), ["self_approval"]),
    (dict(mode="selected", hosts=["a"]), dict(mode="selected", hosts=["a"], allow_self_approval=True), ["self_approval"]),
    (dict(mode="off", hosts=[]), dict(mode="off", hosts=[], applies_to="non_approvers", allow_self_approval=True), ["non_approvers", "self_approval"]),
    # stronger or unchanged is no weakening
    (dict(mode="off", hosts=[]), dict(mode="all", hosts=[]), []),
    # live 1.44 (LD-3): switching the duty ON takes nothing away, whatever is set with it
    (dict(mode="off", hosts=[]), dict(mode="selected", hosts=["a"], allow_self_approval=True), []),
    (dict(mode="off", hosts=[]), dict(mode="all", hosts=[], applies_to="non_approvers", allow_self_approval=True), []),
    (dict(mode="selected", hosts=[]), dict(mode="selected", hosts=["a"], applies_to="non_approvers"), []),
    (dict(mode="selected", hosts=["a"]), dict(mode="selected", hosts=["a", "b"]), []),
    (dict(mode="selected", hosts=[]), dict(mode="off", hosts=[]), []),
    (dict(mode="selected", hosts=["a"]), dict(mode="all", hosts=[]), []),
    (dict(mode="all", hosts=[], applies_to="non_approvers", allow_self_approval=True), dict(mode="all", hosts=[]), []),
])
def test_weakenings(old, new, expected):
    base = {"applies_to": "everyone", "allow_self_approval": False}
    assert approval_policy.weakenings({**base, **old}, {**base, **new}) == expected


@pytest.mark.asyncio
async def test_selected_without_a_firewall_is_not_reported_as_on(client, respx_mock):
    assert (await _settings(client, mode="selected")).status_code == 200
    assert (await client.get("/api/approvals/summary")).json()["enabled"] is False
    host = await _fw(client, respx_mock, "fw-pick")
    assert (await _settings(client, host_ids=[host["id"]])).status_code == 200
    summary = (await client.get("/api/approvals/summary")).json()
    assert summary["enabled"] is True and summary["host_ids"] == [host["id"]]


@pytest.mark.asyncio
async def test_every_weakening_is_an_audit_entry_and_the_off_ones_withdraw_what_waits(client, respx_mock):
    first, second = await _fw(client, respx_mock, "fw-one"), await _fw(client, respx_mock, "fw-two")
    assert (await _settings(client, mode="all")).status_code == 200
    waiting = await _request()
    assert (await _settings(client, mode="selected", host_ids=[first["id"], second["id"]])).status_code == 200      # all -> selected
    assert (await _settings(client, host_ids=[first["id"]])).status_code == 200                                      # one firewall less
    assert (await _settings(client, applies_to="non_approvers", allow_self_approval=True)).status_code == 200
    async with SessionLocal() as db:
        assert (await db.get(ApprovalRequest, waiting)).status == "open"                                                   # still required: nothing withdrawn
    assert (await _settings(client, host_ids=[])).status_code == 200                                                 # nothing picked: de facto off
    async with SessionLocal() as db:
        row = await db.get(ApprovalRequest, waiting)
        assert (row.status, row.close_reason) == ("withdrawn", "approvals_disabled")
    entries = await _settings_audit()
    assert [e.details["weakened"] for e in entries] == [[], ["mode_lowered"], ["hosts_removed"], ["non_approvers", "self_approval"], ["switched_off"]]
    last = entries[-1]
    assert last.details["switched_off"] is True and last.message == "Freigabepflicht ausgeschaltet" and last.details["withdrawn"] == [str(waiting)]
    assert entries[-4].message == "Freigabepflicht abgeschwächt" and entries[-4].details["switched_off"] is False


@pytest.mark.asyncio
async def test_switching_the_duty_on_with_self_approval_raises_no_notice_but_allowing_it_later_does(client, respx_mock):
    """Live 1.44 (LD-3): off -> selected with self-approval raised "approval duty switched off", for a duty that had just become stronger."""
    from app.services import notification_checks
    host = await _fw(client, respx_mock, "fw-ld3")
    assert (await _settings(client, mode="selected", host_ids=[host["id"]], allow_self_approval=True)).status_code == 200
    first = (await _settings_audit())[-1]
    assert first.details["weakened"] == [] and first.message == "Einstellungen der Freigabepflicht geändert"
    async with SessionLocal() as db:
        assert await notification_checks.check_approvals_disabled(db) == {}
    assert (await _settings(client, allow_self_approval=False)).status_code == 200
    assert (await _settings(client, allow_self_approval=True)).status_code == 200      # the duty stays on: now it is a weakening
    last = (await _settings_audit())[-1]
    assert last.details["weakened"] == ["self_approval"]
    async with SessionLocal() as db:
        assert [p["weakened"] for p in (await notification_checks.check_approvals_disabled(db)).values()] == [["self_approval"]]


@pytest.mark.asyncio
async def test_a_weakened_duty_is_announced_even_when_the_approval_messages_are_switched_off(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    route = await _webhook(client, respx_mock, language="en", approval_requests_enabled=False)
    assert (await _settings(client, mode="all")).status_code == 200
    await _cycle()
    assert _sent(route) == []
    assert (await _settings(client, applies_to="non_approvers")).status_code == 200
    for _ in range(2):
        await _cycle()
    sent = _sent(route)
    assert [(p["problem_type"], p["transition"]) for p in sent] == [("approvals_disabled", "opened")]
    assert sent[0]["subject"] == "OPNexus: Approval duty weakened" and "applies only to accounts that cannot decide" in sent[0]["message"]
    assert sent[0]["context"]["weakened"] == ["non_approvers"] and sent[0]["context"]["switched_off"] is False
    assert (await _settings(client, mode="off")).status_code == 200
    await _cycle()
    off = [p for p in _sent(route) if p["subject"] == "OPNexus: Approval duty switched off"]
    assert len(off) == 1 and off[0]["context"]["switched_off"] is True


# ── F3: a claim is verified for an exempt approver too ────────────────────────────────────────────────────────────────────────────

@pytest.fixture
async def world(client, respx_mock):
    return await make_world(client, respx_mock)


@pytest.mark.asyncio
async def test_an_exempt_approver_who_carries_a_claim_gets_it_verified_and_audited(world):
    await set_mode("all", applies_to="non_approvers")
    claim = await _approved("rules.deploy", world["rule"])
    with caller(APPROVER, ADMIN_PERMISSIONS, claim=claim) as ctx:
        await _enforce("rules.deploy", world["rule"])
    assert ctx["approval"]["id"] == claim.split(".")[0]           # without the fix: the exempt caller returned before any claim was read
    other = f"{uuid.uuid4()}.{'n' * 43}"
    with caller(APPROVER, ADMIN_PERMISSIONS, claim=other):
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_CLAIM_INVALID"


@pytest.mark.parametrize("key, kind, change", [
    ("rules.deploy", "rule", {"destination_port": "8443"}),
    ("certificates.push", "certificate", {"description": "changed after the approval"}),
    ("acme_requests.sign", "acme_request", {"name": "changed-after-approval"}),
])
@pytest.mark.asyncio
async def test_an_exempt_approver_gets_stale_when_the_object_changed_after_the_approval(world, key, kind, change):
    await set_mode("all", applies_to="non_approvers")
    object_id = world[kind]
    claim = await _approved(key, object_id)
    async with SessionLocal() as db:
        obj = await load_object(key, object_id, db)
        for field, value in change.items():
            setattr(obj, field, value)
        await db.commit()
    with caller(APPROVER, ADMIN_PERMISSIONS, claim=claim) as ctx:
        err = await _refused(key, object_id)
    assert (err.status_code, _code(err)) == (409, "APPROVAL_STALE") and "approval" not in ctx


@pytest.mark.asyncio
async def test_the_reassert_of_an_exempt_approver_gets_stale_too(world):
    await set_mode("all", applies_to="non_approvers")
    group = world["hierarchy_group"]
    claim = await _approved("hierarchy.reassert", group)
    async with SessionLocal() as db:
        from app.models.host import OpnsenseHost
        host = await db.get(OpnsenseHost, uuid.UUID(world["hierarchy_host"]["id"]))
        host.base_url = "https://moved.test"
        await db.commit()
    with caller(APPROVER, ADMIN_PERMISSIONS, claim=claim):
        assert _code(await _refused("hierarchy.reassert", group)) == "APPROVAL_STALE"


@pytest.mark.asyncio
async def test_a_claim_is_also_checked_when_no_affected_firewall_needs_one_any_more(world):
    await set_mode("all")
    claim = await _approved("rules.deploy", world["rule"])
    other = await _other_host()
    await set_mode("selected", host_ids=[other])                    # the rule's firewall is not selected any more
    async with SessionLocal() as db:
        from app.models.rule import FirewallRule
        (await db.get(FirewallRule, uuid.UUID(world["rule"]))).destination_port = "8443"
        await db.commit()
    with caller(APPROVER, ADMIN_PERMISSIONS, claim=claim):
        assert _code(await _refused("rules.deploy", world["rule"])) == "APPROVAL_STALE"
    await set_mode("off")                                           # with the duty off nothing is looked at (unchanged)
    with caller(APPROVER, ADMIN_PERMISSIONS, claim=claim):
        await _enforce("rules.deploy", world["rule"])


async def _other_host():
    from app.models.host import OpnsenseHost
    async with SessionLocal() as db:
        host = OpnsenseHost(id=uuid.uuid4(), name="elsewhere", base_url="https://elsewhere.test", api_key="x", verify_tls=False)
        db.add(host)
        await db.commit()
        return host.id


@pytest.mark.asyncio
async def test_a_bulk_claim_is_verified_for_an_exempt_approver(world):
    await set_mode("all", applies_to="non_approvers")
    claim = await _approved("rules.deploy", world["rule"])
    async with SessionLocal() as db:
        rule = await load_object("rules.deploy", world["rule"], db)
        with caller(APPROVER, ADMIN_PERMISSIONS, claim=claim) as ctx:
            await approval_gate.enforce_bulk("rules.bulk_deploy", db, [rule])
        assert ctx["approval"]["id"] == claim.split(".")[0]
        with caller(APPROVER, ADMIN_PERMISSIONS, claim=f"{uuid.uuid4()}.{'n' * 43}"):
            with pytest.raises(HTTPException) as err:
                await approval_gate.enforce_bulk("rules.bulk_deploy", db, [rule])
        assert _code(err.value) == "APPROVAL_CLAIM_INVALID"


# ── F7: deciding needs the read right of the area ─────────────────────────────────────────────────────────────────────────────────

async def _an_account() -> AdminUser:
    async with SessionLocal() as db:
        return (await db.scalars(select(AdminUser).limit(1))).one()


async def _service_call(function, *args, held, **kwargs):
    async with SessionLocal() as db:
        user = await db.get(AdminUser, (await _an_account()).id)
        return await function(db, args[0], user, frozenset(held), *args[1:], **kwargs)


@pytest.mark.asyncio
async def test_reject_needs_the_read_right_and_the_right_of_the_stored_call(client):
    await set_mode("all")
    request_id = await make_request(route_key="rules.deploy", requested_by_name="op")
    only_decide = {"approvals.decide", "approvals.read"}
    with pytest.raises(HTTPException) as err:
        await _service_call(approval_service.reject, request_id, "no", held=only_decide)
    assert (err.value.status_code, _code(err.value)) == (404, "APPROVAL_NOT_FOUND")              # the request does not exist for this caller
    with pytest.raises(HTTPException) as err:
        await _service_call(approval_service.reject, request_id, "no", held=only_decide | {"policy.read"})
    assert (err.value.status_code, _code(err.value)) == (403, "APPROVAL_PERMISSION_MISSING") and err.value.detail["params"]["permission"] == "policy.deploy"
    async with SessionLocal() as db:
        assert (await db.get(ApprovalRequest, request_id)).status == "open"
    row = await _service_call(approval_service.reject, request_id, "no", held=only_decide | {"policy.read", "policy.deploy"})
    assert row.status == "rejected"


@pytest.mark.asyncio
async def test_approve_needs_the_read_right_of_the_area_too(client):
    await set_mode("all")
    request_id = await make_request(route_key="rules.deploy", requested_by_name="op")
    held = {"approvals.decide", "approvals.read", "policy.deploy"}                               # may decide the call, but may not read its area
    with pytest.raises(HTTPException) as err:
        await _service_call(approval_service.approve, request_id, held=held, app=None, cookie="c", comment="", acknowledge_management=False, acknowledge_network=False)
    assert (err.value.status_code, _code(err.value)) == (404, "APPROVAL_NOT_FOUND")
    async with SessionLocal() as db:
        assert (await db.get(ApprovalRequest, request_id)).status == "open"


# ── F9: the rule cleanup exemption is for a person, and says so ───────────────────────────────────────────────────────────────────

@pytest.fixture
def cleanup_probe(monkeypatch):
    seen = []

    async def deploy(db, host, op_id, *, actor, confirm_name):
        from app.services import audit_service
        seen.append(dict(audit_service.context.get() or {}))
        from app.errors import ErrorCode, api_error
        raise api_error(409, ErrorCode.VORSCHAU_ABGELAUFEN_ODER_BEREITS_VERWENDET)

    monkeypatch.setattr(rule_cleanup_service, "deploy", deploy)
    return seen


async def _cleanup_deploy(api, host_id):
    return await api.post(f"/api/hosts/{host_id}/rule-cleanup/{uuid.uuid4()}/deploy", json={"confirm_name": "fw1"})


@pytest.mark.asyncio
async def test_a_token_cannot_use_the_cleanup_exemption_and_a_person_leaves_a_note(client, respx_mock, cleanup_probe):
    world = await simple_world(client, respx_mock)
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    host_id = world["host_id"]

    # duty off (the default): nothing changes, for a token or a person, and no note
    for who in (api, client):
        assert (await _cleanup_deploy(who, host_id)).status_code == 409
    assert len(cleanup_probe) == 2 and not any("approval_exempt" in ctx for ctx in cleanup_probe)

    await set_mode("all")
    resp = await _cleanup_deploy(api, host_id)
    assert resp.status_code == 403 and code_of(resp) == "API_TOKEN_SCOPE_FORBIDDEN" and len(cleanup_probe) == 2     # never reached the service
    assert (await _cleanup_deploy(client, host_id)).status_code == 409
    assert cleanup_probe[-1]["approval_exempt"] == "cleanup"
    async with SessionLocal() as db:
        done = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "host", AuditEvent.action == "deploy", AuditEvent.status == "rejected"))).all()
    assert any((e.details or {}).get("approval_exempt") == "cleanup" for e in done)

    # a firewall the duty does not apply to is as free as before, token included
    other = await _other_host()
    await set_mode("selected", host_ids=[other])
    assert (await _cleanup_deploy(api, host_id)).status_code == 409
    assert "approval_exempt" not in cleanup_probe[-1]


@pytest.mark.asyncio
async def test_the_cleanup_exemption_applies_only_while_the_area_policy_is_under_the_duty(client, respx_mock, cleanup_probe):
    """Q-1: the cleanup removes rules. With "policy" taken out of the duty it is as free as before the duty: a token may use it and no note is left;
    with another area taken out nothing changes."""
    world = await simple_world(client, respx_mock)
    await make_user(client, "tokadmin2", "admin")
    _, api, _ = await login_with_token("tokadmin2", scope="admin")
    await set_mode("all", exempt_areas=["policy"])
    assert (await _cleanup_deploy(api, world["host_id"])).status_code == 409 and len(cleanup_probe) == 1 and "approval_exempt" not in cleanup_probe[-1]
    await set_mode("all", exempt_areas=["vpn", "network"])
    resp = await _cleanup_deploy(api, world["host_id"])
    assert resp.status_code == 403 and code_of(resp) == "API_TOKEN_SCOPE_FORBIDDEN" and len(cleanup_probe) == 1
    assert (await _cleanup_deploy(client, world["host_id"])).status_code == 409 and cleanup_probe[-1]["approval_exempt"] == "cleanup"
