"""1.43 fix round "fixd": what the second review of the approval duty (R18) and of the blueprint run (R20) still found open.

1  a token cannot lead SSO groups to an approver role (nor change the provider while one does): that would be its own second approver
2  a token cannot take over, demote or delete an account that can decide (reset-password, reset-2fa, role, delete, taking the right away)
3  a change of the firewall master data (cluster pairing, deleting) that makes the "selected" duty cover fewer firewalls is not silent
4  "approved elsewhere" only counts on a firewall that stands under the duty today
5  the removal check of a blueprint run asks for the waiting objects too (they cover for each other, or are confirmed behind its back)
6  the unavailable-firewall rule of the strict guard is the expiry job's alone (a VPN change keeps its old behaviour)
7  the switch of the approval messages is a person's only while the duty is on
8  the abort does not hold the policy lock during the long read of the firewall
9  a run started without the duty is ended with the removal only by an approver once the duty applies (fixe: not by its starter either)
"""
import asyncio
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select, text

from app.database import SessionLocal
from app.models.approval import ApprovalRequest
from app.models.audit import AuditEvent
from app.models.blueprint import BlueprintRun
from app.models.host import OpnsenseHost
from app.models.rule_deployment import RuleDeployment
from app.routers.rules import _load_rule
from app.services import (approval_policy, blueprint_run_service, management_guard, notification_checks, rule_deploy_service, rule_management_guard_service,
                          vpn_management_guard)
from tests import approval_flow_support as flow
from tests.approval_flow_support import code_of, login_with_token, make_user, mock_deploy, simple_world
from tests.approval_support import set_mode
from tests.test_approval_notifications import _request
from tests.test_blueprint_runs import RUNS, _create, _fresh, _get, _prove_elsewhere, _preview, _ready, _runner, _setup, _start, _step  # noqa: F401
from tests.test_blueprints import _code
from tests.test_rules import _rule_payload


def _forbidden(resp) -> bool:
    return resp.status_code == 403 and code_of(resp) == "API_TOKEN_SCOPE_FORBIDDEN"


# ── 1: the SSO settings ───────────────────────────────────────────────────────────────────────────────────────────────────────

ISSUER = "https://idp.test"


def _oidc(**extra) -> dict:
    return {"enabled": True, "display_name": "IdP", "issuer": ISSUER, "client_id": "c", **extra}


@pytest.mark.asyncio
async def test_a_token_cannot_point_sso_groups_at_an_approver_role_while_the_duty_is_on(client):
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    mapping = {"role_mappings": [{"group": "ops", "role": "operator"}]}

    # duty off: nothing changes for a token, whatever it maps
    assert (await api.put("/api/settings/oidc", json=_oidc(role_mappings=[{"group": "adm", "role": "admin"}]))).status_code == 200

    await set_mode("all")
    assert (await client.put("/api/settings/oidc", json=_oidc(**mapping))).status_code == 200                      # a person sets it up
    # a mapping that gives no decision stays possible for a token (nothing is granted), also a change of the provider
    assert (await api.put("/api/settings/oidc", json=_oidc(issuer="https://other-idp.test", **mapping))).status_code == 200
    # a group that leads to an approver role: not for a token (new row, a changed row ...)
    for body in (_oidc(role_mappings=[{"group": "ops", "role": "operator"}, {"group": "adm", "role": "admin"}]),
                 _oidc(role_mappings=[{"group": "ops", "role": "admin"}]),
                 {"admin_group": "adm"}):
        resp = await api.put("/api/settings/oidc", json=body)
        assert _forbidden(resp), (body, resp.text)
    assert (await client.get("/api/settings/oidc")).json()["role_mappings"] == [{"group": "ops", "role": "operator"}]
    # a person may, and then a token may not leave that group in place under another provider (the provider decides who arrives with it)
    assert (await client.put("/api/settings/oidc", json=_oidc(role_mappings=[{"group": "adm", "role": "admin"}]))).status_code == 200
    for body in ({"issuer": "https://evil-idp.test"}, {"enabled": False}, {"client_id": "x"}, {"groups_claim": "roles"}):
        resp = await api.put("/api/settings/oidc", json=body)
        assert _forbidden(resp), (body, resp.text)
    assert (await client.get("/api/settings/oidc")).json()["issuer"] == ISSUER
    assert (await client.put("/api/settings/oidc", json={"enabled": False})).status_code == 200


# ── 2: the accounts of approvers ──────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_token_cannot_take_over_demote_or_delete_an_approver_while_the_duty_is_on(client):
    await make_user(client, "tokadmin", "admin")
    victim = await make_user(client, "victim-admin", "admin")
    plain = await make_user(client, "victim-op", "operator")
    _, api, _ = await login_with_token("tokadmin", scope="admin")

    await set_mode("all")
    calls = [
        ("reset-password", lambda: api.post(f"/api/users/{victim}/reset-password", json={"new_password": "brand-new-pass-1"})),
        ("reset-2fa", lambda: api.post(f"/api/users/{victim}/reset-2fa")),
        ("demote", lambda: api.patch(f"/api/users/{victim}/role", json={"role": "operator"})),
        ("delete", lambda: api.delete(f"/api/users/{victim}")),
    ]
    for name, call in calls:
        resp = await call()
        assert _forbidden(resp), (name, resp.text)
    # the account is untouched: the old password still works
    assert (await flow.login("victim-admin")) is not None
    # accounts that cannot decide stay in the reach of the token
    assert (await api.post(f"/api/users/{plain}/reset-2fa")).status_code == 200
    assert (await api.post(f"/api/users/{plain}/reset-password", json={"new_password": "brand-new-pass-2"})).status_code == 200
    assert (await api.patch(f"/api/users/{plain}/role", json={"role": "read_only"})).status_code == 200
    assert (await api.delete(f"/api/users/{plain}")).status_code == 204
    # the person may do all of it
    assert (await client.post(f"/api/users/{victim}/reset-2fa")).status_code == 200
    assert (await client.post(f"/api/users/{victim}/reset-password", json={"new_password": "brand-new-pass-3"})).status_code == 200
    assert (await client.delete(f"/api/users/{victim}")).status_code == 204


@pytest.mark.asyncio
async def test_with_the_duty_off_a_token_still_manages_every_account(client):
    await make_user(client, "tokadmin", "admin")
    victim = await make_user(client, "victim-admin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    await set_mode("off")
    assert (await api.post(f"/api/users/{victim}/reset-2fa")).status_code == 200
    assert (await api.post(f"/api/users/{victim}/reset-password", json={"new_password": "brand-new-pass-1"})).status_code == 200
    assert (await api.patch(f"/api/users/{victim}/role", json={"role": "operator"})).status_code == 200
    assert (await api.delete(f"/api/users/{victim}")).status_code == 204


@pytest.mark.asyncio
async def test_a_token_cannot_take_the_decision_right_away_from_a_role(client):
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    deciders = ["policy.read", "approvals.read", "approvals.decide"]
    created = await client.post("/api/roles", json={"name": "Deciders", "permissions": deciders})
    assert created.status_code == 201, created.text
    key = created.json()["key"]
    await set_mode("all")
    resp = await api.put(f"/api/roles/{key}", json={"name": "Deciders", "description": "", "permissions": ["policy.read", "approvals.read"]})
    assert _forbidden(resp), resp.text
    # a change that keeps the right is no problem (and the person may remove it)
    assert (await api.put(f"/api/roles/{key}", json={"name": "Deciders", "description": "x", "permissions": deciders})).status_code == 200
    assert (await client.put(f"/api/roles/{key}", json={"name": "Deciders", "description": "", "permissions": ["policy.read"]})).status_code == 200


# ── 3: the master data of the firewalls ───────────────────────────────────────────────────────────────────────────────────────

async def _host(client, respx_mock, name, cluster=None):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    resp = await client.post("/api/hosts", json={"name": name, "base_url": f"https://{name}.test", "api_key": "k", "api_secret": "s", "verify_tls": False,
                                                 **({"cluster_name": cluster} if cluster else {})})
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _weakened() -> list[list[str]]:
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "approval_settings").order_by(AuditEvent.created_at))).all()
        return [r.details["weakened"] for r in rows]


@pytest.mark.asyncio
async def test_leaving_a_cluster_that_takes_the_duty_with_it_is_a_weakening(client, respx_mock):
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    a, b, c = await _host(client, respx_mock, "fw-a", "pair"), await _host(client, respx_mock, "fw-b", "pair"), await _host(client, respx_mock, "fw-c")
    await set_mode("selected", host_ids=[a])                                    # b is covered as the partner of a
    waiting = await _request([a])

    for body in ({"clear_cluster_name": True}, {"cluster_name": "elsewhere"}):
        resp = await api.patch(f"/api/hosts/{b}", json=body)
        assert _forbidden(resp), (body, resp.text)
    assert _forbidden(await api.patch(f"/api/hosts/{a}", json={"cluster_name": "elsewhere"}))                    # b falls out when a moves away
    assert await _weakened() == []
    # what only makes the duty bigger is not touched
    assert (await api.patch(f"/api/hosts/{c}", json={"cluster_name": "pair"})).status_code == 200
    assert (await api.patch(f"/api/hosts/{a}", json={"enabled": True})).status_code == 200

    # a person may, and it is said: audit entry, and the message of the weakened duty
    assert (await client.patch(f"/api/hosts/{b}", json={"clear_cluster_name": True})).status_code == 200
    assert await _weakened() == [["hosts_removed"]]
    async with SessionLocal() as db:
        problems = await notification_checks.check_approvals_disabled(db)
        assert [p["weakened"] for p in problems.values()] == [["hosts_removed"]] and not any(p["switched_off"] for p in problems.values())
        assert (await db.get(ApprovalRequest, waiting)).status == "open"                                         # still required: nothing withdrawn


@pytest.mark.asyncio
async def test_deleting_the_only_picked_firewall_switches_the_duty_off_loudly(client, respx_mock):
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    a, c = await _host(client, respx_mock, "fw-a"), await _host(client, respx_mock, "fw-c")
    await set_mode("selected", host_ids=[a])
    waiting = await _request([a])

    resp = await api.delete(f"/api/hosts/{a}?confirm_name=fw-a")
    assert _forbidden(resp), resp.text
    assert (await client.get(f"/api/hosts/{a}")).status_code == 200 and await _weakened() == []
    assert (await api.delete(f"/api/hosts/{c}?confirm_name=fw-c")).status_code == 204                               # not under the duty: free
    assert await _weakened() == []

    assert (await client.delete(f"/api/hosts/{a}?confirm_name=fw-a")).status_code == 204
    assert await _weakened() == [["switched_off"]]
    async with SessionLocal() as db:
        row = await db.get(ApprovalRequest, waiting)
        assert (row.status, row.close_reason) == ("withdrawn", "approvals_disabled")                              # what waited is closed like "off"
        assert not await approval_policy.duty_active(db)
        problems = await notification_checks.check_approvals_disabled(db)
        assert [p["switched_off"] for p in problems.values()] == [True]


@pytest.mark.asyncio
async def test_deleting_a_picked_firewall_that_took_its_partner_along_is_a_weakening_but_not_the_partner_itself(client, respx_mock):
    a, b, other = await _host(client, respx_mock, "fw-a", "pair"), await _host(client, respx_mock, "fw-b", "pair"), await _host(client, respx_mock, "fw-o")
    await set_mode("selected", host_ids=[a, other])
    assert (await client.delete(f"/api/hosts/{a}?confirm_name=fw-a")).status_code == 204                          # b is covered by a only: it falls out
    assert await _weakened() == [["hosts_removed"]]
    async with SessionLocal() as db:
        assert not await approval_policy.requires(db, await db.get(OpnsenseHost, uuid.UUID(b)))
    # picking both nodes keeps the partner covered when one of them goes: nothing is lost but the deleted firewall itself
    a2, b2 = await _host(client, respx_mock, "fw-a2", "pair2"), await _host(client, respx_mock, "fw-b2", "pair2")
    await set_mode("selected", host_ids=[a2, b2, other])
    assert (await client.delete(f"/api/hosts/{a2}?confirm_name=fw-a2")).status_code == 204
    assert await _weakened() == [["hosts_removed"]]


@pytest.mark.asyncio
async def test_host_changes_are_free_while_the_duty_is_off_or_covers_all(client, respx_mock):
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    a, b = await _host(client, respx_mock, "fw-a", "pair"), await _host(client, respx_mock, "fw-b", "pair")
    for mode in ("off", "all"):
        await set_mode(mode)
        assert (await api.patch(f"/api/hosts/{b}", json={"clear_cluster_name": True})).status_code == 200
        assert (await api.patch(f"/api/hosts/{b}", json={"cluster_name": "pair"})).status_code == 200
    assert await _weakened() == []
    await set_mode("off")
    assert (await api.delete(f"/api/hosts/{a}?confirm_name=fw-a")).status_code == 204


# ── 4: approved elsewhere ─────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_proof_on_a_firewall_the_duty_does_not_cover_does_not_count(client, respx_mock):
    ctx = await _setup(client, respx_mock)
    old = await _prove_elsewhere(client, respx_mock, ctx)                            # live on "existing" as it is now
    await _create(client, ctx)
    # only the new firewall is picked: "existing" is a lab firewall nobody had to ask about
    await set_mode("selected", host_ids=[ctx["new"]["id"]])
    preview = await _preview(client, ctx)
    assert preview["can_start"] is False and any(b["code"] == "BLUEPRINT_OBJECT_NEVER_APPROVED" for b in preview["blockers"])
    assert all(i["approved_elsewhere"] is False for i in preview["items"])
    # picked too: now somebody had to approve it there
    await set_mode("selected", host_ids=[ctx["new"]["id"], old["id"]])
    preview = await _preview(client, ctx)
    assert preview["can_start"] is True and all(i["approved_elsewhere"] is True for i in preview["items"])
    # and the duty on everywhere keeps working as before
    await set_mode("all")
    assert (await _preview(client, ctx))["can_start"] is True


# ── 5, 8: the removal check of the abort ──────────────────────────────────────────────────────────────────────────────────────

async def _two_rules_one_waiting(client, respx_mock):
    """Run in progress: the alias confirmed, ``rule one`` confirmed (by the normal route), ``rule two`` still waiting."""
    ctx = await _setup(client, respx_mock)
    made = await client.post("/api/rules", json=_rule_payload([], description="rule two", destination_net="web", target_group_ids=[ctx["blue"]]))
    assert made.status_code == 201, made.text
    ctx["ids"]["rule2"] = made.json()["id"]
    await _create(client, ctx)
    await _preview(client, ctx)
    await _start(client, ctx)
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    await _step(client, ctx, "advance")                                                # both rules are pushed and wait
    assert (await client.post(f"/api/rules/{ctx['ids']['rule']}/confirm")).status_code == 200
    return ctx


def _recording_check(monkeypatch, asked, *, during=None):
    async def check(db, rules, host, **kwargs):
        asked.append(sorted(r.description for r in rules))
        if during is not None:
            await during()
        return {"hosts": [], "risk": "none"}
    monkeypatch.setattr(rule_management_guard_service, "check_removals", check)


@pytest.mark.asyncio
async def test_the_removal_check_includes_the_rules_that_still_wait(client, respx_mock, monkeypatch):
    """A confirmed rule and a waiting one can cover for each other: the abort takes BOTH off, so the question is about both."""
    ctx = await _two_rules_one_waiting(client, respx_mock)
    asked = []
    _recording_check(monkeypatch, asked)
    ended = await _step(client, ctx, "abort", mode="remove")
    assert asked == [["rule one", "rule two"], ["rule one"]]           # fixe: asked again right before the deletions; the waiting rule is taken back by then
    assert ended["status"] == "cancelled" and ctx["firewall"].rules == [] and ctx["firewall"].aliases == []


@pytest.mark.asyncio
async def test_a_confirmation_that_comes_after_the_look_was_in_the_question(client, respx_mock, monkeypatch):
    """The abort lets go of the policy lock while it reads the firewall, so somebody can confirm the waiting rule in that moment (the normal
    route takes the lock first, but only until the abort has it again). The abort then finds the rule confirmed and removes it: it must
    have been in the question, or it goes off without anybody having asked."""
    ctx = await _two_rules_one_waiting(client, respx_mock)
    asked = []

    async def confirm_two():
        if len(asked) > 1:                                                                  # only during the first question (fixe: there is a second one)
            return
        async with SessionLocal() as db:
            assert len(await rule_deploy_service.confirm_rule(db, SimpleNamespace(id=uuid.UUID(ctx["ids"]["rule2"])))) == 1
    _recording_check(monkeypatch, asked, during=confirm_two)
    ended = await _step(client, ctx, "abort", mode="remove")
    assert asked == [["rule one", "rule two"], ["rule one", "rule two"]]               # confirmed meanwhile: in both questions
    assert ended["status"] == "cancelled" and ctx["firewall"].rules == []                       # removed after it was asked about


@pytest.mark.asyncio
async def test_the_abort_holds_the_policy_lock_only_for_the_second_question_and_the_removal(client, respx_mock, monkeypatch):
    """fixe: the first question (fail fast, nothing changed yet) does not hold the lock during the long read; the one right before the deletions
    does, and keeps it to the last deletion (like the routes). The first call finds it free, the second does not."""
    ctx = await _ready(client, respx_mock)
    for _ in range(2):
        await _step(client, ctx, "advance")
        await _step(client, ctx, "confirm")
    free = []

    async def during():
        async with SessionLocal() as other:
            free.append(bool(await other.scalar(text("SELECT pg_try_advisory_xact_lock(728194031)"))))
    _recording_check(monkeypatch, [], during=during)
    assert (await _step(client, ctx, "abort", mode="remove"))["status"] == "cancelled"
    assert free == [True, False]


@pytest.mark.asyncio
async def test_a_confirmation_that_waits_behind_a_revert_finds_nothing_to_confirm(client, respx_mock):
    """The confirmation locks the pending deployments it changes, so a revert that holds the row (the abort of a blueprint run) finishes
    first and the confirmation does not turn a taken-back deployment into a confirmed one, whatever else it holds."""
    world = await simple_world(client, respx_mock)
    mock_deploy(respx_mock, world["base_url"])
    assert (await client.post(f"/api/rules/{world['rule']}/deploy")).status_code == 200
    async with SessionLocal() as reverting:
        dep = await reverting.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == uuid.UUID(world["rule"])).with_for_update())
        assert dep.status == "pending"
        dep.status = "reverted"
        await reverting.flush()

        async def confirm():
            async with SessionLocal() as db:
                return await rule_deploy_service.confirm_rule(db, await _load_rule(db, uuid.UUID(world["rule"])))
        task = asyncio.create_task(confirm())
        await asyncio.sleep(0.5)                                  # the confirmation is waiting for the row
        assert not task.done()
        await reverting.commit()
        assert await asyncio.wait_for(task, 10) == []
    async with SessionLocal() as db:
        assert (await db.scalar(select(RuleDeployment.status).where(RuleDeployment.rule_id == uuid.UUID(world["rule"])))) == "reverted"


@pytest.mark.asyncio
async def test_taking_back_a_waiting_object_locks_its_deployment_row(client, respx_mock, monkeypatch):
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")                                                       # the alias waits
    seen = []
    real = blueprint_run_service._deployment

    async def spy(db, info, object_id, host_id, **kwargs):
        seen.append(kwargs.get("lock", False))
        return await real(db, info, object_id, host_id, **kwargs)
    monkeypatch.setattr(blueprint_run_service, "_deployment", spy)
    assert (await _step(client, ctx, "abort", mode="keep"))["status"] == "cancelled"
    assert seen.count(True) == 1                                                              # the one look right before the revert, and only that one


@pytest.mark.asyncio
async def test_a_locked_look_at_a_deployment_blocks_a_second_one_until_the_end_of_the_transaction(client, respx_mock):
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    info = blueprint_run_service.INFO["alias"]
    item = next(i for i in (await _get(client, ctx))["items"] if i["status"] == "pushed")
    async with SessionLocal() as one, SessionLocal() as two:
        host_id = uuid.UUID(ctx["new"]["id"])
        assert await blueprint_run_service._deployment(one, info, uuid.UUID(item["object_id"]), host_id, lock=True) is not None
        with pytest.raises(Exception, match="could not obtain lock|LockNotAvailable"):
            await two.execute(text("SET LOCAL lock_timeout = '200ms'"))
            await blueprint_run_service._deployment(two, info, uuid.UUID(item["object_id"]), host_id, lock=True)


# ── 9: ending a run that started without the duty ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_run_started_without_the_duty_is_ended_with_the_removal_only_by_an_approver_once_it_applies(client, respx_mock):
    """fixe: the starter of a ``not_required`` run is no exception any more (he never had to ask anybody); only an approver ends it."""
    await set_mode("off")
    ctx = await _ready(client, respx_mock)                                                   # approval: not_required
    await _step(client, ctx, "advance")
    await _step(client, ctx, "confirm")
    assert (await _get(client, ctx))["approval"]["mode"] == "not_required"
    runner_id, runner = await _runner(client)
    try:
        await set_mode("selected", host_ids=[ctx["new"]["id"]])                                  # the duty now applies to this firewall
        denied = await runner.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove"})
        assert denied.status_code == 409 and _code(denied) == "APPROVAL_REQUIRED", denied.text
        assert denied.json()["detail"]["params"]["route_key"] == "blueprint_runs.abort_remove"
        assert ctx["firewall"].deletes() == []
        # the account that started the run is no exception for a run that began without the duty
        async with SessionLocal() as db:
            run = await db.get(BlueprintRun, uuid.UUID(ctx["run"]))
            run.started_by_id = runner_id
            await db.commit()
        again = await runner.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove"})
        assert again.status_code == 409 and _code(again) == "APPROVAL_REQUIRED", again.text
        assert ctx["firewall"].deletes() == []
        # an approver ends it with the removal
        assert (await client.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove", "acknowledge_management_risk": True})).status_code == 200
    finally:
        await runner.aclose()


@pytest.mark.asyncio
async def test_a_run_on_a_firewall_the_duty_does_not_cover_is_still_ended_by_anybody_who_may(client, respx_mock):
    await set_mode("off")
    ctx = await _ready(client, respx_mock)
    await _step(client, ctx, "advance")
    await set_mode("selected", host_ids=[await _host(client, respx_mock, "lab")])
    _, runner = await _runner(client)
    try:
        assert (await runner.post(f"{RUNS}/{ctx['run']}/abort", json={"mode": "remove"})).status_code == 200
    finally:
        await runner.aclose()


# ── 6: the guard and a firewall that cannot be read ───────────────────────────────────────────────────────────────────────────

def _answer(*, risk="none", status="ok"):
    return {"hosts": [{"host_name": "fw", "risk": risk, "status": status, "findings": [{"sure": False, "reason": "own_address_unknown"}] if risk != "none" else []}],
            "risk": risk}


def test_an_unreadable_firewall_counts_only_where_the_caller_says_so():
    unreadable = _answer(status="unavailable")
    for strict in (False, True):
        assert management_guard.risky_hosts(unreadable, strict=strict) == []                      # the normal check, the VPN guard: a person decides
    assert [h["host_name"] for h in management_guard.risky_hosts(unreadable, strict=True, unavailable_is_risky=True)] == ["fw"]
    assert [h["host_name"] for h in management_guard.risky_hosts(unreadable, unavailable_is_risky=True)] == ["fw"]
    assert management_guard.risky_hosts(_answer(risk="unknown"), strict=True) != []                # strict alone still counts the doubtful
    assert management_guard.risky_hosts(_answer(risk="unknown")) == []
    with pytest.raises(Exception) as refused:
        management_guard.enforce(unreadable, False, strict=True, unavailable_is_risky=True)
    assert refused.value.status_code == 409
    assert management_guard.enforce(unreadable, False, strict=True) == []


@pytest.mark.asyncio
async def test_the_vpn_guard_does_not_ask_for_an_acknowledgement_when_the_firewall_cannot_be_read(monkeypatch):
    async def check(db, kind, entity, hosts):
        return _answer(status="unavailable")
    monkeypatch.setattr(vpn_management_guard, "check_vpn", check)
    await vpn_management_guard.refuse_unless_acknowledged(None, "ipsec", object(), [object()], False)       # no 409: as before 1.43 fixb

    async def doubtful(db, kind, entity, hosts):
        return _answer(risk="unknown")
    monkeypatch.setattr(vpn_management_guard, "check_vpn", doubtful)
    with pytest.raises(Exception) as refused:                                                   # a doubtful answer still needs the tick (G10)
        await vpn_management_guard.refuse_unless_acknowledged(None, "ipsec", object(), [object()], False)
    assert refused.value.status_code == 409


# ── 7: the switch of the approval messages ────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_switch_of_the_approval_messages_is_an_ordinary_setting_while_the_duty_is_off(client):
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    await set_mode("off")
    assert (await api.put("/api/notifications/settings", json={"approval_requests_enabled": False})).status_code == 200
    assert (await api.put("/api/notifications/settings", json={"approval_requests_enabled": True})).status_code == 200
    await set_mode("all")
    assert _forbidden(await api.put("/api/notifications/settings", json={"approval_requests_enabled": False}))
    await set_mode("selected", host_ids=[])                                                   # nothing picked: nothing is required, like off
    assert _forbidden(await api.put("/api/notifications/settings", json={"approval_requests_enabled": False}))
