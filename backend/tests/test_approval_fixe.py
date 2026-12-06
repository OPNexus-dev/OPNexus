"""1.43 fix round "fixe": what the re-check of "fixd" still found open.

1  an empty cluster name is "no cluster", never a cluster of its own (it hid a weakening of the "selected" duty from the check)
2  a blueprint run that began without the duty may not go on (advance) as a non-approver once the duty covers the firewall; its starter is
   no exception for the removal either (that is in test_approval_fixd.py)
3  the abort keeps the policy lock from the question right before the deletions up to the last deletion
5  PUT /api/roles/<built-in> answers ROLE_BUILTIN for a token as for a person
"""
import uuid

import pytest
from sqlalchemy import select, text

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import approval_policy, blueprint_run_service
from tests.approval_flow_support import code_of, login_with_token, make_user
from tests.approval_support import set_mode
from tests.test_approval_fixd import _forbidden, _host, _recording_check, _weakened
from tests.test_blueprint_runs import RUNS, _code, _get, _ready, _runner, _states, _step


# ── 1: the empty cluster name ─────────────────────────────────────────────────────────────────────────────────────────────────

async def _cluster_of(host_id) -> str | None:
    async with SessionLocal() as db:
        return (await db.get(OpnsenseHost, uuid.UUID(host_id), populate_existing=True)).cluster_name


@pytest.mark.asyncio
async def test_an_empty_cluster_name_is_no_cluster_and_cannot_hide_a_weakening(client, respx_mock):
    """A (cluster "pair", partner B) and C (no cluster) are picked. The token first "gives" C the empty cluster name (a reinforcement
    at first sight), then takes B out of its cluster the same way: B must not stay "covered" through the group of empty names."""
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    a, b, c = await _host(client, respx_mock, "fw-a", "pair"), await _host(client, respx_mock, "fw-b", "pair"), await _host(client, respx_mock, "fw-c")
    await set_mode("selected", host_ids=[a, c])
    assert (await api.patch(f"/api/hosts/{c}", json={"cluster_name": ""})).status_code == 200
    assert await _cluster_of(c) is None                                                    # stored as "no cluster"
    assert _forbidden(await api.patch(f"/api/hosts/{b}", json={"cluster_name": ""}))       # b would fall out of the duty
    assert _forbidden(await api.patch(f"/api/hosts/{b}", json={"cluster_name": "   "}))    # blanks are the same
    assert await _cluster_of(b) == "pair" and await _weakened() == []
    async with SessionLocal() as db:
        assert await approval_policy.requires(db, await db.get(OpnsenseHost, uuid.UUID(b)))
    # a person may, and it is said
    assert (await client.patch(f"/api/hosts/{b}", json={"cluster_name": " "})).status_code == 200
    assert await _cluster_of(b) is None and await _weakened() == [["hosts_removed"]]
    async with SessionLocal() as db:
        assert not await approval_policy.requires(db, await db.get(OpnsenseHost, uuid.UUID(b)))


@pytest.mark.asyncio
async def test_an_empty_cluster_name_already_in_the_database_is_no_cluster_for_the_duty(client, respx_mock):
    """No migration: a row that holds "" from before is tolerated, it does not join the others that hold "" nor cover them."""
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    a, b, c = await _host(client, respx_mock, "fw-a", "pair"), await _host(client, respx_mock, "fw-b", "pair"), await _host(client, respx_mock, "fw-c")
    async with SessionLocal() as db:
        await db.execute(text("UPDATE opnsense_hosts SET cluster_name = '' WHERE id = :id"), {"id": c})
        await db.commit()
    await set_mode("selected", host_ids=[a, c])
    async with SessionLocal() as db:
        scope = await approval_policy.required_scope(db)
        assert scope == {uuid.UUID(a), uuid.UUID(b), uuid.UUID(c)}
    other = await _host(client, respx_mock, "fw-d")
    async with SessionLocal() as db:
        await db.execute(text("UPDATE opnsense_hosts SET cluster_name = '' WHERE id = :id"), {"id": other})
        await db.commit()
        assert not await approval_policy.requires(db, await db.get(OpnsenseHost, uuid.UUID(other)))
        assert set(await approval_policy.expanded_host_ids(db, [uuid.UUID(c)])) == {uuid.UUID(c)}            # "" has no partners
    assert _forbidden(await api.patch(f"/api/hosts/{b}", json={"cluster_name": ""}))


@pytest.mark.asyncio
async def test_a_new_firewall_with_a_blank_cluster_name_gets_none(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-new", "  ")
    assert await _cluster_of(host_id) is None


@pytest.mark.asyncio
async def test_deleting_a_pure_partner_is_no_weakening(client, respx_mock):
    """B is covered only as the partner of the picked A: deleting B itself takes nothing away that was not deleted with it."""
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    a, b = await _host(client, respx_mock, "fw-a", "pair"), await _host(client, respx_mock, "fw-b", "pair")
    await set_mode("selected", host_ids=[a])
    assert (await api.delete(f"/api/hosts/{b}?confirm_name=fw-b")).status_code == 204
    assert await _weakened() == []
    assert _forbidden(await api.delete(f"/api/hosts/{a}?confirm_name=fw-a"))                  # the picked one is still guarded


# ── 2: advance after the duty came ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_run_begun_without_the_duty_does_not_go_on_for_a_non_approver_once_it_applies(client, respx_mock):
    await set_mode("off")
    ctx = await _ready(client, respx_mock)                                                     # approval: not_required, nothing pushed yet
    assert (await _get(client, ctx))["approval"]["mode"] == "not_required"
    _, runner = await _runner(client)
    try:
        await set_mode("selected", host_ids=[ctx["new"]["id"]])
        before = _states(await _get(client, ctx))
        denied = await runner.post(f"{RUNS}/{ctx['run']}/advance")
        assert denied.status_code == 409 and _code(denied) == "APPROVAL_REQUIRED", denied.text
        assert denied.json()["detail"]["params"]["can_request"] is False
        assert denied.json()["detail"]["params"]["route_key"] == "blueprint_runs.advance"
        assert ctx["firewall"].adds() == [] and _states(await _get(client, ctx)) == before                 # nothing was pushed or changed
        # who can decide may go on
        assert (await client.post(f"{RUNS}/{ctx['run']}/advance")).status_code == 200
        assert any(s == "pushed" for s in _states(await _get(client, ctx)).values())
        # a firewall the duty does not cover (any more): the runner goes on again (after the section is confirmed)
        await _step(client, ctx, "confirm")
        await set_mode("selected", host_ids=[await _host(client, respx_mock, "lab")])
        assert (await runner.post(f"{RUNS}/{ctx['run']}/advance")).status_code == 200
    finally:
        await runner.aclose()


@pytest.mark.asyncio
async def test_verify_stays_open_when_the_duty_came_later(client, respx_mock):
    """``verify`` only reads the firewall (and ends the run): no check of the duty in front of it."""
    await set_mode("off")
    ctx = await _ready(client, respx_mock)
    for _ in range(6):
        view = await _get(client, ctx)
        if view["status"] == "verifying":
            break
        await _step(client, ctx, {"running": "advance", "awaiting_confirm": "confirm"}[view["status"]])
    assert (await _get(client, ctx))["status"] == "verifying"
    _, runner = await _runner(client)
    try:
        await set_mode("selected", host_ids=[ctx["new"]["id"]])
        resp = await runner.post(f"{RUNS}/{ctx['run']}/verify")
        assert resp.status_code == 200, resp.text
    finally:
        await runner.aclose()


# ── 3: the policy lock during the removal ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_abort_keeps_the_policy_lock_from_the_question_to_the_last_deletion(client, respx_mock, monkeypatch):
    """Two sessions: while the abort deletes (before EVERY deletion) a second session cannot take the lock the routes ask and delete under,
    so a rule that is deleted elsewhere cannot pass its question against a firewall that still has the abort's rules."""
    ctx = await _ready(client, respx_mock)
    for _ in range(2):
        await _step(client, ctx, "advance")
        await _step(client, ctx, "confirm")
    _recording_check(monkeypatch, [])
    seen = []
    real = blueprint_run_service.ensure_no_open_cleanup                                          # asked once before each deletion

    async def spy(db, hosts):
        async with SessionLocal() as other:
            seen.append(bool(await other.scalar(text("SELECT pg_try_advisory_xact_lock(728194031)"))))
        return await real(db, hosts)
    monkeypatch.setattr(blueprint_run_service, "ensure_no_open_cleanup", spy)
    assert (await _step(client, ctx, "abort", mode="remove"))["status"] == "cancelled"
    assert len(ctx["firewall"].deletes()) == 2 and len(seen) == 2
    assert seen == [False, False]                                                                # held for the first AND the second deletion
    async with SessionLocal() as other:                                                          # and let go at the end
        assert await other.scalar(text("SELECT pg_try_advisory_xact_lock(728194031)"))


@pytest.mark.asyncio
async def test_a_second_session_waits_for_the_removal_to_end(client, respx_mock, monkeypatch):
    """The other direction: a route that takes the lock meanwhile waits - it does not run between two deletions."""
    ctx = await _ready(client, respx_mock)
    for _ in range(2):
        await _step(client, ctx, "advance")
        await _step(client, ctx, "confirm")
    _recording_check(monkeypatch, [])
    real = blueprint_run_service.ensure_no_open_cleanup
    blocked = []

    async def spy(db, hosts):
        async with SessionLocal() as other:
            await other.execute(text("SET LOCAL lock_timeout = '150ms'"))
            try:
                await other.execute(text("SELECT pg_advisory_xact_lock(728194031)"))
                blocked.append(False)
            except Exception:       # noqa: BLE001 - the lock timeout is the proof
                blocked.append(True)
        return await real(db, hosts)
    monkeypatch.setattr(blueprint_run_service, "ensure_no_open_cleanup", spy)
    assert (await _step(client, ctx, "abort", mode="remove"))["status"] == "cancelled"
    assert blocked == [True, True]


# ── 5: the built-in role ──────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_token_gets_role_builtin_for_a_built_in_role_while_the_duty_is_on(client):
    await make_user(client, "tokadmin", "admin")
    _, api, _ = await login_with_token("tokadmin", scope="admin")
    await set_mode("all")
    for key in ("admin", "operator", "read_only"):
        resp = await api.put(f"/api/roles/{key}", json={"name": key, "permissions": []})
        assert resp.status_code == 409 and code_of(resp) == "ROLE_BUILTIN", (key, resp.text)
