"""R22-3 / R18 (docs/DESIGN-CAPACITY-LIFECYCLE.md B5): who may put an automatic switch-off on a timetable.

The decision of a person is taken when the expiry is SET, and there it is guarded: with the approval duty on for a firewall the rule
targets, only a caller who may roll out without a request (an approver, when the duty applies to non-approvers only) may set, move or
remove an automatic expiry. The job itself is never blocked by the duty (tests/test_rule_lifecycle_job.py closes that side), and the
scenario of the management guard that makes the expiry of a block rule free of findings is pinned here too (B4.7)."""
from datetime import datetime, timedelta, timezone

import pytest

from app.services import rule_management_guard_service as guard_service
from app.services.rule_analysis import context as ctx_mod
from tests import approval_support, test_rules
from tests.test_rule_lifecycle import _account, _code, _enable, _row, _set_row

HOUR = timedelta(hours=1)


def _soon() -> str:
    return (datetime.now(timezone.utc) + 2 * HOUR).isoformat()


async def _world(client, respx_mock, hosts=1):
    approval_support.mock_firewalls(respx_mock)
    created = [await test_rules._create_host(client, f"fw{i + 1}", f"https://fw{i + 1}.test") for i in range(hosts)]
    resp = await client.post("/api/rules", json=test_rules._rule_payload([h["id"] for h in created], description="Temporary access"))
    assert resp.status_code == 201, resp.text
    return resp.json()["id"], created


async def _set(who, rule_id, *, auto=True, expires=True, stamp=None):
    return await who.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": _soon() if expires else None, "auto_disable": auto, "expected_updated_at": stamp})


async def _stamp(client, rule_id):
    return (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()["updated_at"]


# ── the duty is off: nothing changes ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_with_the_duty_off_an_operator_sets_and_removes_an_automatic_expiry(client, respx_mock):
    rule_id, _ = await _world(client, respx_mock)
    await _enable(client)
    op = await _account(client, "lc-op-off", "operator")
    try:
        assert (await _set(op, rule_id)).status_code == 200
        assert (await op.post(f"/api/rules/{rule_id}/lifecycle/clear")).status_code == 200
    finally:
        await op.aclose()


# ── the duty is on for a firewall of the rule ────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["all", "selected"])
async def test_an_operator_under_the_duty_may_neither_set_nor_remove_an_automatic_expiry_but_an_admin_may(client, respx_mock, mode):
    rule_id, hosts = await _world(client, respx_mock)
    await _enable(client)
    await approval_support.set_mode(mode, applies_to="non_approvers", host_ids=[hosts[0]["id"]] if mode == "selected" else ())
    op = await _account(client, f"lc-op-duty-{mode}", "operator")
    try:
        refused = await _set(op, rule_id)
        assert refused.status_code == 403 and _code(refused) == "RULE_EXPIRY_NEEDS_APPROVER", refused.text
        assert await _row(rule_id) is None                                                   # nothing was stored
        assert (await _set(client, rule_id)).status_code == 200                              # the administrator holds approvals.decide: free to deploy
        assert (await _row(rule_id)).auto_disable is True
        # moving it, switching the automatic part off, removing it altogether: each is a decision about the timetable of a write
        moved = await _set(op, rule_id, stamp=await _stamp(client, rule_id))
        assert moved.status_code == 403 and _code(moved) == "RULE_EXPIRY_NEEDS_APPROVER"
        reminder = await _set(op, rule_id, auto=False, stamp=await _stamp(client, rule_id))
        assert reminder.status_code == 403 and _code(reminder) == "RULE_EXPIRY_NEEDS_APPROVER"
        removed = await _set(op, rule_id, expires=False, auto=False, stamp=await _stamp(client, rule_id))
        assert removed.status_code == 403 and _code(removed) == "RULE_EXPIRY_NEEDS_APPROVER"
        cleared = await op.post(f"/api/rules/{rule_id}/lifecycle/clear")
        assert cleared.status_code == 403 and _code(cleared) == "RULE_EXPIRY_NEEDS_APPROVER"
        row = await _row(rule_id)
        assert row.auto_disable is True and row.expires_at is not None                       # untouched by every refused call
        assert (await client.post(f"/api/rules/{rule_id}/lifecycle/clear")).status_code == 200
    finally:
        await op.aclose()


@pytest.mark.asyncio
async def test_an_operator_under_the_duty_cannot_start_a_failed_automatic_expiry_again_but_an_approver_can(client, respx_mock):
    """"Try again" puts the write on the timetable at once: it is the same decision as setting the expiry (R22-3, review A3)."""
    rule_id, hosts = await _world(client, respx_mock)
    await _enable(client)
    await approval_support.set_mode("all", applies_to="non_approvers")
    assert (await _set(client, rule_id)).status_code == 200
    await _set_row(rule_id, expiry_state="failed", expiry_attempts=3)
    op = await _account(client, "lc-op-retry", "operator")
    try:
        refused = await op.post(f"/api/rules/{rule_id}/lifecycle/retry-expiry")
        assert refused.status_code == 403 and _code(refused) == "RULE_EXPIRY_NEEDS_APPROVER", refused.text
        row = await _row(rule_id)
        assert row.expiry_state == "failed" and row.expiry_attempts == 3                      # untouched by the refused call
        assert (await client.post(f"/api/rules/{rule_id}/lifecycle/retry-expiry")).status_code == 200
        assert (await _row(rule_id)).expiry_state == "scheduled"
    finally:
        await op.aclose()


@pytest.mark.asyncio
async def test_a_reminder_without_automatic_switch_off_is_free_for_an_operator_under_the_duty(client, respx_mock):
    rule_id, hosts = await _world(client, respx_mock)
    await _enable(client)
    await approval_support.set_mode("all", applies_to="non_approvers")
    op = await _account(client, "lc-op-reminder", "operator")
    try:
        assert (await _set(op, rule_id, auto=False)).status_code == 200                      # no write is put on a timetable
        assert (await op.post(f"/api/rules/{rule_id}/lifecycle/clear")).status_code == 200
    finally:
        await op.aclose()


@pytest.mark.asyncio
async def test_a_duty_on_other_firewalls_does_not_concern_this_rule(client, respx_mock):
    rule_id, hosts = await _world(client, respx_mock, hosts=2)
    other = (await test_rules._create_host(client, "fw-other", "https://fw-other.test"))["id"]
    await _enable(client)
    await approval_support.set_mode("selected", applies_to="non_approvers", host_ids=[other])
    op = await _account(client, "lc-op-other", "operator")
    try:
        assert (await _set(op, rule_id)).status_code == 200
    finally:
        await op.aclose()


@pytest.mark.asyncio
async def test_a_duty_that_applies_to_everyone_leaves_even_the_administrator_to_the_request_path(client, respx_mock):
    rule_id, hosts = await _world(client, respx_mock)
    await _enable(client)
    await approval_support.set_mode("all", applies_to="everyone")
    refused = await _set(client, rule_id)
    assert refused.status_code == 403 and _code(refused) == "RULE_EXPIRY_NEEDS_APPROVER"
    assert (await _set(client, rule_id, auto=False)).status_code == 200                      # a reminder never needed an approver


@pytest.mark.asyncio
async def test_one_firewall_of_two_under_the_duty_is_enough(client, respx_mock):
    rule_id, hosts = await _world(client, respx_mock, hosts=2)
    await _enable(client)
    await approval_support.set_mode("selected", applies_to="non_approvers", host_ids=[hosts[1]["id"]])
    op = await _account(client, "lc-op-two", "operator")
    try:
        assert _code(await _set(op, rule_id)) == "RULE_EXPIRY_NEEDS_APPROVER"
    finally:
        await op.aclose()


# ── B4.7: the management guard has nothing to say about taking a block rule out of effect ────────────────────────────────────────

def _context(rows):
    return ctx_mod.Context(rows=rows, pf=None, interfaces={}, groups=None, aliases={}, port_forwards=None)


def _row_of(uuid_, action, enabled="1"):
    return {"uuid": uuid_, "action": action, "enabled": enabled, "interface": "lan", "sort_order": "000001.0000001", "protocol": "tcp",
            "source_net": "any", "destination_net": "any", "destination_port": "443", "direction": "in", "ipprotocol": "inet", "quick": "1"}


def _payload(action, enabled):
    return {"enabled": enabled, "action": action, "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "tcp",
            "source_net": "any", "source_port": "", "destination_net": "any", "destination_port": "443", "description": "x", "log": "0"}


@pytest.mark.parametrize("deployed,payload,cannot_block", [
    ("block", _payload("block", "0"), True),        # a block rule switched off: only permission is added
    ("reject", _payload("reject", "0"), True),
    ("pass", _payload("pass", "0"), False),         # a pass rule switched off may take the way away
    ("pass", _payload("pass", "1"), False),         # an edited pass rule
    ("pass", _payload("block", "0"), False),        # a pass rule replaced by a (disabled) block rule: the pass is gone
    ("block", _payload("block", "1"), False),       # a block rule that stays in effect
    ("block", _payload("pass", "0"), False),
])
def test_only_switching_a_blocking_rule_off_cannot_block(deployed, payload, cannot_block):
    scenario = guard_service._scenario([(payload, "u-1")], _context([_row_of("u-1", deployed)]))
    assert scenario.cannot_block is cannot_block


def test_a_new_pass_rule_still_cannot_block_and_a_missing_deployed_copy_is_no_free_pass():
    assert guard_service._scenario([(_payload("pass", "1"), None)], _context([])).cannot_block is True
    assert guard_service._scenario([(_payload("block", "0"), "u-gone")], _context([])).cannot_block is False


def test_several_steps_cannot_block_only_if_every_step_cannot():
    ctx = _context([_row_of("u-1", "block"), _row_of("u-2", "pass")])
    assert guard_service._scenario([(_payload("block", "0"), "u-1")], ctx).cannot_block is True
    assert guard_service._scenario([(_payload("block", "0"), "u-1"), (_payload("pass", "0"), "u-2")], ctx).cannot_block is False
