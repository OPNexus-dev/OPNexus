"""The protection rules of tunable changes (1.47, B-5; app/services/tunable_guard.py, docs/PLAN-1.47-DESIGN-B5.md 3.1)."""
import pytest

from app.services import tunable_guard
from tests.system_support import FakeSystem
from tests.test_network_changes import _execute, _preview, _setup

BASE = "https://198.51.100.61"


async def fw(client, respx_mock, name="fw-tg", base=BASE, **kw):
    system = FakeSystem(respx_mock, base, **kw)
    return await _setup(client, respx_mock, name, base=base), system


def codes(plan, section):
    return [x["code"] for x in plan[section]]


async def plan_of(client, host_id, action, fields, uuid=None):
    response = await _preview(client, host_id, kind="tunable", action=action, uuid=uuid, fields=fields)
    assert response.status_code == 200, response.text
    return response.json()


# ── pure rules ────────────────────────────────────────────────────────────────────────────────────────────────

def test_areas_are_matched_by_prefix():
    assert tunable_guard.area_of("net.inet.tcp.syncookies") == "net.inet.tcp."
    assert tunable_guard.area_of("kern.maxfilesperproc") == "kern.maxfiles"
    assert tunable_guard.area_of("net.inet.icmp.icmplim") is None


def test_integers_include_negative_ones_and_nothing_else():
    assert [tunable_guard.is_integer(v) for v in ("0", "-1", "250", " 7 ", "1.5", "abc", "", "0x10", "1e3")] == [True, True, True, True, False, False, False, False, False]


# ── blocked names ──────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(tunable_guard.BLOCKED))
async def test_a_blocked_name_is_never_written_in_any_action(client, respx_mock, name):
    host_id, system = await fw(client, respx_mock, own=[(name, "5")])
    own = system.own_uuid(name)
    for action, uuid, fields in (("add", None, {"tunable": name, "value": "0"}), ("set", own, {"value": "0"}), ("del", own, {})):
        plan = await plan_of(client, host_id, action, fields, uuid)
        assert "tunable_blocked" in codes(plan, "blocks") and plan["can_execute"] is False, action
    refused = await _execute(client, host_id, plan["token"], True, kind="tunable", action="del", uuid=own, fields={})
    assert refused.status_code == 409 and system.item_writes == []


# ── kern.ipc.tls.enable ─────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ktls_may_only_be_written_as_zero(client, respx_mock):
    host_id, system = await fw(client, respx_mock)
    one = await plan_of(client, host_id, "add", {"tunable": tunable_guard.KTLS, "value": "1"})
    assert "tunable_ktls_protects_api" in codes(one, "blocks")
    zero = await plan_of(client, host_id, "add", {"tunable": tunable_guard.KTLS, "value": "0"})
    assert "tunable_ktls_protects_api" not in codes(zero, "blocks") and zero["can_execute"] is True


@pytest.mark.asyncio
async def test_the_ktls_zero_row_is_never_removed_or_changed(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[(tunable_guard.KTLS, "0"), ("net.inet.icmp.icmplim", "250")])
    row = system.own_uuid(tunable_guard.KTLS)
    assert "tunable_ktls_protects_api" in codes(await plan_of(client, host_id, "del", {}, row), "blocks")
    assert "tunable_ktls_protects_api" in codes(await plan_of(client, host_id, "set", {"value": "1"}, row), "blocks")
    assert "tunable_ktls_protects_api" in codes(await plan_of(client, host_id, "set", {"tunable": "kern.other", "value": "0"}, row), "blocks")
    assert "tunable_ktls_protects_api" not in codes(await plan_of(client, host_id, "set", {"descr": "kTLS off"}, row), "blocks")


@pytest.mark.asyncio
async def test_a_ktls_row_that_says_one_protects_nothing_and_may_go(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[(tunable_guard.KTLS, "1")])
    plan = await plan_of(client, host_id, "del", {}, system.own_uuid(tunable_guard.KTLS))
    assert "tunable_ktls_protects_api" not in codes(plan, "blocks")


# ── risky areas and boot tunables ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_risky_area_has_a_risk_of_its_own_and_the_plain_change_does_not(client, respx_mock):
    host_id, _ = await fw(client, respx_mock)
    risky = await plan_of(client, host_id, "add", {"tunable": "net.inet.tcp.syncookies", "value": "0"})
    assert codes(risky, "risks") == ["tunable_change", "tunable_risky_area"]
    assert risky["risks"][1]["params"] == {"name": "net.inet.tcp.syncookies", "area": "net.inet.tcp."}
    plain = await plan_of(client, host_id, "add", {"tunable": "net.inet.icmp.icmplim", "value": "250"})
    assert codes(plain, "risks") == ["tunable_change"] and plain["reboot_needed"] is False and plain["requires_acknowledgement"] is True


@pytest.mark.asyncio
async def test_a_boot_tunable_acts_after_a_reboot_and_in_a_risky_area_it_can_stop_the_start(client, respx_mock):
    host_id, _ = await fw(client, respx_mock)
    boot = await plan_of(client, host_id, "add", {"tunable": "vm.pmap.pti", "value": "0"})
    assert codes(boot, "risks") == ["tunable_change", "tunable_risky_area", "tunable_boot_after_reboot", "tunable_boot_risky"]
    assert boot["reboot_needed"] is True and codes(boot, "warnings") == []


@pytest.mark.asyncio
async def test_a_name_the_firewall_does_not_list_is_a_warning_and_counts_as_boot(client, respx_mock):
    host_id, _ = await fw(client, respx_mock)
    plan = await plan_of(client, host_id, "add", {"tunable": "debug.nonsense", "value": "1"})
    assert codes(plan, "warnings") == ["tunable_unknown_name"] and plan["warnings"][0]["params"] == {"host": "fw-tg", "name": "debug.nonsense"}
    assert "tunable_boot_after_reboot" in codes(plan, "risks") and plan["reboot_needed"] is True


@pytest.mark.asyncio
async def test_deleting_a_boot_row_is_a_boot_change_too(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[("vm.pmap.pti", "0")])
    plan = await plan_of(client, host_id, "del", {}, system.own_uuid("vm.pmap.pti"))
    assert "tunable_boot_after_reboot" in codes(plan, "risks")


# ── values ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_integer_tunable_takes_an_integer(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[("net.inet.icmp.icmplim", "250")])
    for bad in ("abc", "1.5", ""):
        response = await _preview(client, host_id, kind="tunable", action="add", fields={"tunable": "net.inet.icmp.icmplim", "value": bad})
        assert response.status_code == 422 and response.json()["detail"]["params"]["field"] == "value", bad
    row = system.own_uuid("net.inet.icmp.icmplim")
    assert (await _preview(client, host_id, kind="tunable", action="set", uuid=row, fields={"value": "x"})).status_code == 422
    assert (await _preview(client, host_id, kind="tunable", action="add", fields={"tunable": "net.inet.icmp.icmplim", "value": "-1"})).status_code == 200
    assert (await _preview(client, host_id, kind="tunable", action="set", uuid=row, fields={"descr": "no value sent"})).status_code == 200


@pytest.mark.asyncio
async def test_a_text_value_is_fine_where_neither_default_nor_current_is_a_number(client, respx_mock):
    host_id, _ = await fw(client, respx_mock, builtin=[{"tunable": "kern.name", "value": "", "default_value": "", "type": "w", "descr": "text"}])
    assert (await _preview(client, host_id, kind="tunable", action="add", fields={"tunable": "kern.name", "value": "abc"})).status_code == 200


# ── versions and the row of a built-in default ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_firewall_without_the_tunables_api_blocks_the_change(client, respx_mock):
    host_id, system = await fw(client, respx_mock, tunables_api=False)
    plan = await plan_of(client, host_id, "add", {"tunable": "net.inet.icmp.icmplim", "value": "250"})
    assert codes(plan, "blocks") == ["tunable_api_missing"] and plan["blocks"][0]["params"] == {"host": "fw-tg"} and plan["can_execute"] is False


@pytest.mark.asyncio
async def test_a_built_in_default_row_still_cannot_be_edited_and_the_old_risk_stays(client, respx_mock):
    host_id, system = await fw(client, respx_mock)
    builtin = next(u for u, r in system.rows.items() if r["tunable"] == "net.inet.icmp.icmplim")
    plan = await plan_of(client, host_id, "set", {"value": "250"}, builtin)
    assert codes(plan, "blocks") == ["tunable_default_row"] and "tunable_change" in codes(plan, "risks")


@pytest.mark.asyncio
async def test_the_list_marks_the_type_and_a_forbidden_list_decides_nothing(client, respx_mock):
    host_id, _ = await fw(client, respx_mock)
    listing = (await client.get(f"/api/hosts/{host_id}/network/objects/tunable")).json()
    assert "type" in listing["columns"] and {r["type"] for r in listing["rows"]} == {"w", "t"}


@pytest.mark.asyncio
async def test_a_change_without_a_block_is_written_and_a_blocked_one_is_not(client, respx_mock):
    host_id, system = await fw(client, respx_mock)
    ok = await plan_of(client, host_id, "add", {"tunable": "net.inet.icmp.icmplim", "value": "250"})
    done = await _execute(client, host_id, ok["token"], True, kind="tunable", action="add", fields={"tunable": "net.inet.icmp.icmplim", "value": "250"})
    assert done.status_code == 200 and system.value_of("net.inet.icmp.icmplim") == "250"
    blocked = await plan_of(client, host_id, "add", {"tunable": "net.inet.ip.forwarding", "value": "0"})
    refused = await _execute(client, host_id, blocked["token"], True, kind="tunable", action="add", fields={"tunable": "net.inet.ip.forwarding", "value": "0"})
    assert refused.status_code == 409 and system.value_of("net.inet.ip.forwarding") == "1"
