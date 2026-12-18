"""1.46 S1/S2: the way back of a change of the new settings fields: the old values are set back, only while the settings still hold what the change left, and a field
that is not on the whitelist (a core switch) is never part of a counter-change."""
import pytest

from tests.test_dns_settings_s1s2 import Dnsmasq, unbound_with_lists
from tests.test_dns_write import setup
from tests.test_network_changes import _preview, opnexus_seen  # noqa: F401
from tests.test_network_undo import _final, _plan_of, _reason, _single, no_throttle  # noqa: F401 - autouse fixture


@pytest.mark.asyncio
async def test_new_unbound_fields_are_taken_back_by_setting_the_old_values_back(client, respx_mock):
    host_id = await setup(client, respx_mock, "u1")
    fw = unbound_with_lists(respx_mock)
    body = {"kind": "unbound_settings", "action": "set", "fields": {"advanced.cachemaxttl": "3600", "advanced.logverbosity": "3", "general.stats": "1"}}
    await _single(client, host_id, body)
    assert fw.state["unbound"]["advanced"]["cachemaxttl"] == "3600" and fw.state["unbound"]["advanced"]["logverbosity"][3]["selected"] == 1
    event = await _final(host_id)
    plan = await _plan_of(client, host_id, event)
    assert plan["items"] == [{"kind": "unbound_settings", "action": "set", "uuid": None,
                              "fields": {"advanced.cachemaxttl": "", "advanced.logverbosity": "1", "general.stats": "0"}}], "the list-shaped select is taken back by its position too"
    await _single(client, host_id, {**plan["items"][0]}, undo_of=event.id)
    assert fw.state["unbound"]["advanced"]["cachemaxttl"] == "" and fw.state["unbound"]["advanced"]["logverbosity"][1]["selected"] == 1
    assert fw.state["unbound"]["general"]["stats"] == "0"
    again = await _plan_of(client, host_id, event, 409)
    assert _reason(again)["reason"] == "already_undone"


@pytest.mark.asyncio
async def test_a_value_somebody_else_changed_since_is_not_overwritten(client, respx_mock):
    host_id = await setup(client, respx_mock, "u2")
    fw = unbound_with_lists(respx_mock)
    await _single(client, host_id, {"kind": "unbound_settings", "action": "set", "fields": {"advanced.cachemaxttl": "3600"}})
    event = await _final(host_id)
    fw.state["unbound"]["advanced"]["cachemaxttl"] = "7200"
    refused = _reason(await _plan_of(client, host_id, event, 409))
    assert refused == {"reason": "changed_since", "fields": "advanced.cachemaxttl"}


@pytest.mark.asyncio
async def test_new_dnsmasq_fields_are_taken_back_including_the_dhcp_section_and_a_select(client, respx_mock):
    host_id = await setup(client, respx_mock, "u3")
    fw = Dnsmasq(respx_mock)
    body = {"kind": "dnsmasq_settings", "action": "set", "fields": {"cache_size": "500", "add_mac": "text", "dhcp.reply_delay": "5"}}
    await _single(client, host_id, body)
    event = await _final(host_id)
    plan = await _plan_of(client, host_id, event)
    assert plan["items"][0]["fields"] == {"cache_size": "", "add_mac": "", "dhcp.reply_delay": ""}
    await _single(client, host_id, {**plan["items"][0]}, undo_of=event.id)
    assert fw.state["dnsmasq"]["cache_size"] == "" and fw.state["dnsmasq"]["dhcp"]["reply_delay"] == ""
    assert fw.state["dnsmasq"]["add_mac"][""]["selected"] == 1


@pytest.mark.asyncio
async def test_a_history_entry_that_names_a_core_switch_cannot_become_a_change(client, respx_mock):
    """An entry written by hand (or by a version that allowed it) with a core switch in it: the counter-change is refused by the same whitelist, nothing is written."""
    from tests.test_network_undo import _put
    host_id = await setup(client, respx_mock, "u4")
    fw = unbound_with_lists(respx_mock)
    entry = await _put(host_id, action="unbound_settings.set", entity_id=None, details={"before": {"general.enabled": "1"}, "after": {"general.enabled": "0"}})
    resp = await client.get(f"/api/hosts/{host_id}/network/undo/{entry.id}")
    assert resp.status_code in (409, 422), resp.text
    assert not fw.set.called
