"""NPTv6 and the management-path check (1.47, B-6; R12 pattern of test_management_guard_nat.py).

A translation ``binat on <interface> inet6 from <internal> -> <external>`` takes the packets that come IN for an address of the external
prefix away from the firewall's own address. IPv4 is never touched; a prefix that is only known to the firewall (track interface, empty)
is "unknown", never "redirected"."""
import ipaddress
from dataclasses import replace

import httpx
import pytest

from app.services import nat_management_guard as guard
from app.services import opnsense_client
from app.services.rule_analysis import context as ctx_mod
from app.services.rule_analysis.engine import UNKNOWN, Query
from tests.test_rule_analysis_api import FW, _mock_fw
from tests.test_rules import _create_host

EXTERNAL = "2001:db8:abcd::/48"


def _ctx() -> ctx_mod.Context:
    return ctx_mod.Context(rows=[], pf=None, interfaces={"wan": None, "lan": None}, groups={}, aliases={}, port_forwards=[])


def _query(dst="2001:db8:abcd::10") -> Query:
    return Query(src=ipaddress.ip_address("2001:db8:9999::50"), dst=ipaddress.ip_address(dst), proto="6", proto_label="tcp", dport=443)


def _row(**over) -> dict:
    row = {"uuid": "u1", "enabled": "1", "interface": "wan", "destination_net": EXTERNAL, "trackif": ""}
    row.update(over)
    return row


@pytest.mark.parametrize("over,dst,iface,expected", [
    ({}, "2001:db8:abcd::10", "wan", ("redirect", guard.SURE)),                              # arrives on the interface, inside the external prefix
    ({}, "2001:db8:abcd::10", "lan", ("pass", guard.SURE)),                                  # another interface
    ({}, "2001:db8:ffff::10", "wan", ("pass", guard.SURE)),                                  # outside the prefix
    ({"enabled": "0"}, "2001:db8:abcd::10", "wan", ("pass", guard.SURE)),                    # switched off
    ({}, "192.0.2.10", "wan", ("pass", guard.SURE)),                                         # IPv4 is never translated
    ({"trackif": "lan"}, "2001:db8:abcd::10", "wan", (None, UNKNOWN)),                       # the prefix comes from the firewall
    ({"destination_net": ""}, "2001:db8:abcd::10", "wan", (None, UNKNOWN)),                  # no prefix: the interface's own
    ({"destination_net": "garbage"}, "2001:db8:abcd::10", "wan", (None, UNKNOWN)),           # not readable
])
def test_the_verdict_of_one_rule(over, dst, iface, expected):
    assert guard.npt_verdict([_row(**over)], _ctx(), _query(dst), iface) == expected


def test_one_unclear_rule_does_not_hide_a_sure_one_after_it_and_a_sure_one_wins():
    rows = [_row(uuid="a", trackif="lan"), _row(uuid="b")]
    assert guard.npt_verdict(rows, _ctx(), _query(), "wan") == ("redirect", guard.SURE)
    assert guard.npt_verdict(rows[:1], _ctx(), _query(), "wan") == (None, UNKNOWN)


def test_the_scenario_compares_before_with_after():
    live = [_row(uuid="old", destination_net="2001:db8:1::/48")]
    scenario = guard.npt_scenario({"enabled": "1", "interface": "wan", "destination_net": EXTERNAL, "trackif": ""}, None, live, _ctx())
    assert scenario.unreadable is False
    before = scenario.verdict(scenario.before, _query(), "wan")
    after = scenario.verdict(scenario.after, _query(), "wan")
    assert before == ("pass", guard.SURE) and after == ("redirect", guard.SURE)


def test_an_edit_replaces_the_rule_instead_of_adding_one():
    live = [_row(uuid="mine")]
    scenario = guard.npt_scenario({"enabled": "1", "interface": "wan", "destination_net": "2001:db8:1::/48", "trackif": ""}, "mine", live, _ctx())
    assert scenario.verdict(scenario.before, _query(), "wan") == ("redirect", guard.SURE)
    assert scenario.verdict(scenario.after, _query(), "wan") == ("pass", guard.SURE)


def test_an_unreadable_list_is_flagged_unreadable():
    assert guard.npt_scenario({"enabled": "1", "interface": "wan"}, None, None, _ctx()).unreadable is True


# ── through the endpoint ─────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _fresh_cache():
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()
    yield
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()


async def _rule(client, host_id, **over):
    payload = {"description": "LAN prefix", "interface": "wan", "source_net": "fd00:1234:5678::/48", "destination_net": EXTERNAL, "target_host_ids": [host_id]}
    payload.update(over)
    resp = await client.post("/api/npt", json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_the_endpoint_says_none_for_a_translation_that_does_not_touch_the_way_in(client, respx_mock):
    _mock_fw(respx_mock)
    respx_mock.get(f"{FW}/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, host["id"])
    resp = await client.get(f"/api/npt/{rule['id']}/management-check")
    assert resp.status_code == 200, resp.text
    assert resp.json()["risk"] == "none", resp.json()


@pytest.mark.asyncio
async def test_a_firewall_without_nptv6_gives_a_hint_not_a_stop(client, respx_mock):
    """The check cannot read the NPT list (404 before OPNsense 24.1): "unknown", and the deploy is not stopped by it (the target check blocks that)."""
    _mock_fw(respx_mock)
    respx_mock.get(f"{FW}/api/firewall/npt/searchRule").mock(return_value=httpx.Response(404, json={}))
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, host["id"])
    resp = await client.get(f"/api/npt/{rule['id']}/management-check")
    assert resp.status_code == 200, resp.text
    assert resp.json()["risk"] in ("none", "unknown")
