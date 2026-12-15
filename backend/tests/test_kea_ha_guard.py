"""1.45 K1: Kea high availability, WRITTEN (kind `kea_peer`, the three `ha.*` fields of `kea_settings`) and the protection of it (`kea_ha_guard`).

The rules are tested twice: as a pure function (`assess` on a made-up answer of `read`: one case in each direction of every rule) and through the
change flow (preview, execute) against a mocked firewall. Answers: kea_search_peer.json and kea_dhcpv4_get.json are fixtures; the form of ONE peer
(`get_peer`), the answers of add/set/del and of the Control Agent are derived from the 26.7.10 source (`Dhcpv4Controller`, `KeaDhcpv4.xml`): UNCHECKED
live until LIVE-K0.md of plan 1.44.1 confirms them.
"""
import json

import httpx
import pytest

from app.services import kea_ha_guard as guard, kea_settings_guard, network_change_service as svc, network_kinds_dhcp as kinds, network_undo_service as undo
from tests import opnsense_fixtures as fx
from tests.test_kea_settings import INFO, _codes, _firewall, world  # noqa: F401  (world: what the other DHCP services say)
from tests.test_network_changes import MGMT, _audit, _execute, _preview, opnexus_seen  # noqa: F401

HA, NAME, UNACKED = "ha.enabled", "ha.this_server_name", "ha.max_unacked_clients"
CHOICES = lambda selected: {k: {"value": k.title(), "selected": 1 if k == selected else 0} for k in ("primary", "standby")}  # noqa: E731
CTRL = {"ctrlagent": {"general": {"enabled": "1", "http_host": "127.0.0.1", "http_port": "8000"}}}


def _peer(name, role, host, port=8001, uuid=None):
    return {"uuid": uuid or f"u-{name}", "name": name, "role": role, "url_host": host, "port": port}


A, B = _peer("fw-a", "primary", "192.0.2.2"), _peer("fw-b", "standby", "192.0.2.3")
PAIR_OK = [A, B]


def _settings(ctx, *, before=None, after=None, gap=False):
    """The verdicts for a change of the settings: (risks, blocks) codes. The risk of the gap (every switch-on has it) is left out unless ``gap``."""
    risks, warnings, blocks = [], [], []
    guard.assess("kea_settings", "set", {HA: "0", NAME: "", **(before or {})}, {HA: "1", NAME: "", **(after or {})}, ctx, risks, warnings, blocks)
    assert warnings == []
    return [r["code"] for r in risks if gap or r["code"] != "kea_ha_dhcp_gap"], [b["code"] for b in blocks]


def _peer_change(action, before, after, ctx):
    risks, warnings, blocks = [], [], []
    guard.assess("kea_peer", action, before, after, ctx, risks, warnings, blocks)
    assert warnings == []
    return [r["code"] for r in risks], [b["code"] for b in blocks], risks, blocks


READY = {"peers": PAIR_OK, "partners": [{"name": "fw-b", "state": "running", "firmware": "26.7.10"}], "own_firmware": "26.7.10", "in_sync": True,
         "own_name": "fw-a", "partner_names": [("fw-b", "fw-b")], "dnsmasq_dhcp": False}


# ── the rules as a pure function ───────────────────────────────────────────────────────────────────────────────────────

def test_a_ready_pair_switches_on_without_a_verdict():
    assert _settings(READY) == ([], [])


@pytest.mark.parametrize("peers,counts", [
    ([], (0, 0, 0)), ([A], (1, 1, 0)), ([A, _peer("fw-c", "primary", "192.0.2.4")], (2, 2, 0)), ([B, _peer("fw-c", "standby", "192.0.2.4")], (2, 0, 2)),
    ([A, B, _peer("fw-c", "standby", "192.0.2.4")], (3, 1, 2)), ([A, _peer("fw-b", "", "192.0.2.3")], (2, 1, 0)),
])
def test_switching_on_without_exactly_one_primary_and_one_standby_is_blocked(peers, counts):
    ctx = {**READY, "peers": peers, "own_name": "", "partner_names": []}        # (the names have a test of their own)
    risks, blocks = _settings(ctx)
    assert blocks == ["kea_ha_peers_invalid"]
    plan_blocks = []
    guard.assess("kea_settings", "set", {HA: "0"}, {HA: "1"}, ctx, [], [], plan_blocks)
    assert plan_blocks[0]["params"] == {"count": counts[0], "primary": counts[1], "standby": counts[2]}


def test_peers_that_cannot_be_read_are_no_verdict_and_a_pair_that_stays_on_is_not_judged():
    assert _settings({**READY, "peers": None}) == ([], [])
    assert _settings(READY, before={HA: "1"}) == ([], [])              # on before and after: nothing comes ON
    assert _settings({**READY, "peers": []}, before={HA: "1"}) == ([], [])


def test_the_pair_that_is_switched_off_again_is_never_blocked():
    risks, warnings, blocks = [], [], []
    guard.assess("kea_settings", "set", {HA: "1"}, {HA: "0"}, {**READY, "peers": []}, risks, warnings, blocks)
    assert blocks == [] and [r["code"] for r in risks] == ["kea_ha_partner_daemon_may_keep_running"]       # F-4: only the warning about the partner's daemon (READY: Kea in the sync, one partner)


@pytest.mark.parametrize("partners,in_sync,expected", [
    ([{"name": "fw-b", "state": "stopped", "firmware": None}], True, ["fw-b"]),
    ([{"name": "fw-b", "state": "disabled", "firmware": None}], True, ["fw-b"]),
    ([{"name": "fw-b", "state": "not_installed", "firmware": None}], True, ["fw-b"]),
    ([{"name": "fw-b", "state": "unknown", "firmware": None}], True, ["fw-b"]),       # cannot be told: the strict side
    ([{"name": "fw-b", "state": "running", "firmware": None}], False, ["fw-b"]),      # runs, but Kea is not in the sync: it never gets the peers
    ([{"name": "fw-b", "state": "running", "firmware": None}, {"name": "fw-c", "state": "stopped", "firmware": None}], True, ["fw-c"]),
])
def test_a_partner_without_a_running_kea_or_without_the_sync_is_a_risk_that_names_it(partners, in_sync, expected):
    ctx = {**READY, "partners": partners, "in_sync": in_sync}
    risks, warnings, blocks = [], [], []
    guard.assess("kea_settings", "set", {HA: "0"}, {HA: "1"}, ctx, risks, warnings, blocks)
    assert [r["code"] for r in risks if r["code"] != "kea_ha_dhcp_gap"] == ["kea_ha_partner_not_ready"] and blocks == []
    risks = [r for r in risks if r["code"] != "kea_ha_dhcp_gap"]
    assert risks[0]["params"] == {"partners": ", ".join(expected)}


def test_a_partner_that_runs_kea_and_is_synced_is_no_risk_and_an_unknown_sync_is_not_held_against_it():
    assert _settings(READY) == ([], [])
    assert _settings({**READY, "in_sync": None}) == ([], [])


def test_without_a_registered_partner_nobody_can_be_asked_and_that_is_its_own_risk():
    assert _settings({**READY, "partners": []}) == (["kea_ha_partner_unknown"], [])


@pytest.mark.parametrize("own,partner,expected", [
    ("26.7.10", "26.7.9", ["kea_ha_firmware_differs"]), ("26.7.10", "26.7.10", []), ("26.7.10", None, []), (None, "26.7.10", []), ("26.7.10_2", "26.7.10", ["kea_ha_firmware_differs"]),
])
def test_different_firmware_is_a_risk_and_an_unreadable_version_is_no_verdict(own, partner, expected):
    ctx = {**READY, "own_firmware": own, "partners": [{"name": "fw-b", "state": "running", "firmware": partner}]}
    assert _settings(ctx) == (expected, [])


@pytest.mark.parametrize("name,before,in_sync,expected", [
    ("fw-a", "", True, ["kea_ha_name_explicit_synced"]),        # an explicit name while Kea is synced: the partner gets it and its Kea does not start (LIVE-K0)
    ("", "fw-a", True, []),                                     # empty again: the way out of the problem
    ("fw-a", "fw-a", True, []),                                 # not changed by this change
    ("fw-a", "", False, []),                                    # Kea is not in the sync: every node keeps its own
    ("fw-a", "", None, []),
])
def test_an_explicit_server_name_while_kea_is_synced_is_blocked(name, before, in_sync, expected):
    risks, blocks = _settings({**READY, "in_sync": in_sync}, before={HA: "1", NAME: before}, after={HA: "1", NAME: name})
    assert (risks, blocks) == ([], expected)


def test_every_switch_on_announces_the_gap_in_dhcp():
    assert _settings(READY, gap=True) == (["kea_ha_dhcp_gap"], [])
    risks, blocks = _settings(READY, before={HA: "1"}, after={HA: "1"}, gap=True)          # already on: nothing comes on
    assert risks == []


@pytest.mark.parametrize("peers,own,partners,missing", [
    (PAIR_OK, "other", [("fw-b", "fw-b")], "other"),                       # this node's host name is no peer name: Kea does not start (LIVE-K0)
    (PAIR_OK, "fw-a", [("fw-b", "fw-x")], "fw-x"),                          # the partner's name
    (PAIR_OK, "FW-A", [("fw-b", "FW-B")], None),                            # names are compared without case
    (PAIR_OK, "", [], None),                                               # a name that could not be read: no verdict
    (PAIR_OK, "fw-q", [("fw-b", "fw-z")], "fw-q, fw-z"),
])
def test_switching_on_with_a_name_that_is_no_peer_name_is_blocked(peers, own, partners, missing):
    ctx = {**READY, "peers": peers, "own_name": own, "partner_names": partners}
    risks, blocks = _settings(ctx)
    if missing is None:
        assert blocks == []
    else:
        plan_blocks = []
        guard.assess("kea_settings", "set", {HA: "0", NAME: ""}, {HA: "1", NAME: ""}, ctx, [], [], plan_blocks)
        assert blocks == ["kea_ha_name_not_in_peers"] and plan_blocks[0]["params"]["names"] == missing


def test_an_explicit_name_of_this_change_is_the_one_that_must_be_a_peer_name():
    assert _settings({**READY, "own_name": "other"}, after={NAME: "fw-a"}) == ([], ["kea_ha_name_explicit_synced"])      # "fw-a" is a peer: only the sync objects
    assert _settings({**READY, "own_name": "fw-a", "in_sync": False}, after={NAME: "elsewhere"})[1] == ["kea_ha_name_not_in_peers"]


def test_a_new_name_while_ha_is_on_must_be_a_peer_name_and_an_emptied_one_is_no_verdict():
    on = {HA: "1"}
    assert _settings({**READY, "in_sync": False}, before=on, after={**on, NAME: "nobody"}) == ([], ["kea_ha_name_not_in_peers"])
    assert _settings({**READY, "in_sync": False}, before=on, after={**on, NAME: "fw-a"}) == ([], [])
    assert _settings({**READY, "in_sync": False}, before={**on, NAME: "fw-a"}, after={**on, NAME: ""}) == ([], [])


def test_dnsmasq_handing_out_addresses_while_ha_comes_on_is_a_risk_that_is_not_held_against_an_unknown():
    assert _settings({**READY, "dnsmasq_dhcp": True}) == (["kea_ha_dnsmasq_dhcp_active"], [])
    assert _settings({**READY, "dnsmasq_dhcp": None}) == ([], [])


# peer: port of the Control Agent, delete while on, a pair that must stay a pair, an address of no node

@pytest.mark.parametrize("url,ctrl,flagged", [
    ("http://192.0.2.3:8000/", {"port": 8000, "enabled": True}, True),
    ("http://192.0.2.3:8001/", {"port": 8000, "enabled": True}, False),
    ("http://192.0.2.3:8000/", {"port": 8000, "enabled": False}, False),       # an agent that is off holds no port
    ("http://192.0.2.3:8000/", {"port": 8000, "enabled": None}, True),         # not known whether it is on: the strict side
    ("http://192.0.2.3:8000/", {"port": None, "enabled": None}, False),        # the agent could not be read: no verdict
    ("http://192.0.2.3/", {"port": 80, "enabled": True}, True),                # no port named: the one of the scheme
    ("https://192.0.2.3/", {"port": 80, "enabled": True}, False),
    ("https://192.0.2.3/", {"port": 443, "enabled": True}, True),
])
def test_a_peer_url_on_the_port_of_the_control_agent_is_a_risk_and_no_block(url, ctrl, flagged):
    risks, blocks_, _r, _b = _peer_change("add", {}, {"name": "fw-b", "role": "standby", "url": url}, {"ha_on": False, "peers": [A], "ctrl": ctrl})
    assert (risks == ["kea_ha_peer_port_ctrl_agent"]) is flagged and blocks_ == []        # LIVE-K0: HA ran with both on port 8000


def test_the_port_is_looked_at_when_the_url_is_set_and_not_for_an_edit_of_something_else():
    ctx = {"ha_on": False, "peers": PAIR_OK, "ctrl": {"port": 8001, "enabled": True}, "uuid": "u-fw-b"}
    same = {"name": "fw-b", "role": "standby", "url": "http://192.0.2.3:8001/"}
    assert _peer_change("set", same, {**same, "name": "fw-b2"}, ctx)[0] == []          # an object that was already on that port is not flagged for a rename
    assert _peer_change("set", same, {**same, "url": "http://192.0.2.3:8001/x"}, ctx)[0] == ["kea_ha_peer_port_ctrl_agent"]


@pytest.mark.parametrize("ha_on,blocked", [(True, True), (False, False)])
def test_a_peer_cannot_be_deleted_while_ha_is_on(ha_on, blocked):
    _risks, blocks, _r, plan_blocks = _peer_change("del", {"name": "fw-b", "role": "standby", "url": "http://192.0.2.3:8001/"}, {}, {"ha_on": ha_on, "uuid": "u-fw-b"})
    assert blocks == (["kea_ha_delete_peer_while_on"] if blocked else [])
    assert not blocked or plan_blocks[0]["params"] == {"name": "fw-b"}


def test_while_ha_is_on_a_change_may_not_turn_a_pair_into_something_else_but_a_pair_that_was_wrong_may_be_repaired():
    ctx = {"ha_on": True, "peers": PAIR_OK, "ctrl": {"port": 8000, "enabled": True}}
    third = {"name": "fw-c", "role": "standby", "url": "http://192.0.2.4:8001/"}
    assert _peer_change("add", {}, third, ctx)[1] == ["kea_ha_peers_invalid"]                                        # a third peer
    b = {"name": "fw-b", "role": "standby", "url": "http://192.0.2.3:8001/"}
    assert _peer_change("set", b, {**b, "role": "primary"}, {**ctx, "uuid": "u-fw-b"})[1] == ["kea_ha_peers_invalid"]    # two primaries
    assert _peer_change("set", b, {**b, "name": "fw-b2"}, {**ctx, "uuid": "u-fw-b"})[1] == []                          # still a pair
    broken = {**ctx, "peers": [A, _peer("fw-b", "primary", "192.0.2.3")], "uuid": "u-fw-b"}
    assert _peer_change("set", {**b, "role": "primary"}, {**b, "role": "standby"}, broken)[1] == []                    # a repair is never blocked
    assert _peer_change("add", {}, third, {**ctx, "ha_on": False})[1] == []                                          # HA off: any list while it is built


def test_while_ha_is_on_a_peer_change_may_not_take_this_nodes_own_name_out_of_the_list():
    ctx = {"ha_on": True, "peers": PAIR_OK, "own_name": "fw-a", "ctrl": {"port": None, "enabled": None}, "uuid": "u-fw-a"}
    a = {"name": "fw-a", "role": "primary", "url": "http://192.0.2.2:8001/"}
    assert _peer_change("set", a, {**a, "name": "fw-a2"}, ctx)[1] == ["kea_ha_name_not_in_peers"]
    assert _peer_change("set", a, {**a, "url": "http://192.0.2.2:8002/"}, ctx)[1] == []
    assert _peer_change("set", a, {**a, "name": "fw-a2"}, {**ctx, "own_name": "something"})[1] == []        # the name was no peer name before: a repair is not blocked
    assert _peer_change("set", a, {**a, "name": "fw-a2"}, {**ctx, "own_name": ""})[1] == []                  # not readable: no verdict
    assert _peer_change("set", a, {**a, "name": "fw-a2"}, {**ctx, "ha_on": False})[1] == []                  # HA off: any list while it is built


@pytest.mark.parametrize("host,addresses,complete,risk", [
    ("192.0.2.9", frozenset(), True, True),
    ("192.0.2.3", None, True, False),                       # no partner registered: the addresses of the cluster are not known
])
def test_the_address_of_a_peer_that_is_no_node_is_a_risk_but_only_when_it_can_be_told(host, addresses, complete, risk):
    import ipaddress
    known = None if addresses is None else frozenset({ipaddress.ip_address("192.0.2.2"), ipaddress.ip_address("192.0.2.3")})
    ctx = {"ha_on": False, "peers": [A], "ctrl": {"port": 8000, "enabled": True}, "addresses": known, "addresses_complete": complete}
    risks, blocks, _r, _b = _peer_change("add", {}, {"name": "fw-x", "role": "standby", "url": f"http://{host}:8001/"}, ctx)
    assert risks == (["kea_ha_peer_not_a_node"] if risk else []) and blocks == []


def test_the_address_of_a_node_a_host_name_and_an_incomplete_list_are_no_risk():
    import ipaddress
    known = frozenset({ipaddress.ip_address("192.0.2.2"), ipaddress.ip_address("192.0.2.3")})
    base = {"ha_on": False, "peers": [A], "ctrl": {"port": 8000, "enabled": True}, "addresses": known, "addresses_complete": True}
    new = lambda url: {"name": "fw-x", "role": "standby", "url": url}  # noqa: E731
    assert _peer_change("add", {}, new("http://192.0.2.3:8001/"), base)[0] == []
    assert _peer_change("add", {}, new("http://fw-b.example.test:8001/"), base)[0] == []
    assert _peer_change("add", {}, new("http://192.0.2.9:8001/"), {**base, "addresses_complete": False})[0] == []


def test_a_change_that_has_nothing_to_do_with_ha_or_no_read_gives_no_verdict():
    risks, warnings, blocks = [], [], []
    guard.assess("kea_settings", "set", {HA: "0"}, {HA: "1"}, None, risks, warnings, blocks)
    guard.assess("kea_subnet", "add", {}, {"subnet": "192.0.2.0/24"}, {"ha_on": True}, risks, warnings, blocks)
    assert (risks, warnings, blocks) == ([], [], [])
    assert not guard.concerns("kea_settings", {"general.enabled": "1"}) and guard.concerns("kea_settings", {NAME: ""}) and guard.concerns("kea_peer", {})


# ── the table: fields, unique values, the way back ───────────────────────────────────────────────────────────────────────────

def test_the_kind_is_a_kea_kind_with_three_fields_and_two_unique_ones():
    assert kinds.DHCP_KINDS["kea_peer"] == "kea" and svc.FIELDS["kea_peer"] == {"name", "role", "url"}
    assert svc.OBJECT_COLUMNS["kea_peer"] == ["name", "role", "url"]
    assert kinds.UNIQUE_FIELDS["kea_peer"] == ("name", "url") and kinds.REQUIRED_FIELDS["kea_peer"] == ("name", "role", "url")
    assert "kea_peer" in undo.UNDO_KINDS and "kea_peer" in __import__("app.services.network_batch_service", fromlist=["x"]).BATCH_KINDS       # 1.45 K2: the HA assistant writes the peers in a batch
    assert {"ha.enabled", "ha.this_server_name", "ha.max_unacked_clients"} <= svc.FIELDS["kea_settings"]
    assert svc.settings_kinds_without_a_service() == []


def test_the_natural_keys_of_the_undo_know_both_unique_fields():
    rows = [{"uuid": "u1", "name": "fw-a", "url": "http://192.0.2.2:8001/"}]
    assert undo._duplicate("kea_peer", {"name": "FW-A", "url": "http://x/"}, rows, None, None) is True
    assert undo._duplicate("kea_peer", {"name": "fw-z", "url": "http://192.0.2.2:8001/"}, rows, None, None) is True
    assert undo._duplicate("kea_peer", {"name": "fw-z", "url": "http://192.0.2.9:8001/"}, rows, None, None) is False
    assert undo._duplicate("kea_peer", {"name": "fw-a", "url": "http://x/"}, rows, "u1", {"name"}) is False        # its own row is no duplicate


@pytest.mark.parametrize("settings,field", [
    ({HA: "2"}, HA), ({HA: "yes"}, HA), ({UNACKED: "70000"}, UNACKED), ({UNACKED: "-1"}, UNACKED), ({UNACKED: "x"}, UNACKED), ({UNACKED: ""}, UNACKED),
    ({NAME: "fw a"}, NAME), ({NAME: 'fw"a'}, NAME), ({NAME: "fw/a"}, NAME),
])
def test_a_wrong_ha_setting_is_a_422_with_the_field_name(settings, field):
    from fastapi import HTTPException
    net = type("N", (), {"interfaces": []})()
    with pytest.raises(HTTPException) as caught:
        kea_settings_guard.validate({HA: "0", NAME: "", UNACKED: "2", **settings}, net, set(settings))
    assert caught.value.status_code == 422 and caught.value.detail["params"]["field"] == field


@pytest.mark.parametrize("settings", [{HA: "1"}, {HA: "0"}, {UNACKED: "0"}, {UNACKED: "65535"}, {NAME: ""}, {NAME: "fw-a.example.test"}, {NAME: "a:b,c_d-e"}])
def test_a_right_ha_setting_passes(settings):
    kea_settings_guard.validate({HA: "0", NAME: "", UNACKED: "2", **settings}, type("N", (), {"interfaces": []})(), set(settings))


# ── the flow: preview and execute against a mocked firewall ───────────────────────────────────────────────────────────────────

PEER_FORM = {"peer": {"name": "", "role": CHOICES("primary"), "url": ""}}
ROW = lambda uuid, name, role, url: {"uuid": uuid, "name": name, "role": role, "%role": role.title(), "url": url}  # noqa: E731
PEERS = {"rows": [ROW("u-a", "fw-a", "primary", "http://192.0.2.2:8001/"), ROW("u-b", "fw-b", "standby", "http://192.0.2.3:8001/")], "rowCount": 2}


async def _ha_firewall(client, respx_mock, name, *, ha="0", peers=PEERS, ctrl=CTRL, status=200):
    host_id, fw = await _firewall(client, respx_mock, name)
    fw.state["ha"]["enabled"] = ha
    fw.state["ha"]["%this_server_name"] = "fw-a"           # the host name of this firewall: the name it uses while `this_server_name` is empty
    respx_mock.get(f"{MGMT}/api/core/firmware/info").mock(return_value=httpx.Response(200, json={"product_version": "26.7.10"}))
    new = NEW_PEER["fields"]
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/get_peer/u-new").mock(
        return_value=httpx.Response(200, json={"peer": {"name": new["name"], "role": CHOICES(new["role"]), "url": new["url"]}}))
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/searchPeer").mock(return_value=httpx.Response(200, json=peers))
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/search_peer").mock(return_value=httpx.Response(200, json=peers))
    respx_mock.get(f"{MGMT}/api/kea/ctrl_agent/get").mock(return_value=httpx.Response(status, json=ctrl))
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/get_peer").mock(return_value=httpx.Response(200, json=PEER_FORM))
    for row in peers["rows"]:
        node = {"peer": {"name": row["name"], "role": CHOICES(row["role"]), "url": row["url"]}}
        respx_mock.get(f"{MGMT}/api/kea/dhcpv4/get_peer/{row['uuid']}").mock(return_value=httpx.Response(200, json=node))
    posts = {
        "add": respx_mock.post(f"{MGMT}/api/kea/dhcpv4/add_peer").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "u-new"})),
        "set": respx_mock.post(url__regex=r".*/kea/dhcpv4/set_peer/.*").mock(return_value=httpx.Response(200, json={"result": "saved"})),
        "del": respx_mock.post(url__regex=r".*/kea/dhcpv4/del_peer/.*").mock(return_value=httpx.Response(200, json={"result": "deleted"})),
    }
    return host_id, fw, posts


def _plan(resp):
    assert resp.status_code == 200, resp.text
    return resp.json()


NEW_PEER = {"kind": "kea_peer", "action": "add", "fields": {"name": "fw-c", "role": "standby", "url": "http://192.0.2.4:8001/"}}


@pytest.mark.asyncio
async def test_a_peer_is_added_applied_audited_and_sent_in_the_body_the_model_names(client, respx_mock, world):
    host_id, fw, posts = await _ha_firewall(client, respx_mock, "fw-ha-add", peers={"rows": [PEERS["rows"][0]], "rowCount": 1})
    plan = _plan(await _preview(client, host_id, **NEW_PEER))
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert "dhcp_service_restart" in _codes(plan["warnings"])
    assert {c["field"]: c["after"] for c in plan["changes"]} == NEW_PEER["fields"]
    done = await _execute(client, host_id, plan["token"], ack=bool(plan["risks"]), **NEW_PEER)
    assert done.status_code == 200, done.text
    assert json.loads(posts["add"].calls.last.request.content) == {"peer": NEW_PEER["fields"]}
    assert fw.reconfigure.called and fw.backup.called
    events = await _audit(host_id)
    assert events[-1].action == "kea_peer.add" and events[-1].details["after"] == NEW_PEER["fields"]


@pytest.mark.asyncio
@pytest.mark.parametrize("fields,field", [
    ({"name": "fw-c", "role": "backup", "url": "http://192.0.2.4:8001/"}, "role"),
    ({"name": "fw-c", "role": "standby", "url": "ftp://192.0.2.4:8001/"}, "url"),
    ({"name": "fw-c", "role": "standby", "url": "192.0.2.4:8001"}, "url"),
    ({"name": "fw-c", "role": "standby", "url": "http://user:pw@192.0.2.4:8001/"}, "url"),
    ({"name": "fw-c", "role": "standby", "url": "http://192.0.2.4:99999/"}, "url"),
    ({"name": 'fw"c', "role": "standby", "url": "http://192.0.2.4:8001/"}, "name"),
    ({"name": "fw-c", "role": "standby"}, "url"),
    ({"name": "", "role": "standby", "url": "http://192.0.2.4:8001/"}, "name"),
    ({"name": "fw-c", "role": "", "url": "http://192.0.2.4:8001/"}, "role"),
])
async def test_a_peer_with_a_wrong_value_is_a_422_that_names_the_field_and_writes_nothing(client, respx_mock, world, fields, field):
    host_id, fw, posts = await _ha_firewall(client, respx_mock, "fw-ha-422")
    resp = await _preview(client, host_id, kind="kea_peer", action="add", fields=fields)
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == field
    assert not posts["add"].called and not fw.backup.called


@pytest.mark.asyncio
async def test_the_name_and_the_url_of_a_peer_are_each_unique_and_both_are_said(client, respx_mock, world):
    host_id, _fw, _posts = await _ha_firewall(client, respx_mock, "fw-ha-dup")
    plan = _plan(await _preview(client, host_id, kind="kea_peer", action="add", fields={"name": "fw-b", "role": "standby", "url": "http://192.0.2.3:8001/"}))
    assert [(b["code"], b["params"]["field"]) for b in plan["blocks"]] == [("dhcp_option_duplicate", "name"), ("dhcp_option_duplicate", "url")]
    one = _plan(await _preview(client, host_id, kind="kea_peer", action="add", fields={"name": "fw-b", "role": "standby", "url": "http://192.0.2.9:8001/"}))
    assert [(b["code"], b["params"]["field"]) for b in one["blocks"]] == [("dhcp_option_duplicate", "name")]
    own = _plan(await _preview(client, host_id, kind="kea_peer", action="set", uuid="u-b", fields={"name": "fw-b", "url": "http://192.0.2.3:8002/"}))
    assert own["blocks"] == []                                  # an edit of the row itself is no duplicate of itself


@pytest.mark.asyncio
async def test_a_peer_on_the_port_of_the_control_agent_is_a_risk_that_needs_the_confirmation(client, respx_mock, world):
    host_id, fw, posts = await _ha_firewall(client, respx_mock, "fw-ha-port", peers={"rows": [PEERS["rows"][0]], "rowCount": 1})
    change = {"kind": "kea_peer", "action": "add", "fields": {"name": "fw-b", "role": "standby", "url": "http://192.0.2.3:8000/"}}
    plan = _plan(await _preview(client, host_id, **change))
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert [r["code"] for r in plan["risks"] if r["code"] == "kea_ha_peer_port_ctrl_agent"] == ["kea_ha_peer_port_ctrl_agent"]
    assert [r["params"] for r in plan["risks"] if r["code"] == "kea_ha_peer_port_ctrl_agent"] == [{"port": 8000, "name": "fw-b"}]
    refused = await _execute(client, host_id, plan["token"], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not posts["add"].called and not fw.backup.called


@pytest.mark.asyncio
async def test_an_agent_that_cannot_be_read_is_no_verdict_on_the_port(client, respx_mock, world):
    host_id, _fw, _posts = await _ha_firewall(client, respx_mock, "fw-ha-noagent", peers={"rows": [PEERS["rows"][0]], "rowCount": 1}, status=403)
    plan = _plan(await _preview(client, host_id, kind="kea_peer", action="add", fields={"name": "fw-b", "role": "standby", "url": "http://192.0.2.3:8000/"}))
    assert plan["blocks"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("ha,blocked", [("1", True), ("0", False)])
async def test_a_peer_is_deleted_only_while_ha_is_off(client, respx_mock, world, ha, blocked):
    host_id, fw, posts = await _ha_firewall(client, respx_mock, f"fw-ha-del{ha}", ha=ha)
    change = {"kind": "kea_peer", "action": "del", "uuid": "u-b"}
    plan = _plan(await _preview(client, host_id, **change))
    assert [b["code"] for b in plan["blocks"]] == (["kea_ha_delete_peer_while_on"] if blocked else [])
    done = await _execute(client, host_id, plan["token"], ack=bool(plan["risks"]), **change)
    if blocked:
        assert done.status_code == 409 and not posts["del"].called and not fw.backup.called
    else:
        assert done.status_code == 200, done.text
        assert posts["del"].calls.last.request.url.path.endswith("/del_peer/u-b")


@pytest.mark.asyncio
async def test_ha_cannot_be_switched_on_without_a_pair_of_peers(client, respx_mock, world):
    host_id, fw, _posts = await _ha_firewall(client, respx_mock, "fw-ha-on0", peers={"rows": [PEERS["rows"][0]], "rowCount": 1})
    change = {"kind": "kea_settings", "action": "set", "fields": {HA: "1"}}
    plan = _plan(await _preview(client, host_id, **change))
    assert [b["code"] for b in plan["blocks"]] == ["kea_ha_peers_invalid"] and plan["blocks"][0]["params"] == {"count": 1, "primary": 1, "standby": 0}
    assert plan["can_execute"] is False
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 409 and not fw.set.called


@pytest.mark.asyncio
async def test_ha_cannot_be_switched_on_when_the_host_name_is_no_peer_name(client, respx_mock, world):
    """LIVE-K0: with an empty `this_server_name` Kea uses the host name; no peer of that name and Kea stays off while `reconfigure` answers ok."""
    host_id, fw, _posts = await _ha_firewall(client, respx_mock, "fw-ha-onname")
    fw.state["ha"]["%this_server_name"] = "OPNsense"
    change = {"kind": "kea_settings", "action": "set", "fields": {HA: "1"}}
    plan = _plan(await _preview(client, host_id, **change))
    assert [b["code"] for b in plan["blocks"]] == ["kea_ha_name_not_in_peers"] and plan["blocks"][0]["params"]["names"] == "OPNsense"
    assert (await _execute(client, host_id, plan["token"], ack=True, **change)).status_code == 409 and not fw.set.called


@pytest.mark.asyncio
async def test_ha_is_switched_on_with_a_pair_after_a_confirmation_of_the_open_question_and_kea_runs_in_the_read_back(client, respx_mock, world):
    host_id, fw, _posts = await _ha_firewall(client, respx_mock, "fw-ha-on1")
    change = {"kind": "kea_settings", "action": "set", "fields": {HA: "1", UNACKED: "3"}}
    plan = _plan(await _preview(client, host_id, **change))
    assert plan["blocks"] == []
    assert "kea_ha_partner_unknown" in _codes(plan["risks"])         # no cluster registered in this test: nobody to ask
    assert "kea_ha_dhcp_gap" in _codes(plan["risks"])                # about 25 s without DHCP, said before it happens (LIVE-K0)
    assert {c["field"] for c in plan["changes"]} == {HA, UNACKED}
    refused = await _execute(client, host_id, plan["token"], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not fw.set.called
    done = await _execute(client, host_id, plan["token"], ack=True, **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted[-1] == {"dhcpv4": {"ha": {"enabled": "1", "max_unacked_clients": "3"}}}


@pytest.mark.asyncio
async def test_an_explicit_name_is_no_risk_without_the_sync_and_the_name_alone_reads_nothing_else(client, respx_mock, world):
    host_id, _fw, _posts = await _ha_firewall(client, respx_mock, "fw-ha-name")
    plan = _plan(await _preview(client, host_id, kind="kea_settings", action="set", fields={NAME: "fw-a"}))
    assert plan["blocks"] == [] and "kea_ha_name_explicit_synced" not in _codes(plan["risks"])      # a single firewall: nothing synced
    assert {c["field"] for c in plan["changes"]} == {NAME}


@pytest.mark.asyncio
async def test_a_settings_change_without_an_ha_field_makes_no_ha_read(client, respx_mock, world):
    host_id, _fw, _posts = await _ha_firewall(client, respx_mock, "fw-ha-noread")
    plan = _plan(await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.valid_lifetime": "7200"}))
    assert not [c for c in respx_mock.calls if "searchPeer" in str(c.request.url) or "ctrl_agent" in str(c.request.url)]
    assert not [r for r in plan["risks"] + plan["blocks"] if r["code"].startswith("kea_ha_")]


# ── F-4 (live test K1): the partner's daemon may keep running after HA or Kea is switched off over the sync ──────────────────

OFF_CTX = {"in_sync": True, "partners": [{"name": "fw-b", "state": "", "firmware": ""}]}
KEA_ON, KEA_OFF = {"general.enabled": "1", HA: "0", NAME: ""}, {"general.enabled": "0", HA: "0", NAME: ""}


def _off(ctx, before, after):
    risks, warnings, blocks = [], [], []
    guard.assess("kea_settings", "set", before, after, ctx, risks, warnings, blocks)
    return [r["code"] for r in risks], risks


def test_switching_ha_off_or_kea_off_with_kea_in_the_sync_warns_that_the_partners_daemon_may_keep_running():
    codes, risks = _off(OFF_CTX, {**KEA_ON, HA: "1"}, {**KEA_ON, HA: "0"})              # HA off
    assert codes == ["kea_ha_partner_daemon_may_keep_running"] and risks[0]["params"]["partners"] == "fw-b"
    assert _off(OFF_CTX, KEA_ON, KEA_OFF)[0] == ["kea_ha_partner_daemon_may_keep_running"]    # Kea itself off


@pytest.mark.parametrize("ctx,before,after", [
    ({**OFF_CTX, "in_sync": False}, {**KEA_ON, HA: "1"}, {**KEA_ON, HA: "0"}),            # Kea is not in the sync: the partner is left alone
    ({**OFF_CTX, "in_sync": None}, KEA_ON, KEA_OFF),                                       # not known: no claim
    ({**OFF_CTX, "partners": []}, KEA_ON, KEA_OFF),                                        # no partner at all
    (OFF_CTX, KEA_OFF, KEA_OFF),                                                           # was off already, nothing switches
    (OFF_CTX, {**KEA_ON, HA: "0"}, {**KEA_ON, HA: "0"}),                                   # HA was off already
    (OFF_CTX, {**KEA_ON, HA: "0"}, {**KEA_ON, HA: "1"}),                                   # switching ON is another risk
])
def test_no_such_warning_when_nothing_is_switched_off_or_the_partner_is_not_concerned(ctx, before, after):
    assert "kea_ha_partner_daemon_may_keep_running" not in _off(ctx, before, after)[0]


def test_only_a_switch_that_turns_kea_off_makes_the_read():
    assert guard.concerns("kea_settings", {"general.enabled": "0"}) and not guard.concerns("kea_settings", {"general.enabled": "1"})
    assert not guard.concerns("kea_settings", {"general.valid_lifetime": "7200"})


@pytest.mark.asyncio
async def test_the_read_for_a_switch_off_asks_for_the_sync_role_and_the_partners_and_nothing_else(monkeypatch):
    seen = []

    async def partners(db, host):
        return [type("H", (), {"name": "fw-b"})()]

    async def role(db, host, item):
        seen.append(item)
        return type("R", (), {"role": "source"})()
    monkeypatch.setattr(guard, "_partners", partners)
    monkeypatch.setattr(guard.ha_sync_service, "sync_role", role)
    ctx = await guard.read(None, None, "kea_settings", "set", None, {"general.enabled": "0"})
    assert ctx["in_sync"] is True and [p["name"] for p in ctx["partners"]] == ["fw-b"] and seen == [guard.ha_sync_service.KEA] and "peers" not in ctx


def test_the_guard_keeps_a_peers_secret_out_of_what_it_reads():
    # only names, roles, host and port leave the reader: a user name or path in a peer URL is cut off (kea_ha_service.split_url) and never kept
    row = guard._row({"uuid": "u", "name": "fw-a", "role": "Primary", "url": "http://admin:hunter2@192.0.2.2:8001/secret"})
    assert row == {"uuid": "u", "name": "fw-a", "role": "primary", "url_host": "", "port": None}
    assert "hunter2" not in json.dumps(guard._row({"name": "x", "url": "http://192.0.2.2:8001/secret?token=abc"}))


def test_the_fixture_peers_are_a_pair_by_the_rule():
    rows = [guard._row(r) for r in fx.load("kea_search_peer")["rows"]]
    assert guard.valid_pair(rows) and [r["port"] for r in rows] == [8000, 8000]
