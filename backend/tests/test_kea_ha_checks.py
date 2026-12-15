"""Kea high availability, read and checked (1.44 Phase 2, P2-09): the reader, the pure checks, the routes, the drift category.

Mock answers: tests/fixtures/opnsense_26_7/kea_dhcpv4_get_ha.json (derived: the lab has no Kea HA) and kea_search_peer.json (derived rows).
OPNsense has no call for the running state of a Kea pair: everything here is configuration."""
import copy
import json

import httpx
import pytest

from app.schemas.dhcp import KeaHa, KeaPeer
from app.schemas.network import HostNetwork
from app.services import kea_ha_checks, kea_ha_service, network_drift_service, opnsense_client
from app.services.kea_ha_checks import ClusterNode
from app.services.kea_ha_service import KeaHaRead
from tests import opnsense_fixtures as fx
from tests.test_dhcp_service import DNSMASQ, ISC, KEA, MISSING, SERVICES, _dnsmasq, _host, _isc, _services
from tests.test_network_drift_sync import _hasync, _hosts_of, _own_address, _source

PEERS = "/kea/dhcpv4/searchPeer"
CTRL = "/kea/ctrl_agent/get"
STATUS = "/kea/service/status"
# UNCHECKED live: the values (the shape of both answers is the captured one; the Lab step replaces these with captures)
CTRL_ANSWER = {"ctrlagent": {"general": {"enabled": "1", "http_host": "127.0.0.1", "http_port": "8001"}}}
STATUS_ANSWER = {"status": "running", "widget": {"caption_restart": "Restart"}}
GOOD_PEERS = [KeaPeer(name="host-a", role="primary", url_host="192.0.2.2", url_port=8000),
              KeaPeer(name="host-b", role="standby", url_host="192.0.2.3", url_port=8000)]


def _ha(name="host-a", enabled=True, peers=None, explicit=True, **runtime) -> KeaHa:
    runtime = {"ctrl_host": "127.0.0.1", "ctrl_port": 8001, "ctrl_enabled": True, "kea_state": "running", **runtime}
    return KeaHa(enabled=enabled, this_server_name_effective=name, explicit_name=explicit, peers=GOOD_PEERS if peers is None else peers, **runtime)


def _read(ha: KeaHa | None, status="ok", kea_enabled=True) -> KeaHaRead:
    return KeaHaRead(status, ha, kea_enabled)


def _by_id(findings) -> dict:
    return {f.id: f for f in findings}


# ── the reader ───────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_reader_keeps_the_whitelisted_fields_and_cuts_the_url_down():
    peers = fx.load("kea_search_peer")
    peers["rows"][0]["url"] = "http://192.0.2.2:8000/secret/path?token=abc#frag"
    peers["rows"][0]["sync_password"] = "must-never-appear-anywhere"
    read = kea_ha_service.parse(fx.load("kea_dhcpv4_get_ha"), peers)
    assert read.status == "ok" and read.kea_enabled is False       # the fixture's `general.enabled` is "0"
    ha = read.ha
    assert ha.enabled and ha.explicit_name and ha.this_server_name_effective == "host-a"
    assert [(p.name, p.role, p.url_host, p.url_port) for p in ha.peers] == [("host-a", "primary", "192.0.2.2", 8000), ("host-b", "standby", "192.0.2.3", 8000)]
    dumped = json.dumps(ha.model_dump())
    for leak in ("hunter2", "admin", "secret", "token", "must-never-appear-anywhere", "http://"):
        assert leak not in dumped


def test_a_peer_url_with_user_info_is_unusable_and_nothing_of_it_is_kept():
    peers = fx.load("kea_search_peer")
    peers["rows"][0]["url"] = "http://admin:hunter2@192.0.2.2:8000/"
    peers["rows"][1]["url"] = "http://192.0.2.3:8000/path@somewhere"          # an '@' anywhere: the whole URL is not trusted
    ha = kea_ha_service.parse(fx.load("kea_dhcpv4_get_ha"), peers).ha
    assert [(p.url_host, p.url_port) for p in ha.peers] == [("", None), ("", None)]
    dumped = json.dumps(ha.model_dump())
    for leak in ("hunter2", "admin", "192.0.2", "somewhere"):
        assert leak not in dumped


def test_an_empty_name_falls_back_to_the_host_name_the_firewall_shows():
    data = fx.load("kea_dhcpv4_get")                    # live: this_server_name "" and %this_server_name "host-a"
    data["dhcpv4"]["ha"]["enabled"] = "1"
    ha = kea_ha_service.parse(data, {"rows": []}).ha
    assert (ha.this_server_name_effective, ha.explicit_name) == ("host-a", False)


@pytest.mark.parametrize("url,expected", [
    ("http://192.0.2.2:8000/", ("192.0.2.2", 8000)), ("https://host-a.example.test/", ("host-a.example.test", None)),
    ("http://[2001:db8::2]:8000/", ("2001:db8::2", 8000)), ("192.0.2.2:8001", ("192.0.2.2", 8001)),
    ("", ("", None)), ("http://192.0.2.2:99999/", ("", None)), (None, ("", None)),
    ("http://u:p@192.0.2.2:8000/", ("", None)), ("http://192.0.2.2/a@b", ("", None)), ("http://192.0.2.2:8000/?q=x@y", ("", None)),
])
def test_split_url(url, expected):
    assert kea_ha_service.split_url(url) == expected


def test_a_broken_answer_is_unavailable_not_off():
    assert kea_ha_service.parse({"dhcpv4": {}}, None).status == "unavailable"
    assert kea_ha_service.parse([], None).status == "unavailable"


# ── the checks of one node ───────────────────────────────────────────────────────────────────────────────────────

def test_nothing_to_check_without_ha_or_without_a_reading():
    assert kea_ha_checks.node_findings(_read(_ha(enabled=False))) == []
    assert kea_ha_checks.node_findings(_read(None, status="unavailable")) == []
    assert kea_ha_checks.node_findings(_read(None, status="none")) == []


def test_a_good_pair_passes_every_node_check():
    got = kea_ha_checks.node_findings(_read(_ha()))
    assert [f.id for f in got] == list(kea_ha_checks.NODE_IDS)
    assert all(f.passed is True for f in got)


def test_single_peer():
    f = _by_id(kea_ha_checks.node_findings(_read(_ha(peers=GOOD_PEERS[:1]))))
    assert f["kea_ha.single_peer"].passed is False and f["kea_ha.single_peer"].severity == "warning"
    assert f["kea_ha.roles"].passed is True            # one peer: single_peer is the finding, not the roles twice
    assert _by_id(kea_ha_checks.node_findings(_read(_ha())))["kea_ha.single_peer"].passed is True


@pytest.mark.parametrize("roles,ok", [(("primary", "standby"), True), (("primary", "primary"), False), (("standby", "standby"), False),
                                      (("primary", "standby", "standby"), False), ((), False), (("primary", "other"), False)])
def test_roles_need_exactly_one_primary_and_one_standby(roles, ok):
    peers = [KeaPeer(name=f"host-{i}", role=r, url_host=f"192.0.2.{i + 2}", url_port=8000) for i, r in enumerate(roles)]
    assert _by_id(kea_ha_checks.node_findings(_read(_ha(name="host-0", peers=peers))))["kea_ha.roles"].passed is ok


def test_name_not_in_peers():
    f = _by_id(kea_ha_checks.node_findings(_read(_ha(name="host-c"))))["kea_ha.name_not_in_peers"]
    assert f.passed is False and f.severity == "error" and f.params["name"] == "host-c"
    assert _by_id(kea_ha_checks.node_findings(_read(_ha(name="HOST-A"))))["kea_ha.name_not_in_peers"].passed is True     # compared without case
    assert _by_id(kea_ha_checks.node_findings(_read(_ha(name=""))))["kea_ha.name_not_in_peers"].passed is None


def test_ha_on_but_kea_off():
    assert _by_id(kea_ha_checks.node_findings(_read(_ha(), kea_enabled=False)))["kea_ha.enabled_without_kea"].passed is False
    assert _by_id(kea_ha_checks.node_findings(_read(_ha(), kea_enabled=None)))["kea_ha.enabled_without_kea"].passed is None


# ── H6 (1.45): Control Agent and Kea service, per node ──────────────────────────────────────────────────────────

def test_the_two_new_answers_are_read_by_name():
    assert kea_ha_service.parse_ctrl_agent(CTRL_ANSWER) == ("127.0.0.1", 8001, True)
    assert kea_ha_service.parse_ctrl_agent({"ctrlagent": {"general": {"enabled": "0", "http_host": "0.0.0.0", "http_port": 8002}}}) == ("0.0.0.0", 8002, False)
    for broken in (None, [], {}, {"ctrlagent": {}}, {"ctrlagent": {"general": []}}):
        assert kea_ha_service.parse_ctrl_agent(broken) == ("", None, None), broken
    assert kea_ha_service.parse_ctrl_agent({"ctrlagent": {"general": {"http_port": "x"}}})[1] is None
    assert kea_ha_service.parse_ctrl_agent({"ctrlagent": {"general": {"http_port": "70000"}}})[1] is None
    assert [kea_ha_service.parse_service_state({"status": w}) for w in ("running", "Stopped", "disabled", "weird", "")] == ["running", "stopped", "disabled", "", ""]
    assert kea_ha_service.parse_service_state(None) == "" and kea_ha_service.parse_service_state({"status": ["running"]}) == ""


def _port_check(ha):
    return _by_id(kea_ha_checks.node_findings(_read(ha)))["kea_ha.peer_port_is_ctrl_agent"]


def test_a_peer_url_on_the_port_of_the_control_agent_is_a_warning_for_that_node():
    ok = _port_check(_ha())
    assert ok.passed is True and ok.severity == "warning"      # measured live: HA runs with the agent on loopback and the peers on its port
    clash = _port_check(_ha(ctrl_port=8000))                                  # GOOD_PEERS use 8000
    assert clash.passed is False and clash.params == {"port": 8000, "count": 2, "peers": ["host-a", "host-b"]}
    only_one = [GOOD_PEERS[0], KeaPeer(name="host-b", role="standby", url_host="192.0.2.3", url_port=8001)]
    assert _port_check(_ha(peers=only_one, ctrl_port=8001)).params["peers"] == ["host-b"]
    assert _port_check(_ha(ctrl_port=8001, peers=[KeaPeer(name="host-a", role="primary", url_host="192.0.2.2", url_port=None)])).passed is True   # no port in the URL


def test_an_unreadable_agent_or_peer_url_is_undecided_not_fine():
    assert _port_check(_ha(ctrl_port=None)).params == {"reason": "ctrl_agent_unknown"} and _port_check(_ha(ctrl_port=None)).passed is None
    unreadable = [GOOD_PEERS[0], KeaPeer(name="host-b", role="standby", url_host="", url_port=None)]
    undecided = _port_check(_ha(peers=unreadable))
    assert undecided.passed is None and undecided.params == {"reason": "peer_url_unknown"}
    assert _port_check(_ha(peers=[KeaPeer(name="host-a", role="primary", url_host="", url_port=None), GOOD_PEERS[1]], ctrl_port=8000)).passed is False   # a found clash stays found


def test_a_switched_off_agent_holds_no_port():
    assert _port_check(_ha(ctrl_port=8000, ctrl_enabled=False)).passed is True
    assert _port_check(_ha(ctrl_port=8000, ctrl_enabled=None)).passed is False


# ── the checks over a cluster ────────────────────────────────────────────────────────────────────────────────────

def _node(name, ha, addresses=("192.0.2.2", "192.0.2.3"), complete=True) -> ClusterNode:
    import ipaddress
    return ClusterNode(name, _read(ha), frozenset(ipaddress.ip_address(a) for a in addresses), complete)


def _pair(a=None, b=None, **kw):
    return kea_ha_checks.cluster_findings([_node("fw-a", a or _ha("host-a")), _node("fw-b", b or _ha("host-b"))], in_config_sync=kw.pop("in_config_sync", True), **kw)


def test_a_good_pair_has_no_finding_across_the_nodes():
    got = _by_id(_pair())
    assert [f.id for f in got.values()] == list(kea_ha_checks.CLUSTER_IDS)
    assert {f.id: f.passed for f in got.values()} == {
        "kea_ha.same_name": True, "kea_ha.peers_differ": True, "kea_ha.enabled_on_one_node": True, "kea_ha.url_not_a_node": True,
        "kea_ha.lease_skew": None, "kea_ha.not_in_config_sync": True, "kea_ha.ctrl_agent_not_loopback": True, "kea_ha.partner_not_running": True}


def test_empty_name_falls_back_to_hostname_and_both_same_is_error():
    # both firewalls have an empty field and the same host name: after a config sync this is the usual way to end up with one name twice
    same = _ha("host-a", explicit=False)
    f = _by_id(_pair(same, _ha("host-a", explicit=False)))["kea_ha.same_name"]
    assert f.passed is False and f.severity == "error"
    assert f.params["items"] == [{"name": "host-a", "nodes": ["fw-a", "fw-b"]}]
    assert _by_id(_pair(_ha("host-a"), _ha("HOST-A")))["kea_ha.same_name"].passed is False            # without case
    assert _by_id(_pair(_ha("host-a"), _ha("")))["kea_ha.same_name"].passed is None                   # an unknown name is no verdict


def test_peers_differ():
    other = [GOOD_PEERS[0], KeaPeer(name="host-b", role="standby", url_host="192.0.2.3", url_port=8001)]
    f = _by_id(_pair(_ha("host-a"), _ha("host-b", peers=other)))["kea_ha.peers_differ"]
    assert f.passed is False and f.severity == "error"
    swapped = list(reversed(GOOD_PEERS))
    assert _by_id(_pair(_ha("host-a"), _ha("host-b", peers=swapped)))["kea_ha.peers_differ"].passed is True        # the order does not matter


def test_peers_are_only_compared_between_nodes_with_ha_on():
    # a node with HA off is not asked for its peers (its list is empty or left over): that is no difference, the switch is `enabled_on_one_node`
    for off in (_ha("host-b", enabled=False, peers=[]), _ha("host-b", enabled=False, peers=GOOD_PEERS[:1])):
        got = _by_id(_pair(_ha("host-a"), off))
        assert got["kea_ha.peers_differ"].passed is None and got["kea_ha.peers_differ"].params == {"reason": "ha_off_on_a_node"}
        assert got["kea_ha.enabled_on_one_node"].passed is False
        assert got["kea_ha.not_in_config_sync"].passed is True                  # no verdict on the peers: nothing to even out
    other = [GOOD_PEERS[0], KeaPeer(name="host-b", role="standby", url_host="192.0.2.3", url_port=8001)]
    assert _by_id(_pair(_ha("host-a"), _ha("host-b", peers=other)))["kea_ha.peers_differ"].passed is False       # both on: still compared


def test_ha_on_one_node_only():
    f = _by_id(_pair(_ha("host-a"), _ha("host-b", enabled=False)))["kea_ha.enabled_on_one_node"]
    assert f.passed is False and f.params == {"on": ["fw-a"], "off": ["fw-b"]}
    assert kea_ha_checks.cluster_findings([_node("fw-a", _ha(enabled=False)), _node("fw-b", _ha("host-b", enabled=False))], in_config_sync=True) == []   # HA nowhere: nothing to say


def test_peer_url_that_is_no_node():
    stray = [GOOD_PEERS[0], KeaPeer(name="host-b", role="standby", url_host="192.0.2.99", url_port=8000)]
    f = _by_id(_pair(_ha("host-a", peers=stray), _ha("host-b", peers=stray)))["kea_ha.url_not_a_node"]
    assert f.passed is False and f.params["items"] == [{"peer": "host-b", "url_host": "192.0.2.99"}]
    # a node whose interface list was not read completely may own the address: no verdict
    nodes = [_node("fw-a", _ha("host-a", peers=stray), complete=False), _node("fw-b", _ha("host-b", peers=stray))]
    assert _by_id(kea_ha_checks.cluster_findings(nodes, in_config_sync=True))["kea_ha.url_not_a_node"].passed is None
    named = [GOOD_PEERS[0], KeaPeer(name="host-b", role="standby", url_host="host-b.example.test", url_port=8000)]
    assert _by_id(_pair(_ha("host-a", peers=named), _ha("host-b", peers=named)))["kea_ha.url_not_a_node"].params == {"reason": "peer_url_is_name"}
    # a CARP address is not an address of one node: it never counts as one (the reader of the addresses leaves it out), so a peer URL on it is found
    assert _by_id(_pair(_ha("host-a", peers=stray), _ha("host-b", peers=stray)))["kea_ha.url_not_a_node"].passed is False


def test_skew_undecided_without_samples():
    assert _by_id(_pair())["kea_ha.lease_skew"].params == {"reason": "no_samples"}
    assert _by_id(_pair(lease_counts={"fw-a": 100}))["kea_ha.lease_skew"].passed is None          # one node only
    assert _by_id(_pair(lease_counts={"fw-a": 100, "fw-b": None}))["kea_ha.lease_skew"].passed is None


def test_the_skew_threshold_edges():
    skew = lambda a, b: _by_id(_pair(lease_counts={"fw-a": a, "fw-b": b}))["kea_ha.lease_skew"].passed      # noqa: E731
    assert skew(100, 90) is True        # exactly 10 % is not more than 10 %
    assert skew(100, 89) is False
    assert skew(10, 5) is True          # exactly 5 is not more than 5
    assert skew(10, 4) is False
    assert skew(6, 1) is True           # a big share, but only 5 leases
    assert skew(20, 14) is False        # 6 leases and 30 %
    assert skew(0, 0) is True
    assert _by_id(_pair(lease_counts={"fw-a": 100, "fw-b": 50}))["kea_ha.lease_skew"].severity == "info"


def test_peers_differ_and_kea_not_in_the_config_sync():
    other = [GOOD_PEERS[0]]
    a, b = _ha("host-a"), _ha("host-b", peers=other)
    assert _by_id(_pair(a, b, in_config_sync=False))["kea_ha.not_in_config_sync"].passed is False
    assert _by_id(_pair(a, b, in_config_sync=True))["kea_ha.not_in_config_sync"].passed is True
    assert _by_id(_pair(a, b, in_config_sync=None))["kea_ha.not_in_config_sync"].params == {"reason": "sync_unknown"}
    assert _by_id(_pair(in_config_sync=False))["kea_ha.not_in_config_sync"].passed is True        # same peers: nothing to even out


def _runtime_pair(a=None, b=None, **kw):
    return _by_id(_pair(_ha("host-a", **(a or {})), _ha("host-b", **(b or {})), **kw))


def test_the_control_agent_must_listen_on_loopback_when_kea_is_synced():
    ok = _runtime_pair()["kea_ha.ctrl_agent_not_loopback"]
    assert ok.passed is True and ok.severity == "warning"
    for host in ("127.0.0.1", "127.0.0.2", "::1", "localhost"):
        assert _runtime_pair(a={"ctrl_host": host})["kea_ha.ctrl_agent_not_loopback"].passed is True, host
    bad = _runtime_pair(b={"ctrl_host": "192.0.2.3"})["kea_ha.ctrl_agent_not_loopback"]
    assert bad.passed is False and bad.params == {"count": 1, "items": [{"node": "fw-b", "host": "192.0.2.3"}]}
    assert _runtime_pair(a={"ctrl_host": "0.0.0.0"})["kea_ha.ctrl_agent_not_loopback"].passed is False
    # not in the sync: every node keeps its own address, nothing is copied to the partner
    assert _runtime_pair(b={"ctrl_host": "192.0.2.3"}, in_config_sync=False)["kea_ha.ctrl_agent_not_loopback"].passed is True


def test_the_loopback_check_is_undecided_when_the_sync_or_the_address_is_unknown():
    unknown_sync = _runtime_pair(b={"ctrl_host": "192.0.2.3"}, in_config_sync=None)["kea_ha.ctrl_agent_not_loopback"]
    assert unknown_sync.passed is None and unknown_sync.params == {"reason": "sync_unknown"}
    unknown_host = _runtime_pair(b={"ctrl_host": ""})["kea_ha.ctrl_agent_not_loopback"]
    assert unknown_host.passed is None and unknown_host.params == {"reason": "ctrl_agent_unknown"}
    assert _runtime_pair(a={"ctrl_host": "192.0.2.2"}, b={"ctrl_host": ""})["kea_ha.ctrl_agent_not_loopback"].passed is False     # a found fault stays found


def test_ha_on_and_kea_not_running_on_a_node_is_an_error_naming_the_node():
    ok = _runtime_pair()["kea_ha.partner_not_running"]
    assert ok.passed is True and ok.severity == "error"
    stopped = _runtime_pair(b={"kea_state": "stopped"})["kea_ha.partner_not_running"]
    assert stopped.passed is False and stopped.params == {"count": 1, "items": [{"node": "fw-b", "state": "stopped"}]}
    both = _runtime_pair(a={"kea_state": "disabled"}, b={"kea_state": "stopped"})["kea_ha.partner_not_running"]
    assert both.params["items"] == [{"node": "fw-a", "state": "disabled"}, {"node": "fw-b", "state": "stopped"}]
    # HA on one node only, Kea off on the other: still the case ("only one Kea runs, HA is off")
    assert _runtime_pair(b={"kea_state": "stopped"}, a={})["kea_ha.partner_not_running"].passed is False
    one_sided = _by_id(_pair(_ha("host-a"), _ha("host-b", enabled=False, kea_state="stopped")))["kea_ha.partner_not_running"]
    assert one_sided.passed is False


def test_the_kea_state_that_could_not_be_read_is_undecided_unless_kea_is_known_to_be_off():
    unknown = _runtime_pair(b={"kea_state": ""})["kea_ha.partner_not_running"]
    assert unknown.passed is None and unknown.params == {"reason": "kea_service_unknown"}
    nodes = [ClusterNode("fw-a", _read(_ha("host-a")), frozenset(), True), ClusterNode("fw-b", _read(_ha("host-b", kea_state=""), kea_enabled=False), frozenset(), True)]
    off = _by_id(kea_ha_checks.cluster_findings(nodes, in_config_sync=True))["kea_ha.partner_not_running"]
    assert off.passed is False and off.params["items"] == [{"node": "fw-b", "state": "disabled"}]       # general.enabled is off: Kea will not run
    assert _runtime_pair(a={"kea_state": "stopped"}, b={"kea_state": ""})["kea_ha.partner_not_running"].passed is False       # a found fault stays found


def test_fewer_than_two_readable_nodes_give_no_cluster_finding():
    assert kea_ha_checks.cluster_findings([_node("fw-a", _ha())], in_config_sync=True) == []
    assert kea_ha_checks.cluster_findings([ClusterNode("fw-a", _read(_ha())), ClusterNode("fw-b", _read(None, status="unavailable"))], in_config_sync=True) == []


# ── the drift category ───────────────────────────────────────────────────────────────────────────────────────────

def _net(**over) -> HostNetwork:
    data = {"host_id": "x", "host_name": "x", "interfaces": [], "vlans": [], "vips": [], "gateways": [], "routes": [], "management_device": None,
            "can_configure_interfaces": True, "unavailable": []}
    data.update(over)
    return HostNetwork(**data)


def _drift(a, b, sync=None):
    return network_drift_service.compare({"a": _net(), "b": _net()}, sync=sync, kea_ha={"a": a, "b": b})


def test_the_signature_leaves_out_the_name_of_the_node_and_any_url_path():
    assert network_drift_service.kea_ha_signature(_ha("host-a")) == network_drift_service.kea_ha_signature(_ha("host-b"))
    sig = network_drift_service.kea_ha_signature(_ha())["peers"]
    assert sig == "host-a:primary:192.0.2.2:8000,host-b:standby:192.0.2.3:8000|1"


def test_same_peers_do_not_differ_other_peers_and_a_switch_do():
    assert _drift(_ha("host-a"), _ha("host-b")) == []
    [row] = _drift(_ha("host-a"), _ha("host-b", peers=GOOD_PEERS[:1]))
    assert (row["category"], row["key"], row["status"]) == ("kea_ha", "peers", "different")
    [row] = _drift(_ha("host-a"), _ha("host-b", enabled=False))
    assert row["category"] == "kea_ha" and row["status"] == "different"


def test_a_node_without_a_reading_skips_the_category():
    assert _drift(_ha(), None) == []
    assert network_drift_service.compare({"a": _net(), "b": _net()}) == []          # no Kea data at all: skipped as before


def test_the_difference_on_the_kea_receiver_is_sync_pending():
    [row] = _drift(_ha("host-a"), _ha("host-b", peers=GOOD_PEERS[:1]), sync={"b": frozenset({"kea_ha"})})
    assert row["status"] == "sync_pending"
    [row] = _drift(_ha("host-a"), _ha("host-b", peers=GOOD_PEERS[:1]), sync={"b": frozenset({"dns_hosts"})})
    assert row["status"] == "different"


def test_the_category_sits_in_the_kea_sync_item_and_has_an_alarm_label():
    from app.services import ha_sync_service, notification_checks, notification_i18n
    assert network_drift_service.SYNC_ITEM["kea_ha"] == ha_sync_service.KEA
    assert notification_checks._NETWORK_LABELS["kea_ha"] == "Kea-HA"
    assert notification_i18n._NETWORK_OBJECTS_EN["Kea-HA"] == "Kea HA"


# ── the routes ───────────────────────────────────────────────────────────────────────────────────────────────────

def _kea_answer(enabled="1", name="host-a", kea_on="1") -> httpx.Response:
    data = fx.load("kea_dhcpv4_get_ha")
    data["dhcpv4"]["ha"]["enabled"] = enabled
    data["dhcpv4"]["ha"]["this_server_name"] = name
    data["dhcpv4"]["general"]["enabled"] = kea_on
    return httpx.Response(200, json=data)


def _serve_node(respx_mock, base, *, kea=None, peers=None, ctrl=None, status=None):
    detection = {DNSMASQ: _dnsmasq(enable="0"), KEA: kea or _kea_answer(), ISC: MISSING, SERVICES: _services(),
                 CTRL: ctrl or httpx.Response(200, json=CTRL_ANSWER), STATUS: status or httpx.Response(200, json=STATUS_ANSWER)}
    for path, reply in detection.items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=reply)
    route = respx_mock.get(f"{base}/api{PEERS}").mock(return_value=peers or httpx.Response(200, json=fx.load("kea_search_peer")))
    return route


@pytest.fixture(autouse=True)
def _fresh_service_cache():
    from app.services import dhcp_service
    dhcp_service._cache.clear()
    yield
    dhcp_service._cache.clear()


@pytest.fixture(autouse=True)
def _vip_and_backup(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(url__regex=r".*/core/backup/download/this$").mock(return_value=httpx.Response(403, json={}))


@pytest.mark.asyncio
async def test_the_node_route_gives_the_settings_and_the_checks(client, respx_mock):
    base = "https://198.51.100.171"
    host_id = await _host(client, "fw-kh1", base)
    route = _serve_node(respx_mock, base)
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["status"] == "ok" and body["kea_ha"]["enabled"] is True and body["kea_ha"]["this_server_name_effective"] == "host-a"
    assert [(p["name"], p["role"], p["url_host"], p["url_port"]) for p in body["kea_ha"]["peers"]][0] == ("host-a", "primary", "192.0.2.2", 8000)
    assert {f["id"] for f in body["findings"]} == set(kea_ha_checks.NODE_IDS)
    assert route.call_count == 1 and route.calls.last.request.url.params["rowCount"] == "-1"
    assert "http" not in json.dumps(body)        # the URL itself never leaves: host and port only


@pytest.mark.asyncio
async def test_the_overview_and_the_checks_carry_the_ha_part(client, respx_mock):
    from app.services import isc_source
    from app.services import dhcp_leases
    from tests.test_dhcp_checks import _answers as checks_answers, _serve_all
    base = "https://fw-kheck.test"
    isc_source._isc_shared.clear()
    dhcp_leases._last_read.clear()
    host_id = await _host(client, "fw-kh2", base)
    _serve_all(respx_mock, checks_answers(**{KEA: _kea_answer(name="host-z", kea_on="0"), PEERS: httpx.Response(200, json=fx.load("kea_search_peer")),
                                                                     CTRL: httpx.Response(200, json=CTRL_ANSWER), STATUS: httpx.Response(200, json=STATUS_ANSWER)}), base=base)
    overview = (await client.get(f"/api/hosts/{host_id}/dhcp")).json()
    assert overview["kea_ha_status"] == "ok" and overview["kea_ha"]["this_server_name_effective"] == "host-z"
    checks = await client.get(f"/api/hosts/{host_id}/dhcp/checks")
    assert checks.status_code == 200, checks.text
    body = checks.json()
    assert not any(f["id"].startswith("kea_ha.") for f in body["findings"])            # the catalogue keeps its fixed list
    found = {f["id"]: f for f in body["kea_ha_findings"]}
    assert set(found) == set(kea_ha_checks.NODE_IDS) and found["kea_ha.name_not_in_peers"]["passed"] is False   # host-z is none of the peers


@pytest.mark.asyncio
async def test_ha_off_means_no_findings_and_the_peers_left_over_are_stored_peers_only(client, respx_mock):
    base = "https://198.51.100.173"
    host_id = await _host(client, "fw-kh3", base)
    route = _serve_node(respx_mock, base, kea=_kea_answer(enabled="0"))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["status"] == "ok" and body["kea_ha"]["enabled"] is False and body["findings"] == []
    # F-1 (live test K1): the rows stored while HA is off are told to the setup assistant (with their uuid), but they are no "peers": nothing is checked or compared with them
    assert body["kea_ha"]["peers"] == [] and route.call_count == 1
    stored = body["kea_ha"]["stored_peers"]
    assert stored and all(p["uuid"] and p["name"] and "http" not in json.dumps(p) for p in stored)


@pytest.mark.asyncio
async def test_the_assistants_read_of_a_node_with_ha_off_carries_the_control_agent_port(client, respx_mock):
    """1.45 rc2 (F-C): the check "peer port differs from the Control Agent port" was always unknown before HA was on, because the port was read only with HA on."""
    base = "https://198.51.100.178"
    host_id = await _host(client, "fw-kh7", base)
    _serve_node(respx_mock, base, kea=_kea_answer(enabled="0"))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["kea_ha"]["enabled"] is False and body["findings"] == []
    assert body["kea_ha"]["ctrl_port"] == 8001 and body["kea_ha"]["kea_state"] == "running"


@pytest.mark.asyncio
async def test_the_stored_peers_of_a_firewall_with_ha_off_are_unknown_not_empty_when_they_cannot_be_read(client, respx_mock):
    base = "https://198.51.100.176"
    host_id = await _host(client, "fw-kh6", base)
    _serve_node(respx_mock, base, kea=_kea_answer(enabled="0"), peers=httpx.Response(403, json={"errorMessage": "x"}))
    respx_mock.get(f"{base}/api/kea/dhcpv4/search_peer").mock(return_value=httpx.Response(403, json={"errorMessage": "x"}))        # the second spelling the client tries
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["status"] == "ok" and body["kea_ha"]["enabled"] is False and body["kea_ha"]["stored_peers"] is None


@pytest.mark.asyncio
async def test_the_stored_peers_are_not_read_with_ha_on_nor_for_the_other_readers(client, respx_mock, monkeypatch):
    calls = []

    async def peers(host):
        calls.append(1)
        return fx.load("kea_search_peer")

    async def settings(host):
        return fx.load("kea_dhcpv4_get_ha") | {"dhcpv4": {**fx.load("kea_dhcpv4_get_ha")["dhcpv4"], "ha": {**fx.load("kea_dhcpv4_get_ha")["dhcpv4"]["ha"], "enabled": "0"}}}
    monkeypatch.setattr(opnsense_client, "kea_search_peers", peers)
    monkeypatch.setattr(opnsense_client, "kea_dhcpv4_settings", settings)
    assert (await kea_ha_service.read(None)).ha.stored_peers is None and not calls          # the drift check, the cluster comparison, the alarm: no extra call
    assert (await kea_ha_service.read(None, stored_peers=True, runtime=False)).ha.stored_peers and len(calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("kea_status,expected", [(404, "none"), (403, "unavailable")])
async def test_no_kea_is_none_and_a_refusal_is_unavailable(client, respx_mock, kea_status, expected):
    base = f"https://198.51.100.{174 if kea_status == 404 else 175}"
    host_id = await _host(client, f"fw-kh{kea_status}", base)
    _serve_node(respx_mock, base, kea=httpx.Response(kea_status, json={"errorMessage": "x"}))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["status"] == expected and body["kea_ha"] is None and body["findings"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("status,expected", [(404, "none"), (403, "unavailable"), (500, "unavailable"), (0, "unavailable")])
async def test_the_reader_tells_a_missing_kea_from_a_refusal(monkeypatch, status, expected):
    """The reader itself (the route asks the service detection first, so only a direct call proves it): a 404 is "no Kea", anything else is "could not read"."""
    from app.services import opnsense_client

    async def refused(host):
        error = opnsense_client.OpnsenseAPIError("x")
        error.status = status
        raise error
    monkeypatch.setattr(opnsense_client, "kea_dhcpv4_settings", refused)
    assert (await kea_ha_service.read(None)).status == expected


@pytest.mark.asyncio
async def test_a_peer_list_that_cannot_be_read_is_unavailable(client, respx_mock):
    base = "https://198.51.100.176"
    host_id = await _host(client, "fw-kh5", base)
    _serve_node(respx_mock, base, peers=httpx.Response(403, json={"errorMessage": "Forbidden"}))
    respx_mock.get(f"{base}/api/kea/dhcpv4/search_peer").mock(return_value=httpx.Response(403, json={"errorMessage": "Forbidden"}))      # the other spelling is asked too
    assert (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()["status"] == "unavailable"


@pytest.mark.asyncio
async def test_the_cluster_route_compares_the_nodes_and_never_returns_the_sync_password(client, respx_mock):
    a, b = "https://198.51.100.181", "https://198.51.100.182"
    await _hosts_of(client, respx_mock, [("fw-kc1", a), ("fw-kc2", b)], "kc")
    same = httpx.Response(200, json=fx.load("kea_search_peer"))
    _serve_node(respx_mock, a, kea=_kea_answer(name="host-a"), peers=same)
    _serve_node(respx_mock, b, kea=_kea_answer(name="host-a"), peers=same)       # both nodes use the name host-a
    _hasync(respx_mock, a, _source("kea", target="198.51.100.182"))
    _hasync(respx_mock, b, fx.load("core_hasync_get_receiver"))
    r = await client.get("/api/clusters/kc/dhcp/ha")
    assert r.status_code == 200
    body = r.json()
    assert "must-never-appear-anywhere" not in r.text
    assert body["compared"] == ["fw-kc1", "fw-kc2"] and body["unreachable"] == []
    found = _by_id_json(body["findings"])
    assert found["kea_ha.same_name"]["passed"] is False
    assert found["kea_ha.peers_differ"]["passed"] is True
    assert found["kea_ha.lease_skew"]["params"] == {"reason": "no_samples"}
    assert found["kea_ha.url_not_a_node"]["passed"] is False         # the peer URLs 192.0.2.x are no address of the mocked nodes


def _by_id_json(findings) -> dict:
    return {f["id"]: f for f in findings}


@pytest.mark.asyncio
async def test_the_cluster_route_without_ha_or_without_nodes_is_empty(client, respx_mock, monkeypatch):
    a, b = "https://198.51.100.183", "https://198.51.100.184"
    await _hosts_of(client, respx_mock, [("fw-kc3", a), ("fw-kc4", b)], "kd")
    for base in (a, b):
        _serve_node(respx_mock, base, kea=_kea_answer(enabled="0"))
    _hasync(respx_mock, a, {"hasync": {"synchronizetoip": "", "syncitems": {}}})
    _hasync(respx_mock, b, {"hasync": {"synchronizetoip": "", "syncitems": {}}})
    from app.services import kea_ha_cluster

    async def never(*a, **kw):
        raise AssertionError("HA is off on every node: nothing about the addresses or the sync is read")
    monkeypatch.setattr(kea_ha_cluster.ha_sync_service, "node_addresses", never)
    monkeypatch.setattr(kea_ha_cluster, "in_config_sync", never)
    monkeypatch.setattr(kea_ha_cluster, "load_lease_counts", never)
    body = (await client.get("/api/clusters/kd/dhcp/ha")).json()
    assert body["findings"] == [] and body["compared"] == ["fw-kc3", "fw-kc4"]
    assert (await client.get("/api/clusters/nobody/dhcp/ha")).json() == {"cluster_name": "nobody", "nodes": [], "compared": [], "unreachable": [], "findings": []}


@pytest.mark.asyncio
async def test_not_in_config_sync_follows_the_hasync_of_the_nodes(client, respx_mock):
    from app.services import kea_ha_cluster
    a, b = "https://198.51.100.185", "https://198.51.100.186"
    hosts = await _hosts_of(client, respx_mock, [("fw-kc5", a), ("fw-kc6", b)], "ke")
    _hasync(respx_mock, a, _source("kea", target="198.51.100.186"))
    _hasync(respx_mock, b, fx.load("core_hasync_get_receiver"))
    assert await kea_ha_cluster.in_config_sync(hosts) is True
    _hasync(respx_mock, a, _source("dnsresolver", target="198.51.100.186"))
    assert await kea_ha_cluster.in_config_sync(hosts) is False
    _hasync(respx_mock, a, 403)
    assert await kea_ha_cluster.in_config_sync(hosts) is None


@pytest.mark.asyncio
async def test_the_dhcp_page_reads_the_ha_settings_once_for_its_three_routes(client, respx_mock):
    from app.services import isc_source
    from app.services import dhcp_leases
    from tests.test_dhcp_checks import _answers as checks_answers, _serve_all
    base = "https://fw-kcache.test"
    isc_source._isc_shared.clear()
    dhcp_leases._last_read.clear()
    host_id = await _host(client, "fw-kh7", base)
    routes = _serve_all(respx_mock, checks_answers(**{KEA: _kea_answer(kea_on="0"), PEERS: httpx.Response(200, json=fx.load("kea_search_peer")),
                                                                     CTRL: httpx.Response(200, json=CTRL_ANSWER), STATUS: httpx.Response(200, json=STATUS_ANSWER)}), base=base)
    assert (await client.get(f"/api/hosts/{host_id}/dhcp")).status_code == 200
    assert (await client.get(f"/api/hosts/{host_id}/dhcp/checks")).status_code == 200
    assert (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).status_code == 200
    assert routes[PEERS].call_count == 1                                 # three routes, one reading of the peers
    kea_ha_service.reset()
    assert (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).status_code == 200
    assert routes[PEERS].call_count == 2                                 # forgotten: read again


@pytest.mark.asyncio
async def test_a_cached_reading_expires(monkeypatch):
    from app.services import opnsense_client
    calls = []

    async def settings(host):
        calls.append(1)
        return fx.load("kea_dhcpv4_get_ha")

    async def peers(host):
        return fx.load("kea_search_peer")
    async def ctrl(host):
        return CTRL_ANSWER

    async def status(host, service):
        return STATUS_ANSWER
    monkeypatch.setattr(opnsense_client, "kea_dhcpv4_settings", settings)
    monkeypatch.setattr(opnsense_client, "kea_search_peers", peers)
    monkeypatch.setattr(opnsense_client, "kea_ctrl_agent_settings", ctrl)
    monkeypatch.setattr(opnsense_client, "service_status", status)
    host = type("H", (), {"id": "cache-host-1"})()
    first = await kea_ha_service.read_cached(host)
    assert await kea_ha_service.read_cached(host) is first and len(calls) == 1
    stamp, value, stored = kea_ha_service._cache["cache-host-1"]
    kea_ha_service._cache["cache-host-1"] = (stamp - kea_ha_service.CACHE_SECONDS + 1, value, stored)         # one second left
    assert await kea_ha_service.read_cached(host) is first and len(calls) == 1
    kea_ha_service._cache["cache-host-1"] = (stamp - kea_ha_service.CACHE_SECONDS - 1, value, stored)         # aged out
    assert await kea_ha_service.read_cached(host) is not first and len(calls) == 2
    # a reading without the stored peers is reused for a caller that wants them while HA is on (nothing to add), and read again while HA is off
    assert await kea_ha_service.read_cached(host, stored_peers=True) is not None and len(calls) == 2
    off, wanted = type("H", (), {"id": "cache-host-off"})(), []

    async def read_stub(host, **kw):
        wanted.append(kw.get("stored_peers"))
        return KeaHaRead("ok", KeaHa(enabled=False, this_server_name_effective="x", explicit_name=False))
    monkeypatch.setattr(kea_ha_service, "read", read_stub)
    await kea_ha_service.read_cached(off)                                  # HA off, read without the stored peers ...
    await kea_ha_service.read_cached(off)
    await kea_ha_service.read_cached(off, stored_peers=True)               # ... is read again for a caller that wants them, and that reading serves both
    await kea_ha_service.read_cached(off)
    assert wanted == [False, True]
    kea_ha_service._cache.pop("cache-host-off", None)
    monkeypatch.undo()
    for name, fn in (("kea_dhcpv4_settings", settings), ("kea_search_peers", peers), ("kea_ctrl_agent_settings", ctrl), ("service_status", status)):
        monkeypatch.setattr(opnsense_client, name, fn)
    other = type("H", (), {"id": "cache-host-2"})()
    await kea_ha_service.read_cached(other)
    assert len(calls) == 3                                               # the cache is per firewall


@pytest.mark.asyncio
async def test_the_peer_search_is_also_asked_in_the_other_spelling(client, respx_mock):
    base = "https://198.51.100.177"
    host_id = await _host(client, "fw-kh8", base)
    detection = {DNSMASQ: _dnsmasq(enable="0"), KEA: _kea_answer(), ISC: MISSING, SERVICES: _services(),
                 CTRL: httpx.Response(200, json=CTRL_ANSWER), STATUS: httpx.Response(200, json=STATUS_ANSWER)}
    for path, reply in detection.items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=reply)
    respx_mock.get(f"{base}/api{PEERS}").mock(return_value=httpx.Response(404, json={"errorMessage": "not found"}))
    snake = respx_mock.get(f"{base}/api/kea/dhcpv4/search_peer").mock(return_value=httpx.Response(200, json=fx.load("kea_search_peer")))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["status"] == "ok" and len(body["kea_ha"]["peers"]) == 2 and snake.call_count == 1


# ── H6 (1.45): the two extra reads ───────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_node_with_ha_on_is_read_with_its_control_agent_and_kea_state(client, respx_mock):
    base = "https://198.51.100.191"
    host_id = await _host(client, "fw-kr1", base)
    _serve_node(respx_mock, base, ctrl=httpx.Response(200, json={"ctrlagent": {"general": {"enabled": "1", "http_host": "127.0.0.1", "http_port": "8000"}}}),
                status=httpx.Response(200, json={"status": "stopped"}))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    ha = body["kea_ha"]
    assert (ha["ctrl_host"], ha["ctrl_port"], ha["ctrl_enabled"], ha["kea_state"]) == ("127.0.0.1", 8000, True, "stopped")
    found = _by_id_json(body["findings"])
    assert found["kea_ha.peer_port_is_ctrl_agent"]["passed"] is False and found["kea_ha.peer_port_is_ctrl_agent"]["params"]["port"] == 8000
    assert {f["id"] for f in body["findings"]} == set(kea_ha_checks.NODE_IDS)


@pytest.mark.asyncio
async def test_a_refused_or_broken_read_leaves_that_part_unknown(client, respx_mock):
    base = "https://198.51.100.192"
    host_id = await _host(client, "fw-kr2", base)
    _serve_node(respx_mock, base, ctrl=httpx.Response(403, json={"errorMessage": "Forbidden"}), status=httpx.Response(200, json={"status": "wat"}))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["status"] == "ok"                                      # the settings themselves were read
    ha = body["kea_ha"]
    assert (ha["ctrl_host"], ha["ctrl_port"], ha["ctrl_enabled"], ha["kea_state"]) == ("", None, None, "")
    port = _by_id_json(body["findings"])["kea_ha.peer_port_is_ctrl_agent"]
    assert port["passed"] is None and port["params"] == {"reason": "ctrl_agent_unknown"}


@pytest.mark.asyncio
async def test_ha_off_asks_for_the_control_agent_and_the_service_state_only_for_the_caller_that_wants_the_stored_peers(client, respx_mock, monkeypatch):
    """1.45 rc2 (F-C): the HA card and the setup assistant (stored peers) also read the Control Agent port while HA is off, so the check "peer port differs from
    the Control Agent port" can be made before HA is switched on. Every other reader (drift check, comparison, alarm, overview) stays free of the two reads."""
    base = "https://198.51.100.193"
    host_id = await _host(client, "fw-kr3", base)
    _serve_node(respx_mock, base, kea=_kea_answer(enabled="0"))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["kea_ha"]["enabled"] is False and body["kea_ha"]["ctrl_port"] == 8001 and body["kea_ha"]["kea_state"] == "running"
    assert body["findings"] == []                 # still nothing is judged while HA is off

    asked = []

    async def runtime(host):
        asked.append(1)
        return {}

    async def settings(host):
        return fx.load("kea_dhcpv4_get_ha") | {"dhcpv4": {**fx.load("kea_dhcpv4_get_ha")["dhcpv4"], "ha": {**fx.load("kea_dhcpv4_get_ha")["dhcpv4"]["ha"], "enabled": "0"}}}

    async def peers(host):
        return fx.load("kea_search_peer")
    monkeypatch.setattr(kea_ha_service, "_runtime", runtime)
    monkeypatch.setattr(opnsense_client, "kea_dhcpv4_settings", settings)
    monkeypatch.setattr(opnsense_client, "kea_search_peers", peers)
    await kea_ha_service.read(None)
    await kea_ha_service.read(None, runtime=True)
    assert not asked, "the other readers do not ask"
    await kea_ha_service.read(None, stored_peers=True)
    assert len(asked) == 1


@pytest.mark.asyncio
async def test_the_drift_reading_skips_the_extra_reads(monkeypatch):
    from app.services import opnsense_client

    async def settings(host):
        return fx.load("kea_dhcpv4_get_ha")

    async def peers(host):
        return fx.load("kea_search_peer")

    async def never(*a, **kw):
        raise AssertionError("the drift check needs the peers only")
    monkeypatch.setattr(opnsense_client, "kea_dhcpv4_settings", settings)
    monkeypatch.setattr(opnsense_client, "kea_search_peers", peers)
    monkeypatch.setattr(opnsense_client, "kea_ctrl_agent_settings", never)
    monkeypatch.setattr(opnsense_client, "service_status", never)
    assert (await kea_ha_service.read(None, runtime=False)).ha.kea_state == ""


@pytest.mark.asyncio
async def test_the_cluster_route_finds_a_partner_without_a_running_kea_and_a_control_agent_that_is_not_loopback(client, respx_mock):
    a, b = "https://198.51.100.193", "https://198.51.100.194"
    await _hosts_of(client, respx_mock, [("fw-kc7", a), ("fw-kc8", b)], "kf")
    same = httpx.Response(200, json=fx.load("kea_search_peer"))
    _serve_node(respx_mock, a, kea=_kea_answer(name="host-a"), peers=same)
    # the partner: HA is off there (not asked for peers), Kea does not run, the Control Agent listens on a real address
    _serve_node(respx_mock, b, kea=_kea_answer(enabled="0", name="host-b"), ctrl=httpx.Response(200, json={"ctrlagent": {"general": {"enabled": "1", "http_host": "192.0.2.3", "http_port": "8001"}}}),
                status=httpx.Response(200, json={"status": "stopped"}))
    _hasync(respx_mock, a, _source("kea", target="198.51.100.194"))
    _hasync(respx_mock, b, fx.load("core_hasync_get_receiver"))
    body = (await client.get("/api/clusters/kf/dhcp/ha")).json()
    found = _by_id_json(body["findings"])
    assert found["kea_ha.partner_not_running"]["passed"] is False and found["kea_ha.partner_not_running"]["params"]["items"] == [{"node": "fw-kc8", "state": "stopped"}]
    assert found["kea_ha.ctrl_agent_not_loopback"]["passed"] is False and found["kea_ha.ctrl_agent_not_loopback"]["params"]["items"] == [{"node": "fw-kc8", "host": "192.0.2.3"}]
    assert {n["host_name"]: n["kea_ha"]["kea_state"] for n in body["nodes"]} == {"fw-kc7": "running", "fw-kc8": "stopped"}      # the shown node carries what was read


@pytest.mark.asyncio
async def test_a_cluster_with_ha_off_everywhere_reads_no_runtime_part(client, respx_mock):
    a, b = "https://198.51.100.195", "https://198.51.100.196"
    await _hosts_of(client, respx_mock, [("fw-kc9", a), ("fw-kc10", b)], "kg")
    for base in (a, b):
        _serve_node(respx_mock, base, kea=_kea_answer(enabled="0"))
    body = (await client.get("/api/clusters/kg/dhcp/ha")).json()
    assert body["findings"] == []
    assert not [c for c in respx_mock.calls if str(c.request.url).endswith((CTRL, STATUS))]
