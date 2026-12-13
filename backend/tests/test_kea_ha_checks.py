"""Kea high availability, read and checked (1.44 Phase 2, P2-09): the reader, the pure checks, the routes, the drift category.

Mock answers: tests/fixtures/opnsense_26_7/kea_dhcpv4_get_ha.json (derived: the lab has no Kea HA) and kea_search_peer.json (derived rows).
OPNsense has no call for the running state of a Kea pair: everything here is configuration."""
import copy
import json

import httpx
import pytest

from app.schemas.dhcp import KeaHa, KeaPeer
from app.schemas.network import HostNetwork
from app.services import kea_ha_checks, kea_ha_service, network_drift_service
from app.services.kea_ha_checks import ClusterNode
from app.services.kea_ha_service import KeaHaRead
from tests import opnsense_fixtures as fx
from tests.test_dhcp_service import DNSMASQ, ISC, KEA, MISSING, SERVICES, _dnsmasq, _host, _isc, _services
from tests.test_network_drift_sync import _hasync, _hosts_of, _own_address, _source

PEERS = "/kea/dhcpv4/searchPeer"
GOOD_PEERS = [KeaPeer(name="host-a", role="primary", url_host="192.0.2.2", url_port=8000),
              KeaPeer(name="host-b", role="standby", url_host="192.0.2.3", url_port=8000)]


def _ha(name="host-a", enabled=True, peers=None, explicit=True) -> KeaHa:
    return KeaHa(enabled=enabled, this_server_name_effective=name, explicit_name=explicit, peers=GOOD_PEERS if peers is None else peers)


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
        "kea_ha.lease_skew": None, "kea_ha.not_in_config_sync": True}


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


def _serve_node(respx_mock, base, *, kea=None, peers=None):
    detection = {DNSMASQ: _dnsmasq(enable="0"), KEA: kea or _kea_answer(), ISC: MISSING, SERVICES: _services()}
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
    _serve_all(respx_mock, checks_answers(**{KEA: _kea_answer(name="host-z", kea_on="0"), PEERS: httpx.Response(200, json=fx.load("kea_search_peer"))}), base=base)
    overview = (await client.get(f"/api/hosts/{host_id}/dhcp")).json()
    assert overview["kea_ha_status"] == "ok" and overview["kea_ha"]["this_server_name_effective"] == "host-z"
    checks = await client.get(f"/api/hosts/{host_id}/dhcp/checks")
    assert checks.status_code == 200, checks.text
    body = checks.json()
    assert not any(f["id"].startswith("kea_ha.") for f in body["findings"])            # the catalogue keeps its fixed list
    found = {f["id"]: f for f in body["kea_ha_findings"]}
    assert set(found) == set(kea_ha_checks.NODE_IDS) and found["kea_ha.name_not_in_peers"]["passed"] is False   # host-z is none of the peers


@pytest.mark.asyncio
async def test_ha_off_means_no_peer_call_and_no_findings(client, respx_mock):
    base = "https://198.51.100.173"
    host_id = await _host(client, "fw-kh3", base)
    route = _serve_node(respx_mock, base, kea=_kea_answer(enabled="0"))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["status"] == "ok" and body["kea_ha"]["enabled"] is False and body["findings"] == []
    assert route.call_count == 0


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
    routes = _serve_all(respx_mock, checks_answers(**{KEA: _kea_answer(kea_on="0"), PEERS: httpx.Response(200, json=fx.load("kea_search_peer"))}), base=base)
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
    monkeypatch.setattr(opnsense_client, "kea_dhcpv4_settings", settings)
    monkeypatch.setattr(opnsense_client, "kea_search_peers", peers)
    host = type("H", (), {"id": "cache-host-1"})()
    first = await kea_ha_service.read_cached(host)
    assert await kea_ha_service.read_cached(host) is first and len(calls) == 1
    stamp, value = kea_ha_service._cache["cache-host-1"]
    kea_ha_service._cache["cache-host-1"] = (stamp - kea_ha_service.CACHE_SECONDS + 1, value)         # one second left
    assert await kea_ha_service.read_cached(host) is first and len(calls) == 1
    kea_ha_service._cache["cache-host-1"] = (stamp - kea_ha_service.CACHE_SECONDS - 1, value)         # aged out
    assert await kea_ha_service.read_cached(host) is not first and len(calls) == 2
    other = type("H", (), {"id": "cache-host-2"})()
    await kea_ha_service.read_cached(other)
    assert len(calls) == 3                                               # the cache is per firewall


@pytest.mark.asyncio
async def test_the_peer_search_is_also_asked_in_the_other_spelling(client, respx_mock):
    base = "https://198.51.100.177"
    host_id = await _host(client, "fw-kh8", base)
    detection = {DNSMASQ: _dnsmasq(enable="0"), KEA: _kea_answer(), ISC: MISSING, SERVICES: _services()}
    for path, reply in detection.items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=reply)
    respx_mock.get(f"{base}/api{PEERS}").mock(return_value=httpx.Response(404, json={"errorMessage": "not found"}))
    snake = respx_mock.get(f"{base}/api/kea/dhcpv4/search_peer").mock(return_value=httpx.Response(200, json=fx.load("kea_search_peer")))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["status"] == "ok" and len(body["kea_ha"]["peers"]) == 2 and snake.call_count == 1
