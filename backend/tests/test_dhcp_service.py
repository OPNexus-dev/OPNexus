"""Which DHCP service is active on a firewall (1.44, WP-11): detection, cache, route, cluster comparison.
Mock answers come from the fixtures of tests/fixtures/opnsense_26_7/ (live on test-fw-1 and test-fw-3, ISC leases from the plugin source)."""
import httpx
import pytest

from app.database import SessionLocal
from app.schemas.dhcp import DhcpServices, DhcpServiceState
from app.services import dhcp_service, network_drift_service, notification_checks
from tests.opnsense_fixtures import load
from tests.test_network import DHCP_HOSTS, DNS_HOSTS, GATEWAYS, INTERFACES_INFO, KEA_RESERVATIONS, KEA_SUBNETS, ROUTES, VIPS, VLANS, ASSIGNMENTS

DNSMASQ = "/dnsmasq/settings/get"
KEA = "/kea/dhcpv4/get"
ISC = "/dhcpv4/leases/search_lease"
SERVICES = "/core/service/search"
FORBIDDEN = httpx.Response(403, json={"errorMessage": "Forbidden"})
MISSING = httpx.Response(404, json={"errorMessage": "Endpoint not found"})


@pytest.fixture(autouse=True)
def _fresh_cache():
    dhcp_service._cache.clear()
    yield
    dhcp_service._cache.clear()


def _dnsmasq(enable="1", ranges=True) -> httpx.Response:
    data = load("dnsmasq_settings_get")
    data["dnsmasq"]["enable"] = enable
    if not ranges:
        data["dnsmasq"]["dhcp_ranges"] = {}
    return httpx.Response(200, json=data)


def _kea(enabled="0") -> httpx.Response:
    data = load("kea_dhcpv4_get")
    data["dhcpv4"]["general"]["enabled"] = enabled
    if enabled == "1":
        data["dhcpv4"]["general"]["interfaces"]["lan"]["selected"] = 1
    return httpx.Response(200, json=data)


def _isc() -> httpx.Response:
    return httpx.Response(200, json=load("isc_leases_search"))


def _services(dhcpd: bool | None = None, kea_running: bool | None = None) -> httpx.Response:
    data = load("core_service_search")
    if dhcpd is not None:
        data["rows"].append({"id": "dhcpd", "locked": 0, "running": int(dhcpd), "description": "ISC DHCPv4", "name": "dhcpd"})
    if kea_running is not None:
        # the row as OPNsense 26.7.10 lists it (live 1.44 on test-fw-3): name "kea-dhcp" (shared with v6/ctrl-agent/ddns), id "kea-dhcp/v4"
        data["rows"].append({"id": "kea-dhcp/v4", "locked": 0, "running": int(kea_running), "description": "KEA DHCPv4 server", "name": "kea-dhcp"})
    return httpx.Response(200, json=data)


def _answers(**over) -> dict:
    """Default: dnsmasq active, Kea off, ISC plugin missing; the service list of test-fw-3 (no dhcpd)."""
    answers = {DNSMASQ: _dnsmasq(), KEA: _kea("0"), ISC: MISSING, SERVICES: _services()}
    answers.update(over)
    return answers


def _serve(respx_mock, base, answers) -> dict:
    routes = {}
    for path, reply in answers.items():
        routes[path] = respx_mock.get(f"{base}/api{path}")
        routes[path].mock(side_effect=reply) if isinstance(reply, Exception) else routes[path].mock(return_value=reply)
    return routes


@pytest.fixture(autouse=True)
def _vip_status(respx_mock):
    # creating a host asks the firewall for its CARP state once
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    # WP-14: with the ISC plugin installed the overview also reads the config.xml; these tests are about the service detection, so it is refused
    respx_mock.get(url__regex=r".*/core/backup/download/this$").mock(return_value=httpx.Response(403, json={"errorMessage": "Forbidden"}))


async def _host(client, name, base, cluster=None):
    body = {"name": name, "base_url": base, "api_key": "k", "api_secret": "s", "verify_tls": False}
    if cluster:
        body["cluster_name"] = cluster
    r = await client.post("/api/hosts", json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def _overview(client, respx_mock, answers, base="https://198.51.100.151", name="fw-dh", **query):
    host_id = await _host(client, name, base)
    _serve(respx_mock, base, answers)
    r = await client.get(f"/api/hosts/{host_id}/dhcp", params=query)
    assert r.status_code == 200, r.text
    return r.json()["services"], host_id


@pytest.mark.asyncio
async def test_dnsmasq_with_a_range_is_the_active_service(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers())
    assert s["backend"] == "dnsmasq" and s["unavailable"] == []
    assert s["dnsmasq"] == {"installed": True, "enabled": True, "running": True, "interfaces": ["lan"]}
    assert s["kea"]["installed"] is True and s["kea"]["enabled"] is False
    assert s["isc"] == {"installed": False, "enabled": False, "running": False, "interfaces": []}


@pytest.mark.asyncio
async def test_dnsmasq_without_a_range_or_switched_off_is_not_active(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(ranges=False)}), base="https://198.51.100.152", name="fw-dh2")
    assert s["backend"] == "none" and s["dnsmasq"]["enabled"] is False and s["dnsmasq"]["installed"] is True
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0")}), base="https://198.51.100.153", name="fw-dh3")
    assert s["backend"] == "none" and s["dnsmasq"]["enabled"] is False


@pytest.mark.asyncio
async def test_kea_is_active_when_enabled(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0"), KEA: _kea("1")}))
    assert s["backend"] == "kea" and s["kea"]["interfaces"] == ["lan"] and s["kea"]["running"] is False   # enabled but not in the list: not running
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0"), KEA: _kea("1"), SERVICES: _services(kea_running=True)}),
                           base="https://198.51.100.154", name="fw-dh4")
    assert s["kea"]["running"] is True
    # only the v4 server counts: the DHCPv6 server or the control agent share the name "kea-dhcp" (live 1.44)
    data = load("core_service_search")
    data["rows"] += [{"id": "kea-dhcp/v6", "locked": 0, "running": 1, "description": "KEA DHCPv6 server", "name": "kea-dhcp"},
                     {"id": "kea-dhcp/ca", "locked": 0, "running": 1, "description": "KEA control agent", "name": "kea-dhcp"}]
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0"), KEA: _kea("1"), SERVICES: httpx.Response(200, json=data)}),
                           base="https://198.51.100.140", name="fw-dh4b")
    assert s["kea"]["running"] is False


@pytest.mark.asyncio
async def test_isc_is_active_when_the_plugin_answers_and_dhcpd_runs(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0"), ISC: _isc(), SERVICES: _services(dhcpd=True)}))
    assert s["backend"] == "isc"
    assert s["isc"] == {"installed": True, "enabled": True, "running": True, "interfaces": []}


@pytest.mark.asyncio
async def test_isc_plugin_without_a_running_dhcpd_is_installed_but_not_active(client, respx_mock):
    # test-fw-3: plugin installed (0 leases), the service list has no `dhcpd`
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0"), ISC: _isc()}))
    assert s["backend"] == "none" and s["isc"]["installed"] is True and s["isc"]["enabled"] is False
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0"), ISC: _isc(), SERVICES: _services(dhcpd=False)}),
                           base="https://198.51.100.155", name="fw-dh5")
    assert s["backend"] == "none" and s["isc"]["running"] is False


@pytest.mark.asyncio
async def test_two_active_services_are_mixed(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{KEA: _kea("1")}))
    assert s["backend"] == "mixed"


@pytest.mark.asyncio
async def test_no_active_service_is_none(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0")}))
    assert s["backend"] == "none" and s["unavailable"] == []


@pytest.mark.asyncio
async def test_an_unreadable_part_without_an_active_service_is_unknown(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: FORBIDDEN}))
    assert s["backend"] == "unknown" and s["unavailable"] == ["dnsmasq"]
    assert s["dnsmasq"] == {"installed": None, "enabled": None, "running": None, "interfaces": []}


def _kea_without_enabled() -> httpx.Response:
    data = load("kea_dhcpv4_get")
    del data["dhcpv4"]["general"]["enabled"]
    return httpx.Response(200, json=data)


@pytest.mark.parametrize("general,expected", [({"enabled": "1"}, True), ({"enabled": "0"}, False), ({}, None), ({"interfaces": {}}, None), (None, None), ("x", None)])
def test_kea_enabled_is_unknown_when_the_answer_does_not_say(general, expected):
    """An answer without `general.enabled` is a partial or malformed answer: Kea may well be on (it is `None`, never `False`; a batch that checks Kea after its apply relies on it)."""
    answer = {"dhcpv4": {"general": general}} if general is not None else {"dhcpv4": {}}
    state, ok = dhcp_service._kea(answer, 200, [])
    assert state.installed is True and state.enabled is expected and ok is True


@pytest.mark.asyncio
async def test_a_kea_answer_without_the_enabled_flag_is_unknown_not_off(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{KEA: _kea_without_enabled()}), base="https://198.51.100.154", name="fw-dh-noflag")
    assert s["kea"]["installed"] is True and s["kea"]["enabled"] is None
    assert s["backend"] == "dnsmasq", "the active service stays the one that says so"
    # without any other active service the backend is not "none": something is unknown
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0"), KEA: _kea_without_enabled()}), base="https://198.51.100.155", name="fw-dh-noflag2")
    assert s["backend"] == "unknown" and s["kea"]["enabled"] is None


@pytest.mark.asyncio
async def test_an_unreadable_part_does_not_hide_the_active_service(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{KEA: FORBIDDEN}))
    assert s["backend"] == "dnsmasq" and s["unavailable"] == ["kea"] and s["kea"]["enabled"] is None


@pytest.mark.asyncio
async def test_isc_404_means_not_installed(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{ISC: MISSING}))
    assert s["isc"]["installed"] is False and "isc" not in s["unavailable"]


@pytest.mark.asyncio
async def test_isc_403_means_unknown_not_missing(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{ISC: FORBIDDEN, SERVICES: _services(dhcpd=True)}))
    assert s["isc"]["installed"] is None and s["isc"]["enabled"] is None and "isc" in s["unavailable"]
    assert s["backend"] == "dnsmasq"   # dnsmasq is active for sure; the unreadable ISC part does not change that


@pytest.mark.asyncio
async def test_a_timeout_is_unknown_not_missing(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{ISC: httpx.ReadTimeout("slow")}))
    assert s["isc"]["installed"] is None and "isc" in s["unavailable"]


@pytest.mark.asyncio
async def test_an_unreadable_service_list_leaves_isc_unknown_and_running_unknown(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0"), ISC: _isc(), SERVICES: FORBIDDEN}))
    assert s["isc"] == {"installed": True, "enabled": None, "running": None, "interfaces": []}
    assert s["dnsmasq"]["running"] is None and "services" in s["unavailable"] and s["backend"] == "unknown"


@pytest.mark.asyncio
async def test_an_old_firewall_without_the_dnsmasq_or_kea_api_has_them_not_installed(client, respx_mock):
    s, _ = await _overview(client, respx_mock, _answers(**{DNSMASQ: MISSING, KEA: MISSING}))
    assert s["dnsmasq"]["installed"] is False and s["kea"]["installed"] is False and s["backend"] == "none" and s["unavailable"] == []


@pytest.mark.asyncio
async def test_no_lease_and_no_secret_leaves_the_service(client, respx_mock):
    answers = _answers(**{ISC: _isc(), KEA: httpx.Response(200, json={"dhcpv4": {"general": {"enabled": "0", "interfaces": {}}, "ddns": {"secret": "KEA-DDNS-SECRET"}}})})
    routes = _serve(respx_mock, "https://198.51.100.156", answers)
    host_id = await _host(client, "fw-dh6", "https://198.51.100.156")
    r = await client.get(f"/api/hosts/{host_id}/dhcp")
    assert r.status_code == 200
    for needle in ("00:00:5e:00:53", "192.0.2.110", "host-d", "KEA-DDNS-SECRET", "Printer"):
        assert needle not in r.text
    assert routes[ISC].calls.last.request.url.params["rowCount"] == "1"   # one row is enough to learn that the plugin answers


@pytest.mark.asyncio
async def test_unknown_host_is_404(client):
    assert (await client.get("/api/hosts/00000000-0000-0000-0000-000000000000/dhcp")).status_code == 404


@pytest.mark.asyncio
async def test_detection_is_cached_for_300_seconds(client, respx_mock, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(dhcp_service, "_now", lambda: clock[0])
    base = "https://198.51.100.157"
    host_id = await _host(client, "fw-dh7", base)
    routes = _serve(respx_mock, base, _answers())
    for _ in range(3):
        assert (await client.get(f"/api/hosts/{host_id}/dhcp")).status_code == 200
    assert routes[DNSMASQ].call_count == 1
    clock[0] += 299
    await client.get(f"/api/hosts/{host_id}/dhcp")
    assert routes[DNSMASQ].call_count == 1
    clock[0] += 2   # 301 s after the first read
    await client.get(f"/api/hosts/{host_id}/dhcp")
    assert routes[DNSMASQ].call_count == 2
    await client.get(f"/api/hosts/{host_id}/dhcp", params={"fresh": "1"})
    assert routes[DNSMASQ].call_count == 3


@pytest.mark.asyncio
async def test_an_incomplete_answer_is_cached_for_a_minute_only(client, respx_mock, monkeypatch):
    clock = [5000.0]
    monkeypatch.setattr(dhcp_service, "_now", lambda: clock[0])
    base = "https://198.51.100.158"
    host_id = await _host(client, "fw-dh8", base)
    routes = _serve(respx_mock, base, _answers(**{KEA: FORBIDDEN}))
    await client.get(f"/api/hosts/{host_id}/dhcp")
    clock[0] += 59
    await client.get(f"/api/hosts/{host_id}/dhcp")
    assert routes[KEA].call_count == 1
    clock[0] += 2
    await client.get(f"/api/hosts/{host_id}/dhcp")
    assert routes[KEA].call_count == 2


# ── the cluster comparison ───────────────────────────────────────────────────────────────────────────────────────────

INVENTORY = {
    "/interfaces/overview/interfacesInfo": INTERFACES_INFO, "/interfaces/assignment/searchItem": ASSIGNMENTS,
    "/interfaces/vlan_settings/searchItem": VLANS, "/interfaces/vip_settings/searchItem": VIPS,
    "/routing/settings/searchGateway": GATEWAYS, "/routes/routes/searchroute": ROUTES,
    "/unbound/settings/search_host_override/": DNS_HOSTS, "/dnsmasq/settings/searchHost": DHCP_HOSTS,
    "/kea/dhcpv4/searchSubnet": KEA_SUBNETS, "/kea/dhcpv4/searchReservation": KEA_RESERVATIONS,
    "/dnsmasq/settings/search_range": load("dnsmasq_search_range"),
    "/unbound/settings/search_forward": load("unbound_search_forward"), "/unbound/settings/search_dot": load("unbound_search_dot"),
    "/core/hasync/get": {"hasync": {"synchronizetoip": "", "syncitems": {}}},   # the HA sync rule (WP-10): no node syncs anything
}


def _serve_node(respx_mock, base, **service_answers):
    for path, body in INVENTORY.items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=httpx.Response(200, json=body))
    _serve(respx_mock, base, _answers(**service_answers))


def _state(installed, enabled) -> DhcpServiceState:
    return DhcpServiceState(installed=installed, enabled=enabled, running=enabled)


def _services_of(dnsmasq=(True, False), kea=(True, False), isc=(False, False)) -> DhcpServices:
    d, k, i = _state(*dnsmasq), _state(*kea), _state(*isc)
    return DhcpServices(backend=dhcp_service.classify(d, k, i), dnsmasq=d, kea=k, isc=i)


def _net(**over):
    from tests.test_network_drift import _net
    return _net(**over)


def test_service_signatures_name_installed_and_enabled_and_skip_what_is_unknown():
    assert network_drift_service.service_signatures(_services_of(isc=(True, True))) == {"dnsmasq": "1|0", "kea": "1|0", "isc": "1|1"}
    unknown = DhcpServices(backend="unknown", dnsmasq=_state(True, True), kea=_state(None, None), isc=_state(False, False))
    assert network_drift_service.service_signatures(unknown) == {"dnsmasq": "1|1", "isc": "0|0"}


def test_a_service_missing_or_off_on_one_node_is_reported():
    # the Prod pattern: the same ISC configuration on both nodes, the plugin installed and running on one only
    a, b = _services_of(dnsmasq=(True, False), isc=(True, True)), _services_of(dnsmasq=(True, False), isc=(False, False))
    [row] = network_drift_service.compare({"a": _net(), "b": _net()}, {"a": a, "b": b})
    assert (row["category"], row["key"], row["status"]) == ("dhcp_service", "isc", "different")
    assert row["signatures"] == {"a": "1|1", "b": "0|0"}
    c, d = _services_of(dnsmasq=(True, True)), _services_of(dnsmasq=(True, False))
    assert [(r["key"], r["signatures"]) for r in network_drift_service.compare({"c": _net(), "d": _net()}, {"c": c, "d": d})] == [("dnsmasq", {"c": "1|1", "d": "1|0"})]


def test_the_same_services_are_no_difference():
    a, b = _services_of(isc=(True, True)), _services_of(isc=(True, True))
    assert network_drift_service.compare({"a": _net(), "b": _net()}, {"a": a, "b": b}) == []


def test_a_node_whose_detection_failed_leaves_the_category_out():
    a = _services_of(isc=(True, True))
    assert network_drift_service.compare({"a": _net(), "b": _net()}, {"a": a}) == []        # no answer of b at all
    assert network_drift_service.compare({"a": _net(), "b": _net()}) == []                 # no detection given
    unreadable = DhcpServices(backend="unknown", dnsmasq=_state(True, False), kea=_state(True, False), isc=_state(None, None))
    assert network_drift_service.compare({"a": _net(), "b": _net()}, {"a": a, "b": unreadable}) == []   # ISC of b unknown: no verdict
    # ...but a service both nodes could read is still compared
    other = _services_of(dnsmasq=(True, True), isc=(None, None))
    other.isc = _state(None, None)
    rows = network_drift_service.compare({"a": _net(), "b": _net()}, {"a": a, "b": other})
    assert [r["key"] for r in rows] == ["dnsmasq"]


@pytest.mark.asyncio
async def test_cluster_reports_isc_installed_on_one_node_only(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _host(client, "fw-ca", "https://198.51.100.171", cluster="hadhcp")
    await _host(client, "fw-cb", "https://198.51.100.172", cluster="hadhcp")
    _serve_node(respx_mock, "https://198.51.100.171", **{DNSMASQ: _dnsmasq(enable="0"), ISC: _isc(), SERVICES: _services(dhcpd=True)})
    _serve_node(respx_mock, "https://198.51.100.172", **{DNSMASQ: _dnsmasq(enable="0"), ISC: MISSING})
    body = (await client.get("/api/network/drift")).json()
    cluster = next(c for c in body["clusters"] if c["name"] == "hadhcp")
    rows = [d for d in cluster["differences"] if d["category"] == "dhcp_service"]
    assert [(d["key"], d["status"], d["signatures"]) for d in rows] == [("isc", "different", {"fw-ca": "1|1", "fw-cb": "0|0"})]
    async with SessionLocal() as db:
        problems = await notification_checks.check_network_drift(db)
    problem = problems["hadhcp:dhcp_service:isc"]
    assert problem["object"] == "DHCP-Dienst isc" and problem["present_on"] == ["fw-ca", "fw-cb"]


@pytest.mark.asyncio
async def test_cluster_with_a_node_that_denies_the_service_lookups_reports_nothing(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _host(client, "fw-cc", "https://198.51.100.173", cluster="hadhcp2")
    await _host(client, "fw-cd", "https://198.51.100.174", cluster="hadhcp2")
    _serve_node(respx_mock, "https://198.51.100.173", **{DNSMASQ: _dnsmasq(enable="0"), ISC: _isc(), SERVICES: _services(dhcpd=True)})
    _serve_node(respx_mock, "https://198.51.100.174", **{DNSMASQ: _dnsmasq(enable="0"), ISC: FORBIDDEN})
    cluster = next(c for c in (await client.get("/api/network/drift")).json()["clusters"] if c["name"] == "hadhcp2")
    assert [d for d in cluster["differences"] if d["category"] == "dhcp_service"] == []


@pytest.mark.asyncio
async def test_dhcp_detection_and_dns_inventory_share_one_dnsmasq_reader(client, respx_mock):
    """WP-13b: `dnsmasq_dns_settings` (WP-12a) was the same call as `dnsmasq_settings` (WP-11); both sides read through the one function."""
    import uuid
    from app.models.host import OpnsenseHost
    from app.schemas.dns import HostDnsData
    from app.services import dns_inventory, opnsense_client

    assert not hasattr(opnsense_client, "dnsmasq_dns_settings")
    base = "https://198.51.100.159"
    host_id = await _host(client, "fw-dh-one-reader", base)
    routes = _serve(respx_mock, base, _answers())
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
    services = await dhcp_service.detect(host, fresh=True)                 # DHCP side: enable + ranges
    assert services.dnsmasq.enabled is True and services.dnsmasq.interfaces == ["lan"]
    assert routes[DNSMASQ].call_count == 1
    data = HostDnsData()
    await dns_inventory._read_dnsmasq(host, data)                          # DNS side: enable, port, regdhcp, regdhcpstatic
    assert data.dnsmasq is not None and data.dnsmasq.enabled is True and data.unavailable == []
    assert routes[DNSMASQ].call_count == 2
    # the refusal of the endpoint is still no failure of the DNS inventory, and still "unreadable" (not "missing") for the DHCP detection
    _serve(respx_mock, base, {DNSMASQ: FORBIDDEN})
    refused = HostDnsData()
    await dns_inventory._read_dnsmasq(host, refused)
    assert refused.dnsmasq is None and "dnsmasq" in refused.unavailable
    assert "dnsmasq" in (await dhcp_service.detect(host, fresh=True)).unavailable
