"""Read-only network inventory. Response shapes copied from real OPNsense
26.7.x test firewalls (CARP password replaced)."""
import httpx
import pytest

from tests.opnsense_fixtures import load

BASE = "https://fw-net.test"

INTERFACES_INFO = {"total": 3, "rowCount": 3, "current": 1, "rows": [
    {"device": "vtnet0", "identifier": "wan", "description": "WAN", "status": "up", "is_physical": True,
     "mtu": "1500", "macaddr": "bc:24:11:25:7e:b8", "media": "10Gbase-T <full-duplex>",
     "ipv4": [{"ipaddr": "10.20.30.57/24"}], "ipv6": []},
    {"device": "vtnet1_vlan10", "identifier": "lan", "description": "LAN", "status": "up", "is_physical": False,
     "mtu": "1500", "ipv4": [{"ipaddr": "192.168.1.2/24"},
                             {"ipaddr": "192.168.1.1/24", "vhid": "10", "status": "MASTER"}],
     "vlan": {"tag": "10", "proto": "802.1q", "pcp": "0", "parent": "vtnet1"}},
    {"device": "vtnet1", "identifier": "", "description": "Unassigned Interface", "status": "up",
     "is_physical": True, "ipv4": []},
]}
ASSIGNMENTS = {"rows": [
    {"uuid": "wan", "identifier": "wan", "pending_action": "", "type4": "staticv4", "%type4": "Static IPv4", "%type6": "DHCPv6"},
    {"uuid": "lan", "identifier": "lan", "pending_action": "", "type4": "staticv4", "%type4": "Static IPv4", "%type6": "Identity association"},
]}
VLANS = {"rows": [{"uuid": "v1", "if": "vtnet1", "tag": "10", "pcp": "0", "descr": "", "vlanif": "vtnet1_vlan10 [LAN]"}]}
VIPS = {"rows": [{"uuid": "vip1", "interface": "lan", "%interface": "LAN", "mode": "carp", "address": "192.168.1.1/24",
                  "vhid": "10", "advbase": "1", "advskew": "0", "descr": "CARP LAN", "password": "SUPER-SECRET-CARP"}]}
GATEWAYS = {"rows": [{"uuid": "g1", "name": "WAN_GW", "descr": "", "interface": "wan", "interface_descr": "WAN",
                      "ipprotocol": "inet", "gateway": "10.20.30.1", "defaultgw": True, "disabled": False,
                      "priority": "255", "status": "Online"}]}
DNS_HOSTS = {"rows": [
    {"uuid": "d1", "enabled": "1", "hostname": "nas", "domain": "lan.example", "rr": "A", "server": "192.168.1.5", "description": "NAS", "isAlias": False},
    {"uuid": "d1-a", "enabled": "1", "hostname": "files", "domain": "lan.example", "rr": "A", "server": "192.168.1.5", "isAlias": True}]}
DHCP_HOSTS = {"rows": [{"uuid": "h1", "host": "printer", "domain": "lan.example", "ip": "192.168.1.30", "hwaddr": "02:00:00:aa:bb:cc",
                         "lease_time": "", "descr": "Printer"}]}
KEA_SUBNETS = {"rows": [{"uuid": "s1", "subnet": "192.168.77.0/24", "pools": "192.168.77.100-192.168.77.150",
                          "option_data.routers": "192.168.77.1", "option_data.domain_name_servers": "",
                          "description": "lab", "ddns_domain_key_secret": "KEA-DDNS-SECRET"}]}
KEA_RESERVATIONS = {"rows": [{"uuid": "k1", "subnet": "s1", "%subnet": "192.168.77.0/24", "ip_address": "192.168.77.120",
                               "hw_address": "02:00:00:aa:bb:dd", "hostname": "kearsv", "description": "Reservation"}]}
# dnsmasq ranges: two rows exactly as test-fw-1 answers (anonymised): an IPv6 constructor range and an IPv4 range.
DHCP_RANGES = load("dnsmasq_search_range")
# The blank forms of the P2-14 kinds: select fields as {choice: {value, selected}} like every form of the firewall (derived from the models, UNCHECKED live).
_CHOICES = lambda *pairs, selected="": {k: {"value": v, "selected": 1 if k == selected else 0} for k, v in pairs}  # noqa: E731
TAGS = _CHOICES(("", "None"), ("00000000-0000-4000-8000-000000000611", "pxe"))
BLANK_FORMS = {
    "kea_option": {"option": {"code": _CHOICES(("60", "60 vendor-class-identifier"), ("66", "66 tftp-server-name"), selected="60"),
                              "encoding": _CHOICES(("string", "String"), ("hex", "Hex"), selected="string"), "data": "", "force": "0",
                              "match_code": _CHOICES(("", "None")), "match_encoding": _CHOICES(("", "None")), "match_data": "", "description": ""}},
    "dnsmasq_option": {"option": {"type": _CHOICES(("set", "Set"), ("match", "Match"), selected="set"), "option": _CHOICES(("6", "6 dns-server"), ("66", "66 tftp-server")),
                                  "option6": _CHOICES(("", "None")), "interface": _CHOICES(("", "None"), ("lan", "LAN")), "tag": TAGS, "set_tag": TAGS,
                                  "value": "", "force": "", "description": ""}},
    "dnsmasq_boot": {"boot": {"interface": _CHOICES(("", "None"), ("lan", "LAN")), "tag": TAGS, "filename": "", "servername": "", "address": "", "description": ""}},
    "dnsmasq_tag": {"tag": {"tag": ""}},
}
ROUTES = {"rows": [{"uuid": "r1", "network": "10.9.0.0/16", "gateway": "WAN_GW", "descr": "lab", "disabled": "0"}]}


async def _host(client, respx_mock, base=BASE, name="fw-net"):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    resp = await client.post("/api/hosts", json={"name": name, "base_url": base, "api_key": "k", "api_secret": "s"})
    return resp.json()["id"]


def _mock(respx_mock, base=BASE, info=INTERFACES_INFO, **overrides):
    routes = {
        "/interfaces/overview/interfacesInfo": info,
        "/interfaces/assignment/searchItem": ASSIGNMENTS,
        "/interfaces/vlan_settings/searchItem": VLANS,
        "/interfaces/vip_settings/searchItem": VIPS,
        "/routing/settings/searchGateway": GATEWAYS,
        "/routes/routes/searchroute": ROUTES,
        "/unbound/settings/search_host_override/": DNS_HOSTS,
        "/dnsmasq/settings/searchHost": DHCP_HOSTS,
        "/kea/dhcpv4/searchSubnet": KEA_SUBNETS,
        "/kea/dhcpv4/searchReservation": KEA_RESERVATIONS,
        "/dnsmasq/settings/search_range": DHCP_RANGES,
        "/unbound/settings/search_forward": load("unbound_search_forward"),
        "/unbound/settings/search_dot": load("unbound_search_dot"),
        # The blank Kea subnet form: OPNsense 26.7.10 switches "collect options automatically" on by default (KeaDhcpv4.xml, live 1.44)
        "/kea/dhcpv4/getSubnet": {"subnet4": {"subnet": "", "pools": "", "option_data_autocollect": "1"}},
        # P2-14: own options, network boot and tags (the lists are the live envelopes with derived rows; the blank forms carry the firewall's choices)
        "/kea/dhcpv4/search_option": load("kea_search_option"),
        "/dnsmasq/settings/search_option": load("dnsmasq_search_option"),
        "/dnsmasq/settings/search_boot": load("dnsmasq_search_boot"),
        "/dnsmasq/settings/search_tag": load("dnsmasq_search_tag"),
        "/kea/dhcpv4/get_option": BLANK_FORMS["kea_option"],
        "/dnsmasq/settings/get_option": BLANK_FORMS["dnsmasq_option"],
        "/dnsmasq/settings/get_boot": BLANK_FORMS["dnsmasq_boot"],
        "/dnsmasq/settings/get_tag": BLANK_FORMS["dnsmasq_tag"],
    }
    for path, body in routes.items():
        reply = overrides.get(path, httpx.Response(200, json=body))
        respx_mock.get(f"{base}/api{path}").mock(return_value=reply)


@pytest.mark.asyncio
async def test_network_inventory_parses_real_shapes(client, respx_mock):
    host_id = await _host(client, respx_mock, base="https://10.20.30.57")
    _mock(respx_mock, base="https://10.20.30.57")
    resp = await client.get(f"/api/hosts/{host_id}/network")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    by_device = {i["device"]: i for i in data["interfaces"]}
    assert by_device["vtnet0"]["identifier"] == "wan"
    assert by_device["vtnet0"]["ipv4_type"] == "Static IPv4"
    assert by_device["vtnet1"]["identifier"] is None
    assert by_device["vtnet0"]["assigned"] is True and by_device["vtnet1"]["assigned"] is False
    lan = by_device["vtnet1_vlan10"]
    assert lan["vlan_tag"] == "10" and lan["vlan_parent"] == "vtnet1"
    assert [a["carp_status"] for a in lan["addresses"]] == [None, "MASTER"]
    assert data["vlans"][0]["device"] == "vtnet1_vlan10"
    assert data["gateways"][0]["is_default"] is True
    assert data["routes"][0]["network"] == "10.9.0.0/16"
    assert data["unavailable"] == []
    assert data["can_configure_interfaces"] is True


@pytest.mark.asyncio
async def test_network_marks_management_interface(client, respx_mock):
    host_id = await _host(client, respx_mock, base="https://10.20.30.57")
    _mock(respx_mock, base="https://10.20.30.57")
    data = (await client.get(f"/api/hosts/{host_id}/network")).json()
    assert data["management_device"] == "vtnet0"
    assert [i["device"] for i in data["interfaces"] if i["is_management"]] == ["vtnet0"]


@pytest.mark.asyncio
async def test_network_carp_address_is_not_management(client, respx_mock):
    # Reached over the shared CARP address: that is not one interface's own IP, so no guess.
    host_id = await _host(client, respx_mock, base="https://192.168.1.1", name="fw-carp")
    _mock(respx_mock, base="https://192.168.1.1")
    data = (await client.get(f"/api/hosts/{host_id}/network")).json()
    assert data["management_device"] is None


@pytest.mark.asyncio
async def test_network_never_returns_carp_password(client, respx_mock):
    host_id = await _host(client, respx_mock, base="https://10.20.30.58", name="fw-pw")
    _mock(respx_mock, base="https://10.20.30.58")
    resp = await client.get(f"/api/hosts/{host_id}/network")
    assert "SUPER-SECRET-CARP" not in resp.text
    assert "password" not in resp.json()["vips"][0]


@pytest.mark.asyncio
async def test_network_missing_section_is_reported_not_hidden(client, respx_mock):
    host_id = await _host(client, respx_mock, base="https://10.20.30.59", name="fw-old")
    _mock(respx_mock, base="https://10.20.30.59", **{
        "/interfaces/assignment/searchItem": httpx.Response(404, json={"errorMessage": "Endpoint not found"}),
    })
    resp = await client.get(f"/api/hosts/{host_id}/network")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["unavailable"] == ["assignments"]
    assert len(data["interfaces"]) == 3


@pytest.mark.asyncio
async def test_network_host_unreachable_returns_502(client, respx_mock):
    host_id = await _host(client, respx_mock, base="https://10.20.30.60", name="fw-down")
    respx_mock.get(url__regex=r".*/interfaces/overview/interfacesInfo").mock(side_effect=httpx.ConnectError("refused"))
    assert (await client.get(f"/api/hosts/{host_id}/network")).status_code == 502


@pytest.mark.asyncio
async def test_network_unknown_host_404(client):
    resp = await client.get("/api/hosts/00000000-0000-0000-0000-000000000000/network")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_network_tolerates_numbers_where_strings_were_expected(client, respx_mock):
    # Seen live on 26.7.x: a gateway's priority arrived as the integer 254.
    host_id = await _host(client, respx_mock, base="https://10.20.30.61", name="fw-int")
    gateways = {"rows": [{**GATEWAYS["rows"][0], "priority": 254}]}
    _mock(respx_mock, base="https://10.20.30.61", **{
        "/routing/settings/searchGateway": httpx.Response(200, json=gateways),
    })
    resp = await client.get(f"/api/hosts/{host_id}/network")
    assert resp.status_code == 200, resp.text
    assert resp.json()["gateways"][0]["priority"] == "254"


@pytest.mark.asyncio
async def test_network_older_26_7_assignment_list_cannot_configure(client, respx_mock):
    # OPNsense 26.7.1: the assignment list only has identifier/descr/if, no type4/ipaddr.
    host_id = await _host(client, respx_mock, base="https://10.20.30.62", name="fw-2671")
    thin = {"rows": [{"uuid": "wan", "identifier": "wan", "descr": "", "if": "vtnet0"}]}
    _mock(respx_mock, base="https://10.20.30.62", **{
        "/interfaces/assignment/searchItem": httpx.Response(200, json=thin),
    })
    data = (await client.get(f"/api/hosts/{host_id}/network")).json()
    assert data["can_configure_interfaces"] is False
    assert data["unavailable"] == []


@pytest.mark.asyncio
async def test_network_lists_dns_and_dhcp_objects_without_secrets(client, respx_mock):
    host_id = await _host(client, respx_mock, base="https://10.20.30.63", name="fw-dns")
    _mock(respx_mock, base="https://10.20.30.63")
    resp = await client.get(f"/api/hosts/{host_id}/network")
    assert "KEA-DDNS-SECRET" not in resp.text
    data = resp.json()
    assert [(d["hostname"], d["server"]) for d in data["dns_hosts"]] == [("nas", "192.168.1.5")]  # alias children are not rows of their own
    assert data["dhcp_hosts"][0]["hwaddr"] == "02:00:00:aa:bb:cc"
    assert (data["kea_subnets"][0]["subnet"], data["kea_subnets"][0]["routers"]) == ("192.168.77.0/24", "192.168.77.1")
    assert data["kea_reservations"][0]["subnet"] == "192.168.77.0/24"
    assert data["unavailable"] == []


@pytest.mark.asyncio
async def test_dhcp_ranges_are_part_of_the_inventory(client, respx_mock):
    host_id = await _host(client, respx_mock, base="https://10.20.30.61", name="fw-ranges")
    _mock(respx_mock, base="https://10.20.30.61")
    data = (await client.get(f"/api/hosts/{host_id}/network")).json()
    assert data["unavailable"] == []
    v4 = next(r for r in data["dhcp_ranges"] if r["start_addr"] == "198.51.100.41")
    assert (v4["interface"], v4["end_addr"], v4["nosync"], v4["lease_time"], v4["domain"]) == ("lan", "198.51.100.245", False, "", "")
    assert len(data["dhcp_ranges"]) == 2
    v6 = next(r for r in data["dhcp_ranges"] if r["start_addr"] == "::1000")
    assert (v6["interface"], v6["end_addr"], v6["domain"], v6["lease_time"], v6["subnet_mask"]) == ("lan", "::2000", "", "", "")
    assert (v6["constructor"], v6["ra_mode"]) == ("lan", "slaac") and (v4["constructor"], v4["ra_mode"]) == ("", "")   # 1.46 V4: the constructor and the RA mode of a range are inventory fields
    # picked by name: the other router-advertisement columns (priority, MTU, interval, lifetime) stay out of the inventory
    assert set(v4) == {"uuid", "interface", "start_addr", "end_addr", "subnet_mask", "lease_time", "domain", "nosync", "description", "constructor", "ra_mode"}


@pytest.mark.asyncio
async def test_a_range_marked_nosync_is_reported_as_such(client, respx_mock):
    host_id = await _host(client, respx_mock, base="https://10.20.30.62", name="fw-nosync")
    rows = load("dnsmasq_search_range")
    rows["rows"][1]["nosync"] = "1"
    _mock(respx_mock, base="https://10.20.30.62", **{"/dnsmasq/settings/search_range": httpx.Response(200, json=rows)})
    data = (await client.get(f"/api/hosts/{host_id}/network")).json()
    assert {r["start_addr"]: r["nosync"] for r in data["dhcp_ranges"]} == {"::1000": False, "198.51.100.41": True}


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    httpx.Response(403, json={"errorMessage": "Forbidden"}),
    httpx.Response(404, json={"errorMessage": "Endpoint not found"}),
    httpx.ReadTimeout("timed out"),
], ids=["403", "404", "timeout"])
async def test_a_range_list_the_firewall_cannot_deliver_is_reported_not_hidden(client, respx_mock, answer):
    host_id = await _host(client, respx_mock, base="https://10.20.30.63", name=f"fw-norange-{type(answer).__name__}-{getattr(answer, 'status_code', 0)}")
    _mock(respx_mock, base="https://10.20.30.63")
    route = respx_mock.get("https://10.20.30.63/api/dnsmasq/settings/search_range")
    route.mock(side_effect=answer) if isinstance(answer, Exception) else route.mock(return_value=answer)
    resp = await client.get(f"/api/hosts/{host_id}/network")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["unavailable"] == ["dhcp_ranges"] and data["dhcp_ranges"] == []
    assert len(data["interfaces"]) == 3
