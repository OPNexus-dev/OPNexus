"""Inventory of DHCPv6, router advertisements, DHCP relay, Kea v6 and Kea DDNS (1.44 Phase 2, P2-10): read only, whitelisted, per-section status.

Mock answers: radvd_search_entry, dhcrelay_search_relay, kea_dhcpv6_search_subnet, kea_ddns_get, dnsmasq_search_range (live envelopes; rows of the
first four rebuilt from the OPNsense 26.7.10 models, the lab has none) and the derived kea_dhcpv6_get and dhcrelay_search_dest."""
import json

import httpx
import pytest

from app.services import dhcp_more_service, opnsense_client
from tests import opnsense_fixtures as fx
from tests.test_dhcp_service import _host

SECRET = "must-never-appear-anywhere"
RADVD, RELAY, DEST = "/radvd/settings/searchEntry", "/dhcrelay/settings/searchRelay", "/dhcrelay/settings/searchDest"
V6_SUBNET, V6_GET, DDNS_GET = "/kea/dhcpv6/searchSubnet", "/kea/dhcpv6/get", "/kea/ddns/get"
V4_SUBNET, RANGES = "/kea/dhcpv4/searchSubnet", "/dnsmasq/settings/search_range"


def _v6_subnets() -> dict:
    data = fx.load("kea_dhcpv6_search_subnet")
    row = data["rows"][0]
    row.update({"ddns_forward_zone": "example.test.", "ddns_reverse_zone": "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", "ddns_dns_server": "2001:db8::53",
                "ddns_dns_port": "53", "ddns_domain_key_name": "key-one", "ddns_domain_key_secret": SECRET, "ddns_domain_key_algorithm": "HMAC-SHA256"})
    return data


def _ddns_get() -> dict:
    data = fx.load("kea_ddns_get")
    data["ddns"]["general"]["enabled"] = "1"
    data["ddns"]["tsig_keys"] = {"key": {"k1": {"name": "key-one", "algorithm": "hmac-sha256", "secret": SECRET}}}
    return data


def _v4_subnets() -> dict:
    return {"rows": [{"uuid": "s1", "subnet": "198.51.100.0/24", "pools": "198.51.100.10-198.51.100.99", "description": "lab", "ddns_domain_key_secret": SECRET,
                      "ddns_forward_zone": "example.test.", "ddns_reverse_zone": "", "ddns_dns_server": "198.51.100.53", "ddns_dns_port": "53"},
                     {"uuid": "s2", "subnet": "192.0.2.0/24", "pools": "", "description": "", "ddns_domain_key_secret": SECRET, "ddns_forward_zone": "",
                      "ddns_reverse_zone": "", "ddns_dns_server": ""}]}


def _answers(**over) -> dict:
    answers = {RADVD: fx.load("radvd_search_entry"), RELAY: fx.load("dhcrelay_search_relay"), DEST: fx.load("dhcrelay_search_dest"),
               V6_SUBNET: _v6_subnets(), V6_GET: fx.load("kea_dhcpv6_get"), DDNS_GET: _ddns_get(), V4_SUBNET: _v4_subnets(), RANGES: fx.load("dnsmasq_search_range")}
    answers.update(over)
    return answers


def _serve(respx_mock, base, answers) -> dict:
    routes = {}
    for path, reply in answers.items():
        routes[path] = respx_mock.get(f"{base}/api{path}").mock(return_value=reply if isinstance(reply, httpx.Response) else httpx.Response(200, json=reply))
    return routes


# ── parsers ──────────────────────────────────────────────────────────────────────────────────────────────────────

def test_ra_entries_keep_the_named_fields():
    [ra] = dhcp_more_service.parse_ra(fx.load("radvd_search_entry"))
    assert (ra.enabled, ra.interface, ra.mode, ra.rdnss, ra.dnssl, ra.preference) == (True, "LAN", "stateless", "2001:db8:1::53", "example.test", "medium")
    assert (ra.min_interval, ra.max_interval) == ("200", "600")


def test_relays_resolve_the_destination_by_name_and_destinations_split_their_servers():
    [relay] = dhcp_more_service.parse_relays(fx.load("dhcrelay_search_relay"))
    assert (relay.enabled, relay.interface, relay.destination, relay.agent_info) == (True, "LAN", "central-dhcp", False)
    [dest] = dhcp_more_service.parse_destinations(fx.load("dhcrelay_search_dest"))
    assert (dest.name, dest.servers) == ("central-dhcp", ["192.0.2.10", "192.0.2.11"])


def test_v6_subnets_show_zone_and_server_but_not_the_key():
    [subnet] = dhcp_more_service.parse_v6_subnets(opnsense_client._kea_v6_subnet_rows(_v6_subnets()))
    assert (subnet.subnet, subnet.interface, subnet.pools) == ("2001:db8:1::/64", "LAN", "2001:db8:1::1000-2001:db8:1::2000")
    assert (subnet.ddns.forward_zone, subnet.ddns.dns_server, subnet.ddns.dns_port) == ("example.test.", "2001:db8::53", 53)
    assert SECRET not in json.dumps(subnet.model_dump()) and "key-one" not in json.dumps(subnet.model_dump())


def test_a_subnet_without_ddns_has_no_zone_and_only_ddns_subnets_are_listed_for_v4():
    rows = {"rows": [{"subnet": "2001:db8:2::/64", "ddns_forward_zone": "", "ddns_reverse_zone": "", "ddns_dns_server": ""}]}
    assert dhcp_more_service.parse_v6_subnets(rows)[0].ddns is None
    assert [z.subnet for z in dhcp_more_service.parse_v4_ddns(_v4_subnets())] == ["198.51.100.0/24"]


def test_dnsmasq_ranges_list_only_ipv6_constructor_or_ra_ranges():
    rows = dhcp_more_service.parse_dnsmasq_ra(fx.load("dnsmasq_search_range"))
    assert [(r.start_addr, r.constructor, r.ra_mode) for r in rows] == [("::1000", "LAN", "slaac")]       # the plain IPv4 range is not listed


def test_a_broken_answer_gives_empty_lists_not_a_crash():
    for parser in (dhcp_more_service.parse_ra, dhcp_more_service.parse_relays, dhcp_more_service.parse_destinations, dhcp_more_service.parse_v6_subnets,
                   dhcp_more_service.parse_v4_ddns, dhcp_more_service.parse_dnsmasq_ra):
        assert parser(None) == parser([]) == parser({"rows": "x"}) == parser({"rows": [1, "a"]}) == []


def test_more_rows_than_the_limit_are_cut():
    rows = {"rows": [{"name": f"d{i}", "server": "192.0.2.1"} for i in range(dhcp_more_service.MAX_ROWS + 50)]}
    assert len(dhcp_more_service.parse_destinations(rows)) == dhcp_more_service.MAX_ROWS


# ── the client layer: the DDNS secret never leaves it ────────────────────────────────────────────────────────────

def test_ddns_secret_never_leaves_the_client_layer():
    rows = opnsense_client._kea_v6_subnet_rows(_v6_subnets())
    assert SECRET not in json.dumps(rows) and "key-one" not in json.dumps(rows) and "HMAC" not in json.dumps(rows)
    assert set(rows["rows"][0]) <= set(opnsense_client.KEA_DDNS_ROW_KEYS)
    general = opnsense_client._kea_ddns_general(_ddns_get())
    assert general == {"enabled": "1", "server_ip": "127.0.0.1", "server_port": "53001"} and SECRET not in json.dumps(general)
    v4 = opnsense_client._kea_v6_subnet_rows(_v4_subnets())
    assert SECRET not in json.dumps(v4)
    assert opnsense_client._kea_v6_subnet_rows(None) == {"rows": []} and opnsense_client._kea_ddns_general([]) == {}


def test_the_kea_v6_settings_are_enabled_and_interfaces_only():
    data = fx.load("kea_dhcpv6_get")
    data["dhcpv6"]["general"]["secret_like_field"] = SECRET
    assert opnsense_client._kea_v6_general(data) == {"enabled": "1", "interfaces": ["lan"]}


def test_the_kea_v6_interface_keys_are_cleaned_and_capped():
    selected = {"selected": 1}
    keys = {"lan": selected, "opt1": selected, "vlan0.10": selected, "bad key": selected, "x" * 65: selected, "<script>": selected, "": selected,
            "off": {"selected": 0}}
    keys.update({f"opt{i + 10}": selected for i in range(60)})
    data = {"dhcpv6": {"general": {"enabled": "1", "interfaces": keys}}}
    got = opnsense_client._kea_v6_general(data)["interfaces"]
    assert len(got) == opnsense_client.KEA_MAX_IFACES and got == sorted(got)
    assert not {"bad key", "x" * 65, "<script>", "", "off"} & set(got)
    few = {"dhcpv6": {"general": {"enabled": "1", "interfaces": {k: keys[k] for k in ("lan", "opt1", "vlan0.10", "bad key", "<script>", "off")}}}}
    assert opnsense_client._kea_v6_general(few)["interfaces"] == ["lan", "opt1", "vlan0.10"]


@pytest.mark.asyncio
async def test_the_client_functions_cut_the_answer_down_themselves(monkeypatch):
    """The public calls (not only the helpers) return reduced answers: whatever calls them can never see a DDNS key."""
    async def search(host, *paths):
        return _v6_subnets() if "/kea/dhcpv6/searchSubnet" in paths else _v4_subnets()

    async def request(host, method, path, **kwargs):
        return {"/kea/ddns/get": _ddns_get(), "/kea/dhcpv6/get": fx.load("kea_dhcpv6_get")}[path]
    monkeypatch.setattr(opnsense_client, "_search_all", search)
    monkeypatch.setattr(opnsense_client, "_request", request)
    for call in (opnsense_client.kea_dhcpv6_search_subnets, opnsense_client.kea_search_subnet_ddns):
        rows = await call(None)
        assert SECRET not in json.dumps(rows) and "key-one" not in json.dumps(rows) and rows["rows"], call.__name__
    assert await opnsense_client.kea_ddns_settings(None) == {"enabled": "1", "server_ip": "127.0.0.1", "server_port": "53001"}
    assert await opnsense_client.kea_dhcpv6_settings(None) == {"enabled": "1", "interfaces": ["lan"]}


# ── the route ────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _vip(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


@pytest.mark.asyncio
async def test_the_route_gives_every_section_and_no_secret(client, respx_mock):
    base = "https://198.51.100.191"
    host_id = await _host(client, "fw-dm1", base)
    routes = _serve(respx_mock, base, _answers())
    r = await client.get(f"/api/hosts/{host_id}/dhcp/more")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert SECRET not in r.text and "key-one" not in r.text and "hmac" not in r.text.lower()
    assert {k: body[k]["status"] for k in ("ra", "relay", "kea_v6", "kea_ddns", "kea_v4_ddns", "dnsmasq_ra")} == {k: "ok" for k in ("ra", "relay", "kea_v6", "kea_ddns", "kea_v4_ddns", "dnsmasq_ra")}
    assert body["ra"]["rows"][0]["mode"] == "stateless" and body["relay"]["destinations"][0]["servers"] == ["192.0.2.10", "192.0.2.11"]
    assert body["kea_v6"]["enabled"] is True and body["kea_v6"]["interfaces"] == ["lan"] and body["kea_v6"]["subnets"][0]["ddns"]["forward_zone"] == "example.test."
    assert body["kea_ddns"] == {"status": "ok", "enabled": True, "server_ip": "127.0.0.1", "server_port": 53001}
    assert [z["subnet"] for z in body["kea_v4_ddns"]["rows"]] == ["198.51.100.0/24"]
    assert body["dnsmasq_ra"]["rows"][0]["ra_mode"] == "slaac"
    assert all(route.call_count == 1 and route.calls.last.request.url.params["rowCount"] == "-1" for p, route in routes.items() if p not in (V6_GET, DDNS_GET))


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [403, 404])
async def test_a_refused_or_missing_section_is_unavailable_and_the_others_still_show(client, respx_mock, status):
    base = f"https://198.51.100.{192 if status == 403 else 193}"
    host_id = await _host(client, f"fw-dm{status}", base)
    refused = httpx.Response(status, json={"errorMessage": "x"})
    _serve(respx_mock, base, _answers(**{RADVD: refused, DEST: refused, DDNS_GET: refused}))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/more")).json()
    assert body["ra"] == {"status": "unavailable", "rows": []}
    assert body["relay"] == {"status": "unavailable", "rows": [], "destinations": []}          # the relay needs both of its lists
    assert body["kea_ddns"]["status"] == "unavailable" and body["kea_ddns"]["enabled"] is None
    assert body["kea_v6"]["status"] == "ok" and body["dnsmasq_ra"]["status"] == "ok" and body["kea_v4_ddns"]["status"] == "ok"


@pytest.mark.asyncio
async def test_unknown_host_is_404_and_a_switched_off_one_is_409(client, respx_mock):
    import uuid
    assert (await client.get(f"/api/hosts/{uuid.uuid4()}/dhcp/more")).status_code == 404
    base = "https://198.51.100.194"
    host_id = await _host(client, "fw-dm-off", base)
    assert (await client.patch(f"/api/hosts/{host_id}", json={"enabled": False})).status_code == 200
    before = len(respx_mock.calls)
    r = await client.get(f"/api/hosts/{host_id}/dhcp/more")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "HOST_IST_DEAKTIVIERT" and len(respx_mock.calls) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("path,section", [(DDNS_GET, "kea_ddns"), (V6_GET, "kea_v6")])
async def test_an_unusable_settings_answer_is_unavailable_not_off(client, respx_mock, path, section):
    base = f"https://198.51.100.{195 if section == 'kea_ddns' else 196}"
    host_id = await _host(client, f"fw-dm-{section}", base)
    _serve(respx_mock, base, _answers(**{path: {"ddns": 5, "dhcpv6": []}}))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/more")).json()
    assert body[section]["status"] == "unavailable" and body[section]["enabled"] is None
