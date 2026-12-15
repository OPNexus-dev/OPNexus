"""The fixtures of the 1.44 DNS/DHCP strand (WP-00): complete, honest about their origin, free of anything private."""
import json
import re
import xml.etree.ElementTree as ET

import pytest

from tests import opnsense_fixtures as fx

EXPECTED = {
    "unbound_settings_get.json", "unbound_search_forward.json", "unbound_search_dot.json", "unbound_search_host_override.json",
    "unbound_service_status.json", "core_hasync_get_source.json", "core_hasync_get_receiver.json", "core_service_search.json",
    "dnsmasq_settings_get.json", "dnsmasq_search_range.json", "dnsmasq_leases_search.json", "kea_dhcpv4_get.json",
    "kea_leases4_search.json", "isc_leases_search.json", "unbound_diagnostics_stats.json", "config_isc_dhcp.xml", "config_unboundplus.xml",
    # 1.44 Phase 2, P2-00
    "kea_search_option.json", "kea_search_peer.json", "kea_dhcpv4_get_ha.json", "dnsmasq_search_option.json", "dnsmasq_search_boot.json",
    "dnsmasq_search_tag.json", "dnsmasq_search_domain.json", "unbound_search_acl.json", "unbound_search_host_alias.json", "unbound_search_dnsbl.json",
    "vip_search_item_carp.json", "radvd_search_entry.json", "dhcrelay_search_relay.json", "kea_dhcpv6_search_subnet.json", "kea_ddns_get.json",
    "unbound_diagnostics_dumpinfra.json", "unbound_diagnostics_listlocaldata.json",
    # P2-13: synthetic (the real capture config_isc_dhcp_full.xml is pending, see PENDING)
    "config_isc_dhcp_synthetic.xml",
    # 1.44 Phase 2, P2-06
    "kea_search_reservation.json",
    # 1.44 Phase 2, P2-10
    "kea_dhcpv6_get.json", "dhcrelay_search_dest.json",
    # 1.44 Phase 2, live step L-A (2026-12-10): a real ISC configuration and real ISC lease rows (test-fw-3, os-isc-dhcp 1.0_7)
    "config_isc_dhcp_full.xml", "isc_leases_search_live.json",
    # 1.45 package L-K0 (live, 2026-12-14, test-fw-1/2 as a Kea HA pair with config sync): Kea HA, the sync trigger and the HA state lines of the Kea log
    "kea_dhcpv4_get_ha_live.json", "kea_search_peer_live.json", "kea_get_peer.json", "kea_peer_write_answers.json", "kea_ctrl_agent_get.json",
    "kea_service_status_running.json", "kea_service_status_stopped.json", "kea_service_status_disabled.json", "core_hasync_get_source_kea.json",
    "core_hasync_status_services.json", "core_hasync_status_version.json", "core_hasync_status_restart.json", "kea_log_ha_states_primary.json",
    "kea_log_ha_states_standby.json",
}
# Fixtures that keep the field `password` in the shape of the answer, with an EMPTY value (the live value was a secret): the checks below
# accept the field there and nowhere else, and only while it is empty.
EMPTY_PASSWORD = {"vip_search_item_carp.json": 1}
SOURCES = {"live", "live+derived", "code", "derived"}
# Whole-block definitions, no host addresses: the default `privateaddress` list of Unbound (option keys of settings/get, config.xml).
WHOLE_BLOCKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")
PRIVATE = re.compile(
    r"(?<![\d.])(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+)"
)
ANY_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:/(\d{1,2}))?(?![\d])")
MAC = re.compile(r"(?<![0-9a-f:])[0-9a-f]{2}(?::[0-9a-f]{2}){5}(?![0-9a-f:])", re.I)


def _texts() -> dict[str, str]:
    return {name: fx.load_text(name) for name in fx.names()}


def _without_whole_blocks(text: str) -> str:
    for block in WHOLE_BLOCKS:
        text = text.replace(block, "")
    return text


def test_all_planned_fixture_files_exist():
    assert set(fx.names()) == EXPECTED


def test_fixture_files_contain_no_private_addresses():
    for name, text in _texts().items():
        text = _without_whole_blocks(text)
        assert not PRIVATE.search(text), f"{name}: private address {PRIVATE.search(text).group(0) if PRIVATE.search(text) else ''}"
        assert "10.10." not in text and "192.168." not in text, name
        if name in EMPTY_PASSWORD:
            body = json.dumps(fx.load(name)).lower()      # the header may name the field in words; the data may hold it only as an empty value
            assert body.count("password") == EMPTY_PASSWORD[name] == len(re.findall(r'"password": ""', body)), f"{name}: a password with a value"
        else:
            assert "password" not in text.lower(), f"{name}: a password field"


def test_fixture_addresses_are_documentation_addresses_and_documentation_macs():
    ok_prefix = ("192.0.2.", "198.51.100.", "203.0.113.", "198.18.30.", "198.18.31.", "127.", "255.", "0.0.0.0")      # 198.18.30.x/31.x: the test networks of live step L-A
    for name, text in _texts().items():
        stripped = re.sub(r"\b\d{3}(?:\.\d{3})+\b", "", _without_whole_blocks(text))  # `sort_address`: fixed-width decimal bytes
        for match in ANY_IPV4.finditer(stripped):
            ip, prefix = match.groups()
            if prefix is not None and int(prefix) <= 16:
                continue  # a whole-block definition of the default `privateaddress` list
            assert ip.startswith(ok_prefix), f"{name}: {ip}"
        for mac in MAC.findall(text):
            assert mac.lower().startswith("00:00:5e:00:53:"), f"{name}: {mac}"


def test_every_json_fixture_names_its_origin():
    for name in fx.names():
        if not name.endswith(".json"):
            continue
        header = fx.meta(name)
        assert header.get("source") in SOURCES, name
        assert header.get("captured") and header.get("note"), name
        if header["source"] != "live":
            # whatever the lab could not show is marked as such, in plain words
            assert header["source"] in ("live+derived", "code", "derived")
        if header["source"] == "code":
            assert "from source code, not live" in header["note"], name
        if header["source"] == "derived":
            assert "derived" in header["note"], name


def test_leases_and_the_receiver_are_marked_as_not_live():
    for name in ("dnsmasq_leases_search", "kea_leases4_search", "isc_leases_search"):
        assert fx.meta(name)["source"] == "code"
    assert fx.meta("core_hasync_get_receiver")["source"] == "derived"
    for name in ("config_isc_dhcp.xml",):
        assert "not live" in fx.load_text(name).split("-->")[0]
    # the two captures of live step L-A are live, and say where from
    assert fx.meta("isc_leases_search_live")["source"] == "live" and "test-fw-3" in fx.meta("isc_leases_search_live")["host"]
    assert "LIVE (not synthetic)" in fx.load_text("config_isc_dhcp_full.xml").split("-->")[0]


def test_load_returns_the_answer_without_the_header_and_a_fresh_copy():
    first = fx.load("unbound_search_forward")
    assert "_fixture" not in first and first["rows"][0]["type"] == "forward"
    first["rows"].clear()
    assert fx.load("unbound_search_forward")["rows"]  # changing one test's copy does not leak into the next


def test_no_fixture_carries_a_secret_field():
    def walk(node, path="", empty_password_ok=False):
        if isinstance(node, dict):
            for key, value in node.items():
                if empty_password_ok and key == "password":
                    assert value == "", f"{path}/{key}: a password with a value"
                    continue
                assert not re.search(r"password|passwd|secret|token|apikey|psk|tsig", key, re.I), f"{path}/{key}"
                walk(value, f"{path}/{key}", empty_password_ok)
        elif isinstance(node, list):
            for item in node:
                walk(item, path, empty_password_ok)
    for name in fx.names():
        if name.endswith(".json"):
            walk(fx.load(name), empty_password_ok=name in EMPTY_PASSWORD)
    assert "password" not in json.dumps(fx.load("core_hasync_get_source")).lower()


def test_dot_and_forward_rows_share_their_columns_and_differ_in_type():
    forward = fx.load("unbound_search_forward")["rows"][0]
    dot = fx.load("unbound_search_dot")["rows"][0]
    assert list(forward) == list(dot)
    assert (forward["type"], dot["type"]) == ("forward", "dot")


def test_host_override_alias_comes_as_children_of_the_row():
    rows = fx.load("unbound_search_host_override")["rows"]
    parent = next(r for r in rows if r.get("_children"))
    assert parent["isAlias"] is False and parent["_children"][0]["isAlias"] is True
    assert "aliases" not in parent["_children"][0]


def test_source_and_receiver_differ_in_the_sync_target_only_in_role():
    source = fx.load("core_hasync_get_source")["hasync"]
    receiver = fx.load("core_hasync_get_receiver")["hasync"]
    assert source["synchronizetoip"] and source["syncitems"]["dnsresolver"]["selected"] == 1
    assert receiver["synchronizetoip"] == "" and all(i["selected"] == 0 for i in receiver["syncitems"].values())


def test_lease_envelopes_have_the_keys_the_controllers_return():
    assert set(fx.load("dnsmasq_leases_search")) == {"total", "rowCount", "current", "rows", "interfaces"}
    assert set(fx.load("kea_leases4_search")) == {"total", "rowCount", "current", "rows", "stats", "interfaces"}
    assert set(fx.load("isc_leases_search")) == {"total", "rowCount", "current", "rows", "interfaces"}
    kea = fx.load("kea_leases4_search")
    assert kea["stats"]["total"] == len(kea["rows"]) == 3 and kea["stats"]["active"] == 2


def test_config_excerpts_parse_and_carry_the_sections():
    assert ET.fromstring(fx.load_text("config_unboundplus.xml").split("-->", 1)[1]).find("OPNsense/unboundplus/dots/dot") is not None
    isc = ET.fromstring(fx.load_text("config_isc_dhcp.xml").split("-->", 1)[1])
    assert isc.find("dhcpd/lan/range/from") is not None and isc.find("dhcpd/lan/staticmap/mac") is not None
    with pytest.raises(FileNotFoundError):
        fx.load("no_such_fixture")  # a typo fails loudly, no silent empty dict


# ── 1.44 Phase 2, P2-00 ───────────────────────────────────────────────────────────────────────────────────────────────

# Fixtures a later package captures live (it needs a firewall in a state the lab does not have): named here so that nobody invents the file.
PENDING: dict[str, str] = {}      # config_isc_dhcp_full.xml arrived with live step L-A0 (2026-12-10): it is in EXPECTED now


def test_pending_fixtures_are_not_faked_and_the_package_that_brings_them_updates_this_list():
    assert not set(PENDING) & set(fx.names()), "a pending fixture has arrived: take it out of PENDING and into EXPECTED"
    assert all(reason.startswith("P2-") for reason in PENDING.values())


def test_the_synthetic_isc_configuration_says_it_is_synthetic():
    head = fx.load_text("config_isc_dhcp_synthetic.xml").split("-->")[0]
    assert "synthetic" in head and "UNCHECKED" in head and "config_isc_dhcp_full.xml" in head


def test_the_new_search_answers_have_the_envelope_the_firewall_sends():
    for name in ("kea_search_option", "kea_search_peer", "dnsmasq_search_option", "dnsmasq_search_boot", "dnsmasq_search_tag", "dnsmasq_search_domain",
                 "unbound_search_acl", "unbound_search_host_alias", "unbound_search_dnsbl", "vip_search_item_carp", "radvd_search_entry",
                 "dhcrelay_search_relay", "kea_dhcpv6_search_subnet", "dhcrelay_search_dest"):
        answer = fx.load(name)
        assert set(answer) == {"rows", "rowCount", "total", "current"}, name
        assert answer["rowCount"] == answer["total"] == len(answer["rows"]) > 0, name
        assert all(row["uuid"].startswith("00000000-0000-4000-8000-") for row in answer["rows"]), name


def test_derived_files_say_so_and_the_live_ones_are_the_ones_the_lab_could_show():
    for name in ("kea_search_option", "kea_search_peer", "dnsmasq_search_option", "dnsmasq_search_boot", "dnsmasq_search_tag", "dnsmasq_search_domain",
                 "unbound_search_acl", "unbound_search_host_alias", "unbound_search_dnsbl", "radvd_search_entry", "dhcrelay_search_relay",
                 "kea_dhcpv6_search_subnet", "unbound_diagnostics_dumpinfra", "unbound_diagnostics_listlocaldata", "dhcrelay_search_dest"):
        assert fx.meta(name)["source"] == "live+derived" and "code, not live" in fx.meta(name)["note"], name
    assert fx.meta("kea_dhcpv4_get_ha")["source"] == "derived" and fx.meta("kea_dhcpv6_get")["source"] == "derived"
    assert fx.meta("vip_search_item_carp")["source"] == "live" and fx.meta("kea_ddns_get")["source"] == "live"


def test_the_ha_fixture_differs_from_the_plain_kea_answer_only_in_the_ha_switch_and_name():
    plain, ha = fx.load("kea_dhcpv4_get"), fx.load("kea_dhcpv4_get_ha")
    assert plain["dhcpv4"]["general"] == ha["dhcpv4"]["general"] and plain["dhcpv4"]["lexpire"] == ha["dhcpv4"]["lexpire"]
    assert plain["dhcpv4"]["ha"]["enabled"] == "0" and ha["dhcpv4"]["ha"]["enabled"] == "1" and ha["dhcpv4"]["ha"]["this_server_name"] == "host-a"


def test_the_vip_fixture_keeps_the_password_field_empty_and_only_carp_rows():
    rows = fx.load("vip_search_item_carp")["rows"]
    assert rows and all(row["mode"] == "carp" and row["password"] == "" and row["vhid"] for row in rows)


def test_kea_v6_row_carries_no_ddns_secret_and_the_ddns_answer_no_key():
    assert "ddns_domain_key_secret" not in json.dumps(fx.load("kea_dhcpv6_search_subnet"))
    assert set(fx.load("kea_ddns_get")["ddns"]["general"]) == {"enabled", "manual_config", "server_ip", "server_port"}


def test_the_diagnostics_lists_have_status_and_rows_with_the_same_keys():
    for name in ("unbound_diagnostics_dumpinfra", "unbound_diagnostics_listlocaldata"):
        answer = fx.load(name)
        assert answer["status"] == "ok" and answer["data"], name
        assert len({tuple(sorted(row)) for row in answer["data"]}) == 1, name
    assert {"ip", "host", "ttl", "rtt", "lame"} <= set(fx.load("unbound_diagnostics_dumpinfra")["data"][0])
    assert {"name", "ttl", "type", "rrtype", "value"} == set(fx.load("unbound_diagnostics_listlocaldata")["data"][0])


@pytest.mark.asyncio
async def test_network_service_never_returns_the_vip_password_field_of_the_real_shape(client, respx_mock):
    """The live VIP list carries the CARP password in the clear (found by the prod probe). Even if the firewall sends it, the inventory
    must not return the field or its value: the fixture is the real shape, the canary stands in for the secret."""
    from tests.test_network import _host, _mock
    answer = fx.load("vip_search_item_carp")
    canary = "CANARY-CARP-PASSWORD"
    answer["rows"][0]["password"] = canary
    host_id = await _host(client, respx_mock, base="https://10.20.30.64", name="fw-vipfx")
    _mock(respx_mock, base="https://10.20.30.64", **{"/interfaces/vip_settings/searchItem": __import__("httpx").Response(200, json=answer)})
    response = await client.get(f"/api/hosts/{host_id}/network")
    assert response.status_code == 200 and canary not in response.text
    vip = response.json()["vips"][0]
    assert "password" not in vip and vip["mode"] == "carp" and vip["vhid"] == "10"
