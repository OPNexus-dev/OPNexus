"""1.46 V4: the IPv6 and router advertisement fields of a dnsmasq DHCP range (``app/services/dhcp_range_v6.py``).

What is proven here:
  * the field list is LITERAL (all 18 fields of the model, nothing else) and the two list fields are verified in any order;
  * every rule of ``Dnsmasq.php`` and every OPNexus bound (RFC 4861 / 8200) is a 422 with the field name before the firewall is asked anything,
    for a single change, in a batch and for an edit that does not touch the field (it is not blocked for an old mistake);
  * the verdicts one by one (risks, warnings, the block of dnsmasq DHCPv6 next to Kea DHCPv6) and through the API;
  * the real span of a constructor range (``::1000`` inside the prefix of its interface) reaches the lock-out guard, and an unknown prefix is the strict side;
  * a write end to end (preview, confirm, apply, read back, audit) with the list field read back in another order.
The firewalls are respx mocks; every address and name is an example (192.0.2.x, 2001:db8::/32, example.test)."""
import copy
import ipaddress
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException

from app.services import dhcp_range_v6 as v6
from app.services import network_change_service as svc
from app.services import network_kinds_dhcp as dhcp
from tests import opnsense_fixtures as fx
from tests.test_dns_write import LAN_ASSIGN, LAN_INFO, MGMT, codes
from tests.test_network_changes import _audit, _backup, _execute, _item, _preview, _setup, _url, opnexus_seen  # noqa: F401 - the fixture is used implicitly

# ── the list ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

V4_FIELDS = {"interface", "start_addr", "end_addr", "subnet_mask", "lease_time", "domain_type", "domain", "description", "set_tag", "nosync"}
NEW_FIELDS = {"constructor", "mode", "prefix_len", "ra_mode", "ra_priority", "ra_mtu", "ra_interval", "ra_router_lifetime"}


def test_the_range_has_all_18_fields_of_the_model():
    assert v6.FIELDS == NEW_FIELDS
    assert svc.FIELDS["dhcp_range"] == V4_FIELDS | NEW_FIELDS and len(svc.FIELDS["dhcp_range"]) == 18
    row = fx.load("dnsmasq_search_range")["rows"][0]
    assert set(svc.FIELDS["dhcp_range"]) <= set(row), "every field is a key of the firewall's own row"


def test_the_two_list_fields_are_compared_as_sets_and_listed_in_the_order_of_the_model():
    assert ("dhcp_range", "ra_mode") in svc.LIST_FIELDS and ("dhcp_range", "mode") in svc.LIST_FIELDS
    assert svc._same_value("dhcp_range", "ra_mode", "slaac,ra-names", "ra-names,slaac") is True
    assert svc._same_value("dhcp_range", "ra_mode", "slaac,ra-names", "slaac") is False
    assert svc._same_value("dhcp_range", "ra_priority", "high", "low") is False
    assert dhcp.normalize("dhcp_range", {"ra_mode": "ra-stateless, slaac ,ra-names,slaac", "mode": " static"}) == {"ra_mode": "slaac,ra-names,ra-stateless", "mode": "static"}
    assert dhcp.normalize("dhcp_range", {"description": "x"}) == {"description": "x"}
    assert dhcp.OBJECT_COLUMNS["dhcp_range"] == ["interface", "start_addr", "end_addr", "subnet_mask", "lease_time", "ra_mode", "description"]


# ── the 422 rules ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

NET = SimpleNamespace(interfaces=[SimpleNamespace(identifier="lan", ipv6_type=None, addresses=[]), SimpleNamespace(identifier="opt1", ipv6_type=None, addresses=[])], vips=[])
V6_RANGE = {"interface": "opt1", "start_addr": "::1000", "end_addr": "::2000", "constructor": "opt1", "ra_mode": "slaac"}


def _wrong(merged, touched=None):
    with pytest.raises(HTTPException) as caught:
        v6.validate(merged, NET, touched)
    assert caught.value.status_code == 422 and caught.value.detail["code"] == "NETWORK_FIELD_INVALID"
    return caught.value.detail["params"]["field"]


def _ok(merged, touched=None):
    v6.validate(merged, NET, touched)


def test_a_range_that_follows_the_rules_passes():
    _ok(V6_RANGE)
    _ok({**V6_RANGE, "ra_mode": "slaac,ra-names", "prefix_len": "64", "ra_priority": "high", "ra_mtu": "1500", "ra_interval": "10", "ra_router_lifetime": "30"})
    _ok({"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20"})
    _ok({"interface": "lan", "start_addr": "192.0.2.10", "mode": "static"})
    _ok({"interface": "lan", "start_addr": "2001:db8::10", "end_addr": "2001:db8::20", "prefix_len": "48"})


@pytest.mark.parametrize("merged,field", [
    ({**V6_RANGE, "start_addr": "192.0.2.10", "end_addr": "192.0.2.20"}, "constructor"),             # a constructor needs IPv6
    ({**V6_RANGE, "start_addr": "2001:db8::10"}, "start_addr"),                                       # and a partial start address
    ({**V6_RANGE, "end_addr": "2001:db8::2000"}, "end_addr"),                                         # and a partial end address
    ({**V6_RANGE, "constructor": "nosuch"}, "constructor"),                                           # and an interface the firewall has
    ({"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20", "prefix_len": "24"}, "prefix_len"),   # a prefix length is IPv6 only
    ({**V6_RANGE, "prefix_len": "0"}, "prefix_len"), ({**V6_RANGE, "prefix_len": "65"}, "prefix_len"), ({**V6_RANGE, "prefix_len": "6x"}, "prefix_len"),
    ({**V6_RANGE, "prefix_len": "56"}, "prefix_len"),                                                 # with an RA mode the prefix must be 64
    ({**V6_RANGE, "ra_mode": "ra-only,slaac"}, "ra_mode"), ({**V6_RANGE, "ra_mode": "slaac,off-link"}, "ra_mode"), ({**V6_RANGE, "ra_mode": "nosuch"}, "ra_mode"),
    ({**V6_RANGE, "interface": ""}, "interface"),                                                     # an RA mode needs an interface
    ({"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20", "mode": "static"}, "end_addr"),         # static takes no end
    ({"interface": "lan", "start_addr": "192.0.2.10", "mode": "static", "subnet_mask": "255.255.255.0"}, "subnet_mask"),
    ({"interface": "lan", "start_addr": "192.0.2.10"}, "end_addr"),                                   # an IPv4 range without static needs an end
    ({"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20", "mode": "dynamic"}, "mode"),
    ({**V6_RANGE, "ra_priority": "urgent"}, "ra_priority"),
    ({**V6_RANGE, "ra_mtu": "1279"}, "ra_mtu"), ({**V6_RANGE, "ra_mtu": "65536"}, "ra_mtu"), ({**V6_RANGE, "ra_mtu": "1500.5"}, "ra_mtu"),
    ({**V6_RANGE, "ra_interval": "3"}, "ra_interval"), ({**V6_RANGE, "ra_interval": "1801"}, "ra_interval"), ({**V6_RANGE, "ra_interval": "0"}, "ra_interval"),
    ({**V6_RANGE, "ra_router_lifetime": "9001"}, "ra_router_lifetime"), ({**V6_RANGE, "ra_router_lifetime": "-1"}, "ra_router_lifetime"),
    ({**V6_RANGE, "ra_router_lifetime": "00"}, "ra_router_lifetime"),
    ({**V6_RANGE, "ra_interval": "600", "ra_router_lifetime": "300"}, "ra_router_lifetime"),           # RFC 4861: not below the interval
    ({**V6_RANGE, "ra_interval": "1800"}, "ra_interval"),                                              # the default lifetime 1200 would be below it
])
def test_every_rule_names_the_field_it_is_about(merged, field):
    assert _wrong(merged) == field


def test_the_values_at_the_edge_pass():
    for extra in ({"ra_mtu": "1280"}, {"ra_mtu": "65535"}, {"ra_interval": "4"}, {"ra_interval": "1200"}, {"ra_router_lifetime": "0"}, {"ra_router_lifetime": "9000"},
                  {"ra_interval": "600", "ra_router_lifetime": "600"}, {"prefix_len": "64"}, {"ra_mode": "ra-names,slaac,ra-stateless"}, {"ra_mode": "ra-only"},
                  {"ra_mode": "ra-stateless,ra-names"}, {"ra_mode": "ra-advrouter"}, {"ra_mode": "off-link"}):
        _ok({**V6_RANGE, **extra})


def test_the_parameters_are_judged_with_the_defaults_only_while_they_are_written():
    # no RA mode: nothing is written, so the lifetime/interval relation is not judged (only each number on its own)
    _ok({"interface": "opt1", "start_addr": "2001:db8::1", "ra_interval": "1800"})
    # a lifetime of 0 is allowed with any interval (RFC 4861: "not a default router")
    _ok({**V6_RANGE, "ra_interval": "1800", "ra_router_lifetime": "0"})
    # an empty interval is 60: a lifetime of 30 is below it
    assert _wrong({**V6_RANGE, "ra_router_lifetime": "30"}) == "ra_router_lifetime"


def test_an_edit_is_not_blocked_for_a_mistake_it_does_not_touch():
    old = {**V6_RANGE, "prefix_len": "56", "ra_mtu": "100", "description": "old"}
    assert _wrong(old) in ("prefix_len", "ra_mtu")
    _ok({**old, "description": "new"}, {"description"})
    assert _wrong({**old, "ra_mtu": "100"}, {"ra_mtu"}) == "ra_mtu"
    assert _wrong(old, {"ra_mode"}) == "prefix_len", "the RA mode is the field that makes the short prefix wrong"


def test_the_flow_runs_the_rules_for_every_sent_value():
    # the format rules of the flow (length, control characters) cover the new fields; the value rules are validate_kea's (below)
    for field, value in (("constructor", "x" * 300), ("ra_interval", "9\x00"), ("ra_mode", "slaac,\x07off-link")):
        with pytest.raises(HTTPException) as caught:
            svc.validate_fields("dhcp_range", {field: value})
        assert caught.value.detail["code"] == "NETWORK_FIELD_INVALID"
    assert svc.validate_fields("dhcp_range", {"ra_mode": "ra-names, slaac"}) == {"ra_mode": "slaac,ra-names"}, "sorted into the order of the model"
    # the rules themselves are run by the preview (below); validate_kea is their entry
    with pytest.raises(HTTPException) as caught:
        dhcp.validate_kea("dhcp_range", "add", {**V6_RANGE, "ra_mode": "slaac,off-link"}, NET, None)
    assert caught.value.detail["params"]["field"] == "ra_mode"
    dhcp.validate_kea("dhcp_range", "del", {**V6_RANGE, "ra_mode": "slaac,off-link"}, NET, None)


# ── the verdicts ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

QUIET = {"kea6": False, "isc6": False, "radvd": set(), "enable_ra": True, "dns_option": True, "track6": set(), "carp": set()}


def _assess(action, before, after, **ctx):
    risks, warnings, blocks = [], [], []
    v6.assess(action, before, after, {**QUIET, **ctx}, risks, warnings, blocks)
    return codes(risks), codes(warnings), codes(blocks)


def test_a_new_range_next_to_nothing_is_quiet():
    assert _assess("add", {}, V6_RANGE) == ([], [], [])


def test_dhcpv6_of_dnsmasq_next_to_kea_dhcpv6_is_blocked_until_it_is_measured():
    assert _assess("add", {}, V6_RANGE, kea6=True) == ([], [], ["dnsmasq_v6_with_kea6"])
    assert _assess("add", {}, {"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20"}, kea6=True) == ([], [], []), "IPv4 is the business of the Kea v4 block"
    assert _assess("set", {**V6_RANGE, "start_addr": "192.0.2.10"}, V6_RANGE, kea6=True)[2] == ["dnsmasq_v6_with_kea6"], "an IPv4 range made an IPv6 range"
    assert _assess("set", V6_RANGE, {**V6_RANGE, "description": "x"}, kea6=True) == ([], [], []), "an edit of an IPv6 range that exists binds no new socket"
    assert _assess("add", {}, V6_RANGE, kea6=None) == (["dnsmasq_v6_state_unknown"], [], []), "unreadable: the strict side is a confirmation, not a silent pass"
    assert _assess("add", {}, V6_RANGE, isc6=True) == (["dnsmasq_v6_with_isc6"], [], [])
    assert _assess("add", {}, V6_RANGE, isc6=None) == (["dnsmasq_v6_state_unknown"], [], [])
    assert _assess("add", {}, V6_RANGE, kea6=None, isc6=None)[0] == ["dnsmasq_v6_state_unknown"], "said once"


# ── live test A, F3: a range on an interface that dnsmasq does not listen on does nothing ─────────────────────────────────────────────────────────

V4_RANGE = {"interface": "opt1", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20"}


def test_a_range_on_an_interface_outside_the_dnsmasq_interface_list_is_a_risk_for_ipv6_and_ipv4():
    codes_ = lambda *a, **k: _assess(*a, **k)[0]      # noqa: E731
    assert _assess("add", {}, V6_RANGE, listen={"lan"}) == (["dnsmasq_range_interface_not_listened"], [], [])
    assert _assess("add", {}, V4_RANGE, listen={"lan"}) == (["dnsmasq_range_interface_not_listened"], [], [])
    assert _assess_all("add", {}, V4_RANGE, listen={"lan"})[0][0]["params"] == {"interface": "opt1"}
    assert codes_("add", {}, V4_RANGE, listen={"lan", "opt1"}) == [] and codes_("add", {}, V6_RANGE, listen={"opt1"}) == []
    # an empty list means every interface (the template writes no `interface=` line then); an unreadable list gives no verdict; a range on "Any" has no interface
    assert codes_("add", {}, V4_RANGE, listen=set()) == [] and codes_("add", {}, V4_RANGE, listen=None) == [] and codes_("add", {}, V4_RANGE) == []
    assert codes_("add", {}, {**V4_RANGE, "interface": ""}, listen={"lan"}) == []
    # an edit: judged when the interface changes, not for an old range whose other fields change
    assert codes_("set", V4_RANGE, {**V4_RANGE, "description": "x"}, listen={"lan"}) == []
    assert codes_("set", {**V4_RANGE, "interface": "lan"}, V4_RANGE, listen={"lan"}) == ["dnsmasq_range_interface_not_listened"]
    assert codes_("del", V4_RANGE, V4_RANGE, listen={"lan"}) == []


def test_a_range_that_names_an_interface_needs_the_interface_list():
    assert v6.wants_listen_read("add", {"interface": "opt1"}) and v6.wants_listen_read("set", {"interface": "opt1"})
    assert not v6.wants_listen_read("add", {"interface": ""}) and not v6.wants_listen_read("set", {"description": "x"}) and not v6.wants_listen_read("del", {"interface": "opt1"})


def _assess_all(action, before, after, **ctx):
    risks, warnings, blocks = [], [], []
    v6.assess(action, before, after, {**QUIET, **ctx}, risks, warnings, blocks)
    return risks, warnings, blocks


def test_a_second_source_of_router_advertisements_on_the_interface_is_a_risk():
    assert _assess("add", {}, V6_RANGE, radvd={"opt1"}) == (["dnsmasq_ra_with_radvd"], [], [])
    assert _assess("add", {}, V6_RANGE, radvd={"lan"}) == ([], [], []), "another interface"
    assert _assess("add", {}, V6_RANGE, track6={"opt1"}) == (["dnsmasq_ra_with_track6"], [], [])
    assert _assess("add", {}, V6_RANGE, radvd=None) == ([], ["dnsmasq_ra_radvd_unknown"], [])
    risks, warnings, _ = _assess_all("add", {}, V6_RANGE, radvd={"opt1"})
    assert risks == [{"code": "dnsmasq_ra_with_radvd", "params": {"interface": "opt1"}}]
    # a range that sends RA only through the global switch counts as well; one without an interface sends nothing the interface could clash with
    plain = {"interface": "opt1", "start_addr": "2001:db8::10", "end_addr": "2001:db8::20"}
    assert _assess("add", {}, plain, radvd={"opt1"}, enable_ra=True)[0] == ["dnsmasq_ra_with_radvd"]
    assert _assess("add", {}, plain, radvd={"opt1"}, enable_ra=False)[0] == []
    assert _assess("add", {}, {**plain, "interface": ""}, radvd={"opt1"}, enable_ra=True)[0] == []


def test_a_change_that_does_not_make_ra_new_is_not_judged_by_it():
    before = {**V6_RANGE, "description": "a"}
    assert _assess("set", before, {**before, "description": "b"}, radvd={"opt1"}, track6={"opt1"}, dns_option=False) == ([], [], [])
    assert _assess("set", before, {**before, "ra_mode": "ra-names,slaac"}, radvd={"opt1"}, dns_option=False)[0] == ["dnsmasq_ra_mode_change"], "the sources were there before"
    moved = _assess("set", before, {**before, "interface": "lan"}, radvd={"lan"})
    assert "dnsmasq_ra_with_radvd" in moved[0], "another interface has its own sources"


def test_the_router_lifetime_of_zero_is_a_risk_only_when_it_becomes_zero():
    assert _assess("add", {}, {**V6_RANGE, "ra_router_lifetime": "0"})[0] == ["dnsmasq_ra_router_lifetime_zero"]
    assert _assess("set", V6_RANGE, {**V6_RANGE, "ra_router_lifetime": "0"})[0] == ["dnsmasq_ra_router_lifetime_zero"]
    zero = {**V6_RANGE, "ra_router_lifetime": "0"}
    assert _assess("set", zero, {**zero, "description": "x"}) == ([], [], [])
    assert _assess("set", zero, {**zero, "ra_router_lifetime": "30"}) == ([], [], [])
    assert _assess("add", {}, {**V6_RANGE, "ra_router_lifetime": "30"}) == ([], [], [])
    no_mode = {k: v for k, v in V6_RANGE.items() if k != "ra_mode"}
    assert _assess("add", {}, {**no_mode, "ra_router_lifetime": "0"})[0] == [], "written only with an RA mode"


def test_a_change_of_the_ra_mode_of_an_existing_range_is_a_risk_a_new_range_is_not():
    assert _assess("set", V6_RANGE, {**V6_RANGE, "ra_mode": "ra-only"})[0] == ["dnsmasq_ra_mode_change"]
    assert _assess("set", V6_RANGE, {**V6_RANGE, "ra_mode": ""})[0] == ["dnsmasq_ra_mode_change"]
    assert _assess("set", {k: v for k, v in V6_RANGE.items() if k != "ra_mode"}, V6_RANGE)[0] == ["dnsmasq_ra_mode_change"]
    assert _assess("set", V6_RANGE, {**V6_RANGE, "ra_mode": "slaac"}) == ([], [], [])
    assert _assess("add", {}, V6_RANGE)[0] == []
    risks, _, _ = _assess_all("set", V6_RANGE, {**V6_RANGE, "ra_mode": "ra-names,slaac"})
    assert risks == [{"code": "dnsmasq_ra_mode_change", "params": {"before": "slaac", "after": "ra-names,slaac"}}]


def test_a_long_lifetime_on_a_carp_interface_warns():
    assert _assess("add", {}, V6_RANGE, carp={"opt1"})[1] == ["dnsmasq_ra_lifetime_ha"], "the defaults 60 / 1200 are long"
    assert _assess("add", {}, {**V6_RANGE, "ra_interval": "10", "ra_router_lifetime": "30"}, carp={"opt1"}) == ([], [], [])
    assert _assess("add", {}, {**V6_RANGE, "ra_interval": "10", "ra_router_lifetime": "31"}, carp={"opt1"})[1] == ["dnsmasq_ra_lifetime_ha"]
    assert _assess("add", {}, {**V6_RANGE, "ra_router_lifetime": "0"}, carp={"opt1"})[1] == []
    assert _assess("add", {}, V6_RANGE, carp={"lan"}) == ([], [], [])
    _, warnings, _ = _assess_all("add", {}, V6_RANGE, carp={"opt1"})
    assert warnings == [{"code": "dnsmasq_ra_lifetime_ha", "params": {"interface": "opt1", "lifetime": 1200, "interval": 60}}]


def test_the_other_warnings():
    assert _assess("add", {}, V6_RANGE, enable_ra=False)[1] == ["dnsmasq_ra_without_enable"]
    assert _assess("add", {}, V6_RANGE, enable_ra=None)[1] == []
    assert _assess("add", {}, V6_RANGE, dns_option=False)[1] == ["dnsmasq_ra_rdnss_firewall"]
    assert _assess("add", {}, V6_RANGE, dns_option=None)[1] == ["dnsmasq_ra_rdnss_firewall"]
    assert _assess("add", {}, {"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20", "ra_mode": "slaac"})[1] == ["dnsmasq_ra_fields_ignored_v4"]
    no_mode = {"interface": "opt1", "start_addr": "2001:db8::10", "end_addr": "2001:db8::20", "ra_router_lifetime": "600"}
    assert _assess("add", {}, no_mode)[1] == ["dnsmasq_ra_params_need_mode"]
    assert _assess("del", V6_RANGE, {}, kea6=True, radvd={"opt1"}) == ([], [], []), "a delete is judged by nothing here"
    assert v6.assess("add", {}, V6_RANGE, None, [], [], []) is None, "nothing read, nothing said"


# ── the span of a constructor range ───────────────────────────────────────────────────────────────────────────────────────────


def _iface(identifier, *addresses, ipv6_type=None):
    return SimpleNamespace(identifier=identifier, ipv6_type=ipv6_type, addresses=[SimpleNamespace(address=a) for a in addresses])


def test_the_networks_of_an_interface_are_its_global_ipv6_prefixes():
    net = SimpleNamespace(interfaces=[_iface("opt1", "fe80::1/64", "2001:db8:1:2::1/64", "2001:db8:1:3::1/64", "192.0.2.1/24"), _iface("lan", "fe80::2/64"), _iface("wan")])
    assert v6.v6_networks(net) == {"opt1": [ipaddress.ip_network("2001:db8:1:2::/64"), ipaddress.ip_network("2001:db8:1:3::/64")]}


def test_a_constructor_range_is_the_partial_address_inside_every_prefix_of_the_interface():
    networks = {"opt1": [ipaddress.ip_network("2001:db8:1:2::/64"), ipaddress.ip_network("2001:db8:1:3::/64")]}
    side = {"constructor": "opt1", "start_addr": "::1000", "end_addr": "::2000"}
    assert v6.constructor_spans(side, networks) == [(ipaddress.ip_address("2001:db8:1:2::1000"), ipaddress.ip_address("2001:db8:1:2::2000")),
                                                     (ipaddress.ip_address("2001:db8:1:3::1000"), ipaddress.ip_address("2001:db8:1:3::2000"))]
    assert v6.constructor_spans({"constructor": "opt1", "start_addr": "::5"}, networks)[0] == (ipaddress.ip_address("2001:db8:1:2::5"), ipaddress.ip_address("2001:db8:1:2::5"))
    assert v6.constructor_spans(side, {}) == [] and v6.constructor_spans({**side, "constructor": "lan"}, networks) == []
    assert v6.constructor_spans({**side, "start_addr": "::1:0:0:0:1000"}, {"opt1": [ipaddress.ip_network("2001:db8:1:2::/96")]}) == [], "does not fit: unknown, not empty"
    assert v6.is_constructor(side) and not v6.is_constructor({**side, "constructor": ""}) and not v6.is_constructor({**side, "start_addr": "2001:db8::1"})


OWN6 = ipaddress.ip_address("2001:db8:1:2::77")
GUARD6 = {"own": OWN6, "own_macs": set(), "managed": [("fw-other", {ipaddress.ip_address("2001:db8:1:2::1500")})],
          "v6_networks": {"opt1": [ipaddress.ip_network("2001:db8:1:2::/64")]}}


def _lockout(before, after, guard):
    risks, warnings = [], []
    dhcp._assess_dhcp_lockout("dhcp_range", before, after, guard, risks, warnings)
    return risks, warnings


def test_the_guard_sees_the_real_addresses_of_a_constructor_range():
    inside = {"constructor": "opt1", "start_addr": "::0", "end_addr": "::ffff"}
    risks, _ = _lockout({}, inside, GUARD6)
    assert codes(risks) == ["dhcp_opnexus_address", "dhcp_managed_host"], "OPNexus (…::77) and a registered firewall (…::1500) are in the span"
    outside = {"constructor": "opt1", "start_addr": "::1000", "end_addr": "::2000"}
    risks, _ = _lockout({}, outside, GUARD6)
    assert codes(risks) == ["dhcp_managed_host"], "…::77 is below ::1000, …::1500 is inside"
    far = {"constructor": "opt1", "start_addr": "::8000", "end_addr": "::9000"}
    assert _lockout({}, far, GUARD6) == ([], [])
    removed, _ = _lockout(inside, {}, GUARD6)
    assert "dhcp_opnexus_address" in codes(removed), "a delete is judged by the range it removes"
    # the old reading of "::1000" as an address named an address nobody has: it never matched, so it could never warn
    assert dhcp._spans("dhcp_range", inside, GUARD6["v6_networks"])[0][0] == ipaddress.ip_address("2001:db8:1:2::")


def test_a_constructor_range_with_no_readable_prefix_is_the_strict_side_when_opnexus_comes_over_ipv6():
    side = {"constructor": "opt1", "start_addr": "::1000", "end_addr": "::2000"}
    no_prefix = {**GUARD6, "v6_networks": {}}
    assert codes(_lockout({}, side, no_prefix)[0]) == ["dhcp_opnexus_address_unknown"]
    assert codes(_lockout({}, side, {k: v for k, v in GUARD6.items() if k != "v6_networks"})[0]) == ["dhcp_opnexus_address_unknown"]
    over_v4 = {**no_prefix, "own": ipaddress.ip_address("192.0.2.10"), "managed": []}
    assert _lockout({}, side, over_v4) == ([], []), "an IPv4 address cannot be in an IPv6 range"
    plain = {"start_addr": "2001:db8:1:2::10", "end_addr": "2001:db8:1:2::90"}
    assert codes(_lockout({}, plain, GUARD6)[0]) == ["dhcp_opnexus_address"], "a plain IPv6 range needs no prefix: ::77 is inside ::10-::90"
    assert _lockout({}, {"start_addr": "2001:db8:9::10", "end_addr": "2001:db8:9::90"}, no_prefix) == ([], [])


# ── through the API ───────────────────────────────────────────────────────────────────────────────────────────────────────────

OPT1_INFO = copy.deepcopy(LAN_INFO)
OPT1_INFO["rows"][2]["ipv6"] = [{"ipaddr": "2001:db8:1:2::1/64"}]
RANGE = {"interface": "opt1", "start_addr": "::1000", "end_addr": "::2000", "constructor": "opt1", "ra_mode": "ra-names,slaac", "ra_interval": "10", "ra_router_lifetime": "30"}


def _route(respx_mock, name, pattern, response):
    """One named route per read: a second call of ``_reads`` on the same mock sets the answer anew (a host can be registered once per URL only)."""
    try:
        route = respx_mock.routes[name]
    except KeyError:
        route = respx_mock.get(pattern[1:], name=name) if pattern.startswith("=") else respx_mock.get(url__regex=pattern, name=name)
    route.mock(return_value=response)
    return route


def _reads(respx_mock, *, kea6="0", radvd=(), services=(), stopped=(), enable_ra="1", listen=("lan", "opt1"), base=MGMT):
    """The reads of the IPv6 rules: Kea DHCPv6, radvd, the service list, the dnsmasq switch ``dhcp.enable_ra``. The inventory reads Kea DHCPv6 and
    radvd too: only the service list and the dnsmasq switch are reads of the IPv6 rules alone."""
    answer = copy.deepcopy(fx.load("kea_dhcpv6_get"))
    answer["dhcpv6"]["general"]["enabled"] = kea6
    _route(respx_mock, "v6-kea", rf"{base}/api/kea/dhcpv6/get", httpx.Response(200, json=answer))
    _route(respx_mock, "v6-radvd", rf"{base}/api/radvd/settings/searchEntry", httpx.Response(200, json={"rows": [
        {"uuid": f"r{i}", "enabled": enabled, "interface": name} for i, (name, enabled) in enumerate(radvd)]}))
    _route(respx_mock, "v6-services", rf"{base}/api/core/service/search", httpx.Response(200, json={"rows": [{"id": s, "name": s, "running": 1} for s in services] + [{"id": s, "name": s, "running": 0} for s in stopped]}))
    settings = copy.deepcopy(fx.load("dnsmasq_settings_get"))
    settings["dnsmasq"]["dhcp"]["enable_ra"] = enable_ra
    # the interface list of dnsmasq (`interface`): the fixture listens on lan only; these tests put their ranges on opt1, so opt1 listens too unless a test says otherwise
    settings["dnsmasq"]["interface"] = {i: {"value": i.upper(), "selected": 1 if i in listen else 0} for i in ("lan", "wan", "opt1")}
    _route(respx_mock, "v6-settings", f"={base}/api/dnsmasq/settings/get", httpx.Response(200, json=settings))
    _route(respx_mock, "v6-ranges", rf"{base}/api/dnsmasq/settings/searchRange", httpx.Response(200, json=fx.load("dnsmasq_search_range")))      # the list of the objects


async def _env(client, respx_mock, tag, host_id=None, **reads):
    """A registered firewall with IPv6 on opt1 and the reads; ``host_id``: the same firewall again with other answers."""
    if host_id is None:
        host_id = await _setup(client, respx_mock, f"fw-v6-{tag}", info=OPT1_INFO, **{"/interfaces/assignment/searchItem": httpx.Response(200, json=LAN_ASSIGN)})
    _reads(respx_mock, **reads)
    return host_id


def _node(**fields):
    """The answer of ``getRange`` for an object with these fields (the selects as the firewall sends them)."""
    node = {k: v for k, v in fields.items() if k not in ("interface", "constructor", "ra_mode", "mode")}
    for name in ("interface", "constructor"):
        node[name] = {"": {"value": "None", "selected": 0 if fields.get(name) else 1}, **{i: {"value": i.upper(), "selected": 1 if fields.get(name) == i else 0} for i in ("lan", "opt1")}}
    for name, options in (("ra_mode", v6.RA_MODES), ("mode", v6.MODES)):
        chosen = set(v6.tokens(fields.get(name)))
        node[name] = {o: {"value": o, "selected": 1 if o in chosen else 0} for o in options}
    return node


@pytest.mark.asyncio
async def test_a_range_with_ra_fields_is_added_and_read_back_in_the_order_of_the_firewall(client, respx_mock):
    host_id = await _env(client, respx_mock, "a1")
    _backup(respx_mock)
    add = respx_mock.post(_url("/dnsmasq/settings/addRange")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dr6"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    # the firewall reads the two modes back in the order of its model (slaac before ra-names) whatever the order they were sent in
    _item(respx_mock, "/dnsmasq/settings/getRange/dr6", "range", _node(**{**RANGE, "ra_mode": "slaac,ra-names"}))
    change = {"kind": "dhcp_range", "action": "add", "fields": {**RANGE, "ra_mode": "slaac, ra-names"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["can_execute"] is True and plan["blocks"] == [] and plan["risks"] == [], plan
    assert {c["field"]: c["after"] for c in plan["changes"]}["ra_mode"] == "slaac,ra-names"
    # the one warning that always comes for a new RA range on this fixture: no DHCP option 23 -> the firewall becomes the DNS server of the clients
    assert "dnsmasq_ra_rdnss_firewall" in codes(plan["warnings"])
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    sent = add.calls.last.request.read()
    assert b'"ra_mode":"slaac,ra-names"' in sent.replace(b" ", b"") and b'"ra_router_lifetime":"30"' in sent.replace(b" ", b"") and b'"constructor":"opt1"' in sent.replace(b" ", b"")
    started = (await _audit(host_id))[0]
    assert started.details["after"]["ra_mode"] == "slaac,ra-names" and started.details["after"]["constructor"] == "opt1"


@pytest.mark.asyncio
async def test_a_new_ipv6_range_next_to_kea_dhcpv6_is_blocked_and_nothing_is_written(client, respx_mock):
    host_id = await _env(client, respx_mock, "a2", kea6="1")
    add = respx_mock.post(_url("/dnsmasq/settings/addRange")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dr6"}))
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=RANGE)).json()
    assert codes(plan["blocks"]) == ["dnsmasq_v6_with_kea6"] and plan["can_execute"] is False
    done = await _execute(client, host_id, plan["token"], kind="dhcp_range", action="add", fields=RANGE)
    assert done.status_code >= 400 and not add.called, "the block holds at the execute step too"
    off = await _env(client, respx_mock, "a2b", host_id, kea6="0")
    assert (await _preview(client, off, kind="dhcp_range", action="add", fields=RANGE)).json()["blocks"] == []


@pytest.mark.asyncio
async def test_a_radvd_entry_on_the_interface_asks_for_a_confirmation(client, respx_mock):
    host_id = await _env(client, respx_mock, "a3", radvd=[("opt1", "1"), ("lan", "1")])
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=RANGE)).json()
    assert codes(plan["risks"]) == ["dnsmasq_ra_with_radvd"] and plan["requires_acknowledgement"] is True and plan["can_execute"] is True
    assert plan["risks"][0]["params"] == {"interface": "opt1"}
    quiet = await _env(client, respx_mock, "a3b", host_id, radvd=[("opt1", "0")])
    assert (await _preview(client, quiet, kind="dhcp_range", action="add", fields=RANGE)).json()["risks"] == [], "a disabled entry sends nothing"


@pytest.mark.asyncio
async def test_isc_dhcpv6_and_unreadable_state_are_risks(client, respx_mock):
    host_id = await _env(client, respx_mock, "a4", services=("dhcpd6", "radvd"))
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=RANGE)).json()
    assert "dnsmasq_v6_with_isc6" in codes(plan["risks"]) and plan["blocks"] == []
    await _env(client, respx_mock, "a4b", host_id)
    respx_mock.routes["v6-kea"].mock(return_value=httpx.Response(403, json={}))
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=RANGE)).json()
    assert "dnsmasq_v6_state_unknown" in codes(plan["risks"]) and plan["blocks"] == []


@pytest.mark.asyncio
async def test_dhcpd6_that_is_listed_but_not_running_is_no_evidence_of_an_isc_server(client, respx_mock):
    """Live test A, F6: the plugin lists `dhcpd6` for an interface of the type "Track Interface" too, `running: 0`, with no ISC DHCPv6 server set up."""
    host_id = await _env(client, respx_mock, "a4c", stopped=("dhcpd6",))
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=RANGE)).json()
    assert "dnsmasq_v6_with_isc6" not in codes(plan["risks"]) and "dnsmasq_v6_state_unknown" not in codes(plan["risks"]), plan["risks"]
    await _env(client, respx_mock, "a4d", host_id, services=("dhcpd6",))
    assert "dnsmasq_v6_with_isc6" in codes((await _preview(client, host_id, kind="dhcp_range", action="add", fields=RANGE)).json()["risks"])


@pytest.mark.asyncio
async def test_a_range_outside_the_dnsmasq_interface_list_asks_for_a_confirmation_for_ipv6_and_ipv4(client, respx_mock):
    """Live test A, F3: dnsmasq listened on `lan` only; the range on the new interface sent no router advertisement at all and the preview said nothing."""
    host_id = await _env(client, respx_mock, "a7", listen=("lan",))
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=RANGE)).json()
    assert "dnsmasq_range_interface_not_listened" in codes(plan["risks"]) and plan["requires_acknowledgement"] is True and plan["can_execute"] is True
    assert [r["params"] for r in plan["risks"] if r["code"] == "dnsmasq_range_interface_not_listened"] == [{"interface": "opt1"}]
    v4 = {"interface": "opt1", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20", "subnet_mask": "255.255.255.0"}
    plan4 = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=v4)).json()
    assert "dnsmasq_range_interface_not_listened" in codes(plan4["risks"]), plan4
    # the interface is in the list, or the list is empty (= all interfaces): quiet
    await _env(client, respx_mock, "a7b", host_id, listen=("lan", "opt1"))
    assert "dnsmasq_range_interface_not_listened" not in codes((await _preview(client, host_id, kind="dhcp_range", action="add", fields=v4)).json()["risks"])
    await _env(client, respx_mock, "a7c", host_id, listen=())
    assert "dnsmasq_range_interface_not_listened" not in codes((await _preview(client, host_id, kind="dhcp_range", action="add", fields=RANGE)).json()["risks"])
    # the list cannot be read: no verdict (no risk is invented)
    await _env(client, respx_mock, "a7d", host_id, listen=("lan",))
    respx_mock.routes["v6-settings"].mock(return_value=httpx.Response(403, json={}))
    unreadable = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=v4)).json()
    assert "dnsmasq_range_interface_not_listened" not in codes(unreadable["risks"])


@pytest.mark.asyncio
async def test_an_invalid_value_is_a_422_before_anything_is_read(client, respx_mock):
    host_id = await _env(client, respx_mock, "a5")
    kea = respx_mock.routes["v6-services"]      # a read of the IPv6 rules only (the inventory reads Kea DHCPv6 and radvd anyway)
    for fields, field in (({**RANGE, "ra_mode": "slaac,off-link"}, "ra_mode"), ({**RANGE, "ra_mtu": "100"}, "ra_mtu"), ({**RANGE, "ra_router_lifetime": "5"}, "ra_router_lifetime"),
                          ({**RANGE, "start_addr": "2001:db8::1"}, "start_addr"), ({**RANGE, "interface": ""}, "interface")):
        kea.calls.reset()
        resp = await _preview(client, host_id, kind="dhcp_range", action="add", fields=fields)
        assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == field, (fields, resp.text)
        assert not kea.calls.called


@pytest.mark.asyncio
async def test_an_edit_that_turns_the_router_lifetime_to_zero_is_a_risk_and_other_edits_read_nothing(client, respx_mock):
    host_id = await _env(client, respx_mock, "a6")
    existing = _node(**{**RANGE, "ra_mode": "slaac", "ra_interval": "", "ra_router_lifetime": "", "description": "v6 lan"})
    _item(respx_mock, "/dnsmasq/settings/getRange/dr6", "range", existing)
    kea = respx_mock.routes["v6-services"]
    plan = (await _preview(client, host_id, kind="dhcp_range", action="set", uuid="dr6", fields={"ra_router_lifetime": "0"})).json()
    assert codes(plan["risks"]) == ["dnsmasq_ra_router_lifetime_zero"] and plan["requires_acknowledgement"] is True
    assert kea.calls.called, "the edit of an RA field reads the IPv6 state"
    read_before = len(kea.calls)      # the count, not calls.reset(): the list of this respx version keeps the call of the first preview
    plain = (await _preview(client, host_id, kind="dhcp_range", action="set", uuid="dr6", fields={"description": "new"})).json()
    assert plain["risks"] == [] and not [c for c in codes(plain["warnings"]) if c.startswith("dnsmasq_ra") or c.startswith("dnsmasq_v6")]
    assert len(kea.calls) == read_before, "an edit of the description reads none of the IPv6 state"
    mode = (await _preview(client, host_id, kind="dhcp_range", action="set", uuid="dr6", fields={"ra_mode": "ra-only"})).json()
    assert codes(mode["risks"]) == ["dnsmasq_ra_mode_change"] and mode["risks"][0]["params"] == {"before": "slaac", "after": "ra-only"}


@pytest.mark.asyncio
async def test_a_constructor_range_over_the_address_of_opnexus_asks_for_a_confirmation(client, respx_mock, opnexus_seen):
    host_id = await _env(client, respx_mock, "a7")
    opnexus_seen["address"] = "2001:db8:1:2::77"
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields={**RANGE, "start_addr": "::0", "end_addr": "::ffff"})).json()
    assert "dhcp_opnexus_address" in codes(plan["risks"]), "the real span is the prefix of opt1 plus ::0-::ffff"
    far = (await _preview(client, host_id, kind="dhcp_range", action="add", fields={**RANGE, "start_addr": "::1000", "end_addr": "::2000"})).json()
    assert "dhcp_opnexus_address" not in codes(far["risks"])


@pytest.mark.asyncio
async def test_the_inventory_and_the_list_carry_the_constructor_and_the_ra_modes(client, respx_mock):
    host_id = await _env(client, respx_mock, "a8")
    data = (await client.get(f"/api/hosts/{host_id}/network")).json()
    v6_row = next(r for r in data["dhcp_ranges"] if r["start_addr"] == "::1000")
    assert (v6_row["constructor"], v6_row["ra_mode"]) == ("lan", "slaac")
    v4_row = next(r for r in data["dhcp_ranges"] if r["start_addr"] == "198.51.100.41")
    assert (v4_row["constructor"], v4_row["ra_mode"]) == ("", "")
    listed = (await client.get(f"/api/hosts/{host_id}/network/objects/dhcp_range")).json()
    assert listed["columns"][-2:] == ["ra_mode", "description"]
    assert next(r for r in listed["rows"] if r["start_addr"] == "::1000")["ra_mode"] == "slaac"


@pytest.mark.asyncio
async def test_a_batch_row_is_judged_by_the_same_rules(client, respx_mock):
    host_id = await _env(client, respx_mock, "a9")
    rows = [{"kind": "dhcp_range", "action": "add", "fields": RANGE},
            {"kind": "dhcp_range", "action": "add", "fields": {**RANGE, "ra_mode": "slaac,off-link"}},
            {"kind": "dhcp_range", "action": "add", "fields": {**RANGE, "start_addr": "::3000", "end_addr": "::4000", "ra_router_lifetime": "0"}}]
    resp = await client.post(f"/api/hosts/{host_id}/network/batches/preview", json={"items": rows})
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert [r["verdict"] for r in plan["rows"]] == ["new", "error", "new"], plan["rows"]
    assert plan["rows"][1]["error"]["code"] == "NETWORK_FIELD_INVALID" and plan["rows"][1]["error"]["params"]["field"] == "ra_mode"
    assert "dnsmasq_ra_router_lifetime_zero" in [r["code"] for r in plan["rows"][2]["risks"]]
