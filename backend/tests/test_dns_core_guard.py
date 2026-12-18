"""Who uses this firewall as a DNS server (1.46 S3-1): the pure calculation of services/dns_core_guard.py on hand-made inputs.

The firewall of the lab is the model: Unbound answers on port 53 on every interface, dnsmasq gives DHCP on LAN and answers DNS on port 53053 (Unbound forwards its
default domain to it), as `test-fw-1` / `test-fw-3` are configured (fixtures dnsmasq_settings_get, unbound_search_forward). The route and the firewall reads are
tested in test_dns_core_route.py."""
import json
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app.schemas.dhcp import (
    DhcpMore, DhcpServices, DhcpServiceState, IscConfig, IscInterface, MoreDdnsSection, MoreDnsmasqRa, MoreDnsmasqRaSection, MoreKeaV6Section, MoreKeaV6Subnet,
    MoreRa, MoreRaSection, MoreRelaySection, MoreV4DdnsSection,
)
from app.schemas.dns import DnsForward, DnsHostAlias, DnsmasqDns, DnsOverride, DnsSettings, HostDns
from app.schemas.dns_core import CoreDnsmasq, CoreSelf, CoreUnbound
from app.schemas.network import HostNetwork, NetAddress, NetDhcpHost, NetDhcpRange, NetDnsForward, NetInterface, NetKeaSubnet, NetVip
from app.services import dns_core_guard as guard
from app.services.dns_core_guard import Inputs, compute

HOST = uuid.uuid4()
LAN, OPT1 = "192.168.1.1/24", "10.0.3.1/24"


def iface(ident, cidr=None, label=None, **kw) -> NetInterface:
    addresses = [NetAddress(address=cidr)] if cidr else []
    base = dict(device=f"vtnet_{ident}", identifier=ident, description=label or ident.upper(), status="up", enabled=True, is_physical=True, mtu=None, mac=None,
                media=None, vlan_tag=None, vlan_parent=None, ipv4_type="Static IPv4", ipv6_type=None, addresses=addresses)
    return NetInterface(**{**base, **kw})


def net(*interfaces, **over) -> HostNetwork:
    data = dict(host_id="x", host_name="fw", interfaces=list(interfaces), vlans=[], vips=[], gateways=[], routes=[], management_device=None,
                can_configure_interfaces=True, unavailable=[])
    return HostNetwork(**{**data, **over})


def rng(interface, start="192.168.1.100", end="192.168.1.200") -> NetDhcpRange:
    return NetDhcpRange(uuid=str(uuid.uuid4()), interface=interface, start_addr=start, end_addr=end, subnet_mask="", lease_time="", domain="", nosync=False, description="")


def dns_of(unbound=(True, 53, []), dnsmasq=(True, 53053, ["lan"], []), forwards=(), overrides=(), unavailable=()) -> HostDns:
    settings = DnsSettings(enabled=unbound[0], port=unbound[1], active_interfaces=list(unbound[2]), outgoing_interfaces=[]) if unbound else None
    masq = DnsmasqDns(enabled=dnsmasq[0], port=dnsmasq[1], interfaces=dnsmasq[2], no_dhcp_interfaces=dnsmasq[3]) if dnsmasq else None
    return HostDns(host_id=HOST, host_name="fw", settings=settings, dnsmasq=masq, forwards=list(forwards), overrides=list(overrides), unavailable=list(unavailable),
                   fetched_at=datetime(2026, 12, 16, tzinfo=timezone.utc))


def state(installed=True, enabled=False) -> DhcpServiceState:
    return DhcpServiceState(installed=installed, enabled=enabled, running=enabled)


def services(dnsmasq=True, kea=False, isc=False) -> DhcpServices:
    d, k, i = state(True, dnsmasq), state(True, kea), state(isc, isc)
    return DhcpServices(backend="dnsmasq", dnsmasq=d, kea=k, isc=i)


def more(ra=(), kea6=None, dnsmasq_ra=()) -> DhcpMore:
    unavailable = dict(status="unavailable")
    return DhcpMore(
        host_id="x", ra=MoreRaSection(status="ok", rows=list(ra)), relay=MoreRelaySection(**unavailable),
        kea_v6=MoreKeaV6Section(status="ok", enabled=True, subnets=list(kea6)) if kea6 is not None else MoreKeaV6Section(**unavailable),
        kea_ddns=MoreDdnsSection(**unavailable), kea_v4_ddns=MoreV4DdnsSection(**unavailable),
        dnsmasq_ra=MoreDnsmasqRaSection(status="ok", rows=list(dnsmasq_ra)))


def lab(**over) -> Inputs:
    """The lab: LAN 192.168.1.1/24 with a dnsmasq range, OPT1 10.0.3.1/24 without DHCP; Unbound on 53 everywhere, dnsmasq DNS on 53053 on LAN."""
    base = dict(host_id=HOST, host_name="fw", cluster_name=None, net=net(iface("lan", LAN), iface("opt1", OPT1, "Guests"), dhcp_ranges=[rng("lan")]), dns=dns_of(),
                services=services(), options=[], domains=[], more=more())
    return Inputs(**{**base, **over})


def row(usage, ident):
    return next(r for r in usage.interfaces if r.identifier == ident)


def gives(usage, ident):
    return [(g.source, g.family, g.target, g.automatic) for g in row(usage, ident).gives]


def option(**kw):
    return {"type": "set", "option": "6", "option6": "", "interface": "", "tag": "", "value": "", **kw}


# ── who answers on port 53 ────────────────────────────────────────────────────────────────────────────────────────────

def test_unbound_answers_where_it_listens_and_always_on_the_loopback():
    everywhere = CoreUnbound(enabled=True, port=53)
    assert guard.unbound_serves(everywhere, "lan") and guard.unbound_serves(everywhere, "opt1")
    limited = CoreUnbound(enabled=True, port=53, interfaces=["opt1"])
    assert guard.unbound_serves(limited, "opt1") and not guard.unbound_serves(limited, "lan")
    assert guard.unbound_serves(limited, None, loopback=True)          # lo0 is bound whenever Unbound has a list (unbound.inc, core 26.7.10)
    assert not guard.unbound_serves(CoreUnbound(enabled=False, port=53), "lan") and not guard.unbound_serves(None, "lan")
    assert not guard.unbound_serves(CoreUnbound(enabled=True, port=5353), "lan") and guard.unbound_serves(CoreUnbound(enabled=True, port=5353), "lan", 5353)


def test_dnsmasq_dns_port_empty_is_53_and_zero_is_no_dns():
    assert guard.dnsmasq_serves(CoreDnsmasq(enabled=True, port=None, dns_port=53), "lan")
    assert not guard.dnsmasq_serves(CoreDnsmasq(enabled=True, port=0, dns_port=0), "lan")           # port 0: DHCP stays, DNS is off
    assert not guard.dnsmasq_serves(CoreDnsmasq(enabled=True, port=53053, dns_port=53053), "lan")   # not on 53
    assert guard.dnsmasq_serves(CoreDnsmasq(enabled=True, port=53053, dns_port=53053), "lan", 53053)
    assert not guard.dnsmasq_serves(CoreDnsmasq(enabled=False, port=None, dns_port=53), "lan")
    limited = CoreDnsmasq(enabled=True, port=None, dns_port=53, interfaces=["lan"])
    assert guard.dnsmasq_serves(limited, "lan") and not guard.dnsmasq_serves(limited, "opt1") and guard.dnsmasq_serves(limited, None, loopback=True)


def test_dns_port_of_dnsmasq_is_computed_from_port_and_never_a_switch():
    dns = guard.state_dnsmasq(dns_of(dnsmasq=(True, None, [], [])))
    assert (dns.port, dns.dns_port) == (None, 53)
    assert guard.state_dnsmasq(dns_of(dnsmasq=(True, 5300, [], []))).dns_port == 5300


# ── what the lab shows ───────────────────────────────────────────────────────────────────────────────────────────────

def test_the_lab_dnsmasq_tells_lan_clients_to_use_the_firewall_and_unbound_answers():
    u = compute(lab())
    assert gives(u, "lan") == [("dnsmasq", "v4", "firewall", True)]
    assert [(a.service, a.port) for a in row(u, "lan").answers] == [("unbound", 53)]
    assert [(a.service, a.port) for a in row(u, "lan").other_ports] == [("dnsmasq", 53053)]
    assert row(u, "lan").told_but_unserved is False
    assert row(u, "opt1").gives == [] and row(u, "opt1").told_but_unserved is False
    assert (u.counts.interfaces, u.counts.told_firewall, u.counts.answering, u.counts.told_but_unserved) == (2, 1, 2, 0)


def test_unbound_off_leaves_the_lan_clients_told_to_use_a_firewall_that_does_not_answer():
    u = compute(lab(dns=dns_of(unbound=(False, 53, []))))
    assert row(u, "lan").answers == [] and row(u, "lan").told_but_unserved is True
    assert u.counts.told_but_unserved == 1 and u.counts.answering == 0


def test_unbound_limited_to_another_interface_cuts_lan_but_not_the_firewall_itself():
    u = compute(lab(dns=dns_of(unbound=(True, 53, ["opt1"]))))
    assert row(u, "lan").told_but_unserved is True and row(u, "opt1").answers
    assert [a.service for a in u.loopback_answers] == ["unbound"]


def test_unbound_on_another_port_is_listed_as_not_answering_on_53():
    u = compute(lab(dns=dns_of(unbound=(True, 5353, []))))
    assert row(u, "lan").answers == [] and [(a.service, a.port) for a in row(u, "lan").other_ports] == [("unbound", 5353), ("dnsmasq", 53053)]
    assert row(u, "lan").told_but_unserved is True


def test_dnsmasq_taking_port_53_answers_where_unbound_left():
    u = compute(lab(dns=dns_of(unbound=(False, 53, []), dnsmasq=(True, None, [], []))))
    assert [a.service for a in row(u, "lan").answers] == ["dnsmasq"] and row(u, "lan").told_but_unserved is False


def test_when_one_of_the_two_services_could_not_be_read_nobody_is_said_to_be_missing():
    u = compute(lab(dns=dns_of(unbound=(False, 53, []), dnsmasq=None)))
    assert row(u, "lan").told_but_unserved is False
    u = compute(lab(dns=None, unread=["dns"]))
    assert u.unbound is None and u.dnsmasq is None and "dns" in u.unread and row(u, "lan").told_but_unserved is False


def test_dnsmasq_dhcp_excluded_or_not_listening_gives_no_dns_to_that_interface():
    u = compute(lab(dns=dns_of(dnsmasq=(True, 53053, [], ["lan"]))))
    assert row(u, "lan").gives == [] and row(u, "lan").dhcp_excluded is True
    u = compute(lab(dns=dns_of(dnsmasq=(True, 53053, ["opt1"], []))))
    assert row(u, "lan").gives == []                          # dnsmasq does not listen on lan at all: no DHCP there either
    assert compute(lab(services=services(dnsmasq=False))).interfaces[0].gives == []


def test_loopback_forwards_name_who_answers_at_the_target():
    forward = NetDnsForward(uuid="f", kind="forward", enabled=True, domain="internal", server="127.0.0.1", port="53053", verify="", description="")
    u = compute(lab(net=net(iface("lan", LAN), dhcp_ranges=[rng("lan")], dns_forwards=[forward])))
    assert [(f.origin, f.server, f.port, f.served_by) for f in u.loopback_forwards] == [("unbound", "127.0.0.1", 53053, "dnsmasq")]
    gone = compute(lab(net=net(iface("lan", LAN), dns_forwards=[forward]), dns=dns_of(dnsmasq=(False, 53053, [], []))))
    assert gone.loopback_forwards[0].served_by == "nobody"
    moved = compute(lab(net=net(iface("lan", LAN), dns_forwards=[forward]), dns=dns_of(dnsmasq=(True, 5300, [], []))))
    assert moved.loopback_forwards[0].served_by == "nobody"          # dnsmasq no longer on 53053
    other = NetDnsForward(uuid="g", kind="forward", enabled=True, domain="", server="9.9.9.9", port="53", verify="", description="")
    off = NetDnsForward(uuid="h", kind="forward", enabled=False, domain="", server="127.0.0.1", port="53053", verify="", description="")
    assert compute(lab(net=net(iface("lan", LAN), dns_forwards=[other, off]))).loopback_forwards == []


def test_a_forward_to_an_own_interface_address_is_found_and_a_dnsmasq_domain_override_too():
    own = NetDnsForward(uuid="f", kind="dot", enabled=True, domain="", server="192.168.1.1", port="", verify="x", description="")
    u = compute(lab(net=net(iface("lan", LAN), dns_forwards=[own]), domains=[{"domain": "corp.example.test", "ip": "127.0.0.1", "port": ""}, {"domain": "x", "ip": "8.8.8.8"}]))
    assert [(f.origin, f.server, f.port, f.served_by) for f in u.loopback_forwards] == [("unbound", "192.168.1.1", 853, "nobody"), ("dnsmasq", "127.0.0.1", 53, "unbound")]


# ── own DHCP options ─────────────────────────────────────────────────────────────────────────────────────────────────

def test_an_own_option_6_replaces_the_default_and_the_interface_one_beats_the_general_one():
    other = [option(value="192.0.2.53,192.0.2.54")]
    assert guard.dnsmasq_option_servers(other, "lan", v6=False) == (["192.0.2.53", "192.0.2.54"], False)
    assert guard.dnsmasq_option_servers([], "lan", v6=False) == (None, False)
    both = [option(value="192.0.2.53"), option(interface="lan", value="192.168.1.1")]
    assert guard.dnsmasq_option_servers(both, "lan", v6=False)[0] == ["192.168.1.1"]
    assert guard.dnsmasq_option_servers(both, "opt1", v6=False)[0] == ["192.0.2.53"]
    tagged = [option(tag="pxe", value="192.0.2.53")]
    assert guard.dnsmasq_option_servers(tagged, "lan", v6=False) == (None, True)         # applies to some clients only: not judged, reported
    v6 = [option(option="", option6="23", value="[2001:db8::53]")]
    assert guard.dnsmasq_option_servers(v6, "lan", v6=True)[0] == ["2001:db8::53"] and guard.dnsmasq_option_servers(v6, "lan", v6=False)[0] is None
    assert guard.dnsmasq_option_servers([{**option(value="x"), "type": "match"}], "lan", v6=False)[0] is None


def test_clients_told_another_server_do_not_count_as_using_the_firewall():
    u = compute(lab(options=[option(value="192.0.2.53")]))
    assert gives(u, "lan") == [("dnsmasq", "v4", "other", False)] and u.counts.told_firewall == 0
    u = compute(lab(options=[option(value="192.168.1.1")]))
    assert gives(u, "lan") == [("dnsmasq", "v4", "firewall", False)]           # naming the firewall by its address is using it
    u = compute(lab(options=[option(value="0.0.0.0")]))
    assert gives(u, "lan") == [("dnsmasq", "v4", "firewall", False)]
    u = compute(lab(options=[option()]))
    assert gives(u, "lan") == [("dnsmasq", "v4", "none", False)]               # option 6 without a value: no DNS server is sent
    assert gives(compute(lab(options=None, unread=["dnsmasq_options"])), "lan") == [("dnsmasq", "v4", "unknown", False)]


def test_dnsmasq_ipv6_range_gives_the_firewall_through_option_6_23_by_default():
    v6 = rng("opt1", "2001:db8:3::1000", "2001:db8:3::2000")
    everywhere = dns_of(dnsmasq=(True, 53053, [], []))
    u = compute(lab(net=net(iface("lan", LAN), iface("opt1", OPT1, "Guests"), dhcp_ranges=[rng("lan"), v6]), dns=everywhere))
    assert gives(u, "opt1") == [("dnsmasq6", "v6", "firewall", True)]
    u = compute(lab(net=net(iface("lan", LAN), iface("opt1", OPT1), dhcp_ranges=[v6]), dns=everywhere, options=[option(option="", option6="23", value="2001:db8::53")]))
    assert gives(u, "opt1") == [("dnsmasq6", "v6", "other", False)]


def test_a_constructor_range_takes_its_interface_from_the_router_advertisement_view():
    constructor = rng("", "::1000", "::2000")
    ra = MoreDnsmasqRa(interface="", start_addr="::1000", end_addr="::2000", constructor="Guests", ra_mode="slaac")
    u = compute(lab(net=net(iface("lan", LAN), iface("opt1", OPT1, "Guests"), dhcp_ranges=[constructor]), more=more(dnsmasq_ra=[ra]),
                       dns=dns_of(dnsmasq=(True, 53053, [], []))))
    assert gives(u, "opt1") == [("dnsmasq6", "v6", "firewall", True)] and gives(u, "lan") == []


# ── Kea, ISC, radvd ──────────────────────────────────────────────────────────────────────────────────────────────────

def kea(subnet="192.168.1.0/24", servers="", auto=None) -> NetKeaSubnet:
    return NetKeaSubnet(uuid=str(uuid.uuid4()), subnet=subnet, pools="", routers="", dns_servers=servers, description="", option_data_autocollect=auto)


def test_kea_collecting_options_automatically_hands_out_the_firewall_whatever_answers():
    u = compute(lab(services=services(dnsmasq=False, kea=True), net=net(iface("lan", LAN), kea_subnets=[kea(auto=True)]), dns=dns_of(unbound=(False, 53, []))))
    assert gives(u, "lan") == [("kea", "v4", "firewall", True)] and row(u, "lan").told_but_unserved is True


@pytest.mark.parametrize("servers,auto,target", [("192.168.1.1", False, "firewall"), ("192.0.2.53", False, "other"), ("", False, "none"), ("", None, "unknown"),
                                                  ("192.0.2.53, 192.168.1.1", None, "firewall")])
def test_kea_subnet_with_servers_entered(servers, auto, target):
    u = compute(lab(services=services(dnsmasq=False, kea=True), net=net(iface("lan", LAN), kea_subnets=[kea(servers=servers, auto=auto)])))
    assert gives(u, "lan")[0][:3] == ("kea", "v4", target)


def test_kea_that_is_off_or_has_a_subnet_without_an_interface_adds_nothing():
    assert compute(lab(services=services(dnsmasq=False, kea=False), net=net(iface("lan", LAN), kea_subnets=[kea(auto=True)]))).interfaces[0].gives == []
    assert compute(lab(services=services(dnsmasq=False, kea=True), net=net(iface("lan", LAN), kea_subnets=[kea("172.16.0.0/24", auto=True)]))).interfaces[0].gives == []


def test_kea_dhcpv6_is_listed_but_its_dns_option_is_not_judged():
    sub = MoreKeaV6Subnet(subnet="2001:db8:1::/64", interface="LAN")
    u = compute(lab(services=services(dnsmasq=False), more=more(kea6=[sub])))
    assert gives(u, "lan") == [("kea6", "v6", "unknown", False)]


def isc(dns=(), enabled=True, ident="lan") -> IscConfig:
    return IscConfig(interfaces=[IscInterface(if_=ident, enabled=enabled, range_from="192.168.1.50", range_to="192.168.1.60", default_lease=None, max_lease=None,
                                              domain="", dns_servers=list(dns), gateway="", staticmaps=[])])


def test_isc_without_an_entry_follows_the_firewall_only_while_something_answers_on_53():
    on = compute(lab(services=services(dnsmasq=False, isc=True), isc=isc()))
    assert gives(on, "lan") == [("isc", "v4", "firewall", True)]
    off = compute(lab(services=services(dnsmasq=False, isc=True), isc=isc(), dns=dns_of(unbound=(False, 53, []), dnsmasq=(True, 53053, [], []))))
    assert gives(off, "lan") == [("isc", "v4", "system", True)] and row(off, "lan").told_but_unserved is False       # ISC then hands out the system servers
    assert gives(compute(lab(services=services(dnsmasq=False, isc=True), isc=isc(["192.0.2.9"]))), "lan") == [("isc", "v4", "other", False)]
    assert compute(lab(services=services(dnsmasq=False, isc=True), isc=isc(enabled=False))).interfaces[0].gives == []
    assert compute(lab(services=services(dnsmasq=False, isc=True), isc=None, unread=["isc"])).interfaces[0].gives == []


def test_radvd_entry_with_and_without_rdnss():
    auto = MoreRa(enabled=True, interface="LAN", mode="stateless")
    named = MoreRa(enabled=True, interface="lan", rdnss="2001:db8::53", mode="stateless")
    off = MoreRa(enabled=False, interface="LAN", rdnss="2001:db8::53")
    assert gives(compute(lab(services=services(dnsmasq=False), more=more(ra=[auto]))), "lan") == [("radvd", "v6", "firewall", True)]
    assert gives(compute(lab(services=services(dnsmasq=False), more=more(ra=[named]))), "lan") == [("radvd", "v6", "other", False)]
    assert compute(lab(services=services(dnsmasq=False), more=more(ra=[off]))).interfaces[0].gives == []


# ── other firewalls, the firewall itself, OPNexus ───────────────────────────────────────────────────────────────────

def other(name="fw-b", cluster=None):
    return SimpleNamespace(id=uuid.uuid4(), name=name, cluster_name=cluster)


def forward(server, port=53, kind="forward", domain=""):
    return DnsForward(uuid="f", kind=kind, enabled=True, domain=domain, server=server, port=port)


def test_other_managed_firewalls_that_point_at_this_one_are_listed_with_the_answer_it_gives():
    a, b, c = other("fw-a"), other("fw-b", "pair"), other("fw-c")
    inventories = [
        (a, dns_of(forwards=[forward("192.168.1.1", 53, domain="corp")]), None),
        (b, dns_of(forwards=[forward("192.168.1.1", 53053)]), ["10.0.3.1"]),      # port 53053: dnsmasq answers there, on LAN only
        (c, dns_of(forwards=[forward("127.0.0.1", 53), forward("203.0.113.9", 53)]), ["198.51.100.1"]),   # loopback of ITS OWN box, unrelated addresses
    ]
    u = compute(lab(cluster_name="pair", others=inventories, others_unread=2))
    rows = [(o.host_name, o.partner, o.via, o.address, o.port, o.answered, o.domain) for o in u.others]
    assert rows == [("fw-b", True, "forward", "192.168.1.1", 53053, True, ""), ("fw-b", True, "system", "10.0.3.1", 53, True, ""),
                    ("fw-a", False, "forward", "192.168.1.1", 53, True, "corp")]
    assert u.others_unread == 2 and u.counts.other_firewalls == 2


def test_another_firewall_that_uses_this_one_while_nothing_answers_is_marked_unanswered():
    u = compute(lab(dns=dns_of(unbound=(False, 53, []), dnsmasq=(False, 53053, [], [])), others=[(other(), dns_of(forwards=[forward("192.168.1.1")]), None)]))
    assert [o.answered for o in u.others] == [False]


def test_own_resolver_list_and_whether_127_0_0_1_leads_it():
    system = CoreSelf(source="backup", hostname="fw", domain="example.test", system_servers=["9.9.9.9"])
    assert compute(lab(system=system)).firewall_self.local_resolver_first is True
    assert compute(lab(system=system, localhost_off=True)).firewall_self.local_resolver_first is False        # dnslocalhost set
    nobody = compute(lab(system=system, dns=dns_of(unbound=(False, 53, []), dnsmasq=(True, 53053, [], []))))
    assert nobody.firewall_self.local_resolver_first is False
    assert compute(lab()).firewall_self.local_resolver_first is None and compute(lab()).firewall_self.source == "none"


def test_opnexus_by_name_and_by_source_network():
    system = CoreSelf(source="backup", hostname="fw", domain="example.test")
    ov = DnsOverride(uuid="o", hostname="fw-mgmt", domain="example.test", server="192.168.1.1", aliases=[DnsHostAlias(uuid="a", hostname="gw", domain="example.test")])
    named = compute(lab(system=system, base_url_name="gw.example.test", dns=dns_of(overrides=[ov]), source_address="192.168.1.77"))
    assert (named.opnexus.by_name, named.opnexus.name_is_local, named.opnexus.source_network_interface, named.opnexus.source_network_told_firewall) == (True, True, "lan", True)
    assert compute(lab(system=system, base_url_name="fw.example.test")).opnexus.name_is_local is True          # the firewall's own name
    assert compute(lab(system=system, base_url_name="elsewhere.example.org")).opnexus.name_is_local is False
    assert compute(lab(system=system, base_url_name="x.example.org", dns=None)).opnexus.name_is_local is None    # inventory not read: unknown, not "no"
    by_ip = compute(lab(source_address="10.0.3.9"))
    assert by_ip.opnexus.by_name is False and by_ip.opnexus.source_network_interface == "opt1" and by_ip.opnexus.source_network_told_firewall is False
    assert compute(lab(source_address="203.0.113.5")).opnexus.source_network_interface is None


def test_the_result_always_says_what_it_does_not_see_and_never_carries_a_client_or_a_mac():
    host = NetDhcpHost(uuid="h", host="printer", domain="example.test", ip="192.168.1.50", hwaddr="aa:bb:cc:dd:ee:ff", lease_time="", description="")
    u = compute(lab(net=net(iface("lan", LAN), dhcp_ranges=[rng("lan")], dhcp_hosts=[host])))
    assert set(guard.NOT_SEEN) <= set(u.not_seen) and "clients_routed" in u.not_seen and "vpn_push" in u.not_seen and "service_state" in u.not_seen
    text = u.model_dump_json()
    assert "aa:bb:cc" not in text and "192.168.1.50" not in text and "printer" not in text
    assert json.loads(text)["dnsmasq"]["dns_port"] == 53053          # shown, never a switch


def test_interfaces_without_identifier_loopback_and_disabled_are_left_out_and_addresses_are_sorted_and_marked():
    rows = guard.interface_rows(net(
        iface("lan", LAN, ipv6_type="SLAAC", addresses=[NetAddress(address=LAN), NetAddress(address="2001:db8::1/64"), NetAddress(address="fe80::1%vtnet0/64"),
                                                         NetAddress(address="192.168.1.2/32", vhid="5")]),
        iface("lo0", "127.0.0.1/8", device="lo0"), iface("opt9", None, identifier=None), iface("opt2", "10.9.0.1/24", enabled=False),
        vips=[NetVip(uuid="v", interface="lan", interface_label="LAN", mode="ipalias", address="192.168.1.3/24", vhid=None, advbase=None, advskew=None, description="")]))
    assert [r.identifier for r in rows] == ["lan"]
    assert [(a.address, a.kind) for a in rows[0].addresses] == [("192.168.1.1/24", "static"), ("2001:db8::1/64", "dynamic"), ("192.168.1.2/32", "vip"),
                                                                 ("192.168.1.3/24", "vip")]
