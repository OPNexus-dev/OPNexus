"""0.1.19 (Beta 2.1): change type "route" - routing table, management peers, scope."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_guard as G  # noqa: E402
import gc_type_route as RT  # noqa: E402
import gc_types as T  # noqa: E402

# real `netstat -rn -f inet` and `pfctl -ss` lines of test-fw-6 (26.7.10p2)
NETSTAT = """Routing tables

Internet:
Destination        Gateway            Flags         Netif Expire
default            198.18.110.1        UGS          vtnet0
198.18.110.0/24     link#1             U            vtnet0
198.18.110.2        198.18.110.1        UGHS         vtnet0
198.18.110.69       link#3             UHS             lo0
127.0.0.1          link#3             UH              lo0
198.18.102.0/24     link#9             U      vtnet1_vlan1
198.51.100.0/24    198.18.110.61       UGS          vtnet0
"""
STATES = """all tcp 198.18.110.69:22 <- 198.18.110.34:34866       FIN_WAIT_2:FIN_WAIT_2
all tcp 198.18.110.69:22 <- 198.18.110.34:34880       ESTABLISHED:ESTABLISHED
all tcp 198.18.110.69:443 <- 203.0.113.5:50000       ESTABLISHED:ESTABLISHED
all tcp 198.18.110.61:18081 <- 198.18.102.3:41022       ESTABLISHED:ESTABLISHED
"""
# real `netstat -rn -f inet6` of test-fw-6 (link-local part) + the lab ULA route of an IPv6 route test (0.1.42)
NETSTAT6 = """Routing tables

Internet6:
Destination                       Gateway                       Flags         Netif Expire
::1                               link#3                        UHS             lo0
fe80::%vtnet0/64                  link#1                        U            vtnet0
fe80::200:5eff:fe00:5306%lo0     link#3                        UHS             lo0
fe80::%vtnet1_vlan30/64           link#9                        U      vtnet1_vlan3
2001:db8:5c:30::/64                   link#9                        U      vtnet1_vlan3
2001:db8:5c:99::/64                   2001:db8:5c:30::2                 UGS    vtnet1_vlan3
default                           fe80::1%vtnet0                UGS          vtnet0
"""
GWS = {"WAN_GW": {"gateway": "198.18.110.1", "interface": "wan", "ipprotocol": "inet", "disabled": "0"},
       "LAB_GW": {"gateway": "198.18.110.61", "interface": "wan", "ipprotocol": "inet", "disabled": "0"},
       "OFF_GW": {"gateway": "198.18.110.62", "interface": "wan", "ipprotocol": "inet", "disabled": "1"},
       "DHCP_GW": {"gateway": "dynamic", "interface": "wan", "ipprotocol": "inet", "disabled": "0"},
       "LAB_GW6": {"gateway": "2001:db8:5c:30::2", "interface": "opt2", "ipprotocol": "inet6", "disabled": "0"}}


class _R:
    def __init__(self, out):
        self.stdout, self.returncode = out, 0


@pytest.fixture
def fw(monkeypatch):
    monkeypatch.setattr(RT.C, "sh", lambda *a, **k: _R((NETSTAT6 if "inet6" in a else NETSTAT) if "netstat" in a[0] else STATES if "pfctl" in a[0] else ""))
    monkeypatch.setattr(RT.SH, "context", lambda: {"networks": {"vtnet0": "198.18.110.0/24", "vtnet1_vlan10": "198.18.102.0/24"},
                                                    "groups": {}, "known_ifaces": set()})


def test_the_routing_table_is_read(fw):
    t = RT.routing_table()
    assert t["0.0.0.0/0"]["gateway"] == "198.18.110.1" and t["198.51.100.0/24"]["gateway"] == "198.18.110.61"
    assert t["198.18.110.2/32"]["flags"] == "UGHS" and "Destination" not in t


def test_active_management_connections_are_found(fw):
    assert RT.management_peers() == ["198.18.110.34", "203.0.113.5"]    # established to 22/443 only


def test_kernel_match(fw):
    assert RT.kernel_matches("198.51.100.0/24", "198.18.110.61") and not RT.kernel_matches("198.51.100.0/24", "198.18.110.1")
    assert RT.kernel_matches("198.51.101.0/24", None) and not RT.kernel_matches("198.51.100.0/24", None)


def test_a_documentation_network_via_a_static_gateway_is_in_scope(fw):
    RT.RouteType()._scope({"network": "198.51.100.0/24", "gateway": "LAB_GW", "enabled": "1"}, GWS)


@pytest.mark.parametrize("route, why", [
    ({"network": "0.0.0.0/0", "gateway": "LAB_GW"}, "default route"),
    ({"network": "198.18.110.0/25", "gateway": "LAB_GW"}, "connected network"),
    ({"network": "198.18.100.0/22", "gateway": "LAB_GW"}, "connected network"),
    ({"network": "198.51.100.0/24", "gateway": "NOPE"}, "not configured"),
    ({"network": "198.51.100.0/24", "gateway": "OFF_GW"}, "disabled"),
    ({"network": "198.51.100.0/24", "gateway": "DHCP_GW"}, "no literal address")])
def test_out_of_scope_routes_are_refused(fw, route, why):
    with pytest.raises(T.Refused) as e:
        RT.RouteType()._scope(dict(route, enabled="1"), GWS)
    assert why in e.value.detail, (route, e.value.detail)


def test_a_route_over_an_active_management_connection_needs_the_acknowledgement(fw):
    """0.1.23 (Beta 2.4): not out of scope any more - a management-path reason for the gate."""
    mgmt = RT.RouteType()._scope({"network": "203.0.113.0/24", "gateway": "LAB_GW", "enabled": "1"}, GWS)
    assert mgmt == ["network covers the active management connection from 203.0.113.5"]
    with pytest.raises(T.Refused) as e:
        T.management_gate({}, mgmt)
    assert e.value.code == "management_path" and "acknowledgement" in e.value.detail
    assert T.management_gate({"management_path_ack": True}, mgmt) == {"management_path": {"ack": True, "affected": mgmt}}
    assert T.management_gate({}, []) == {"management_path": None}


SPEC = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "token_sha256": "a" * 64, "window_s": 120, "iface": "vtnet1_vlan10",
        "test_ip": "198.18.102.199", "coverage_fingerprint": "b" * 64}
U = "11111111-2222-4333-8444-555555555555"


def test_the_route_change_is_validated():
    G.validate_spec(dict(SPEC, change={"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}))
    G.validate_spec(dict(SPEC, change={"type": "route", "op": "set", "uuid": U, "route": {"enabled": "0"}}))
    G.validate_spec(dict(SPEC, change={"type": "route", "op": "delete", "uuid": U}))
    for bad in ({"type": "route", "op": "add", "route": {"network": "198.51.100.0/24"}},
                {"type": "route", "op": "add", "route": {"network": "198.51.100.7/24", "gateway": "LAB_GW"}},   # host bits
                {"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW", "x": "1"}},
                {"type": "route", "op": "set", "route": {"enabled": "0"}},
                {"type": "route", "op": "delete", "uuid": U, "route": {"enabled": "0"}}):
        with pytest.raises(T.Refused):
            G.validate_spec(dict(SPEC, change=bad))


def test_the_route_type_is_in_the_catalogue():
    assert T.catalogue()["route"] == {"ops": ["add", "set", "delete"], "version": 1}


def _arm_php(existing):
    def php(*args):
        if args[0] == "gateways":
            return {"status": "ok", "gateways": GWS}
        if args[0] == "list":
            return {"status": "ok", "routes": existing}
        if args[0] == "get":
            return {"status": "ok", "route": {"network": "198.51.101.0/24", "gateway": "LAB_GW", "descr": "x", "enabled": "1"}}
        raise AssertionError(args)
    return php


def test_a_second_route_for_a_network_that_already_has_one_is_refused(fw, monkeypatch):
    """0.1.27 (found by the B5.3 acceptance CS2): the kernel would keep the network after the rollback."""
    existing = {"a6b52ec4-c199-42dd-806d-623ac16c66d6": {"network": "198.51.100.0/24", "gateway": "LAB_GW", "enabled": "1"}}
    monkeypatch.setattr(RT, "php", _arm_php(existing))
    d = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "marker": "[gc:0f6b0d5e]", "management_path_ack": False}
    with pytest.raises(T.Refused) as e:
        RT.RouteType().arm(d, {"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}, "x")
    assert "another enabled route for 198.51.100.0/24" in e.value.detail
    # moving another route onto that network is refused too; a disabled twin or another network is fine
    with pytest.raises(T.Refused):
        RT.RouteType().arm(d, {"type": "route", "op": "set", "uuid": "11111111-2222-3333-4444-555555555555",
                               "route": {"network": "198.51.100.0/24"}}, "x")
    existing["a6b52ec4-c199-42dd-806d-623ac16c66d6"]["enabled"] = "0"
    RT.RouteType().arm(d, {"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}, "x")


# ------------------------------------------------------------------ 0.1.42: IPv6 routes

def test_the_ipv6_routing_table_is_read(fw):
    t = RT.routing_table()
    assert t["2001:db8:5c:99::/64"]["gateway"] == "2001:db8:5c:30::2" and t["::/0"]["gateway"] == "fe80::1"
    assert t["::1/128"]["flags"] == "UHS" and t["fe80::/64"]["netif"] in ("vtnet0", "vtnet1_vlan3")
    assert t["0.0.0.0/0"]["gateway"] == "198.18.110.1"            # IPv4 next to it


def test_an_ipv6_kernel_match_ignores_the_spelling(fw):
    assert RT.kernel_matches("2001:db8:5c:99::/64", "2001:0db8:005c:0030:0000::2")
    assert RT.kernel_matches("2001:db8:5c:98::/64", None) and not RT.kernel_matches("2001:db8:5c:99::/64", None)


def test_ipv6_management_connections_are_found(monkeypatch):
    st = "all tcp 2001:db8:5c:10::7[443] <- 2001:db8:5c:10::34[50000]       ESTABLISHED:ESTABLISHED\n" \
         "all tcp 2001:db8:5c:10::7[22] <- 2001:db8:5c:10::35[50001]       FIN_WAIT_2:FIN_WAIT_2\n"
    monkeypatch.setattr(RT.C, "sh", lambda *a, **k: _R(st))
    assert RT.management_peers() == ["2001:db8:5c:10::34"]


def test_an_ipv6_route_via_an_ipv6_gateway_is_in_scope(fw):
    RT.RouteType()._scope({"network": "2001:db8:5c:99::/64", "gateway": "LAB_GW6", "enabled": "1"}, GWS)


@pytest.mark.parametrize("route, why", [
    ({"network": "2001:db8:5c:99::/64", "gateway": "LAB_GW"}, "is IPv4, the network IPv6"),
    ({"network": "198.51.100.0/24", "gateway": "LAB_GW6"}, "is IPv6, the network IPv4"),
    ({"network": "::/0", "gateway": "LAB_GW6"}, "default route"),
    ({"network": "2001:db8:5c::/56", "gateway": "LAB_GW6"}, "connected network 2001:db8:5c:30::/64")])
def test_out_of_scope_ipv6_routes_are_refused(monkeypatch, fw, route, why):
    monkeypatch.setattr(RT.SH, "context", lambda: {"networks": {"vtnet0": "198.18.110.0/24"}, "groups": {}, "known_ifaces": set(),
                                                    "networks6": {"vtnet1_vlan30": ["2001:db8:5c:30::/64"]}})
    with pytest.raises(T.Refused) as e:
        RT.RouteType()._scope(dict(route, enabled="1"), GWS)
    assert why in e.value.detail, (route, e.value.detail)


def test_ipv6_networks_are_read_from_ifconfig():
    ctx = RT.SH.parse_ifconfig("""vtnet1_vlan30: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 198.18.130.1 netmask 0xffffff00 broadcast 198.18.130.255
\tinet6 fe80::200:5eff:fe00:5305%vtnet1_vlan30 prefixlen 64 scopeid 0x9
\tinet6 2001:db8:5c:30::1 prefixlen 64 no_dad
""")
    assert ctx["networks6"] == {"vtnet1_vlan30": ["2001:db8:5c:30::/64"]} and ctx["networks"]["vtnet1_vlan30"] == "198.18.130.0/24"


def test_validate_accepts_an_ipv6_network():
    ch = {"op": "add", "route": {"network": "2001:db8:5c:99::/64", "gateway": "LAB_GW6"}}
    RT.RouteType().validate(ch)
    with pytest.raises(T.Refused):
        RT.RouteType().validate({"op": "add", "route": {"network": "2001:db8:5c:99::1/64", "gateway": "LAB_GW6"}})   # host bits
