"""0.1.24 (Beta 2.3): change type "interface_ip" - device addresses, scope, management address."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_guard as G  # noqa: E402
import gc_type_interface as IF  # noqa: E402
import gc_types as T  # noqa: E402

# real `ifconfig` output of test-fw-6 (26.7.10p2)
IFC = {"vtnet1_vlan10": """vtnet1_vlan10: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tdescription: LAN (lan)
\tinet 198.18.102.7 netmask 0xffffff00 broadcast 198.18.102.255
\tinet6 fe80::200:5eff:fe00:5305%vtnet1_vlan10 prefixlen 64 scopeid 0x9
""", "vtnet1_vlan30": """vtnet1_vlan30: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tdescription: OPT2 (opt2)
\tgroups: vlan
""", "vtnet0": """vtnet0: flags=1008843<UP> metric 0 mtu 1500
\tinet 198.18.110.69 netmask 0xffffff00 broadcast 198.18.110.255
"""}
STATES = """all tcp 198.18.110.69:443 <- 198.18.110.61:51774       ESTABLISHED:ESTABLISHED
all tcp 198.18.201.2:443 <- 198.18.201.1:40112       ESTABLISHED:ESTABLISHED
all tcp 198.18.102.7:22 <- 198.18.102.3:5000       FIN_WAIT_2:FIN_WAIT_2
"""
REC = {"opt2": {"if": "vtnet1_vlan30", "ipaddr": "", "subnet": "", "enable": "1", "descr": "", "virtual": "0", "type": ""},
       "lan": {"if": "vtnet1_vlan10", "ipaddr": "198.18.102.7", "subnet": "24", "enable": "1", "descr": "", "virtual": "0", "type": ""},
       "wan": {"if": "vtnet0", "ipaddr": "198.18.110.69", "subnet": "24", "enable": "1", "descr": "", "virtual": "0", "type": ""}}
CTX = {"vips": [], "dhcp": [], "gateways": {}, "other_networks": {"lan": {"if": "vtnet1_vlan10", "net": "198.18.102.0/24"},
                                                                  "wan": {"if": "vtnet0", "net": "198.18.110.0/24"}}}


class _R:
    def __init__(self, out, rc=0):
        self.stdout, self.returncode = out, rc


@pytest.fixture
def fw(monkeypatch):
    def sh(*a, **k):
        if a[0] == "/sbin/ifconfig":
            return _R(IFC.get(a[1], ""), 0 if a[1] in IFC else 1)
        if a[0] == "/sbin/pfctl":
            return _R(STATES)
        return _R("")
    monkeypatch.setattr(IF.C, "sh", sh)
    monkeypatch.setattr(IF.RT.C, "sh", sh)


def ch(**kw):
    c = dict({"type": "interface_ip", "op": "set", "interface": "opt2", "ipaddr": "198.18.30.1", "subnet": "24"}, **kw)
    IF.InterfaceIpType().validate(c)
    return c


def test_device_addresses_are_read(fw):
    assert IF.device_v4("vtnet1_vlan10") == ["198.18.102.7/24"]
    assert IF.device_v4("vtnet1_vlan30") == [] and IF.device_v4("vtnet9") is None
    assert IF.device_matches("vtnet1_vlan30", []) and not IF.device_matches("vtnet1_vlan10", ["198.18.102.8/24"])


def test_management_connections_by_local_address(fw):
    assert IF.management_locals() == {"198.18.110.69": ["198.18.110.61"], "198.18.201.2": ["198.18.201.1"]}


def test_an_unused_vlan_gets_an_address(fw):
    mgmt, addr = IF.InterfaceIpType()._scope({"iface": "vtnet1_vlan10"}, ch(), REC["opt2"], CTX)
    assert mgmt == [] and addr is None


@pytest.mark.parametrize("change, rec, ctx, why", [
    (dict(interface="lan", ipaddr="198.18.103.7"), "lan", CTX, "test client's interface"),
    (dict(ipaddr="198.18.102.200"), "opt2", CTX, "overlaps the network 198.18.102.0/24 of lan"),
    ({}, "opt2", dict(CTX, vips=["198.18.30.5/24 (carp)"]), "virtual IP"),
    ({}, "opt2", dict(CTX, dhcp=["dnsmasq range 198.18.30.10-198.18.30.50"]), "dnsmasq range"),
    (dict(interface="wan", ipaddr="198.18.111.69"), "wan",
     dict(CTX, other_networks={}, gateways={"WAN_GW": {"gateway": "198.18.110.1", "ipprotocol": "inet", "disabled": "0"}}),
     "gateway WAN_GW (198.18.110.1) would no longer be inside")])
def test_out_of_scope_changes_are_refused(fw, change, rec, ctx, why):
    with pytest.raises(T.Refused) as e:
        IF.InterfaceIpType()._scope({"iface": "vtnet1_vlan10"}, ch(**change), REC[rec], ctx)
    assert why in e.value.detail, e.value.detail


def test_the_management_address_needs_the_acknowledgement_and_is_named(fw):
    ctx = dict(CTX, other_networks={"lan": CTX["other_networks"]["lan"]},
               gateways={"WAN_GW": {"gateway": "198.18.110.1", "ipprotocol": "inet", "disabled": "0"}})
    mgmt, addr = IF.InterfaceIpType()._scope({"iface": "vtnet1_vlan10"}, ch(interface="wan", ipaddr="198.18.110.72"),
                                             REC["wan"], ctx)
    assert addr == "198.18.110.69" and mgmt == ["active management connections arrive on 198.18.110.69 of wan (from 198.18.110.61)"]
    with pytest.raises(T.Refused) as e:
        T.management_gate({}, mgmt)
    assert e.value.code == "management_path"


def test_the_change_is_validated():
    spec = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "token_sha256": "a" * 64, "window_s": 120,
            "iface": "vtnet1_vlan10", "test_ip": "198.18.102.199", "coverage_fingerprint": "b" * 64}
    G.validate_spec(dict(spec, change={"type": "interface_ip", "op": "set", "interface": "opt2", "ipaddr": "198.18.30.1",
                                       "subnet": "24"}))
    for bad in ({"op": "add", "interface": "opt2", "ipaddr": "198.18.30.1", "subnet": "24"},
                {"op": "set", "interface": "vtnet1", "ipaddr": "198.18.30.1", "subnet": "24"},
                {"op": "set", "interface": "opt2", "ipaddr": "198.18.30.0", "subnet": "24"},       # network address
                {"op": "set", "interface": "opt2", "ipaddr": "198.18.30.255", "subnet": "24"},     # broadcast
                {"op": "set", "interface": "opt2", "ipaddr": "198.18.30.1", "subnet": "31"},
                {"op": "set", "interface": "opt2", "ipaddr": "2001:db8::1", "subnet": "64"},
                {"op": "set", "interface": "opt2", "ipaddr": "198.18.30.1", "subnet": "24", "gateway": "x"}):
        with pytest.raises(T.Refused):
            G.validate_spec(dict(spec, change=dict(bad, type="interface_ip")))


def test_the_interface_type_is_in_the_catalogue():
    assert T.catalogue()["interface_ip"] == {"ops": ["set", "remove"], "version": 2}


# ------------------------------------------------------------------ 0.1.43: remove the address

def test_removing_an_address_is_validated():
    IF.InterfaceIpType().validate({"type": "interface_ip", "op": "remove", "interface": "opt2"})
    for bad in ({"type": "interface_ip", "op": "remove", "interface": "opt2", "ipaddr": "198.18.30.1"},
                {"type": "interface_ip", "op": "remove", "interface": "vtnet1"}):
        with pytest.raises(T.Refused):
            IF.InterfaceIpType().validate(bad)


def _with_addr():
    return dict(REC["opt2"], ipaddr="198.18.30.1", subnet="24")


def test_an_address_without_dependants_can_be_removed(fw):
    mgmt, addr = IF.InterfaceIpType()._scope({"iface": "vtnet1_vlan10"}, {"op": "remove", "interface": "opt2"}, _with_addr(), CTX)
    assert mgmt == [] and addr is None
    assert IF.requested({"op": "remove", "interface": "opt2"}) == {"ipaddr": "", "subnet": ""}


@pytest.mark.parametrize("rec, ctx, why", [
    ("none", CTX, "has no static IPv4 address to remove"),
    ("addr", dict(CTX, vips=["198.18.30.5/24 (carp)"]), "virtual IP"),
    ("addr", dict(CTX, gateways={"LAB30": {"gateway": "198.18.30.2", "ipprotocol": "inet", "disabled": "0"}}),
     "gateway LAB30 (198.18.30.2) is on opt2: remove or move it first"),
])
def test_removals_that_would_break_something_are_refused(fw, rec, ctx, why):
    r = _with_addr() if rec == "addr" else dict(REC["opt2"], ipaddr="", subnet="")
    with pytest.raises(T.Refused) as e:
        IF.InterfaceIpType()._scope({"iface": "vtnet1_vlan10"}, {"op": "remove", "interface": "opt2"}, r, ctx)
    assert why in e.value.detail, e.value.detail


def test_removing_the_management_address_needs_the_acknowledgement_and_names_no_new_address(fw):
    ctx = dict(CTX, other_networks={}, gateways={})
    mgmt, addr = IF.InterfaceIpType()._scope({"iface": "vtnet1_vlan10"}, {"op": "remove", "interface": "wan"}, REC["wan"], ctx)
    assert addr == "198.18.110.69" and mgmt and "arrive on 198.18.110.69" in mgmt[0]
