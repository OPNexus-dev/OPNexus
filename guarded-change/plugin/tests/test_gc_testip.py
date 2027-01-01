"""0.1.25: the test IP suggestion - free addresses of the source network, from the top, never in DHCP/reservations."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_testip as TI  # noqa: E402

IFC = "vtnet1_vlan10: flags=1008843<UP> mtu 1500\n\tinet 198.18.102.7 netmask 0xffffff00 broadcast 198.18.102.255\n"
IFCA = IFC + "vtnet0: flags=1008843<UP>\n\tinet 198.18.110.69 netmask 0xffffff00 broadcast 198.18.110.255\n"
ARP = ("? (198.18.102.3) at bc:24:11:00:00:03 on vtnet1_vlan10 expires in 1200 seconds [vlan]\n"
       "? (198.18.102.251) at bc:24:11:00:00:fb on vtnet1_vlan10 expires in 1200 seconds [vlan]\n"
       "? (198.18.102.250) at (incomplete) on vtnet1_vlan10 expired [vlan]\n")
NETSTAT = "default            198.18.110.1        UGS          vtnet0\n198.18.102.0/24     link#9             U      vtnet1_vlan10\n"


class _R:
    def __init__(self, out="", rc=0):
        self.stdout, self.returncode = out, rc


@pytest.fixture
def fw(monkeypatch):
    answering = {"198.18.102.253"}                      # a device that only shows up when probed
    def sh(*a, **k):
        if a[0] == "/usr/local/bin/php":
            return _R("lan")
        if a[0] == "/sbin/ifconfig":
            return _R(IFCA if "-a" in a else IFC)
        if a[0] == "/usr/sbin/arp":
            return _R(ARP)
        if a[0] == "/usr/bin/netstat":
            return _R(NETSTAT)
        if a[0] == "/sbin/ping":
            return _R("", 0 if a[-1] in answering else 2)
        return _R()
    monkeypatch.setattr(TI.C, "sh", sh)
    monkeypatch.setattr(TI.T, "run_php", lambda *a: {"status": "ok", "ranges": [["dnsmasq", "198.18.102.100", "198.18.102.200"]],
                                                    "fixed": ["198.18.102.254"]})


def test_free_addresses_from_the_top_skipping_reservations_arp_and_answers(fw):
    r = TI.suggest("vtnet1_vlan10", ["198.18.102.252"])
    assert r["ok"] and r["network"] == "198.18.102.0/24" and r["interface"] == "lan"
    ips = [c["ip"] for c in r["candidates"]]
    # .254 reserved, .253 answers the probe, .252 another profile, .251 resolved ARP, .250 incomplete ARP = free
    assert ips == ["198.18.102.250", "198.18.102.249", "198.18.102.248"]
    assert r["skipped"]["in_use"] == ["198.18.102.253"] and r["skipped"]["arp_entry"] == 1
    assert "outside every DHCP range" in r["candidates"][0]["checks"]


def test_never_inside_a_dhcp_range(fw, monkeypatch):
    monkeypatch.setattr(TI, "MAX_PROBE", 200)
    r = TI.suggest("vtnet1_vlan10", [], count=200)
    ips = {c["ip"] for c in r["candidates"]}
    assert not any(100 <= int(ip.rsplit(".", 1)[1]) <= 200 for ip in ips)
    assert "198.18.102.7" not in ips and "198.18.102.255" not in ips and "198.18.102.0" not in ips


def test_in_ranges():
    rs = [["kea", "10.0.0.10", "10.0.0.20"]]
    assert TI.in_ranges("10.0.0.10", rs) and TI.in_ranges("10.0.0.20", rs) and not TI.in_ranges("10.0.0.21", rs)
    assert not TI.in_ranges("10.0.0.15", [["x", "bad", "10.0.0.20"]])


def test_ipv6_candidates_come_from_the_top_of_the_prefix_and_skip_what_answers(monkeypatch):
    """0.1.35: IPv6 test client - from <prefix>::ffff:ff00 down, never an own address, nothing answering NDP/ping6."""
    ifc6 = "vtnet1_vlan10: flags=1008843<UP>\n\tinet6 fe80::1%vtnet1_vlan10 prefixlen 64 scopeid 0x9\n\tinet6 2001:db8:5c:10::7 prefixlen 64\n"
    answering = {"2001:db8:5c:10::ffff:ff00"}
    ndp = "Neighbor                             Linklayer Address  Netif Expire    S Flags\n2001:db8:5c:10::ffff:feff  bc:24:11:00:00:09 vtnet1_vlan10 23h59m S R\n"

    def sh(*a, **k):
        if a[0] == "/sbin/ifconfig":
            return _R(ifc6)
        if a[0] == "/usr/sbin/ndp":
            return _R(ndp)
        if a[0] == "/sbin/ping":
            return _R("", 0 if a[-1] in answering else 2)
        return _R("")
    monkeypatch.setattr(TI.C, "sh", sh)
    monkeypatch.setattr(TI, "iface_name", lambda dev: "lan")
    r = TI.suggest6("vtnet1_vlan10", avoid=["2001:db8:5c:10::ffff:fefe"])
    assert r["ok"] and r["network"] == "2001:db8:5c:10::/64"
    ips = [c["ip"] for c in r["candidates"]]
    assert ips == ["2001:db8:5c:10::ffff:fefd", "2001:db8:5c:10::ffff:fefc", "2001:db8:5c:10::ffff:fefb"]
    assert r["skipped"]["in_use"] == ["2001:db8:5c:10::ffff:ff00"] and r["skipped"]["ndp_entry"] == 1


def test_the_probe_leaves_no_unresolved_entry_behind(monkeypatch):
    """0.1.54 (F6): the test client setup refuses any ARP entry and any pf state; only what the probe of a free address
    left behind is removed"""
    table, deleted, killed, states, answering = {}, [], [], [], {"198.18.102.254"}

    def state(src, dst, proto="icmp", port="8"):
        states.append(f"all {proto} {src}:4711 -> {dst}:{port}       0:0\n"
                      f"   age 00:00:01, expires in 00:00:19, 1:0 pkts, 84:0 bytes\n"
                      f"   id: {len(states) + 1:016x} creatorid: 00000001\n")

    state("198.18.102.9", "198.18.102.252")                       # another source: stays
    state("198.18.102.7", "198.18.102.252", "tcp", "22")          # not a probe: stays

    def sh(*a, **k):
        if a[0] == "/sbin/ifconfig":
            return _R(IFCA if "-a" in a else IFC)
        if a[0] == "/usr/sbin/arp":
            if a[1] == "-d":
                deleted.append(a[2])
                table.pop(a[2], None)
                return _R()
            return _R("".join(f"? ({ip}) at {mac} on vtnet1_vlan10 expired [vlan]\n" for ip, mac in table.items()))
        if a[0] == "/sbin/pfctl":
            if a[1] == "-vvss":
                return _R("".join(states))
            assert a[1:4] == ("-k", "id", "-k")
            killed.append(int(a[4], 16))
            return _R()
        if a[0] == "/sbin/ping":
            ip = a[-1]
            state(a[-2], ip)
            if ip == "198.18.102.253":                  # answers ARP but drops the ping
                table[ip] = "bc:24:11:00:00:fd"
                return _R("", 2)
            table[ip] = "bc:24:11:00:00:fe" if ip in answering else "(incomplete)"
            return _R("", 0 if ip in answering else 2)
        return _R()
    monkeypatch.setattr(TI.C, "sh", sh)
    monkeypatch.setattr(TI, "iface_name", lambda dev: "lan")
    monkeypatch.setattr(TI.T, "run_php", lambda *a: {"status": "ok", "ranges": [], "fixed": []})
    r = TI.suggest("vtnet1_vlan10")
    ips = [c["ip"] for c in r["candidates"]]
    assert ips == ["198.18.102.252", "198.18.102.251", "198.18.102.250"] and deleted == ips
    assert r["skipped"]["in_use"] == ["198.18.102.254", "198.18.102.253"]
    assert sorted(table) == ["198.18.102.253", "198.18.102.254"]          # what answered keeps its entry
    probe_states = [i + 1 for i, s in enumerate(states) if " icmp 198.18.102.7:" in s and any(f"-> {ip}:" in s for ip in ips)]
    assert len(probe_states) == 3 and killed == probe_states               # only the probes of the offered addresses
