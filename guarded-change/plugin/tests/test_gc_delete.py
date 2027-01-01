"""0.1.15 (Beta 1.3): deleting a rule - shape of the change, and which connections a rollback ends."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_effect as E  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_shadow as SH  # noqa: E402
import gc_states as ST  # noqa: E402
import gc_type_rule as R  # noqa: E402

U = "f383a738-ca84-4e63-a7d1-17eaece65556"
SPEC = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "token_sha256": "a" * 64, "window_s": 120, "iface": "vtnet1_vlan10",
        "test_ip": "198.18.102.199", "coverage_fingerprint": "b" * 64}


def test_a_delete_needs_the_uuid_and_takes_no_fields():
    ch = {"op": "delete", "uuid": U}
    G.validate_spec(dict(SPEC, change=ch))
    assert ch["rule"] == {}
    for bad in ({"op": "delete"}, {"op": "delete", "uuid": "nope"}, {"op": "delete", "uuid": U, "rule": {"action": "pass"}}):
        with pytest.raises(G.Refused):
            G.validate_spec(dict(SPEC, change=bad))


def test_an_unconfirmed_delete_is_active_while_the_rule_is_missing():
    d = {"change": {"op": "delete", "uuid": U}}
    assert R.RuleType().unconfirmed_active(d, None) is True
    assert R.RuleType().unconfirmed_active(d, {"action": "block"}) is False
    assert R.RuleType().changed_since_apply(d, {"action": "block"}) is True


# real `pfctl -vvss` format of FreeBSD 15.1 / OPNsense 26.7 (test-fw-5), NAT pair as recorded in r7 evidence
VVSS = """all tcp 198.18.110.61:18085 <- 198.18.102.3:41022       ESTABLISHED:ESTABLISHED
   [909272657 + 71552] wscale 7  [2039592690 + 65792] wscale 7
   age 00:00:12, expires in 23:59:50, 8:9 pkts, 2322:4190 bytes, rule 71, rlabel 977eb6e3-0ee7-4261-bea8-8b2f8b6f094e
   id: c00f176b00000000 creatorid: ab94c466
   origif: vtnet1_vlan10
all tcp 198.18.110.68:58311 (198.18.102.3:41022) -> 198.18.110.61:18085       ESTABLISHED:ESTABLISHED
   [1 + 2] wscale 7  [3 + 4] wscale 7
   age 00:00:12, expires in 23:59:50, 9:8 pkts, 4190:2322 bytes, rule 60, rlabel fae559338f65e11c53669fc3642c93c2
   id: c10f176b00000000 creatorid: ab94c466
   origif: vtnet0
all tcp 198.18.110.61:18090 <- 198.18.102.3:41030       ESTABLISHED:ESTABLISHED
   age 00:00:20, expires in 23:59:50, 8:9 pkts, 2322:4190 bytes, rule 71, rlabel 977eb6e3-0ee7-4261-bea8-8b2f8b6f094e
   id: c20f176b00000000 creatorid: ab94c466
   origif: vtnet1_vlan10
all tcp 198.18.110.61:18085 <- 198.18.102.3:40000       ESTABLISHED:ESTABLISHED
   age 01:00:00, expires in 23:00:00, 8:9 pkts, 2322:4190 bytes, rule 71, rlabel 977eb6e3-0ee7-4261-bea8-8b2f8b6f094e
   id: c30f176b00000000 creatorid: ab94c466
   origif: vtnet1_vlan10
all carp 224.0.0.18 <- 198.18.102.2       NO_TRAFFIC:SINGLE
   age 00:12:06, expires in 00:00:29, 701:0 pkts, 39256:0 bytes, rule 61, rlabel 977eb6e3-0ee7-4261-bea8-8b2f8b6f094e
   id: ab0c176b00000000 creatorid: ab94c466
   origif: vtnet1_vlan10
"""
BLOCK_18085 = ['block drop in log quick on vtnet1_vlan10 inet proto tcp from 198.18.102.0/24 to 198.18.110.61 port = 18085 '
               f'label "{U}"']
CTX = {"networks": {"vtnet1_vlan10": "198.18.102.0/24"}, "groups": {"vtnet1_vlan10": ["vlan"]},
       "known_ifaces": {"vtnet0", "vtnet1_vlan10", "vlan"}}


def test_the_state_listing_is_read():
    st = R.parse_states(VVSS)
    assert [s["id"] for s in st] == ["c00f176b00000000", "c10f176b00000000", "c20f176b00000000", "c30f176b00000000",
                                     "ab0c176b00000000"]
    inbound, nat = st[0], st[1]
    assert (inbound["src"], inbound["sport"], inbound["dst"], inbound["dport"], inbound["inbound"], inbound["age"]) == \
        ("198.18.102.3", "41022", "198.18.110.61", "18085", True, 12)
    assert (nat["src"], nat["sport"], nat["dst"], nat["dport"], nat["inbound"], nat["origif"]) == \
        ("198.18.102.3", "41022", "198.18.110.61", "18085", False, "vtnet0")


def test_a_rollback_ends_exactly_the_window_connections_the_restored_block_rule_decides():
    st = R.parse_states(VVSS)
    hits = R.states_decided_by(BLOCK_18085, st, since_ts=1000.0, iface="vtnet1_vlan10", ctx=CTX, now_ts=1060.0)
    ids = sorted(h["id"] for h in hits)
    # the new 18085 connection (both halves) - not 18090 (other port), not the hour-old 18085 one (before the window),
    # not CARP (other protocol)
    assert ids == ["c00f176b00000000", "c10f176b00000000"]


def test_a_restored_pass_rule_ends_nothing():
    st = R.parse_states(VVSS)
    pass_line = [BLOCK_18085[0].replace("block drop in log quick", "pass in log quick") + " flags S/SA keep state"]
    assert R.states_decided_by(pass_line, st, 1000.0, "vtnet1_vlan10", CTX, 1060.0) == []


def test_other_interfaces_are_never_touched():
    st = R.parse_states(VVSS)
    assert R.states_decided_by(BLOCK_18085, st, 1000.0, "vtnet0", CTX, 1060.0) == []
    assert SH.parse_any(BLOCK_18085[0])["decision"] == "block"


def test_a_restored_block_rule_with_an_alias_ends_what_it_blocks():
    """0.1.57: the alias was "not decidable" and the connections opened while the rule was gone stayed open."""
    st = R.parse_states(VVSS)
    al = [BLOCK_18085[0].replace("198.18.110.61", "<SRV:1>")]
    ids = lambda t, **kw: sorted(h["id"] for h in R.states_decided_by(al, st, 1000.0, "vtnet1_vlan10", CTX, 1060.0, t, **kw))  # noqa: E731
    new = ["c00f176b00000000", "c10f176b00000000"]
    assert ids({"SRV": ST.Table(["198.18.110.61"])}) == new
    assert ids({"SRV": ST.Table(["192.0.2.1"])}) == []
    assert ids({}) == new                                        # table not readable: ended, not left open
    assert ids({"SRV": ST.Table(["198.18.110.61"])}, keep_ids=new) == []          # open before the write


@pytest.mark.parametrize("on, ended", [("wireguard", True), ("openvpn", False), ("gone_group", True), ("! vtnet1_vlan10", True), ("! wg0", False), ("wg0", True)])
def test_basic_level_follows_the_interface_of_the_rule_also_for_groups(on, ended):
    """0.1.58 (review): a rule on a group was compared by name with the device, and nothing was ended."""
    st = R.parse_states("all tcp 198.18.110.61:22 <- 198.51.100.9:4000       ESTABLISHED:ESTABLISHED\n"
                        "   age 00:00:05, expires in 23:59:50, 8:9 pkts, 1:1 bytes, rule 80\n"
                        "   id: e00f176b00000000 creatorid: ab94c466\n   origif: wg0\n")
    ctx = dict(CTX, groups={"wg0": ["wg", "wireguard"], "ovpns1": ["tun", "openvpn"]}, known_ifaces={"wg0", "ovpns1", "vtnet1_vlan10"})
    rule = [f'block drop in quick on {on} inet proto tcp from any to any port = 22 label "{U}"']
    assert bool(R.states_decided_by(rule, st, 1000.0, None, ctx, 1060.0)) == ended          # an unknown group: not decidable


def test_a_device_that_is_gone_is_never_certainly_outside_a_group():
    """The tunnel is being recreated while the rollback runs: not decidable, so the connection is ended."""
    ctx = {"known_ifaces": {"wg1", "em0"}, "groups": {"wg1": ["wg", "wireguard"]}}
    on = lambda name, dev: ST._iface({"iface": name, "iface_not": False}, dev, ctx)  # noqa: E731
    assert on("wireguard", "wg0") is None and on("gone_group", "wg0") is None and on("wireguard", None) is None
    assert on("wireguard", "em0") is False and on("em0", "wg0") is False and on("wireguard", "wg1") is True


def test_a_snapshot_with_port_names_is_compared_by_number(monkeypatch):
    monkeypatch.setattr(E, "SERVICES", {})
    monkeypatch.setattr(E, "_port_names", lambda p: {"http-alt": {591, 8080}, "https": {443}})
    a = lambda port, t=1: [f'block drop in quick on em0 inet proto tcp from <A:{t}> to any port = {port} label "{U}"']  # noqa: E731
    assert R._same_pf(a(443), a("https", 2)) is True and R._same_pf(a(444), a("https")) is False
    assert R._same_pf(a(8080), a("http-alt")) is None and R._same_pf(a(8080), a(591)) is False
    assert R._same_pf(a(8080), a("http-alt") + a(1)) is False


# ------------------------------------------------------------------ 0.1.41: restored outbound / floating rules

def test_a_restored_outbound_rule_ends_the_window_connection_seen_after_nat():
    """An outbound rule on the WAN sees the packet after NAT: `from 198.18.110.68` matches the translated source."""
    st = R.parse_states(VVSS)
    out_rule = ['block drop out log quick on vtnet0 inet proto tcp from 198.18.110.68 to 198.18.110.61 port = 18085 '
                f'label "{U}"']
    ctx = dict(CTX, networks=dict(CTX["networks"], vtnet0="198.18.110.0/24"))
    hits = R.states_decided_by(out_rule, st, 1000.0, "vtnet1_vlan10", ctx, 1060.0)
    assert sorted(h["id"] for h in hits) == ["c00f176b00000000", "c10f176b00000000"]
    # the original (pre-NAT) source is NOT what the outbound rule sees
    pre_nat = [out_rule[0].replace("from 198.18.110.68", "from 198.18.102.3")]
    assert R.states_decided_by(pre_nat, st, 1000.0, "vtnet1_vlan10", ctx, 1060.0) == []


def test_a_restored_floating_rule_on_every_interface_ends_the_window_connection():
    st = R.parse_states(VVSS)
    floating = [f'block drop in quick inet proto tcp from 198.18.102.0/24 to 198.18.110.61 port = 18085 label "{U}"']
    hits = R.states_decided_by(floating, st, 1000.0, "vtnet1_vlan10", CTX, 1060.0)
    assert sorted(h["id"] for h in hits) == ["c00f176b00000000", "c10f176b00000000"]


def test_ipv6_states_are_read_with_their_ports():
    """Review B6R-05: pfctl writes IPv6 endpoints as addr[port]."""
    st = R.parse_states("all tcp 2001:db8:5c:30::2[22] <- 2001:db8:5c:10::195[50000]       ESTABLISHED:ESTABLISHED\n"
                        "   age 00:00:05, expires in 23:59:55, 1:1 pkts, 60:60 bytes, rule 75\n"
                        "   id: aa00000000000001 creatorid: ab94c466\n   origif: vtnet1_vlan10\n"
                        "all ipv6-icmp 2001:db8:5c:30::2 <- 2001:db8:5c:10::195       NO_TRAFFIC:NO_TRAFFIC\n")
    assert (st[0]["src"], st[0]["sport"], st[0]["dst"], st[0]["dport"], st[0]["inbound"]) == \
        ("2001:db8:5c:10::195", "50000", "2001:db8:5c:30::2", "22", True)
    assert (st[1]["src"], st[1]["sport"]) == ("2001:db8:5c:10::195", None)
