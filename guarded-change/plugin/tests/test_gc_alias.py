"""0.1.16 (Beta 1.4): change type "alias" - entries, scope (where the alias is used), connections a rollback ends."""
import os
import re
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_effect as E  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_states as ST  # noqa: E402
import gc_type_changeset as CS  # noqa: E402
import gc_type_alias as A  # noqa: E402
import gc_type_rule as R  # noqa: E402
import gc_types as T  # noqa: E402

SPEC = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "token_sha256": "a" * 64, "window_s": 120, "iface": "vtnet1_vlan10",
        "test_ip": "198.18.102.199", "coverage_fingerprint": "b" * 64}

CONFIG = """<?xml version="1.0"?>
<opnsense>
  <interfaces><wan><if>vtnet0</if></wan><lan><if>vtnet1_vlan10</if></lan></interfaces>
  <OPNsense>
    <Firewall>
      <Alias version="1.0.1">
        <aliases>
          <alias uuid="aaaa0000-0000-4000-8000-000000000001"><name>SCALPHA_OK</name><type>host</type><content>192.0.2.99</content><description>uses SCALPHA_OK in text</description></alias>
          <alias uuid="aaaa0000-0000-4000-8000-000000000002"><name>NESTED</name><type>network</type><content>SCALPHA_NEST
10.0.0.0/8</content></alias>
          <alias uuid="aaaa0000-0000-4000-8000-000000000003"><name>SCALPHA_NEST</name><type>host</type><content>192.0.2.5</content></alias>
        </aliases>
      </Alias>
      <Filter>
        <rules>
          <rule uuid="bbbb0000-0000-4000-8000-000000000001"><interface>lan</interface><destination_net>SCALPHA_OK</destination_net><description>SCALPHA_OK</description></rule>
          <rule uuid="bbbb0000-0000-4000-8000-000000000002"><interface>lan</interface><source_net>SCALPHA_WAN</source_net></rule>
          <rule uuid="bbbb0000-0000-4000-8000-000000000003"><interface>wan</interface><source_net>SCALPHA_WAN</source_net></rule>
          <rule uuid="bbbb0000-0000-4000-8000-000000000004"><interface></interface><destination_net>SCALPHA_FLOAT</destination_net></rule>
          <rule uuid="bbbb0000-0000-4000-8000-000000000005"><interface>lan</interface><destination_net>SCALPHA_NEST</destination_net></rule>
          <rule uuid="bbbb0000-0000-4000-8000-000000000006"><interface>lan</interface><destination_net>SCALPHA_NAT</destination_net></rule>
        </rules>
        <snatrules>
          <rule uuid="cccc0000-0000-4000-8000-000000000001"><interface>wan</interface><source_net>SCALPHA_NAT</source_net></rule>
        </snatrules>
      </Filter>
    </Firewall>
  </OPNsense>
</opnsense>
"""


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    p = tmp_path / "config.xml"
    p.write_text(CONFIG)
    monkeypatch.setattr(A.C, "CONFIG_XML", str(p))
    monkeypatch.setattr(T.C, "CONFIG_XML", str(p))
    monkeypatch.setattr(A, "logical_interfaces", lambda: {"wan": "vtnet0", "lan": "vtnet1_vlan10"})
    return p


@pytest.mark.parametrize("raw, norm", [("10.0.0.1", "10.0.0.1"), ("10.0.0.1/32", "10.0.0.1"), ("10.0.0.7/24", "10.0.0.0/24"),
                                       (" 192.0.2.0/28 ", "192.0.2.0/28"), ("host.example", None), ("10.0.0.1-10.0.0.9", None),
                                       ("2001:db8::1", None), ("OTHER_ALIAS", None)])
def test_entries_are_normalised_ipv4_only(raw, norm):
    assert A.norm_entry(raw) == norm


def test_content_with_anything_unprovable_is_not_provable():
    assert A.entries("10.0.0.1\n10.0.0.0/24\n10.0.0.1/32") == ["10.0.0.0/24", "10.0.0.1"]
    assert A.entries("10.0.0.1\nfqdn.example") is None


def test_only_lan_rule_use_is_inside_the_tested_perspective(cfg):
    inside, outside = A.references("SCALPHA_OK", "vtnet1_vlan10")
    assert inside == ["bbbb0000-0000-4000-8000-000000000001"] and outside == []   # definition + descriptions ignored


@pytest.mark.parametrize("name, where", [("SCALPHA_WAN", "Filter/rules/rule/source_net"),          # other interface
                                         ("SCALPHA_FLOAT", "Filter/rules/rule/destination_net"),   # floating
                                         ("SCALPHA_NEST", "Alias/aliases/alias/content"),          # nested in an alias
                                         ("SCALPHA_NAT", "Filter/snatrules/rule/source_net")])     # NAT
def test_use_outside_the_tested_perspective_is_found(cfg, name, where):
    inside, outside = A.references(name, "vtnet1_vlan10")
    assert any(o.endswith(where) for o in outside), (name, outside)


def test_the_alias_change_is_validated():
    ch = {"type": "alias", "op": "set", "name": "SCALPHA_OK", "content": ["198.18.110.61"]}
    G.validate_spec(dict(SPEC, change=ch))
    for bad, code in (({"type": "alias", "op": "delete", "name": "X", "content": ["10.0.0.1"]}, "unsupported_change"),
                      ({"type": "alias", "op": "set", "name": "bad name", "content": ["10.0.0.1"]}, "bad_request"),
                      ({"type": "alias", "op": "set", "name": "X", "content": []}, "bad_request"),
                      ({"type": "alias", "op": "set", "name": "X", "content": ["fqdn.example"]}, "change_outside_scope")):
        with pytest.raises(T.Refused) as e:
            G.validate_spec(dict(SPEC, change=bad))
        assert e.value.code == code, bad


def test_the_alias_type_is_in_the_catalogue():
    assert T.catalogue()["alias"] == {"ops": ["set"], "version": 1}


VVSS = """all tcp 198.18.110.61:18085 <- 198.18.102.3:41022       ESTABLISHED:ESTABLISHED
   age 00:00:12, expires in 23:59:50, 8:9 pkts, 2322:4190 bytes, rule 71, rlabel bbbb0000-0000-4000-8000-000000000001
   id: c00f176b00000000 creatorid: ab94c466
   origif: vtnet1_vlan10
all tcp 198.18.110.68:58311 (198.18.102.3:41022) -> 198.18.110.61:18085       ESTABLISHED:ESTABLISHED
   age 00:00:12, expires in 23:59:50, 9:8 pkts, 4190:2322 bytes, rule 60, rlabel fae559338f65e11c53669fc3642c93c2
   id: c10f176b00000000 creatorid: ab94c466
   origif: vtnet0
all tcp 198.18.110.61:18090 <- 198.18.102.3:41030       ESTABLISHED:ESTABLISHED
   age 00:00:20, expires in 23:59:50, 8:9 pkts, 2322:4190 bytes, rule 80, rlabel 977eb6e3-0ee7-4261-bea8-8b2f8b6f094e
   id: c20f176b00000000 creatorid: ab94c466
   origif: vtnet1_vlan10
all tcp 198.18.110.61:22 <- 198.18.102.3:40000       ESTABLISHED:ESTABLISHED
   age 01:00:00, expires in 23:00:00, 8:9 pkts, 2322:4190 bytes, rule 71, rlabel bbbb0000-0000-4000-8000-000000000001
   id: c30f176b00000000 creatorid: ab94c466
   origif: vtnet1_vlan10
"""
U = "bbbb0000-0000-4000-8000-000000000001"
B = "bbbb0000-0000-4000-8000-000000000009"                               # a block rule: it never made a state itself
CTX = {"networks": {}, "groups": {}, "known_ifaces": {"vtnet0", "vtnet1_vlan10"}, "ifaddrs": {}}
T61 = "198.18.110.61"
NEW = {"c00f176b00000000", "c10f176b00000000", "c20f176b00000000"}          # 18085 (both halves) and 18090


def line(what, action="block drop in log quick", on="on vtnet1_vlan10 "):
    return f'{action} {on}inet {what} label "{B if action.startswith("block") else U}"'


def hits(changed, blocks=(), passes=(), table=(T61,), states=VVSS, **kw):
    """ids of the connections the rollback ends; `table` is the restored content of the alias"""
    return {h["id"] for h in A.states_from_changed(R.parse_states(states), changed, {U} if passes else {B}, list(blocks), 1000.0, CTX, 1060.0,
                                                   {"AL": ST.Table(list(table))}, list(passes), **kw)}


def test_added_address_ends_only_window_connections_made_by_a_rule_that_uses_the_alias():
    p = [line("proto tcp from any to <AL:1> port = 18085 flags S/SA keep state", "pass in quick")]
    # the alias rule's new connection (both halves) - not the default-allow connection, not the hour-old one
    assert hits([T61], passes=p, table=["192.0.2.9"]) == {"c00f176b00000000", "c10f176b00000000"}
    assert hits([T61], passes=p) == set()                       # the restored rule allows it as well


def test_a_restored_block_rule_ends_only_what_it_blocks():
    """Soak 1.48, cycles 39/124/259/364/391 and 339: a block rule for ping cost the TCP connections of the address."""
    assert hits([T61], [line("proto icmp from any to <AL:1>")]) == set()
    assert hits([T61], [line("proto tcp from any to <AL:1> port = 25")]) == set()
    assert hits([T61], [line("proto udp from any to <AL:1>")]) == set()
    assert hits([T61], [line("proto tcp from any to <AL:1> port = 18090")]) == {"c20f176b00000000"}
    assert hits([T61], [line("proto tcp from any to <AL:1> port 18000:18085")]) == {"c00f176b00000000", "c10f176b00000000"}
    assert hits([T61], [line("from any to <AL:1>")]) == NEW
    assert hits([T61], [line("proto tcp from <AL:1> to any")]) == set()                         # the other side of the rule
    assert hits([T61], [line("from any to <AL:1>", on="on vtnet0 ")]) == set()
    assert hits([T61]) == set()                                                                 # no block rule at all


def test_an_icmp_state_ends_with_an_icmp_rule():
    ping = ("all icmp 198.18.110.61:8 <- 198.18.102.3:60465       0:0\n"
            "   age 00:00:05, expires in 00:00:10, 1:1 pkts, 84:84 bytes, rule 80\n"
            "   id: d00f176b00000000 creatorid: ab94c466\n   origif: vtnet1_vlan10\n")
    assert hits([T61], [line("proto icmp from any to <AL:1>")], states=VVSS + ping) == {"d00f176b00000000"}


def test_what_cannot_be_decided_still_ends_the_connection():
    both = {"c00f176b00000000", "c10f176b00000000"}
    assert hits([T61], [line("proto tcp from <OTHER> to <AL:1> port = 18085")]) == both         # unknown table
    assert hits([T61], [line("proto tcp from any to <AL:1> port > 18000")]) == NEW              # port operator
    assert hits([T61], [line("from any to <AL:1> tagged x")]) == NEW
    assert hits([T61], [line("from (lan_group:network) to <AL:1>")]) == NEW
    assert hits([T61], [], block_unknown=True) == NEW                                           # rule not found in pf


def test_a_negated_alias_is_read_the_right_way_round():
    """`block to ! <AL>`: the address was let in by the change, the restored rule blocks it again."""
    neg = [line("proto tcp from any to ! <AL:1> port = 18090")]
    assert hits([T61], neg, table=["192.0.2.9"]) == {"c20f176b00000000"}
    assert hits([T61], neg, table=[T61]) == set()


def test_an_outbound_block_sees_the_connection_after_nat():
    both = {"c00f176b00000000", "c10f176b00000000"}
    out = "block drop out quick"
    assert hits([T61], [line("proto tcp from 198.18.110.68 to <AL:1> port = 18085", out, "on vtnet0 ")]) == both
    assert hits([T61], [line("proto tcp from 198.18.102.3 to <AL:1> port = 18085", out, "on vtnet0 ")]) == set()


def test_connections_seen_right_before_the_write_survive():
    """pf ages are whole seconds: a connection opened 1 s before the write looks like one of the window."""
    b = [line("from any to <AL:1>")]
    assert hits([T61], b, keep_ids=["c20f176b00000000"]) == {"c00f176b00000000", "c10f176b00000000"}
    st = R.parse_states(VVSS.replace("age 00:00:20", "age 00:00:01"))
    assert ST.before_write("", lambda _: st, lambda s: A._touches(s, [A.ipaddress.ip_network(T61)])) == ["c20f176b00000000"]


def test_other_addresses_are_never_touched():
    assert hits(["192.0.2.1", "192.0.2.2"], [line("from any to any")]) == set()


class Sh:
    """pfctl of a firewall on which the connections of VVSS are open"""
    def __init__(self, rules, table):
        self.rules, self.table, self.killed = rules, table, []

    def __call__(self, *cmd, **_):
        out, rc = "", 0
        if cmd[1:] == ("-P", "-sr"):
            out = "\n".join(self.rules)
        elif cmd[1:] == ("-vvss",):
            out = VVSS
        elif cmd[1] == "-k":
            self.killed.append(cmd[-1])
        elif cmd[1] == "-t":
            out = "\n".join("   " + t for t in self.table)
        return SimpleNamespace(stdout=out, stderr="", returncode=rc)


@pytest.mark.parametrize("iface", ["vtnet1_vlan10", None])          # with tests / basic protection
@pytest.mark.parametrize("what, killed", [("proto icmp from any to <AL:1>", []), ("proto tcp from any to <AL:1> port = 25", []),
                                          ("proto tcp from any to <AL:1> port = 18090", ["c20f176b00000000"])])
def test_the_rollback_kills_on_the_firewall_only_what_the_rule_blocks(monkeypatch, iface, what, killed):
    sh = Sh([line(what)], [T61])
    for m in (A.C, R.C, ST.C):
        monkeypatch.setattr(m, "sh", sh)
        monkeypatch.setattr(m, "now", lambda: 1060.0)
    d = {"alias_name": "AL", "iface": iface, "pre_entries": [T61], "effect_expected": {"entries": ["192.0.2.10"]},
         "used_by": [B], "used_by_actions": {B: "block"}, "applied_at": 1000.0}
    res = A.kill_states_for_rollback(d)
    assert sh.killed == killed and res["killed"] == len(killed) and res["removed"] == [T61]
    sh.killed.clear()
    A.kill_states_for_rollback(dict(d, states_before=killed))          # the same, but open before the write
    assert sh.killed == []


@pytest.mark.parametrize("enabled, ended", [("0", 0), ("1", 3)])
def test_a_block_rule_missing_in_pf_counts_as_blocking_unless_it_is_switched_off(cfg, monkeypatch, enabled, ended):
    monkeypatch.setattr(sys.modules[__name__], "VVSS", VVSS.replace(U, B))              # U is the block rule of CONFIG here
    cfg.write_text(CONFIG.replace("<interface>lan</interface><destination_net>SCALPHA_OK",
                                  f"<enabled>{enabled}</enabled><interface>lan</interface><destination_net>SCALPHA_OK"))
    sh = Sh([], [T61])
    for m in (A.C, R.C, ST.C):
        monkeypatch.setattr(m, "sh", sh)
        monkeypatch.setattr(m, "now", lambda: 1060.0)
    res = A.kill_states_for_rollback({"alias_name": "SCALPHA_OK", "iface": "vtnet1_vlan10", "pre_entries": [T61], "used_by": [U],
                                      "effect_expected": {"entries": ["192.0.2.10"]}, "used_by_actions": {U: "block"},
                                      "applied_at": 1000.0})
    assert res["killed"] == ended


def test_the_write_remembers_the_connections_that_already_exist(monkeypatch):
    sh = Sh([], [])
    for m in (A.C, R.C, ST.C):
        monkeypatch.setattr(m, "sh", sh)
    monkeypatch.setattr(sys.modules[__name__], "VVSS", VVSS.replace("age 00:00:20", "age 00:00:01"))
    monkeypatch.setattr(A, "php", lambda *a: {"status": "ok", "alias": {}})
    r = A.AliasType().write({"effect_expected": {"entries": ["192.0.2.10"]}, "pre_entries": [T61], "pre": {}, "uuid": "x"})
    assert r["journal"]["states_before"] == ["c20f176b00000000"]


def test_a_failing_state_listing_never_stops_the_write(monkeypatch):
    def boom(*a, **k):
        raise TimeoutError("pfctl")
    monkeypatch.setattr(A.C, "sh", boom)
    monkeypatch.setattr(A.C, "log", lambda *a, **k: None)
    monkeypatch.setattr(A, "php", lambda *a: {"status": "ok", "alias": {}})
    monkeypatch.setattr(R, "php", lambda *a: {"status": "ok", "uuid": U, "rule": {}})
    r = A.AliasType().write({"effect_expected": {"entries": ["192.0.2.10"]}, "pre_entries": [T61], "pre": {}, "uuid": "x"})
    assert r["status"] == "ok" and r["journal"]["states_before"] == []
    r = R.RuleType().write({"change": {"op": "set", "uuid": U, "rule": {}}, "pre": {}})
    assert r["status"] == "ok" and r["journal"]["states_before"] == []


def test_a_change_set_rolls_an_alias_part_back_with_its_own_list(monkeypatch):
    """The set hands each part its own view: the alias part's rules, time and remembered connections."""
    sh = Sh([line("proto tcp from any to <AL:1> port = 18090")], [T61])
    for m in (A.C, R.C, ST.C):
        monkeypatch.setattr(m, "sh", sh)
        monkeypatch.setattr(m, "now", lambda: 1060.0)
    part = {"type": "alias", "change": {"type": "alias"}, "state": "applied", "alias_name": "AL", "pre_entries": [T61],
            "effect_expected": {"entries": ["192.0.2.10"]}, "used_by": [B], "used_by_actions": {B: "block"}, "applied_at": 1000.0}
    d = {"op_id": SPEC["op_id"], "iface": None, "parts": [part]}
    assert A.kill_states_for_rollback(CS.view(d, 0))["killed"] == 1
    CS.keep(d, 0, dict(CS.view(d, 0), states_before=["c20f176b00000000"]))
    assert A.kill_states_for_rollback(CS.view(d, 0))["killed"] == 0


# ------------------------------------------------------------------ 0.1.58 (review of 0.1.57): what stayed open

def test_a_rule_on_port_8080_ends_the_connection(monkeypatch):
    """pfctl without -P writes 8080 as http-alt, and that name was read back as 591: nothing was ended."""
    st = VVSS.replace(":18090", ":8080")
    assert hits([T61], [line("proto tcp from any to <AL:1> port = 8080")], states=st) == {"c20f176b00000000"}
    monkeypatch.setattr(E, "_port_names", lambda p: {"http-alt": {591, 8080}, "smtp": {25}})
    for name, ended in (("http-alt", NEW), ("nobody-knows", NEW), ("smtp", set())):         # not decidable: ended
        assert hits([T61], [line(f"proto tcp from any to <AL:1> port = {name}")], states=st) == ended, name


def test_every_reader_of_the_loaded_rules_asks_for_port_numbers():
    import pathlib
    src = "\n".join(p.read_text() for p in pathlib.Path(A.__file__).parent.glob("*.py"))
    assert len(re.findall(r'"-P", "-(?:vv)?sr"', src)) >= 17 and not re.findall(r'(?<!"-P", )"-(?:vv)?sr"', src)


@pytest.mark.parametrize("suffix", ["", ", allow-opts", ", pflow"])
def test_the_label_is_read_without_what_follows_it(monkeypatch, suffix):
    txt = VVSS.replace(f"rlabel {U}", f"rlabel {U}{suffix}")
    p = [line("proto tcp from any to <AL:1> port = 18085 flags S/SA keep state allow-opts", "pass in quick")]
    assert hits([T61], passes=p, table=["192.0.2.9"], states=txt) == {"c00f176b00000000", "c10f176b00000000"}
    sh = Sh([], [])
    monkeypatch.setattr(sys.modules[__name__], "VVSS", txt)
    monkeypatch.setattr(R.C, "sh", sh)
    monkeypatch.setattr(R.C, "now", lambda: 1060.0)
    R.kill_states_since(U, 1000.0)
    assert sh.killed == ["c00f176b00000000"]


BOUND = ("wg0 tcp 198.18.110.61:22 <- 198.51.100.9:4000       ESTABLISHED:ESTABLISHED\n"
         "   age 00:00:05, expires in 23:59:50, 8:9 pkts, 1:1 bytes, rule 80\n   id: e00f176b00000000 creatorid: ab94c466\n")


def test_a_state_bound_to_its_interface_is_seen():
    assert [s["origif"] for s in R.parse_states(BOUND + VVSS)][:2] == ["wg0", "vtnet1_vlan10"]
    ctx = dict(CTX, known_ifaces=CTX["known_ifaces"] | {"wg0"})
    on = lambda dev: [h["id"] for h in A.states_from_changed(  # noqa: E731
        R.parse_states(BOUND), [T61], {B}, [line("from any to <AL:1>", on=f"on {dev} ")], 1000.0, ctx, 1060.0, {"AL": ST.Table([T61])})]
    assert on("wg0") == ["e00f176b00000000"] and on("vtnet0") == []


def test_a_connection_that_cannot_be_read_raises_an_alarm(monkeypatch):
    alerts = []
    monkeypatch.setattr(R.C, "alert", lambda op, code, **kv: alerts.append((op, code, kv["count"])))
    for txt, want in ((VVSS + BOUND, []), (VVSS + "a new format of pf\n   id: 1 creatorid: 2\n", [("o", "states_unreadable_not_ended", 1)])):
        monkeypatch.setattr(R.C, "sh", lambda *a, **k: SimpleNamespace(stdout=txt, returncode=0))
        assert len(R.open_states("o")) >= 4 and alerts == want


# ------------------------------------------------------------------ tables and interface addresses

def test_the_most_specific_table_entry_decides():
    t = ST.Table(["203.0.113.0/24", "!203.0.113.64/26", "203.0.113.70", "2001:db8::/32"])
    ip = A.ipaddress.ip_address
    assert [ip(x) in t for x in ("203.0.113.9", "203.0.113.99", "203.0.113.70", "192.0.2.1", "2001:db8::1")] == [True, False, True, False, True]


def test_every_address_of_an_interface_counts():
    own = ST.interface_addresses("vtnet1: flags=1008843<UP> metric 0 mtu 1500\n\tinet 198.51.100.1 netmask 0xffffff00 broadcast 198.51.100.255\n"
                                 "\tinet 203.0.113.1 netmask 0xffffff80 broadcast 203.0.113.127\n\tinet6 fe80::1%vtnet1 prefixlen 64 scopeid 0x1\n"
                                 "tun0: flags=8051<UP> metric 0 mtu 1500\n\tinet 192.0.2.1 --> 192.0.2.2 netmask 0xffffffff\n")
    ctx = {"ifaddrs": own}
    assert ST.interface_addresses("em0: flags=1\n\tinet 10.0.0.1 netmask 0xzz\n") == {}              # unreadable: nothing is certain
    a = lambda tok, ip: ST._addr(tok, A.ipaddress.ip_address(ip), ctx, {})  # noqa: E731
    assert a("(vtnet1:network)", "203.0.113.77") is True and a("(vtnet1:network)", "203.0.113.129") is False
    assert a("(self)", "192.0.2.1") is True and a("(self)", "203.0.113.77") is False and a("(vtnet1)", "203.0.113.1") is True
    assert a("(gone:network)", "203.0.113.77") is None and ST._addr("(self)", A.ipaddress.ip_address("10.0.0.1"), {}, {}) is None
