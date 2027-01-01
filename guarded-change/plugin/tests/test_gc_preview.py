"""0.1.30 (B5.6): impact preview of a rule change - on the real loaded ruleset of test-fw-5 (fixture of 1.2)."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402
import gc_effect as E  # noqa: E402
import gc_preview as PV  # noqa: E402
import gc_shadow as SH  # noqa: E402
import gc_types as T  # noqa: E402

FX = json.load(open(os.path.join(os.path.dirname(__file__), "fixtures", "pf_full_rulesets.json")))
E.SERVICES.update({"https": 443, "http": 80, "ssh": 22, "domain": 53, "ntp": 123, "dhcpv6-client": 546, "dhcpv6-server": 547})
DEVS = {"lan": "vtnet1_vlan10", "wan": "vtnet0"}
LIST = [{"uuid": "311d8b6f-9381-447c-a020-a352d0ed567c", "priority": 400000, "sequence": "50"},
        {"uuid": "f2fbc9e3-6668-4ea6-b738-f99f850a4613", "priority": 400000, "sequence": "51"},
        {"uuid": "d27c78e8-e918-4a0c-8262-e48eb5971e81", "priority": 400000, "sequence": "52"},
        {"uuid": "977eb6e3-0ee7-4261-bea8-8b2f8b6f094e", "priority": 400000, "sequence": "1000"},
        {"uuid": "23036421-4d06-430d-bdbd-ac691b1f7b3d", "priority": 400000, "sequence": "1011"},
        {"uuid": "8ddcac65-029a-496c-bea3-56c60fab48fe", "priority": 400000, "sequence": "2000"}]
DUMP = {"977eb6e3-0ee7-4261-bea8-8b2f8b6f094e": {"description": "Default allow LAN to any rule", "sequence": "1000", "interface": "lan"},
        "d27c78e8-e918-4a0c-8262-e48eb5971e81": {"description": "SCALPHA allow 18088", "sequence": "52", "interface": "lan"}}
RULE_18088 = {"enabled": "1", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "TCP",
              "source_net": "198.18.102.0/24", "destination_net": "198.18.110.61", "destination_port": "18088", "action": "pass",
              "statetype": "keep", "log": "1", "sequence": "52", "description": "SCALPHA allow 18088"}
STATES = """all tcp 198.18.110.61:18087 <- 198.18.102.10:51000       ESTABLISHED:ESTABLISHED
all tcp 198.18.110.61:18087 <- 198.18.102.10:51001       ESTABLISHED:ESTABLISHED
all tcp 198.18.110.61:18087 <- 198.18.102.11:40000       ESTABLISHED:ESTABLISHED
all tcp 198.18.110.61:443 <- 198.18.102.10:51002       ESTABLISHED:ESTABLISHED
all tcp 198.18.110.61:18087 <- 198.18.102.195:51003       ESTABLISHED:ESTABLISHED
all udp 198.18.110.61:53 <- 198.18.102.10:5353       MULTIPLE:SINGLE
all tcp 198.18.110.68:22 -> 198.18.110.34:50000       ESTABLISHED:ESTABLISHED
"""


class R:
    def __init__(self, out):
        self.stdout, self.returncode, self.stderr = out, 0, ""


@pytest.fixture(autouse=True)
def fw(monkeypatch):
    def php(script, *args):
        assert script == "gc_rules.php", script
        if args[0] == "list":
            return {"status": "ok", "rules": LIST}
        if args[0] == "dump":
            return {"status": "ok", "rules": DUMP}
        if args[0] == "get":
            return {"status": "ok", "rule": dict(RULE_18088) if args[1] == "d27c78e8-e918-4a0c-8262-e48eb5971e81" else None}
        raise AssertionError(args)
    monkeypatch.setattr(T, "run_php", php)
    monkeypatch.setattr(T, "logical_interfaces", lambda: DEVS)
    monkeypatch.setattr(SH, "context", lambda: SH.parse_ifconfig(FX["fw5"]["ifconfig"]))
    monkeypatch.setattr(C, "sh", lambda *a, **k: R("\n".join(FX["fw5"]["pf"]) if a[-1] == "-sr" else STATES if a[-1] == "-ss" else ""))


BLOCK_18087 = {"op": "add", "rule": {"action": "block", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "TCP",
                                     "source_net": "198.18.102.0/24", "destination_net": "198.18.110.61", "destination_port": "18087",
                                     "quick": "1", "sequence": "45", "enabled": "1"}}


def test_a_new_block_rule_takes_over_part_of_the_default_allow_rule():
    p = PV.run(json.loads(json.dumps(BLOCK_18087)), "vtnet1_vlan10", "198.18.102.195")
    assert p["supported"] is True and p["shadow"] is None
    names = {t["name"]: t for t in p["takes_over"]}
    lan = names["rule 'Default allow LAN to any rule' (sequence 1000, lan)"]
    assert lan["decision"] == "pass" and lan["becomes"] == "block" and lan["extent"] == "partial"
    assert not any("18088" in t["line"] or "18089" in t["line"] for t in p["takes_over"])     # other ports: untouched
    assert not any("vtnet0" in t["line"] for t in p["takes_over"])                           # other interface: untouched


def test_live_connections_in_the_area_are_counted_without_the_test_client():
    p = PV.run(json.loads(json.dumps(BLOCK_18087)), "vtnet1_vlan10", "198.18.102.195")
    assert p["live"]["connections"] == 3 and p["live"]["hosts"] == 2
    assert all(":18087 " in x for x in p["live"]["sample"]) and not any("198.18.102.195" in x for x in p["live"]["sample"])


def test_a_probe_is_suggested_for_the_changed_flow():
    p = PV.run(json.loads(json.dumps(BLOCK_18087)), "vtnet1_vlan10")
    assert p["probes"] == [{"id": "auto-tcp-18087", "kind": "tcp", "dst": "198.18.110.61", "port": 18087, "expect": "drop",
                            "expect_rule": "$CHANGED", "mode": "connect", "expect_before": "answered"}]


def test_a_shadowed_rule_is_named_in_the_preview():
    ch = json.loads(json.dumps(BLOCK_18087))
    ch["rule"]["sequence"] = "1500"                                 # after the default allow rule: never acts
    p = PV.run(ch, "vtnet1_vlan10")
    assert p["shadow"] and "Default allow LAN" in p["shadow"]["name"]


def test_deleting_a_pass_rule_falls_back_to_the_default_allow_rule():
    p = PV.run({"op": "delete", "uuid": "d27c78e8-e918-4a0c-8262-e48eb5971e81"}, "vtnet1_vlan10")
    assert p["falls_back"]["name"] == "rule 'Default allow LAN to any rule' (sequence 1000, lan)"
    assert p["falls_back"]["decision"] == "pass" and p["falls_back"]["extent"] == "certain"


def test_a_wireguard_preview_names_the_tunnel_networks(monkeypatch):
    import gc_type_wireguard as WG
    inst = {"i1": {"name": "SCLAB_WG", "device": "wg0", "enabled": "1", "peers": ["p1"]}}
    peer = {"name": "x", "enabled": "1", "instance": "i1", "tunneladdress": "198.18.206.2/32", "serveraddress": "198.18.110.61",
            "serverport": "51821", "keepalive": "5", "pubkey": "k"}
    monkeypatch.setattr(WG, "php", lambda *a: {"status": "ok", "instances": inst} if a[0] == "instances" else {"status": "ok", "peer": dict(peer)})
    monkeypatch.setattr(PV, "states", lambda: [{"proto": "tcp", "src": "198.18.102.10", "sport": "1", "dst": "198.18.206.2", "dport": "18081", "st": "E"}])
    p = PV.run({"type": "wireguard_peer", "op": "delete", "uuid": "11111111-2222-3333-4444-555555555555"}, "vtnet1_vlan10")
    assert p["supported"] is True and p["routes"] == [{"network": "198.18.206.2/32", "before": "tunnel", "after": None}]
    assert p["live"]["connections"] == 1 and p["endpoint"] == {"before": "198.18.110.61:51821", "after": None}


def test_an_interface_address_preview_counts_connections_to_the_old_address(monkeypatch):
    import gc_type_interface as IFT
    monkeypatch.setattr(IFT, "php", lambda *a: {"status": "ok", "record": {"if": "vtnet1_vlan30", "ipaddr": "198.18.30.1", "subnet": "24"}})
    monkeypatch.setattr(IFT, "management_locals", lambda: {"198.18.30.1": ["198.18.201.1"]})
    monkeypatch.setattr(PV, "states", lambda: [{"proto": "tcp", "src": "198.18.102.10", "sport": "1", "dst": "198.18.30.1", "dport": "443", "st": "E"}])
    p = PV.run({"type": "interface_ip", "op": "set", "interface": "opt2", "ipaddr": "198.18.31.1", "subnet": "24"}, "vtnet1_vlan10")
    assert p["old"] == "198.18.30.1/24" and p["new"] == "198.18.31.1/24" and p["management_peers"] == ["198.18.201.1"]
    assert p["live"]["connections"] == 1 and p["notes"]


def test_a_vlan_network_preview_says_no_connection_is_affected():
    p = PV.run({"type": "vlan_interface", "op": "add", "parent": "vtnet1", "tag": "40", "ipaddr": "198.18.40.1", "subnet": "24"}, "vtnet1_vlan10")
    assert p["device"] == "vtnet1_vlan40" and p["new"] == "198.18.40.0/24" and p["live"] is None


def test_a_route_preview_names_the_kernel_routes_and_the_connections(monkeypatch):
    import gc_type_route as RT
    monkeypatch.setattr(RT, "php", lambda *a: {"status": "ok", "gateways": {"LAB_GW": {"gateway": "198.18.110.61", "disabled": "0"}}}
                        if a[0] == "gateways" else {"status": "ok", "route": None})
    monkeypatch.setattr(RT, "routing_table", lambda: {})
    monkeypatch.setattr(RT, "management_peers", lambda: ["198.18.110.34"])
    monkeypatch.setattr(PV, "states", lambda: [{"proto": "tcp", "src": "198.18.102.10", "sport": "1", "dst": "198.51.100.7", "dport": "443", "st": "E"},
                                                {"proto": "tcp", "src": "198.18.102.10", "sport": "2", "dst": "198.18.110.61", "dport": "443", "st": "E"}])
    p = PV.run({"type": "route", "op": "add", "route": {"network": "198.51.100.0/24", "gateway": "LAB_GW"}}, "vtnet1_vlan10")
    assert p["supported"] is True and p["routes"] == [{"when": "after", "network": "198.51.100.0/24", "via": "198.18.110.61", "now": None}]
    assert p["live"]["connections"] == 1 and p["management_peers"] == []


def test_an_alias_preview_lists_added_and_removed_entries_and_the_rules(monkeypatch):
    import gc_type_alias as A
    monkeypatch.setattr(A, "php", lambda *a: {"status": "ok", "alias": {"type": "host", "enabled": "1", "content": "198.18.110.61\n192.0.2.9"}})

    def refs(name, iface):
        refs.actions = {"d27c78e8-e918-4a0c-8262-e48eb5971e81": "block"}
        return ["d27c78e8-e918-4a0c-8262-e48eb5971e81"], []
    monkeypatch.setattr(A, "references", refs)
    monkeypatch.setattr(PV, "states", lambda: [{"proto": "tcp", "src": "198.18.102.10", "sport": "1", "dst": "192.0.2.9", "dport": "80", "st": "E"}])
    p = PV.run({"type": "alias", "op": "set", "name": "SCALPHA_X", "content": ["198.18.110.61", "198.18.110.62"]}, "vtnet1_vlan10")
    assert p["added"] == ["198.18.110.62"] and p["removed"] == ["192.0.2.9"]
    assert p["used_by"] == [{"name": "rule 'SCALPHA allow 18088' (sequence 52, lan)", "decision": "block"}]
    assert p["live"]["connections"] == 1


def test_a_change_set_is_previewed_part_by_part():
    p = PV.run({"type": "changeset", "op": "apply", "parts": [json.loads(json.dumps(BLOCK_18087)),
                {"type": "vlan_interface", "op": "add", "parent": "vtnet1", "tag": "40", "ipaddr": "198.18.40.1", "subnet": "24"}]},
               "vtnet1_vlan10")
    assert p["type"] == "changeset" and p["parts"][0]["takes_over"] and p["parts"][1]["device"] == "vtnet1_vlan40"


def test_overlap_is_decided_conservatively():
    ctx = SH.parse_ifconfig(FX["fw5"]["ifconfig"])
    r = SH.rule_from_expected(E.expected(dict(BLOCK_18087["rule"]), "vtnet1_vlan10", DEVS))
    assert PV.overlap(r, SH.parse_any("pass in quick on vtnet1_vlan10 inet proto tcp from <lanhosts> to any port = 18087"), ctx) is None
    assert PV.overlap(r, SH.parse_any("pass in quick on vtnet1_vlan10 inet proto udp from any to any"), ctx) is False
    assert PV.overlap(r, SH.parse_any("pass in quick on vtnet1_vlan10 inet proto tcp from any to any port 18080:18090"), ctx) is True


# ------------------------------------------------------------------ 0.1.41: floating and outbound rules

OUT_WAN = {"op": "add", "rule": dict(BLOCK_18087["rule"], interface="wan", direction="out", source_net="any")}
FLOAT_ANY = {"op": "add", "rule": dict(BLOCK_18087["rule"], interface="", direction="in")}


def test_an_outbound_rule_says_where_it_acts_and_counts_outbound_connections(monkeypatch):
    states = STATES + "all tcp 198.18.110.68:61000 (198.18.102.10:51000) -> 198.18.110.61:18087       ESTABLISHED:ESTABLISHED\n"
    monkeypatch.setattr(C, "sh", lambda *a, **k: R("\n".join(FX["fw5"]["pf"]) if a[-1] == "-sr" else states if a[-1] == "-ss" else ""))
    p = PV.run(json.loads(json.dumps(OUT_WAN)), "vtnet1_vlan10", "198.18.102.195")
    assert any(n.startswith("outbound: the rule decides traffic LEAVING the firewall on vtnet0") for n in p["notes"])
    assert p["live"]["direction"] == "outbound" and p["live"]["connections"] == 1     # the NAT'ed half only
    assert not any(" in " in t["line"].split(" inet ")[0] for t in p["takes_over"])  # inbound rules never decide it


def test_a_floating_rule_on_every_interface_is_placed_before_the_interface_rules():
    p = PV.run(json.loads(json.dumps(FLOAT_ANY)), "vtnet1_vlan10", "198.18.102.195")
    assert "floating: the rule is loaded before all interface rules" in p["notes"]
    names = {t["name"] for t in p["takes_over"]}
    assert "rule 'Default allow LAN to any rule' (sequence 1000, lan)" in names


def test_overlap_respects_direction_and_interface_lists():
    ctx = SH.parse_ifconfig(FX["fw5"]["ifconfig"])
    out = SH.rule_from_expected(E.expected(dict(OUT_WAN["rule"]), None, DEVS))
    assert PV.overlap(out, SH.parse_any("pass in quick on vtnet0 inet proto tcp from any to any"), ctx) is False
    assert PV.overlap(out, SH.parse_any("pass out quick on vtnet0 inet proto tcp from any to any"), ctx) is True
    assert PV.overlap(out, SH.parse_any("pass quick inet proto tcp from any to any"), ctx) is True
    both = SH.rule_from_expected(E.expected(dict(OUT_WAN["rule"], interface="lan,wan", direction="any"), None, DEVS))
    assert PV.overlap(both, SH.parse_any("pass in quick on vtnet1_vlan10 inet proto tcp from any to any"), ctx) is True
    full = SH.covers(PV._as_coverer(both), PV._as_covered(SH.parse_any("pass on vtnet0 inet proto tcp from any to 198.18.110.61 port = 18087")), ctx)
    assert full is True
