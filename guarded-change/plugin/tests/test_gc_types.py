"""0.1.13 (Beta 1.1): change types - registry, dispatch, old journals, fail-closed for types this plugin does not know."""
import inspect
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_type_rule as R  # noqa: E402
import gc_types as T  # noqa: E402

SPEC = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "token_sha256": "a" * 64, "window_s": 120, "iface": "vtnet1_vlan10",
        "test_ip": "198.18.102.199", "coverage_fingerprint": "b" * 64}


def test_the_rule_type_is_registered_with_its_operations():
    cat = T.catalogue()
    assert cat["rule"] == {"ops": ["add", "set", "delete"], "version": 2}
    assert isinstance(T.get("rule"), R.RuleType)


def test_every_method_the_interface_requires_is_implemented_by_the_rule_type():
    required = [n for n, f in inspect.getmembers(T.ChangeType, inspect.isfunction)
                if "raise NotImplementedError" in inspect.getsource(f)]
    assert required, "the interface must declare required methods"
    missing = [n for n in required if getattr(R.RuleType, n) is getattr(T.ChangeType, n)]
    assert not missing, missing


@pytest.mark.parametrize("change, typ", [({"op": "add"}, "rule"), ({"type": "rule", "op": "add"}, "rule"),
                                         ({"type": "route", "op": "add"}, "route")])
def test_type_of_a_change(change, typ):
    assert T.type_name(change) == typ


def test_a_journal_written_before_change_types_is_a_rule_operation():
    old = {"op_id": SPEC["op_id"], "change": {"op": "set", "uuid": "x", "rule": {"log": "1"}}, "state": "confirmed"}
    assert T.of(old).name == "rule"
    assert T.of({"op_id": SPEC["op_id"], "unreadable": True}).name == "rule"     # unreadable journal: no change at all


def test_an_unknown_change_type_is_refused_before_anything_happens():
    with pytest.raises(T.Refused) as e:
        G.validate_spec(dict(SPEC, change={"type": "nat64", "op": "set", "nat64": {}}))
    assert e.value.code == "unsupported_change" and "rule" in e.value.detail


def test_the_rule_type_still_checks_the_shape_of_its_change():
    G.validate_spec(dict(SPEC, change={"type": "rule", "op": "add", "rule": {"action": "pass"}}))
    G.validate_spec(dict(SPEC, change={"op": "add", "rule": {"action": "pass"}}))            # without "type": rule
    for bad in ({"op": "remove", "rule": {"a": "b"}}, {"op": "set", "rule": {"a": "b"}}, {"op": "add", "rule": {}},
                {"op": "add", "rule": {"Bad-Key": "x"}}):
        with pytest.raises(T.Refused):
            G.validate_spec(dict(SPEC, change=bad))


@pytest.fixture
def no_alerts(monkeypatch):
    monkeypatch.setattr(C, "_last_seq", lambda: 0)
    monkeypatch.setattr(C, "_max_seq_in_files", lambda tail=65536: 0)
    monkeypatch.setattr(C, "current_stream", lambda: None)


def test_firewall_verify_is_not_clean_with_an_operation_of_an_unknown_type(monkeypatch, no_alerts):
    alien = {"op_id": SPEC["op_id"], "state": "conflict", "change": {"type": "alien", "op": "x"}}
    monkeypatch.setattr(G, "all_journals", lambda include_archive=False: [alien])
    monkeypatch.setattr(R.RuleType, "firewall_check", lambda self, js, af: {"problems": [], "operations_not_clean": []})
    out = G.cmd_verify(None)
    assert out["verified"] is False and any("unsupported change type" in p for p in out["problems"])


def test_firewall_verify_collects_the_findings_of_every_type(monkeypatch, no_alerts):
    seen = {}

    def check(self, js, af):
        seen["journals"] = [d["op_id"] for d in js]
        return {"problems": ["leftover"], "operations_not_clean": [{"op_id": "x"}], "marker_rules_unconfirmed": []}
    rule_op = {"op_id": SPEC["op_id"], "state": "confirmed", "change": {"op": "add", "rule": {}}}
    monkeypatch.setattr(G, "all_journals", lambda include_archive=False: [rule_op])
    monkeypatch.setattr(R.RuleType, "firewall_check", check)
    out = G.cmd_verify(None)
    assert seen["journals"] == [SPEC["op_id"]] and out["verified"] is False
    assert out["problems"] == ["leftover"] and out["operations_not_clean"] == [{"op_id": "x"}]


def test_an_open_operation_of_an_unknown_type_locks_every_object(monkeypatch):
    alien = {"op_id": SPEC["op_id"], "state": "applied", "deadline_ts": 1.0, "change": {"type": "alien"}}
    monkeypatch.setattr(G, "open_ops", lambda include_archive=False: [alien])
    assert G.cmd_lockcheck("any-uuid")["locked"] is True


def test_the_status_of_an_operation_of_an_unknown_type_still_renders(monkeypatch):
    alien = {"op_id": SPEC["op_id"], "state": "conflict", "deadline_ts": 1.0, "change": {"type": "alien"}}
    v = G.status_view(alien)
    assert v["comparison"] == {"error": "unsupported change type"} and "Somebody else changed the object" in v["manual_action"]


def test_rule_operations_keep_the_rule_wording_and_lock_their_rule(monkeypatch):
    op = {"op_id": SPEC["op_id"], "state": "applied", "deadline_ts": 1.0, "uuid": "u1", "change": {"op": "set", "uuid": "u1"}}
    monkeypatch.setattr(G, "open_ops", lambda: [op])
    assert G.cmd_lockcheck("u1")["locked"] and not G.cmd_lockcheck("u2")["locked"]
    assert "Somebody else changed the rule" in R.RuleType().manual("conflict")


def test_the_installation_of_the_operation_is_validated():
    ch = {"op": "add", "rule": {"action": "pass"}}
    G.validate_spec(dict(SPEC, change=dict(ch), installation={"id": "a1b2c3d4-0000-4000-8000-00000000abcd", "label": "opnexus-prod"}))
    G.validate_spec(dict(SPEC, change=dict(ch)))                                   # optional (older OPNexus)
    for bad in ({"id": "has space"}, {"id": ""}, "string", {"id": "ok", "label": "x" * 81}):
        with pytest.raises(T.Refused):
            G.validate_spec(dict(SPEC, change=dict(ch), installation=bad))


def test_selftest_rules_never_touch_real_traffic():
    """Every self-test rule has the TEST-NET source or a TEST-NET destination, and none is any-to-any."""
    import ipaddress
    import gc_selftest as ST
    testnet = ipaddress.ip_network("192.0.2.0/24")

    def in_testnet(v):
        try:
            return ipaddress.ip_network(v, strict=False).subnet_of(testnet)
        except ValueError:
            return False
    for name, c in ST.CASES.items():
        src = c.get("source_net", ST.SRC)
        dst = c.get("destination_net")
        assert (in_testnet(src) and c.get("source_not") != "1") or (in_testnet(dst) and c.get("destination_not") != "1"), name
        assert not (src in ("any", "") and dst in ("any", "", None)), name


def test_every_change_type_reports_pf_visible_after_the_write(monkeypatch):
    """Contract with OPNexus (Beta 1.4 acceptance ALS1): after apply the journal of EVERY type carries `pf_visible`
    (the backend aborts without it). Checked for each registered type with its system calls stubbed."""
    import gc_type_alias as A
    monkeypatch.setattr(R, "pf_reload_and_wait", lambda *a, **k: True)
    monkeypatch.setattr(R, "pf_label_lines", lambda label: ["pass in quick ..."])
    monkeypatch.setattr(A, "apply_and_wait", lambda name, want, timeout=30: True)
    monkeypatch.setattr(A, "table", lambda name: ["198.18.110.61"])
    import gc_type_route as RT
    monkeypatch.setattr(RT, "apply_and_wait", lambda net, gw, timeout=30: True)
    monkeypatch.setattr(RT, "routing_table", lambda: {})
    cases = {"rule": ({"change": {"op": "add"}}, {"journal": {"uuid": "u", "post": {"enabled": "1"}}}),
             "alias": ({"alias_name": "X", "effect_expected": {"entries": ["198.18.110.61"]}}, {"journal": {"post": {}}}),
             "route": ({"effect_expected": {"network": "198.51.100.0/24", "kernel_gateway": "198.18.110.61", "pre_network": None}},
                       {"journal": {"uuid": "u", "post": {}}}),
             "wireguard_peer": ({"effect_expected": {"device": "wg0", "pubkey": "k", "pre_pubkey": None, "device_peer": None,
                                                     "post_networks": [], "pre_networks": [], "handshake_required": False}},
                                {"journal": {"uuid": "u", "post": {}}})}
    cases["interface_ip"] = ({"effect_expected": {"interface": "opt2", "device": "vtnet1_vlan30", "want": ["198.18.30.1/24"],
                                                    "pre_want": []}}, {"journal": {"uuid": "opt2", "post": {}}})
    import gc_type_interface as IFT
    monkeypatch.setattr(IFT, "apply_and_wait", lambda dev, want, timeout=45, ifname="": True)
    monkeypatch.setattr(IFT, "device_v4", lambda dev: ["198.18.30.1/24"])
    import gc_type_wireguard as WG
    monkeypatch.setattr(WG.WireguardPeerType, "_apply_and_wait", lambda *a, **k: True)
    monkeypatch.setattr(WG, "wg_show", lambda dev: {})
    import gc_type_gateway as GWT
    monkeypatch.setattr(GWT, "apply_and_wait", lambda want_default, want_routes, timeout=30, family="inet", not_default=None: True)
    monkeypatch.setattr(GWT, "kernel_picture", lambda want_default, want_routes, family="inet", not_default=None: (True, {}))
    cases["gateway"] = ({"effect_expected": {"default": "198.18.110.1", "routes": {}, "name": "LAB_GW"}}, {"journal": {"uuid": "u", "post": {}}})
    import gc_type_vip as VT
    monkeypatch.setattr(VT, "apply_and_wait", lambda dev, wants, timeout=30: True)
    monkeypatch.setattr(VT, "device_vips", lambda dev: ({}, {}))
    cases["vip"] = ({"effect_expected": {"device": "vtnet1_vlan10", "wants": [], "address": "198.18.102.56"}}, {"journal": {"uuid": "u", "post": {}}})
    import gc_type_vlan as VLT
    monkeypatch.setattr(VLT, "php", lambda *a: {"status": "ok"})
    monkeypatch.setattr(VLT, "matches", lambda e: True)
    monkeypatch.setattr(VLT, "device", lambda dev: {"addrs": ["198.18.40.1/24"], "tag": "40", "parent": "vtnet1"})
    cases["vlan_interface"] = ({"ifname": "opt3", "effect_expected": {"vlanif": "vtnet1_vlan40", "parent": "vtnet1", "tag": "40",
                                                                      "want": "198.18.40.1/24", "present": True}}, {"journal": {}})
    # the set carries pf_visible over its parts (each part's after_write ran inside write_j, part after part)
    cases["changeset"] = ({"parts": [{"type": "rule"}, {"type": "alias"}], "setlog": [{"part": 0, "visible": True},
                                                                                     {"part": 1, "visible": True}]}, {})
    assert set(cases) == set(T.load()), "a new change type needs its case here"
    for name, (d, result) in cases.items():
        aw = T.get(name).after_write(d, result)
        assert aw["journal"].get("pf_visible") is True, name


def test_saved_but_unapplied_changes_are_named(monkeypatch):
    """Review B6R-07: Guarded Change never activates somebody else's pending changes with its own."""
    monkeypatch.setattr(T, "run_php", lambda script, *a: {"status": "ok", "interfaces_apply": ["opt2"], "dirty": ["filter"]})
    assert T.pending_unapplied() == ["interface opt2 waits for 'Apply'", "the filter configuration has unapplied changes"]
    monkeypatch.setattr(T, "run_php", lambda script, *a: {"status": "ok", "interfaces_apply": [], "dirty": []})
    assert T.pending_unapplied() == []
