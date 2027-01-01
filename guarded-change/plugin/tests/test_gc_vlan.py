"""0.1.34: change type "vlan_interface" - a new VLAN network (device + assignment + address), proof and rollback."""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402
import gc_type_vlan as VL  # noqa: E402
import gc_types as T  # noqa: E402

OP = "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10"
# gc_vlanif.php context of test-fw-6 (26.7.10p2)
CTX = {"status": "ok", "parents": ["vtnet0", "vtnet1"], "next_ifname": "opt3",
       "vlans": {"342af23f-945d-4331-8746-37e9157baa0c": {"if": "vtnet1", "tag": "10", "vlanif": "vtnet1_vlan10", "descr": ""},
                 "fd3d43b5-48b2-4f84-bd15-92657a4b36e2": {"if": "vtnet1", "tag": "30", "vlanif": "vtnet1_vlan30", "descr": ""}},
       "assigned": {"wan": {"if": "vtnet0", "ipaddr": "198.18.110.69", "subnet": "24"}, "lan": {"if": "vtnet1_vlan10", "ipaddr": "198.18.102.7", "subnet": "24"},
                    "opt2": {"if": "vtnet1_vlan30", "ipaddr": "", "subnet": ""}}}
ADD = {"type": "vlan_interface", "op": "add", "parent": "vtnet1", "tag": "40", "ipaddr": "198.18.40.1", "subnet": "24", "descr": "branch 40"}


class FW:
    def __init__(self):
        self.vlans, self.ifs, self.devs = {}, {}, {}
        self.apply_follows = True
        self.rules_on_new = 0

    def php(self, script, *args):
        cmd = args[0]
        if cmd == "context":
            return copy.deepcopy(CTX)
        if cmd == "add":
            a = json.loads(args[1])
            self.vlans["v-1"] = {"if": a["parent"], "tag": a["tag"], "vlanif": f"{a['parent']}_vlan{a['tag']}", "descr": a["descr"]}
            self.ifs["opt3"] = {"if": f"{a['parent']}_vlan{a['tag']}", "ipaddr": a["ipaddr"], "subnet": a["subnet"], "descr": a["descr"], "enable": "1"}
            return {"status": "ok", "vlan_uuid": "v-1", "ifname": "opt3", "vlanif": self.ifs["opt3"]["if"], "interface": dict(self.ifs["opt3"])}
        if cmd == "apply":
            if self.apply_follows:
                i = self.ifs[args[1]]
                self.devs[i["if"]] = {"addrs": [f"{i['ipaddr']}/{i['subnet']}"], "tag": "40", "parent": "vtnet1"}
            return {"status": "ok"}
        if cmd == "get":
            return {"status": "ok", "vlan": copy.deepcopy(self.vlans.get(args[1])), "interface": copy.deepcopy(self.ifs.get(args[2]))}
        if cmd == "find":
            return {"status": "ok", "vlans": [u for u, v in self.vlans.items() if args[1] in v["descr"]],
                    "interfaces": [k for k, v in self.ifs.items() if args[1] in v["descr"]]}
        if cmd == "remove":
            r = json.loads(args[1])
            cur = self.ifs.get(r["ifname"])
            same = cur is not None and all(cur.get(k) == r["post"].get(k) for k in ("if", "ipaddr", "subnet", "enable"))
            if cur is not None and (not same or self.rules_on_new):
                return {"status": "ok", "outcome": "conflict", "foreign": [] if same else ["interface.ipaddr"],
                        "rules_on_interface": self.rules_on_new}
            self.ifs.pop(r["ifname"], None)
            self.vlans.pop(r["vlan_uuid"], None)
            self.devs.pop(r["vlanif"], None)
            return {"status": "ok", "outcome": "removed"}
        raise AssertionError(args)


@pytest.fixture
def fw(monkeypatch):
    f = FW()
    monkeypatch.setattr(T, "run_php", f.php)
    monkeypatch.setattr(VL, "device", lambda dev: copy.deepcopy(f.devs.get(dev)))
    monkeypatch.setattr(C, "ruleset_fingerprint", lambda: "fp")
    monkeypatch.setattr(C, "alert", lambda *a, **k: None)
    monkeypatch.setattr(VL.time, "sleep", lambda s: None)
    monkeypatch.setattr(C, "now", lambda it=iter(range(0, 100000, 20)): float(next(it)))
    return f


class J:
    def __init__(self, d):
        self.d = d

    def event(self, what, **kv):
        self.d.setdefault("events", []).append({"event": what, **kv})


def armed(change):
    T.get("vlan_interface").validate(change)
    d = {"op_id": OP, "marker": f"[gc:{OP[:8]}]", "change": change, "type": "vlan_interface", "attempts": 0, "iface": "vtnet1_vlan10",
         "state": "armed"}
    d.update(T.get("vlan_interface").arm(d, change, "vtnet1_vlan10"))
    return d


def test_registered():
    assert T.catalogue()["vlan_interface"] == {"ops": ["add", "delete"], "version": 2}


@pytest.mark.parametrize("bad", [
    dict(ADD, op="delete"), {"type": "vlan_interface", "op": "delete", "interface": "lan"},
    {"type": "vlan_interface", "op": "remove", "interface": "opt2"}, dict(ADD, parent="vtnet1_vlan10"), dict(ADD, tag="4095"), dict(ADD, subnet="8"),
    dict(ADD, ipaddr="198.18.40.0"), dict(ADD, ipaddr="2001:db8::1"), dict(ADD, gateway="x"),
])
def test_malformed_vlan_changes_are_refused(bad):
    with pytest.raises(T.Refused):
        T.get("vlan_interface").validate(json.loads(json.dumps(bad)))


@pytest.mark.parametrize("change, why", [
    (dict(ADD, tag="30"), "VLAN 30 already exists on vtnet1"),
    (dict(ADD, ipaddr="198.18.102.200"), "overlaps the network of lan"),
    (dict(ADD, parent="vtnet7"), "not a physical device"),
])
def test_out_of_scope_vlans_are_refused_at_arm(fw, change, why):
    with pytest.raises(T.Refused) as e:
        armed(json.loads(json.dumps(change)))
    assert why in e.value.detail


def test_add_proves_the_device_and_rolls_back_completely(fw):
    t = T.get("vlan_interface")
    d = armed(json.loads(json.dumps(ADD)))
    assert d["change"]["descr"].endswith(f"[gc:{OP[:8]}]") and d["effect_expected"]["vlanif"] == "vtnet1_vlan40"
    r = t.write(d)
    d.update(r["journal"], state="applied")
    assert t.after_write(d, r)["journal"]["pf_visible"] is True
    assert t.effect_proof(d)["ok"] is True
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "rolled_back" and not fw.vlans and not fw.ifs and not fw.devs


def test_a_device_that_does_not_come_up_is_not_proven(fw):
    fw.apply_follows = False
    t = T.get("vlan_interface")
    d = armed(json.loads(json.dumps(ADD)))
    r = t.write(d)
    d.update(r["journal"], state="applied")
    assert t.after_write(d, r)["journal"]["pf_visible"] is False and t.effect_proof(d)["ok"] is False


def test_rules_put_on_the_new_interface_during_the_window_make_a_conflict(fw):
    t = T.get("vlan_interface")
    d = armed(json.loads(json.dumps(ADD)))
    r = t.write(d)
    d.update(r["journal"], state="applied")
    t.after_write(d, r)
    fw.rules_on_new = 2
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "conflict" and "opt3" in fw.ifs                       # nothing removed under somebody's rules


def test_a_crash_between_write_and_journal_is_found_by_the_marker(fw):
    t = T.get("vlan_interface")
    d = armed(json.loads(json.dumps(ADD)))
    t.write(d)                                                                  # journal never got uuid/ifname
    d.update(state="applying", attempts=1)
    t.rollback(J(d))
    assert d["state"] == "rolled_back" and not fw.ifs



# ------------------------------------------------------------------ 0.1.43: delete an existing VLAN network

V30 = "fd3d43b5-48b2-4f84-bd15-92657a4b36e2"
CFG30 = {"if": "vtnet1_vlan30", "descr": "VLAN30", "enable": "1", "ipaddr": "198.18.30.1", "subnet": "24", "spoofmac": ""}
VLAN30 = {"if": "vtnet1", "tag": "30", "pcp": "0", "proto": "", "descr": "", "vlanif": "vtnet1_vlan30"}
DEL = {"type": "vlan_interface", "op": "delete", "interface": "opt2"}


class FWD(FW):
    """The firewall with an existing VLAN network opt2 (vtnet1_vlan30, 198.18.30.1/24)."""

    def __init__(self):
        super().__init__()
        self.cfg = {"opt2": dict(CFG30)}
        self.vl = {V30: dict(VLAN30)}
        self.devs = {"vtnet1_vlan30": {"addrs": ["198.18.30.1/24"], "tag": "30", "parent": "vtnet1"}}
        self.refs = []
        self.recreated_by_someone = False

    def php(self, script, *args):
        cmd = args[0]
        if cmd == "snapshot":
            cfg = self.cfg.get(args[1])
            return {"status": "ok", "ifname": args[1], "interface_cfg": copy.deepcopy(cfg), "vlan_uuid": V30 if cfg else None,
                    "vlan": copy.deepcopy(self.vl.get(V30)) if cfg else None, "references": list(self.refs), "stacked_on_it": [],
                    "interface": {k: (cfg or {}).get(k, "") for k in ("if", "ipaddr", "subnet", "descr", "enable")} if cfg else None}
        if cmd == "delete":
            r = json.loads(args[1])
            if self.cfg.get(r["ifname"]) != r["expected_interface"] or self.vl.get(r["vlan_uuid"]) != r["expected_vlan"]:
                return {"status": "changed_since_arm", "fields": ["interface"]}
            self.cfg.pop(r["ifname"])
            self.vl.pop(r["vlan_uuid"])
            return {"status": "ok", "outcome": "deleted"}
        if cmd == "apply_delete":
            if self.apply_follows:
                self.devs.pop("vtnet1_vlan30", None)
            return {"status": "ok"}
        if cmd == "restore_deleted":
            r = json.loads(args[1])
            if self.recreated_by_someone or r["ifname"] in self.cfg or r["vlan_uuid"] in self.vl:
                return {"status": "ok", "outcome": "present_different"}
            self.cfg[r["ifname"]], self.vl[r["vlan_uuid"]] = r["interface_cfg"], r["vlan"]
            self.devs["vtnet1_vlan30"] = {"addrs": ["198.18.30.1/24"], "tag": "30", "parent": "vtnet1"}
            return {"status": "ok", "outcome": "restored"}
        if cmd == "get":
            c = self.cfg.get(args[2])
            return {"status": "ok", "vlan": copy.deepcopy(self.vl.get(args[1])),
                    "interface": {k: c.get(k, "") for k in ("if", "ipaddr", "subnet", "descr", "enable")} if c else None}
        return super().php(script, *args)


@pytest.fixture
def fwd(monkeypatch):
    f = FWD()
    monkeypatch.setattr(T, "run_php", f.php)
    monkeypatch.setattr(VL, "device", lambda dev: copy.deepcopy(f.devs.get(dev)))
    monkeypatch.setattr(C, "ruleset_fingerprint", lambda: "fp")
    monkeypatch.setattr(C, "alert", lambda *a, **k: None)
    monkeypatch.setattr(VL.time, "sleep", lambda s: None)
    monkeypatch.setattr(C, "now", lambda it=iter(range(0, 100000, 20)): float(next(it)))
    import gc_type_interface as IFT
    import gc_type_route as RT
    monkeypatch.setattr(IFT, "management_locals", lambda: {})
    monkeypatch.setattr(RT, "management_peers", lambda: [])
    return f


def test_delete_proves_the_device_is_gone_and_restores_it_exactly(fwd):
    t = T.get("vlan_interface")
    d = armed(dict(DEL))
    assert d["effect_expected"] == {"vlanif": "vtnet1_vlan30", "parent": "vtnet1", "tag": "30", "want": None, "present": False,
                                    "delete": True, "restore_want": "198.18.30.1/24"}
    r = t.write(d)
    d.update(r["journal"], state="applied")
    assert t.after_write(d, r)["journal"]["pf_visible"] is True
    assert t.effect_proof(d)["ok"] is True and t.unconfirmed_active(d, t.current(d)) is True
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "rolled_back" and fwd.cfg["opt2"] == CFG30 and fwd.vl[V30] == VLAN30     # exactly as before
    assert "vtnet1_vlan30" in fwd.devs and t.unconfirmed_active(d, t.current(d)) is False


def test_a_vlan_network_that_is_still_used_is_not_deleted(fwd):
    fwd.refs = ["/OPNsense/Firewall/Filter/rules/rule/interface", "/dhcpd/opt2"]
    with pytest.raises(T.Refused) as e:
        armed(dict(DEL))
    assert "still names opt2 at /OPNsense/Firewall/Filter/rules/rule/interface" in e.value.detail and "/dhcpd/opt2" in e.value.detail


def test_the_test_clients_interface_and_unknown_interfaces_are_refused(fwd):
    fwd.cfg["opt2"]["if"] = "vtnet1_vlan10"
    with pytest.raises(T.Refused) as e:
        armed(dict(DEL))
    assert "test client's interface" in e.value.detail
    with pytest.raises(T.Refused) as e:
        armed({"type": "vlan_interface", "op": "delete", "interface": "opt9"})
    assert e.value.code == "rule_not_found"


def test_a_vlan_network_recreated_by_someone_is_a_conflict_not_overwritten(fwd):
    t = T.get("vlan_interface")
    d = armed(dict(DEL))
    r = t.write(d)
    d.update(r["journal"], state="applied")
    t.after_write(d, r)
    fwd.recreated_by_someone = True
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "conflict"


def test_a_change_between_arm_and_write_is_refused(fwd):
    t = T.get("vlan_interface")
    d = armed(dict(DEL))
    fwd.cfg["opt2"]["ipaddr"] = "198.18.31.1"
    assert t.write(d)["status"] == "changed_since_arm"


def test_management_connections_on_the_network_need_the_acknowledgement(fwd, monkeypatch):
    import gc_type_route as RT
    monkeypatch.setattr(RT, "management_peers", lambda: ["198.18.30.50"])
    with pytest.raises(T.Refused) as e:
        armed(dict(DEL))
    assert e.value.code == "management_path"
