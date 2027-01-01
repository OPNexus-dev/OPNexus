"""0.1.27 (B5.4): change type "gateway" - prediction, scope, management path, proof, rollback."""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_type_gateway as GW  # noqa: E402
import gc_type_route as RT  # noqa: E402
import gc_types as T  # noqa: E402

OP = "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10"
WAN, LAB = "3141524d-a11f-4fea-9344-8d944ba95e21", "eac4f923-ffd5-47ff-9975-383ead0f5e08"
# the gateway context of test-fw-6 (gc_gateways.php context, 26.7.10p2) with the lab gateway and its route
CTX = {"status": "ok",
       "picture": {"default": {"name": "WAN_GW", "gateway": "198.18.110.1"},
                   "gateways": {"WAN_GW": {"uuid": WAN, "gateway": "198.18.110.1", "interface": "wan", "if": "vtnet0", "disabled": "0",
                                           "defaultgw": "1", "dynamic": False, "virtual": False, "force_down": "0"},
                                "LAB_GW": {"uuid": LAB, "gateway": "198.18.110.61", "interface": "wan", "if": "vtnet0", "disabled": "0",
                                           "defaultgw": "0", "dynamic": False, "virtual": False, "force_down": "0"}}},
       "routes": {"LAB_GW": [{"uuid": "a6b52ec4-c199-42dd-806d-623ac16c66d6", "network": "198.51.100.0/24", "enabled": "1"}]},
       "groups": {}, "rules": {},
       "interfaces": {"wan": {"ipaddr": "198.18.110.69", "subnet": "24", "if": "vtnet0"},
                      "lan": {"ipaddr": "198.18.102.7", "subnet": "24", "if": "vtnet1_vlan10"},
                      "lo0": {"ipaddr": "127.0.0.1", "subnet": "8", "if": "lo0"}, "opt1": {"ipaddr": "", "subnet": "", "if": "vtnet1_vlan20"}},
       "gw_switch_default": False}
PRE_LAB = {"name": "LAB_GW", "descr": "SCALPHA lab gateway", "interface": "wan", "ipprotocol": "inet", "gateway": "198.18.110.61",
           "defaultgw": "0", "disabled": "0", "fargw": "0", "monitor_disable": "1", "monitor": "", "priority": "255", "weight": "1",
           "force_down": "0"}
NETSTAT = """Routing tables

Internet:
Destination        Gateway            Flags         Netif Expire
default            {default}        UGS          vtnet0
198.18.110.0/24     link#1             U            vtnet0
198.18.110.69       link#3             UHS             lo0
198.18.102.0/24     link#9             U      vtnet1_vlan1
198.51.100.0/24    {route}       UGS          vtnet0
"""


class FW:
    """The firewall as the gateway type sees it: the model (gc_gateways.php) and the kernel table that follows it on apply."""

    def __init__(self):
        self.ctx = copy.deepcopy(CTX)
        self.gw = {LAB: dict(PRE_LAB)}
        self.kernel = {"default": "198.18.110.1", "route": "198.18.110.61"}
        self.peers = ["198.18.110.34"]
        self.apply_follows = True
        self.calls = []

    def picture_after(self, uuid_, fields):
        pic = copy.deepcopy(self.ctx["picture"])
        if uuid_ == "-":
            pic["gateways"][fields["name"]] = {"gateway": fields["gateway"], "disabled": fields.get("disabled", "0"),
                                               "defaultgw": fields.get("defaultgw", "0"), "interface": fields["interface"]}
            if fields.get("defaultgw") == "1":
                pic["default"] = {"name": fields["name"], "gateway": fields["gateway"]}
            return pic
        name = next(n for n, g in pic["gateways"].items() if g.get("uuid") == uuid_)
        if fields.get("__delete"):
            del pic["gateways"][name]
            return pic
        pic["gateways"][name].update({k: v for k, v in fields.items() if k in ("gateway", "disabled", "defaultgw")})
        if fields.get("defaultgw") == "1":
            pic["default"] = {"name": name, "gateway": pic["gateways"][name]["gateway"]}
        return pic

    def php(self, script, *args):
        self.calls.append(args)
        cmd = args[0]
        if cmd == "context":
            return copy.deepcopy(self.ctx)
        if cmd == "predict":
            return {"status": "ok", "picture": self.picture_after(args[1], json.loads(args[2]))}
        if cmd == "get":
            return {"status": "ok", "gateway": copy.deepcopy(self.gw.get(args[1]))}
        if cmd == "find":
            return {"status": "ok", "uuids": [u for u, g in self.gw.items() if args[1] in g.get("descr", "")]}
        if cmd == "set":
            self.gw[args[1]].update(json.loads(args[2]))
            self._model()
            return {"status": "ok", "uuid": args[1], "gateway": dict(self.gw[args[1]])}
        if cmd == "add":
            u = "99999999-0000-4000-8000-000000000001"
            self.gw[u] = dict(json.loads(args[1]))
            return {"status": "ok", "uuid": u, "gateway": dict(self.gw[u])}
        if cmd == "restore":
            body = json.loads(args[2])
            cur = self.gw.get(args[1])
            if cur is None:
                return {"status": "ok", "outcome": "absent"}
            if GW._sem(cur) != GW._sem(body["post"]):
                return {"status": "ok", "outcome": "conflict"}
            cur.update({k: v for k, v in body["pre"].items() if k != "name"})
            self._model()
            return {"status": "ok", "outcome": "restored"}
        if cmd == "undo_add":
            self.gw.pop(args[1], None)
            return {"status": "ok", "outcome": "deleted"}
        raise AssertionError(args)

    def _model(self):
        lab = self.gw[LAB]
        self.ctx["picture"]["gateways"]["LAB_GW"].update(gateway=lab["gateway"], disabled=lab["disabled"], defaultgw=lab["defaultgw"])
        if lab["defaultgw"] == "1" and lab["disabled"] == "0":
            self.ctx["picture"]["default"] = {"name": "LAB_GW", "gateway": lab["gateway"]}
        else:
            self.ctx["picture"]["default"] = {"name": "WAN_GW", "gateway": "198.18.110.1"}

    def apply(self):
        if self.apply_follows:
            self.kernel = {"default": self.ctx["picture"]["default"]["gateway"],
                           "route": self.ctx["picture"]["gateways"]["LAB_GW"]["gateway"]}

    def sh(self, *a, **k):
        class R:
            returncode = 0
            stderr = ""
        r = R()
        if "netstat" in a[0]:
            r.stdout = NETSTAT.format(**self.kernel)
        elif "pfctl" in a[0]:
            r.stdout = "".join(f"all tcp 198.18.110.69:443 <- {p}:50000       ESTABLISHED:ESTABLISHED\n" for p in self.peers)
        elif "configctl" in a[0]:
            self.apply()
            r.stdout = ""
        else:
            r.stdout = ""
        return r


@pytest.fixture
def fw(monkeypatch):
    f = FW()
    monkeypatch.setattr(T, "run_php", f.php)
    monkeypatch.setattr(C, "sh", f.sh)
    monkeypatch.setattr(C, "lab_faults", lambda: {})
    monkeypatch.setattr(C, "ruleset_fingerprint", lambda: "fp")
    monkeypatch.setattr(C, "alert", lambda *a, **k: None)
    monkeypatch.setattr(GW.time, "sleep", lambda s: None)
    return f


class J:
    def __init__(self, d):
        self.d = d

    def event(self, what, **kv):
        self.d.setdefault("events", []).append({"event": what, **kv})


def armed(fw, change, ack=False):
    T.get("gateway").validate(change)
    d = {"op_id": OP, "marker": f"[gc:{OP[:8]}]", "change": change, "type": "gateway", "attempts": 0, "management_path_ack": ack,
         "deadline_ts": C.now() + 120, "state": "armed"}
    d.update(T.get("gateway").arm(d, change, "vtnet1_vlan10"))
    return d


SET_LAB = {"type": "gateway", "op": "set", "uuid": LAB, "gateway": {"gateway": "198.18.110.62"}}


# ------------------------------------------------------------------ shape

def test_the_gateway_type_is_registered():
    assert T.catalogue()["gateway"] == {"ops": ["add", "set", "delete"], "version": 1}
    assert "gateway" in T.catalogue()["changeset"]["part_types"]


@pytest.mark.parametrize("bad", [
    {"type": "gateway", "op": "move", "uuid": LAB, "gateway": {"gateway": "198.18.110.62"}},
    {"type": "gateway", "op": "set", "uuid": "x", "gateway": {"gateway": "198.18.110.62"}},
    {"type": "gateway", "op": "set", "uuid": LAB, "gateway": {"ipprotocol": "inet6"}},          # not changeable
    {"type": "gateway", "op": "set", "uuid": LAB, "gateway": {"gateway": "dynamic"}},
    {"type": "gateway", "op": "set", "uuid": LAB, "gateway": {"defaultgw": "yes"}},
    {"type": "gateway", "op": "set", "uuid": LAB, "gateway": {"priority": "300"}},
    {"type": "gateway", "op": "add", "gateway": {"name": "X_GW", "gateway": "198.18.110.62"}},     # no interface
    {"type": "gateway", "op": "add", "gateway": {"name": "bad name", "interface": "wan", "gateway": "198.18.110.62"}},
    {"type": "gateway", "op": "delete", "uuid": LAB, "gateway": {"gateway": "198.18.110.62"}},
])
def test_malformed_gateway_changes_are_refused(bad):
    with pytest.raises(T.Refused):
        T.get("gateway").validate(bad)


# ------------------------------------------------------------------ arm

def test_changing_the_address_predicts_the_route_via_the_gateway(fw):
    d = armed(fw, SET_LAB)
    e = d["effect_expected"]
    assert e["routes"] == {"198.51.100.0/24": "198.18.110.62"} and e["pre_routes"] == {"198.51.100.0/24": "198.18.110.61"}
    assert e["default"] == e["pre_default"] == "198.18.110.1" and d["management_path"] is None
    assert d["pre"]["gateway"] == "198.18.110.61" and d["gateway_name"] == "LAB_GW"


def test_making_it_the_default_predicts_the_new_default_route(fw):
    d = armed(fw, {"type": "gateway", "op": "set", "uuid": LAB, "gateway": {"defaultgw": "1"}})
    assert d["effect_expected"]["default"] == "198.18.110.61" and d["effect_expected"]["pre_default"] == "198.18.110.1"
    assert d["management_path"] is None            # OPNexus (198.18.110.34) is in the connected WAN network


def test_a_default_change_under_a_management_connection_from_outside_needs_the_acknowledgement(fw):
    fw.peers = ["203.0.113.5"]
    change = {"type": "gateway", "op": "set", "uuid": LAB, "gateway": {"defaultgw": "1"}}
    with pytest.raises(T.Refused) as e:
        armed(fw, change)
    assert e.value.code == "management_path" and "203.0.113.5" in e.value.detail
    assert armed(fw, change, ack=True)["management_path"]["ack"] is True


def test_a_management_connection_over_a_tunnel_is_not_on_the_default_route(fw, monkeypatch):
    """scr6 reaches test-fw-6 over a WireGuard overlay: its network is in the kernel table, not in the interface config."""
    fw.peers = ["198.18.201.1"]
    orig = fw.sh

    def sh(*a, **k):
        r = orig(*a, **k)
        if "netstat" in a[0]:
            r.stdout += "198.18.201.0/24      link#12            U              wg1\n"
        return r
    monkeypatch.setattr(C, "sh", sh)
    d = armed(fw, {"type": "gateway", "op": "set", "uuid": LAB, "gateway": {"defaultgw": "1"}})
    assert d["management_path"] is None


def test_a_route_change_under_a_management_connection_needs_the_acknowledgement(fw):
    fw.peers = ["198.51.100.20"]
    with pytest.raises(T.Refused) as e:
        armed(fw, SET_LAB)
    assert e.value.code == "management_path" and "198.51.100.0/24" in e.value.detail


@pytest.mark.parametrize("change, ctx_patch, why", [
    ({"op": "set", "uuid": LAB, "gateway": {"gateway": "198.18.102.1"}}, None, "is not a host address in 198.18.110.0/24"),
    ({"op": "set", "uuid": LAB, "gateway": {"gateway": "198.18.110.69"}}, None, "own interface address"),
    ({"op": "set", "uuid": LAB, "gateway": {"disabled": "1"}}, None, "keeps their kernel routes"),
    ({"op": "set", "uuid": LAB, "gateway": {"gateway": "198.18.110.1"}}, None, "already used by the gateway 'WAN_GW'"),
    ({"op": "delete", "uuid": LAB}, None, "used by the static route"),
    ({"op": "set", "uuid": LAB, "gateway": {"gateway": "198.18.110.62"}}, {"groups": {"LAB_GW": ["LAB_GRP"]}}, "gateway group"),
    ({"op": "set", "uuid": LAB, "gateway": {"gateway": "198.18.110.62"}}, {"rules": {"LAB_GW": ["u1"]}}, "policy routing"),
    ({"op": "add", "gateway": {"name": "OPT_GW", "interface": "opt1", "gateway": "10.20.0.1"}}, None, "no static IPv4"),
    ({"op": "add", "gateway": {"name": "LAB_GW", "interface": "wan", "gateway": "198.18.110.62"}}, None, "exists"),
])
def test_out_of_scope_gateway_changes_are_refused_at_arm(fw, change, ctx_patch, why):
    if ctx_patch:
        fw.ctx.update(ctx_patch)
    with pytest.raises(T.Refused) as e:
        armed(fw, dict(change, type="gateway"))
    assert why in e.value.detail, e.value.detail


def test_deleting_the_default_gateway_is_refused(fw):
    fw.gw[WAN] = dict(PRE_LAB, name="WAN_GW", gateway="198.18.110.1", defaultgw="1")
    with pytest.raises(T.Refused) as e:
        armed(fw, {"type": "gateway", "op": "delete", "uuid": WAN})
    assert "current default gateway" in e.value.detail


# ------------------------------------------------------------------ write / proof / rollback

def test_set_proves_the_kernel_and_rolls_back_to_the_old_address(fw):
    t = T.get("gateway")
    d = armed(fw, SET_LAB)
    r = t.write(d)
    assert r["status"] == "ok"
    d.update(r["journal"], state="applied")
    aw = t.after_write(d, r)
    assert aw["journal"]["pf_visible"] is True and fw.kernel["route"] == "198.18.110.62"
    assert t.effect_proof(d)["ok"] is True
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "rolled_back" and fw.gw[LAB]["gateway"] == "198.18.110.61" and fw.kernel["route"] == "198.18.110.61"


def test_a_routing_table_that_does_not_follow_is_not_proven(fw):
    t = T.get("gateway")
    d = armed(fw, SET_LAB)
    fw.apply_follows = False
    r = t.write(d)
    d.update(r["journal"], state="applied")
    assert t.after_write(d, r)["journal"]["pf_visible"] is False
    p = t.effect_proof(d)
    assert p["ok"] is False and p["active"]["routes"]["198.51.100.0/24"] == {"want": "198.18.110.62", "got": "198.18.110.61"}


def test_a_foreign_edit_during_the_window_is_a_conflict_and_nothing_is_overwritten(fw):
    t = T.get("gateway")
    d = armed(fw, SET_LAB)
    r = t.write(d)
    d.update(r["journal"], state="applied")
    t.after_write(d, r)
    fw.gw[LAB]["gateway"] = "198.18.110.63"                                # somebody else
    assert t.foreign_change(d)["fields"] == ["gateway"]
    assert t.changed_since_apply(d, t.current(d)) is True
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "conflict" and fw.gw[LAB]["gateway"] == "198.18.110.63"


def test_an_added_gateway_gets_the_marker_and_is_removed_on_rollback(fw):
    t = T.get("gateway")
    d = armed(fw, {"type": "gateway", "op": "add", "gateway": {"name": "LAB2_GW", "interface": "wan", "gateway": "198.18.110.62"}})
    assert d["change"]["gateway"]["descr"].endswith(f"[gc:{OP[:8]}]")
    assert d["change"]["gateway"]["defaultgw"] == "0" and d["effect_expected"]["routes"] == {}
    r = t.write(d)
    d.update(r["journal"], state="applied")
    assert t.written(d) is True
    d["attempts"] = 1
    t.rollback(J(d))
    assert d["state"] == "rolled_back" and r["object_id"] not in fw.gw


def test_a_gateway_set_can_be_part_of_a_change_set(fw):
    G.validate_spec({"op_id": OP, "token_sha256": "a" * 64, "window_s": 120, "iface": "vtnet1_vlan10", "test_ip": "198.18.102.199",
                     "coverage_fingerprint": "b" * 64,
                     "change": {"type": "changeset", "op": "apply", "parts": [SET_LAB, {"op": "add", "rule": {"action": "pass"}}]}})


# ------------------------------------------------------------------ 0.1.42: IPv6 gateways

CTX6 = {"status": "ok", "family": "inet6",
        "picture": {"default": None,
                    "gateways": {"LAB_GW6": {"uuid": "6a000000-0000-4000-8000-000000000006", "gateway": "2001:db8:5c:30::2",
                                             "interface": "opt2", "if": "vtnet1_vlan30", "disabled": "0", "defaultgw": "0",
                                             "dynamic": False, "virtual": False, "force_down": "0"}}},
        "routes": {"LAB_GW6": [{"uuid": "6b000000-0000-4000-8000-000000000006", "network": "2001:db8:5c:99::/64", "enabled": "1"}]},
        "groups": {}, "rules": {},
        "interfaces": {"opt2": {"ipaddr": "", "subnet": "", "if": "vtnet1_vlan30", "ipaddrv6": "2001:db8:5c:30::1", "subnetv6": "64"},
                       "lan": {"ipaddr": "198.18.102.7", "subnet": "24", "if": "vtnet1_vlan10", "ipaddrv6": "track6", "subnetv6": ""}}}
GW6 = {"name": "LAB_GW6", "interface": "opt2", "ipprotocol": "inet6", "gateway": "2001:db8:5c:30::2", "defaultgw": "0", "disabled": "0",
       "fargw": "0", "monitor_disable": "1", "monitor": "", "priority": "255", "force_down": "0"}


def test_the_family_of_a_gateway():
    assert GW.family_of({"ipprotocol": "inet6"}) == "inet6" and GW.family_of({"gateway": "2001:db8:5c:30::2"}) == "inet6"
    assert GW.family_of({"gateway": "198.18.110.61"}) == "inet" and GW.family_of(None) == "inet"


def test_a_static_ipv6_gateway_in_the_interface_network_is_in_scope():
    GW.GatewayType()._scope("add", "LAB_GW7", None, dict(GW6, name="LAB_GW7", gateway="2001:db8:5c:30::3"), CTX6)


@pytest.mark.parametrize("change, why", [
    ({"interface": "lan"}, "has no static IPv6 address"),                     # track6 is no literal address
    ({"gateway": "2001:db8:5c:31::3"}, "is not a host address in 2001:db8:5c:30::/64"),
    ({"gateway": "2001:db8:5c:30::1"}, "the firewall's own interface address"),
    ({"gateway": "2001:db8:5c:30::2"}, "already used by the gateway 'LAB_GW6'"),
    ({"gateway": "198.18.110.61"}, "does not fit ipprotocol inet6"),
    ({"monitor": "198.18.110.1"}, "monitor address"),
])
def test_out_of_scope_ipv6_gateways_are_refused(change, why):
    with pytest.raises(T.Refused) as e:
        GW.GatewayType()._scope("add", "LAB_GW7", None, {**GW6, "name": "LAB_GW7", "gateway": "2001:db8:5c:30::3", **change}, CTX6)
    assert why in e.value.detail, e.value.detail


def test_the_ipv6_kernel_picture(monkeypatch):
    table = """Internet6:
Destination                       Gateway                       Flags         Netif Expire
default                           2001:db8:5c:30::2                 UGS    vtnet1_vlan3
2001:db8:5c:99::/64                   2001:db8:5c:30::2                 UGS    vtnet1_vlan3
"""

    class R:
        returncode, stderr = 0, ""

        def __init__(self, out):
            self.stdout = out
    monkeypatch.setattr(RT.C, "sh", lambda *a, **k: R(table if "inet6" in a else ""))
    ok, detail = GW.kernel_picture("2001:db8:5c:30:0::2", {"2001:db8:5c:99::/64": "2001:db8:5c:30::2"}, "inet6")
    assert ok and detail["default"]["got"] == "2001:db8:5c:30::2"
    assert not GW.kernel_picture("2001:db8:5c:30::9", {}, "inet6")[0]
    assert GW.kernel_picture(None, {}, "inet")[0]                 # the IPv4 default is not asked here


def test_validate_takes_ipv6_addresses():
    GW.GatewayType().validate({"op": "add", "gateway": {"name": "LAB_GW7", "interface": "opt2", "gateway": "2001:db8:5c:30::3",
                                                         "ipprotocol": "inet6", "monitor": "2001:db8:5c:30::2"}})
    with pytest.raises(T.Refused):
        GW.GatewayType().validate({"op": "add", "gateway": {"name": "X", "interface": "opt2", "gateway": "2001:db8:53::1", "ipprotocol": "inet7"}})


def test_an_ipv6_address_on_an_ipv4_gateway_is_refused_by_the_scope():
    with pytest.raises(T.Refused) as e:
        GW.GatewayType()._scope("set", "LAB_GW", PRE_LAB, dict(PRE_LAB, gateway="2001:db8::1"), copy.deepcopy(CTX))
    assert "does not fit ipprotocol inet" in e.value.detail


def test_a_default_gateway_without_address_is_not_checked():
    """0.1.42 live finding (RG1, test-fw-6): the IPv6 default of the model was WAN_DHCP6 without a lease (gateway "") -
    the proof expected a default route via "" and the rollback could not be verified. No address = not predicted."""
    assert GW.default_address({"default": {"name": "WAN_DHCP6", "gateway": ""}}) is None
    assert GW.default_address({"default": {"name": "WAN_DHCP6", "gateway": "dynamic"}}) is None
    assert GW.default_address({"default": None}) is None
    assert GW.default_address({"default": {"name": "G", "gateway": "2001:db8:5c:30::2"}}) == "2001:db8:5c:30::2"


def test_a_default_made_by_the_unconfirmed_change_must_be_gone_after_the_rollback(monkeypatch):
    """Review B6R-03: no IPv6 default before, the new gateway became the default - the rollback check must fail while
    the kernel still routes ::/0 via it (it used to treat "no default before" as "not checked")."""
    table = "Internet6:\nDestination  Gateway  Flags  Netif\ndefault  2001:db8:5c:30::2  UGS  vtnet1_vlan3\n"

    class R:
        returncode, stderr = 0, ""

        def __init__(self, out):
            self.stdout = out
    monkeypatch.setattr(RT.C, "sh", lambda *a, **k: R(table if "inet6" in a else ""))
    assert GW.kernel_picture(None, {}, "inet6")[0] is True
    assert GW.kernel_picture(None, {}, "inet6", not_default="2001:db8:5c:30::2")[0] is False
    table = "Internet6:\nDestination  Gateway  Flags  Netif\n"
    assert GW.kernel_picture(None, {}, "inet6", not_default="2001:db8:5c:30::2")[0] is True


def test_the_rollback_removes_a_stale_default_it_made(monkeypatch):
    """Live finding RV3 (test-fw-6): OPNsense left ::/0 via the removed gateway in the kernel. With NO default when the
    guard was armed, the rollback deletes exactly that route and verifies again; otherwise it leaves it alone."""
    state = {"default": "2001:db8:5c:30::2", "deleted": []}
    monkeypatch.setattr(GW.RT, "routing_table", lambda: {"::/0": {"gateway": state["default"]}} if state["default"] else {})

    class R:
        returncode, stdout, stderr = 0, "", ""

    def sh(*a, **k):
        state["deleted"].append(a)
        state["default"] = None
        return R()
    monkeypatch.setattr(GW.C, "sh", sh)
    events = []

    class J:
        def event(self, what, **kv):
            events.append(what)
    e = {"family": "inet6", "pre_default": None, "pre_routes": {}, "pre_default_not": "2001:db8:5c:30::2"}
    assert GW.GatewayType()._remove_stale_default(J(), {"pre_table": {"default": {"got": None}}}, e) is True
    assert state["deleted"][0][-3:] == ("delete", "-inet6", "default") and events == ["stale_default_removed"]
    state.update(default="2001:db8:5c:30::2", deleted=[])                 # a default existed at arm: never touched
    assert GW.GatewayType()._remove_stale_default(J(), {"pre_table": {"default": {"got": "fe80::1"}}}, e) is False
    assert state["deleted"] == []
