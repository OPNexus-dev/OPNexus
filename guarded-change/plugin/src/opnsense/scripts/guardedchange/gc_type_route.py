"""Guarded Change change type "route" (0.1.19, Beta 2.1): ONE static route (System > Routes), add / set / delete.

Scope (refused at arm otherwise, nothing applied):
  * IPv4 or (0.1.42) IPv6 network with mask, not the default route; the gateway of the same address family;
  * the network overlaps no directly connected interface network;
  * 0.1.23 (Beta 2.4): a network that covers an address of a CURRENTLY ACTIVE management connection to this firewall
    (pf states to its own TCP 443 / 22) needs the operator's management-path acknowledgement (gc_types.management_gate);
  * the gateway is a configured, enabled gateway with a literal address (no dynamic gateway).
Effect proof: the configuration holds the requested values AND the kernel routing table (`netstat -rn -f inet|inet6`) shows
the network via the gateway's address (or no longer, for a delete / a disabled route).
Rollback: add -> deleted if unchanged (else disabled, keeping a foreign edit), set -> previous values only if the route
still holds Guarded Change's values (else conflict), delete -> re-created with the same uuid; routes re-applied and the
routing table verified.
"""
import ipaddress
import json
import re
import time

import gc_common as C
import gc_shadow as SH
import gc_types as T
from gc_types import Refused

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
FIELDS = ("network", "gateway", "descr", "enabled")
LAST_APPLY = {}


def php(*args):
    return T.run_php("gc_routes.php", *args)


def _net(v):
    try:
        return ipaddress.ip_network(str(v).strip(), strict=True)
    except ValueError:
        return None


def parse_routing_table(text, family="inet"):
    """`netstat -rn -f inet|inet6` -> {destination (normalised CIDR): {"gateway": .., "flags": .., "netif": ..}}.
    IPv6 (0.1.42): `default` is ::/0, a scope (`%vtnet0`) is dropped from destination and gateway."""
    out = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) < 4 or p[0] in ("Destination", "Internet:", "Internet6:", "Routing"):
            continue
        if not (p[0] == "default" or re.match(r"^[0-9.]+(/\d+)?$" if family == "inet" else r"^[0-9a-fA-F:]+(%\S+?)?(/\d+)?$", p[0])):
            continue
        host = "/32" if family == "inet" else "/128"
        d0 = re.sub(r"%[^/]+", "", p[0])
        dst = ("0.0.0.0/0" if family == "inet" else "::/0") if p[0] == "default" else (d0 if "/" in d0 else d0 + host)
        try:
            dst = str(ipaddress.ip_network(dst, strict=False))
        except ValueError:
            continue
        out[dst] = {"gateway": re.sub(r"%\S+$", "", p[1]), "flags": p[2], "netif": p[3]}
    return out


def routing_table():
    out = parse_routing_table(C.sh("/usr/bin/netstat", "-rn", "-f", "inet").stdout, "inet")
    out.update(parse_routing_table(C.sh("/usr/bin/netstat", "-rn", "-f", "inet6").stdout, "inet6"))
    return out


def management_peers():
    """Addresses with an established TCP connection to the firewall's own 443 or 22 (GUI/API/SSH, e.g. OPNexus)."""
    peers = set()
    ports = "|".join(T.management_ports())          # 0.1.44 (B6R-15): the configured GUI/SSH ports
    for line in C.sh("/sbin/pfctl", "-ss").stdout.splitlines():
        m = re.match(r"^\S+ tcp (\S+?)(?::|\[)(" + ports + r")\]? <- (\S+?)(?::\d+|\[\d+\])\s+ESTABLISHED", line.strip())
        if m:
            peers.add(m.group(3))          # IPv4 a.b.c.d:port, IPv6 addr[port] (0.1.42)
    return sorted(peers)


def apply_routes():
    f = C.lab_faults()
    if f.get("reload_error") or f.get("skip_pf_reload"):                  # LAB: nothing is applied
        LAST_APPLY.update(rc=1, out="LAB reload_error/skip_pf_reload")
        return
    r = C.sh("/usr/local/sbin/configctl", "interface", "routes", "configure", timeout=120)
    LAST_APPLY.clear()
    LAST_APPLY.update(rc=r.returncode, out=(r.stdout + r.stderr).strip()[-160:])


def expected_kernel(route, gateways):
    """None = must not be in the routing table, else the gateway address it must point to."""
    if route is None or route.get("enabled") != "1":
        return None
    g = gateways.get(route.get("gateway"), {})
    return g.get("gateway")


def _same_addr(a, b):
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)       # IPv6: one address, several spellings
    except ValueError:
        return a == b


def kernel_matches(network, want):
    got = routing_table().get(str(ipaddress.ip_network(network)))
    return (got is None) if want is None else (got is not None and _same_addr(got["gateway"], want))


def apply_and_wait(network, want, timeout=30):
    apply_routes()
    t0 = C.now()
    while C.now() - t0 < timeout:
        if kernel_matches(network, want):
            return True
        time.sleep(0.5)
    return False


def _sem(r):
    return None if r is None else {k: r.get(k) for k in ("network", "gateway", "enabled")}


@T.register
class RouteType(T.ChangeType):
    name = "route"
    version = 1
    ops = ("add", "set", "delete")

    def validate(self, ch):
        if ch.get("op") not in self.ops:
            raise Refused("unsupported_change", "route: only 'add', 'set' or 'delete' of one static route")
        if ch["op"] in ("set", "delete") and not C.UUID_RE.match(ch.get("uuid", "")):
            raise Refused("bad_request", f"{ch['op']} needs the uuid of an existing route")
        r = ch.get("route")
        if ch["op"] == "delete":
            if r:
                raise Refused("bad_request", "delete takes no route fields")
            ch["route"] = {}
            return
        if not isinstance(r, dict) or not r or any(k not in FIELDS or not isinstance(v, str) or len(v) > 255
                                                    for k, v in r.items()):
            raise Refused("bad_request", f"route fields: only {FIELDS} as text")
        if ch["op"] == "add" and not {"network", "gateway"} <= set(r):
            raise Refused("bad_request", "add needs network and gateway")
        if "network" in r and _net(r["network"]) is None:
            raise Refused("change_outside_scope", f"network {r['network']!r}: an IPv4 or IPv6 network with mask is required")
        if "gateway" in r and not NAME_RE.match(r["gateway"]):
            raise Refused("bad_request", "gateway name invalid")

    def _scope(self, route, gateways):
        """Raises for everything out of scope; returns the reasons that only concern the management path (2.4)."""
        problems, mgmt = [], []
        n = _net(route.get("network"))
        if n is None:
            problems.append("network is not an IPv4 or IPv6 network with mask")
        elif n.prefixlen == 0:
            problems.append("the default route is not in scope (management path; Beta 2.4)")
        g = gateways.get(route.get("gateway") or "")
        if not g:
            problems.append(f"gateway {route.get('gateway')!r} is not configured")
        else:
            if g.get("disabled") == "1":
                problems.append(f"gateway {route.get('gateway')!r} is disabled")
            try:
                gv = ipaddress.ip_address(g.get("gateway") or "").version
                if n is not None and gv != n.version:
                    problems.append(f"gateway {route.get('gateway')!r} is IPv{gv}, the network IPv{n.version}")
            except ValueError:
                problems.append(f"gateway {route.get('gateway')!r} has no literal address (dynamic gateways are not in scope)")
        if n is not None and n.prefixlen:
            ctx = SH.context()
            connected = [(dev, cidr) for dev, cidr in (ctx.get("networks") or {}).items()] + \
                [(dev, c6) for dev, cs in (ctx.get("networks6") or {}).items() for c6 in cs]
            for dev, cidr in connected:
                c = ipaddress.ip_network(cidr)
                if c.version == n.version and n.overlaps(c):
                    problems.append(f"network overlaps the connected network {cidr} of {dev} (management path; Beta 2.4)")
            for peer in management_peers():
                try:
                    if ipaddress.ip_address(peer) in n:
                        mgmt.append(f"network covers the active management connection from {peer}")
                except ValueError:
                    pass
        if problems:
            raise Refused("change_outside_scope", "; ".join(problems), problems=problems)
        return mgmt

    def arm(self, d, ch, iface):
        gws = php("gateways").get("gateways") or {}
        out = {"gateways_at_arm": gws}
        if ch["op"] == "add":
            ch["route"]["descr"] = (ch["route"].get("descr", "") + " " + d["marker"]).strip()
            ch["route"].setdefault("enabled", "1")
            resulting, pre = dict(ch["route"]), None
            out.update(uuid=None, pre=None)
        else:
            pre = php("get", ch["uuid"])["route"]
            if pre is None:
                raise Refused("rule_not_found", "the route does not exist")
            resulting = None if ch["op"] == "delete" else dict(pre, **ch["route"])
            if resulting is not None and _sem(resulting) == _sem(pre):
                raise Refused("no_change", "the requested values equal the current route")
            out.update(uuid=ch["uuid"], pre=pre)
        # 0.1.27 (found by B5.3 CS2): a second enabled route for a network that already has one is not provable - the
        # kernel keeps the network after Guarded Change removes its own route (the other one still asks for it)
        if resulting is not None and resulting.get("enabled") == "1":
            want = _net(resulting.get("network"))
            for u, r in (php("list").get("routes") or {}).items():
                if u != ch.get("uuid") and r.get("enabled") == "1" and _net(r.get("network")) == want:
                    raise Refused("change_outside_scope", f"another enabled route for {want} exists ({u}); "
                                  "two routes for one network are not in scope", problems=["duplicate network"])
        # every route that is or will be active through this change must be in scope
        mgmt = []
        for r in (pre, resulting):
            if r is not None and r.get("enabled") == "1":
                mgmt += self._scope(r, gws)
        out.update(T.management_gate(d, mgmt))      # 0.1.23 (Beta 2.4)
        net = (resulting or pre)["network"]
        out["effect_expected"] = {"present": resulting is not None and resulting.get("enabled") == "1",
                                  "network": str(ipaddress.ip_network(net)), "kernel_gateway": expected_kernel(resulting, gws),
                                  "pre_kernel_gateway": expected_kernel(pre, gws),
                                  "pre_network": str(ipaddress.ip_network(pre["network"])) if pre else None}
        out["shadow_check"] = {"decided": True, "shadow": None, "note": "route: not applicable"}
        out["pre_table"] = routing_table().get(out["effect_expected"]["network"])
        return out

    def before_write(self, d):
        return {"pre_table_at_write": routing_table().get(d["effect_expected"]["network"])}

    def write(self, d):
        ch = d["change"]
        if ch["op"] == "add":
            r = php("add", json.dumps(ch["route"]))
        elif ch["op"] == "delete":
            r = php("delete", ch["uuid"], json.dumps(d["pre"]))
        else:
            r = php("set", ch["uuid"], json.dumps(ch["route"]), json.dumps(d["pre"]))
        if r.get("status") == "changed_since_arm":
            return {"status": "changed_since_arm", "fields": r.get("fields"), "raw": r}
        if r.get("status") != "ok":
            return {"status": "refused", "raw": r}
        uuid = r.get("uuid") or ch.get("uuid")
        return {"status": "ok", "journal": {"uuid": uuid, "post": r.get("route")}, "object_id": uuid}

    def after_confirm(self, d):
        T.drop_marker(d, php, "route")          # 0.1.53: only the description, the routing table is not touched

    def written(self, d):
        ch = d["change"]
        if ch["op"] == "add":
            return bool(php("find", d["marker"])["uuids"])
        cur = php("get", ch["uuid"])["route"]
        return cur is None if ch["op"] == "delete" else _sem(cur) != _sem(d["pre"])

    def write_in_flight(self):
        return C.sh("/bin/pgrep", "-f", "gc_routes.php (add|set|delete|restore|undo_add|restore_deleted) ").returncode == 0

    def after_write(self, d, result):
        e = d["effect_expected"]
        ok = apply_and_wait(e["network"], e["kernel_gateway"])
        if ok and e.get("pre_network") and e["pre_network"] != e["network"]:   # a set that moved the network
            ok = kernel_matches(e["pre_network"], None)
        got = routing_table().get(e["network"])
        return {"visible": ok, "journal": {"pf_visible": ok, "post_table": got, "apply": dict(LAST_APPLY)},
                "event": {"routing_table_matches": ok, "entry": got},
                "alert": None if ok else ("applied_change_not_visible_in_pf", {"route": e["network"]})}

    def effect_proof(self, d):
        e, ch = d["effect_expected"], d["change"]
        cur = php("get", d["uuid"])["route"] if d.get("uuid") else None
        if ch["op"] == "delete":
            saved = cur is None
        else:
            saved = cur is not None and all(cur.get(k) == v for k, v in ch["route"].items() if k != "descr") and \
                (ch["op"] != "add" or (cur.get("descr") or "").startswith((ch["route"].get("descr") or "").split(" [gc:")[0]))
        active = kernel_matches(e["network"], e["kernel_gateway"])
        return {"ok": saved and active, "saved": {"ok": saved, "differences": {} if saved else {"route": "differs"}},
                "active": {"ok": active, "checked": "kernel routing table holds the expected entry",
                           "entry": routing_table().get(e["network"]), "expected_gateway": e["kernel_gateway"]},
                "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                "reason": None if saved and active else ("saved route differs from the request" if not saved else
                                                         "the routing table does not show the expected entry")}

    def current(self, d, object_id=None):
        uuid = object_id or d.get("uuid")
        return php("get", uuid)["route"] if uuid else None

    def changed_since_apply(self, d, cur):
        if d["change"]["op"] == "delete":
            return cur is not None
        return _sem(cur) != _sem(d.get("post"))

    def foreign_change(self, d):
        if d.get("state") != "applied" or not d.get("uuid"):
            return None
        cur = self.current(d)
        if self.changed_since_apply(d, cur):
            return {"fields": ["route"], "present": cur is not None, "classes": {"route": "policy"}}
        return None

    def unconfirmed_active(self, d, cur):
        op = d["change"]["op"]
        if op == "add":
            return cur is not None and cur.get("enabled") == "1"
        if op == "delete":
            return cur is None
        return cur is not None and _sem(cur) == _sem(d.get("post") or dict(d["pre"], **d["change"]["route"]))

    def rollback(self, j, boot=False):
        d = j.d
        op, e = d["change"]["op"], d["effect_expected"]
        uuid = d.get("uuid")
        if uuid is None and op == "add":
            hits = php("find", d["marker"])["uuids"]
            if len(hits) > 1:
                d["state"] = "conflict"
                C.alert(d["op_id"], "conflict_marker_ambiguous", hits=hits)
                return
            uuid = d["uuid"] = hits[0] if hits else None
        if C.lab_faults().get("restore_noop"):
            result = {"outcome": "deleted" if op == "add" else "restored"}
        elif op == "add":
            result = {"outcome": "absent"} if uuid is None else php("undo_add", uuid, json.dumps(d.get("post") or d["change"]["route"]))
        elif op == "delete":
            result = php("restore_deleted", uuid, json.dumps(d["pre"]))
        else:
            result = php("restore", uuid, json.dumps({"pre": d["pre"], "post": d.get("post") or dict(d["pre"], **d["change"]["route"])}))
        if result.get("status") not in (None, "ok"):
            raise RuntimeError(f"restore refused: {result}")
        j.event("restore", **{k: v for k, v in result.items() if k not in ("status", "current")})
        oc = result["outcome"]
        if oc in ("conflict", "present_different") or (oc == "absent" and op == "set"):
            d["state"] = "conflict"
            C.alert(d["op_id"], "conflict_route_changed_by_someone_else", route=e["network"], outcome=oc)
            j.event("verified", config_ok=True, pf_ok=None, states=None, note="nothing overwritten (conflict)")
            return
        target = "neutralized" if oc in ("neutralized", "already_disabled") else "rolled_back"
        if target == "neutralized":
            C.alert(d["op_id"], "neutralized_foreign_edit_kept_disabled", route=e["network"])
        cur = php("get", uuid)["route"] if uuid else None
        if op == "add":
            cfg_ok = cur is None if target == "rolled_back" else (cur is not None and cur.get("enabled") == "0")
            want_net, want_gw = e["network"], None
        else:
            cfg_ok = cur is not None and _sem(cur) == _sem(d["pre"])
            want_net, want_gw = e["pre_network"] or e["network"], e["pre_kernel_gateway"]
        if boot:
            ok = None
            d["pf_verification_pending"] = True
        else:
            ok = apply_and_wait(want_net, want_gw)
            if ok and op == "set" and e["network"] != want_net:
                ok = kernel_matches(e["network"], None)
        d["expect_kernel"] = {"network": want_net, "gateway": want_gw}
        j.event("verified", config_ok=cfg_ok, pf_ok=ok, states=None, entry=routing_table().get(want_net),
                apply=dict(LAST_APPLY))
        if not cfg_ok or ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=ok)
            return
        d["state"] = target
        d["finished_at"] = C.now()
        C.log("rollback.done", op_id=d["op_id"], state=target)

    def verify_after_boot(self, d):
        k = d.get("expect_kernel") or {}
        return kernel_matches(k.get("network") or d["effect_expected"]["network"], k.get("gateway")), True

    def operation_check(self, d, final):
        problems = []
        st = d.get("state")
        cur = self.current(d)
        if st not in final or d.get("pf_verification_pending"):
            problems.append(f"operation not final ({st})")
        if st != "confirmed" and self.unconfirmed_active(d, cur):
            problems.append("an unconfirmed Guarded Change value is active in the configuration")
        gws = php("gateways").get("gateways") or {}
        net = (cur or {}).get("network") or d["effect_expected"]["network"]
        if not kernel_matches(net, expected_kernel(cur, gws)):
            problems.append("the routing table does not agree with the configuration for this route")
        return problems, {"route": net, "entry": routing_table().get(str(ipaddress.ip_network(net)))}

    def firewall_check(self, journals, alerting_final):
        unclean = []
        for d in journals:
            if d.get("unreadable") or d.get("state") not in alerting_final or (d.get("resolution") or {}).get("verified_at"):
                continue
            if d.get("state") in ("arm_failed", "apply_failed") and not d.get("uuid"):
                continue
            try:
                problems, _ = self.operation_check(d, {d.get("state")})
            except Exception as e:  # noqa: BLE001 - fail-closed
                problems = [f"not checkable: {type(e).__name__}: {str(e)[:120]}"]
            if problems:
                unclean.append({"op_id": d["op_id"], "state": d.get("state"), "route": d["effect_expected"]["network"],
                                "problems": problems})
        return {"problems": ["route operation(s) that did not end cleanly still leave unconfirmed values active"]
                if unclean else [], "operations_not_clean": unclean}

    def resolve_check(self, d):
        cur = self.current(d)
        if self.unconfirmed_active(d, cur):
            return {"verified": False, "reason": "Guarded Change's unconfirmed route values are still in the configuration",
                    "refused_event": "unconfirmed change still active", "comparison": self.compare(d)}
        gws = php("gateways").get("gateways") or {}
        net = (cur or {}).get("network") or d["effect_expected"]["network"]
        ok = apply_and_wait(net, expected_kernel(cur, gws))
        if not ok:
            return {"verified": False, "reason": "the routing table does not reflect the configuration",
                    "refused_event": "routing table does not reflect the configuration"}
        return {"verified": True, "resolution": {"final_route": cur, "kernel_ok": ok}, "event": {"route_present": cur is not None}}

    def compare(self, d):
        try:
            cur = self.current(d)
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        pre, post = d.get("pre") or {}, d.get("post") or (dict(d["pre"], **d["change"]["route"]) if d.get("pre") and
                                                           d["change"]["op"] == "set" else d["change"].get("route") or {})
        fields = [{"field": k, "pre": pre.get(k), "guarded_change": post.get(k), "current": (cur or {}).get(k),
                   "class": "policy", "ours": k in (d["change"].get("route") or {})} for k in FIELDS
                  if not (pre.get(k) == post.get(k) == (cur or {}).get(k))]
        active = "ACTIVE (Guarded Change's values in the route)" if self.unconfirmed_active(d, cur) else \
            "inactive" if cur is None or _sem(cur) == _sem(d.get("pre")) else "PARTIAL / foreign values"
        return {"fields": fields, "change_active_in_config": active,
                "routing_entry": routing_table().get(d["effect_expected"]["network"]), "current_present": cur is not None}

    def object_ids(self, d):
        return [x for x in (d.get("uuid"), d["change"].get("uuid")) if x]

    def manual(self, state):
        return {"conflict": "Somebody else changed the static route during the window. Guarded Change reverted NOTHING. "
                            "Compare the columns, decide in OPNsense (System > Routes) which values are right, apply, "
                            "then resolve the conflict in OPNexus."}.get(state)
