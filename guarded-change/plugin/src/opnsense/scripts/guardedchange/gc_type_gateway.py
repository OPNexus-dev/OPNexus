"""Guarded Change change type "gateway" (0.1.27, B5.4): ONE gateway (System > Gateways), add / set / delete. IPv6 since 0.1.42
(the default route ::/0 and the routes via an IPv6 gateway; the interface needs a static IPv6 address).

change: {"type": "gateway", "op": "set", "uuid": "...", "gateway": {"gateway": "198.18.110.61"}}
        {"type": "gateway", "op": "add", "gateway": {"name": "LAB2_GW", "interface": "wan", "gateway": "198.18.110.61"}}
        {"type": "gateway", "op": "delete", "uuid": "..."}

What a gateway decides in the running system: the DEFAULT route (OPNsense picks the default IPv4 gateway from the model)
and the static routes that use it. Guarded Change predicts both from the model BEFORE anything is written (gc_gateways.php
predict, in memory) and proves them in the kernel routing table after the apply.

Scope (refused at arm otherwise, nothing applied):
  * a static IPv4 gateway with a literal address inside the network of its interface (no dynamic/virtual gateway, no
    "far gateway"), the interface has a static IPv4 address;
  * not a member of a gateway group and not used by a firewall rule (policy routing changes pf, not routing - later);
  * routes that use it: the gateway is not disabled and not deleted (OPNsense leaves the kernel routes of a disabled
    gateway in place - Guarded Change could not prove the result);
  * management path (Beta 2.4): an active management connection from outside the connected networks whose route (the
    default route or a static route via this gateway) changes needs the operator's acknowledgement.
Apply: like OPNsense's gateway apply (configctl interface routes configure). Effect proof: the configuration holds the
requested values AND the kernel shows the predicted default route and every route via this gateway at its address.
Rollback: add -> deleted if unchanged (else disabled), set -> previous values only if it still holds Guarded Change's values
(else conflict), delete -> re-created with the same uuid; routes re-applied and the routing table verified.
"""
import ipaddress
import json
import re
import time

import gc_common as C
import gc_type_route as RT
import gc_types as T
from gc_types import Refused

NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,32}$")
SET_FIELDS = ("gateway", "descr", "disabled", "defaultgw", "priority", "monitor_disable", "monitor")
ADD_FIELDS = SET_FIELDS + ("name", "interface", "ipprotocol")
DEFAULT = {"inet": "0.0.0.0/0", "inet6": "::/0"}
SEM = ("interface", "gateway", "defaultgw", "disabled", "fargw", "monitor_disable", "monitor", "priority", "force_down")
LAST_APPLY = {}


def php(*args):
    return T.run_php("gc_gateways.php", *args)


def _sem(g):
    return None if g is None else {k: g.get(k) for k in SEM}


def _addr(v, family=None):
    """A literal address (of `family` if given: inet / inet6) or None."""
    try:
        a = ipaddress.ip_address(str(v))
    except ValueError:
        return None
    return a if family is None or a.version == (6 if family == "inet6" else 4) else None


def _v4(v):
    return _addr(v, "inet")


def family_of(g):
    """inet / inet6 of a gateway: its ipprotocol, else the family of its address."""
    fam = (g or {}).get("ipprotocol")
    if fam in ("inet", "inet6"):
        return fam
    a = _addr((g or {}).get("gateway"))
    return "inet6" if a is not None and a.version == 6 else "inet"


def _iface_net(ifs, ifn, family="inet"):
    """The network of the interface's STATIC address of that family (dhcp/dhcp6/track6/slaac are no literal address)."""
    i = ifs.get(ifn) or {}
    a, m = (i.get("ipaddrv6"), i.get("subnetv6")) if family == "inet6" else (i.get("ipaddr"), i.get("subnet"))
    try:
        return ipaddress.ip_interface(f"{a}/{m}").network
    except ValueError:
        return None


def default_address(picture):
    """The address of the model's default gateway; None when there is none or it has no literal address (a dynamic
    gateway without a lease, e.g. the WAN_DHCP6 of a WAN without IPv6 upstream - found live in 0.1.42): the kernel
    default route cannot be predicted then and is not checked."""
    a = ((picture or {}).get("default") or {}).get("gateway") or None
    return a if a and _addr(a) is not None else None


def expected_routes(routes, name, gw):
    """{network: kernel gateway address} of the enabled static routes via gateway `name` (gw = its picture or None)."""
    if not gw or gw.get("disabled") == "1":
        return {}
    return {str(ipaddress.ip_network(r["network"])): gw.get("gateway") for r in routes.get(name, []) if r.get("enabled") == "1"}


def kernel_picture(want_default, want_routes, family="inet", not_default=None):
    """(ok, detail): the kernel routing table shows the default route of the family via `want_default` (None: not
    checked) and every network of `want_routes` via its address. `not_default` (0.1.44, review B6R-03): the default
    route must NOT point there - after the rollback of a change that made a default where the model had none."""
    table = RT.routing_table()
    got_default = (table.get(DEFAULT[family]) or {}).get("gateway")
    # "" (a journal of 0.1.42 before the fix: default without address) counts like None - not checked
    ok = not want_default or (got_default is not None and RT._same_addr(got_default, want_default))
    if not_default and got_default is not None and RT._same_addr(got_default, not_default):
        ok = False
    routes = {}
    for net, want in want_routes.items():
        got = (table.get(net) or {}).get("gateway")
        routes[net] = {"want": want, "got": got}
        ok = ok and got is not None and RT._same_addr(got, want)
    return ok, {"default": {"want": want_default, "got": got_default}, "routes": routes}


def apply_routes():
    RT.apply_routes()
    LAST_APPLY.clear()
    LAST_APPLY.update(RT.LAST_APPLY)


def apply_and_wait(want_default, want_routes, timeout=30, family="inet", not_default=None):
    apply_routes()
    t0 = C.now()
    while C.now() - t0 < timeout:
        if kernel_picture(want_default, want_routes, family, not_default)[0]:
            return True
        time.sleep(0.5)
    return False


@T.register
class GatewayType(T.ChangeType):
    name = "gateway"
    version = 1
    ops = ("add", "set", "delete")

    # ------------------------------------------------------------------ shape
    def validate(self, ch):
        if ch.get("op") not in self.ops:
            raise Refused("unsupported_change", "gateway: only 'add', 'set' or 'delete' of one gateway")
        if ch["op"] in ("set", "delete") and not C.UUID_RE.match(ch.get("uuid", "")):
            raise Refused("bad_request", f"{ch['op']} needs the uuid of an existing gateway")
        g = ch.get("gateway")
        if ch["op"] == "delete":
            if g:
                raise Refused("bad_request", "delete takes no gateway fields")
            ch["gateway"] = {}
            return
        allowed = ADD_FIELDS if ch["op"] == "add" else SET_FIELDS
        if not isinstance(g, dict) or not g or any(k not in allowed or not isinstance(v, str) or len(v) > 255 for k, v in g.items()):
            raise Refused("bad_request", f"gateway fields: only {allowed} as text")
        if ch["op"] == "add" and not {"name", "interface", "gateway"} <= set(g):
            raise Refused("bad_request", "add needs name, interface and gateway")
        if "name" in g and not NAME_RE.match(g["name"]):
            raise Refused("bad_request", "gateway name invalid")
        if "ipprotocol" in g and g["ipprotocol"] not in ("inet", "inet6"):
            raise Refused("bad_request", "ipprotocol must be inet or inet6")
        if "gateway" in g and _addr(g["gateway"]) is None:
            raise Refused("change_outside_scope", f"gateway address {g['gateway']!r}: a literal IPv4 or IPv6 address is required")
        for k in ("disabled", "defaultgw", "monitor_disable"):
            if k in g and g[k] not in ("0", "1"):
                raise Refused("bad_request", f"{k} must be '0' or '1'")
        if "monitor" in g and g["monitor"] and _addr(g["monitor"]) is None:
            raise Refused("bad_request", "monitor must be an IP address or empty")
        if "priority" in g and not (g["priority"].isdigit() and 0 <= int(g["priority"]) <= 255):
            raise Refused("bad_request", "priority must be 0..255")

    # ------------------------------------------------------------------ scope
    def _scope(self, op, name, pre, resulting, ctx):
        problems = []
        pic, ifs, routes = ctx["picture"], ctx.get("interfaces") or {}, ctx.get("routes") or {}
        cur = (pic.get("gateways") or {}).get(name) or {}
        if cur.get("dynamic") or cur.get("virtual"):
            problems.append(f"gateway {name!r} is dynamic/virtual (only static gateways are in scope)")
        if name in (ctx.get("groups") or {}):
            problems.append(f"gateway {name!r} is a member of the gateway group(s) {sorted(set(ctx['groups'][name]))} (not in scope yet)")
        if name in (ctx.get("rules") or {}):
            problems.append(f"gateway {name!r} is used by {len(ctx['rules'][name])} firewall rule(s) (policy routing is not in scope yet)")
        used = [r for r in routes.get(name, []) if r.get("enabled") == "1"]
        if resulting is None:
            if used:
                problems.append(f"gateway {name!r} is used by the static route(s) {[r['network'] for r in used]}: delete them first")
            if (pic.get("default") or {}).get("name") == name:
                problems.append(f"gateway {name!r} is the current default gateway (choose another default first)")
        else:
            fam = family_of(resulting)
            if _addr(resulting.get("gateway")) is not None and _addr(resulting.get("gateway"), fam) is None:
                problems.append(f"gateway address {resulting.get('gateway')!r} does not fit ipprotocol {fam}")
            if resulting.get("monitor") and _addr(resulting.get("monitor"), fam) is None:
                problems.append(f"monitor address {resulting.get('monitor')!r} does not fit ipprotocol {fam}")
            if resulting.get("fargw") == "1":
                problems.append("a far gateway (outside the interface network) is not in scope")
            if resulting.get("force_down") == "1":
                problems.append("a gateway marked down is not in scope")
            if used and resulting.get("disabled") == "1":
                problems.append(f"gateway {name!r} is used by the static route(s) {[r['network'] for r in used]}: OPNsense keeps "
                                "their kernel routes when it is disabled - not provable")
            net, addr = _iface_net(ifs, resulting.get("interface"), fam), _addr(resulting.get("gateway"), fam)
            if net is None:
                problems.append(f"interface {resulting.get('interface')!r} has no static {'IPv6' if fam == 'inet6' else 'IPv4'} address")
            elif addr is None or addr not in net or addr == net.network_address or (fam == "inet" and addr == net.broadcast_address):
                problems.append(f"gateway address {resulting.get('gateway')!r} is not a host address in {net} of "
                                f"{resulting.get('interface')}")
            elif RT._same_addr(str(addr), (ifs.get(resulting.get("interface")) or {}).get("ipaddrv6" if fam == "inet6" else "ipaddr") or ""):
                problems.append("the gateway address is the firewall's own interface address")
            for other, g in (pic.get("gateways") or {}).items():           # OPNsense refuses it at save time anyway
                if other != name and addr is not None and RT._same_addr(g.get("gateway") or "", str(addr)):
                    problems.append(f"the address {addr} is already used by the gateway {other!r}")
        if problems:
            raise Refused("change_outside_scope", "; ".join(problems), problems=problems)

    def _management(self, ctx, name, default_before, default_after, routes_before, routes_after, family="inet"):
        """Reasons that ONLY concern the management path: the route that carries an active management connection NOW
        (the most specific entry of the kernel routing table - connected networks and tunnels included) changes: it is
        the default route and the default changes, or it is a route via this gateway and its gateway changes."""
        table = RT.routing_table()
        nets = [ipaddress.ip_network(n) for n in table]
        mgmt = []
        for peer in RT.management_peers():
            a = _addr(peer, family)
            if a is None:
                continue
            via = [n for n in nets if n.version == a.version and a in n]
            if not via:
                continue
            best = str(max(via, key=lambda n: n.prefixlen))
            if best == DEFAULT[family]:
                if default_before != default_after:
                    mgmt.append(f"the default route ({default_before} -> {default_after}) carries the management connection from {peer}")
            elif best in routes_before and routes_before.get(best) != routes_after.get(best):
                mgmt.append(f"the route {best} of the management connection from {peer} changes")
        return mgmt

    def arm(self, d, ch, iface):
        g = ch["gateway"]
        if ch["op"] == "add":
            fam = family_of(g)
        else:
            pre0 = php("get", ch["uuid"])["gateway"]
            if pre0 is None:
                raise Refused("rule_not_found", "the gateway does not exist")
            fam = family_of(pre0)
        ctx = php("context", fam)
        pic = ctx["picture"]
        if ch["op"] == "add":
            g["descr"] = (g.get("descr", "") + " " + d["marker"]).strip()
            g.setdefault("ipprotocol", fam)
            g.setdefault("defaultgw", "0")
            g.setdefault("disabled", "0")
            g.setdefault("monitor_disable", "1")
            if g["name"] in (pic.get("gateways") or {}):
                raise Refused("change_outside_scope", f"a gateway named {g['name']!r} exists")
            pre, name, resulting = None, g["name"], dict(g)
            predicted = php("predict", "-", json.dumps(g), fam)["picture"]
            out = {"uuid": None, "pre": None}
        else:
            pre = php("get", ch["uuid"])["gateway"]
            if pre is None:
                raise Refused("rule_not_found", "the gateway does not exist")
            name = pre["name"]
            resulting = None if ch["op"] == "delete" else dict(pre, **g)
            if resulting is not None and _sem(resulting) == _sem(pre):
                raise Refused("no_change", "the requested values equal the current gateway")
            predicted = php("predict", ch["uuid"], json.dumps({"__delete": True} if resulting is None else g), fam)["picture"]
            out = {"uuid": ch["uuid"], "pre": pre}
        self._scope(ch["op"], name, pre, resulting, ctx)
        routes = ctx.get("routes") or {}
        default_before = default_address(pic)
        default_after = default_address(predicted)
        routes_before = expected_routes(routes, name, (pic.get("gateways") or {}).get(name))
        routes_after = expected_routes(routes, name, (predicted.get("gateways") or {}).get(name))
        out.update(T.management_gate(d, self._management(ctx, name, default_before, default_after, routes_before, routes_after, fam)))
        out["gateway_name"] = name
        out["effect_expected"] = {"default": default_after, "routes": routes_after, "pre_default": default_before,
                                  "pre_routes": routes_before, "name": name, "present": resulting is not None, "family": fam,
                                  # B6R-03: no default before, one after -> after a rollback the kernel must not keep it
                                  "pre_default_not": default_after if default_before is None and default_after else None,
                                  # 0.1.46 (M8): a default disappears -> the kernel must not keep routing via it
                                  "default_not": default_before if default_after is None and default_before else None}
        out["shadow_check"] = {"decided": True, "shadow": None, "note": "gateway: not applicable"}
        out["pre_table"] = kernel_picture(default_before, routes_before, fam)[1]
        return out

    # ------------------------------------------------------------------ write
    def before_write(self, d):
        e = d["effect_expected"]
        return {"pre_table_at_write": kernel_picture(e["pre_default"], e["pre_routes"], e.get("family", "inet"))[1]}

    def write(self, d):
        ch = d["change"]
        if ch["op"] == "add":
            r = php("add", json.dumps(ch["gateway"]))
        elif ch["op"] == "delete":
            r = php("delete", ch["uuid"], json.dumps(d["pre"]))
        else:
            r = php("set", ch["uuid"], json.dumps(ch["gateway"]), json.dumps(d["pre"]))
        if r.get("status") == "changed_since_arm":
            return {"status": "changed_since_arm", "fields": r.get("fields"), "raw": r}
        if r.get("status") != "ok":
            return {"status": "refused", "raw": r}
        uuid = r.get("uuid") or ch.get("uuid")
        return {"status": "ok", "journal": {"uuid": uuid, "post": r.get("gateway")}, "object_id": uuid}

    def after_confirm(self, d):
        T.drop_marker(d, php, "gateway")        # 0.1.53: only the description, nothing is reconfigured

    def written(self, d):
        ch = d["change"]
        if ch["op"] == "add":
            return bool(php("find", d["marker"])["uuids"])
        cur = php("get", ch["uuid"])["gateway"]
        return cur is None if ch["op"] == "delete" else _sem(cur) != _sem(d["pre"])

    def write_in_flight(self):
        return C.sh("/bin/pgrep", "-f", "gc_gateways.php (add|set|delete|restore|undo_add|restore_deleted) ").returncode == 0

    def after_write(self, d, result):
        e = d["effect_expected"]
        ok = apply_and_wait(e["default"], e["routes"], family=e.get("family", "inet"), not_default=e.get("default_not"))
        _, got = kernel_picture(e["default"], e["routes"], e.get("family", "inet"), e.get("default_not"))
        return {"visible": ok, "journal": {"pf_visible": ok, "post_table": got, "apply": dict(LAST_APPLY)},
                "event": {"routing_table_matches": ok, "table": got},
                "alert": None if ok else ("applied_change_not_visible_in_pf", {"gateway": e["name"]})}

    def effect_proof(self, d):
        e, ch = d["effect_expected"], d["change"]
        cur = php("get", d["uuid"])["gateway"] if d.get("uuid") else None
        if ch["op"] == "delete":
            saved = cur is None
        else:
            saved = cur is not None and all(cur.get(k) == v for k, v in ch["gateway"].items() if k != "descr")
        active, table = kernel_picture(e["default"], e["routes"], e.get("family", "inet"), e.get("default_not"))
        return {"ok": saved and active, "saved": {"ok": saved, "differences": {} if saved else {"gateway": "differs"}},
                "active": {"ok": active, "checked": "kernel routing table: default route and the routes via this gateway",
                           **table},
                "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                "reason": None if saved and active else ("saved gateway differs from the request" if not saved else
                                                         "the routing table does not show the predicted routes")}

    # ------------------------------------------------------------------ during the window
    def current(self, d, object_id=None):
        uuid = object_id or d.get("uuid")
        return php("get", uuid)["gateway"] if uuid else None

    def changed_since_apply(self, d, cur):
        if d["change"]["op"] == "delete":
            return cur is not None
        return _sem(cur) != _sem(d.get("post"))

    def foreign_change(self, d):
        if not d.get("uuid") and d["change"]["op"] != "delete":
            return None
        cur = self.current(d)
        if not self.changed_since_apply(d, cur):
            return None
        post = d.get("post") or {}
        fields = sorted(k for k in SEM if (cur or {}).get(k) != post.get(k)) if cur else []
        return {"fields": fields, "present": cur is not None, "classes": ["routing"]}

    def unconfirmed_active(self, d, cur):
        op = d["change"]["op"]
        if op == "add":
            return cur is not None and _sem(cur) == _sem(d.get("post"))
        if op == "delete":
            return cur is None
        return cur is not None and _sem(cur) == _sem(d.get("post")) and _sem(cur) != _sem(d.get("pre"))

    # ------------------------------------------------------------------ rollback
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
            result = {"outcome": "absent"} if uuid is None else php("undo_add", uuid, json.dumps(d.get("post") or d["change"]["gateway"]))
        elif op == "delete":
            result = php("restore_deleted", uuid, json.dumps(d["pre"]))
        else:
            result = php("restore", uuid, json.dumps({"pre": d["pre"], "post": d.get("post") or dict(d["pre"], **d["change"]["gateway"])}))
        if result.get("status") not in (None, "ok"):
            raise RuntimeError(f"restore refused: {result}")
        j.event("restore", **{k: v for k, v in result.items() if k not in ("status", "current")})
        oc = result["outcome"]
        if oc in ("conflict", "present_different") or (oc == "absent" and op == "set"):
            d["state"] = "conflict"
            C.alert(d["op_id"], "conflict_gateway_changed_by_someone_else", gateway=e["name"], outcome=oc)
            j.event("verified", config_ok=True, pf_ok=None, states=None, note="nothing overwritten (conflict)")
            return
        target = "neutralized" if oc in ("neutralized", "already_disabled") else "rolled_back"
        if target == "neutralized":
            C.alert(d["op_id"], "neutralized_foreign_edit_kept_disabled", gateway=e["name"])
        cur = php("get", uuid)["gateway"] if uuid else None
        if op == "add":
            cfg_ok = cur is None if target == "rolled_back" else (cur is not None and cur.get("disabled") == "1")
        else:
            cfg_ok = cur is not None and _sem(cur) == _sem(d["pre"])
        if boot:
            ok = None
            d["pf_verification_pending"] = True
        else:
            ok = apply_and_wait(e["pre_default"], e["pre_routes"], family=e.get("family", "inet"), not_default=e.get("pre_default_not"))
            if not ok and e.get("pre_default_not"):
                ok = self._remove_stale_default(j, d, e)
        d["expect_kernel"] = {"default": e["pre_default"], "routes": e["pre_routes"], "family": e.get("family", "inet"),
                              "not_default": e.get("pre_default_not")}
        j.event("verified", config_ok=cfg_ok, pf_ok=ok, states=None, table=kernel_picture(e["pre_default"], e["pre_routes"], e.get("family", "inet"))[1],
                apply=dict(LAST_APPLY))
        if not cfg_ok or ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=ok)
            return
        d["state"] = target
        d["finished_at"] = C.now()
        C.log("rollback.done", op_id=d["op_id"], state=target)

    def _remove_stale_default(self, j, d, e):
        """0.1.44 (live finding RV3): OPNsense does not take the kernel default route away when the gateway that set it is
        removed and no other default exists (seen with IPv6). When the kernel had NO default of this family when the
        guard was armed and now routes it via the gateway of the unconfirmed change, exactly that route is deleted - the
        state before the change - and the result is verified again. Anything else is left alone (fail-closed alarm)."""
        fam = e.get("family", "inet")
        before = ((d.get("pre_table") or {}).get("default") or {}).get("got")
        got = (RT.routing_table().get(DEFAULT[fam]) or {}).get("gateway")
        if before is not None or got is None or not RT._same_addr(got, e["pre_default_not"]):
            return False
        r = C.sh("/sbin/route", "-n", "delete", "-inet6" if fam == "inet6" else "-inet", "default")
        ok = kernel_picture(e["pre_default"], e["pre_routes"], fam, e.get("pre_default_not"))[0]
        j.event("stale_default_removed", gateway=got, family=fam, rc=r.returncode, ok=ok)
        return ok

    def verify_after_boot(self, d):
        k = d.get("expect_kernel") or {}
        return kernel_picture(k.get("default"), k.get("routes") or {}, k.get("family") or d["effect_expected"].get("family", "inet"),
                              k.get("not_default"))[0], True

    # ------------------------------------------------------------------ verification
    def _now_expected(self, d):
        """What the kernel must show for the CURRENT configuration (default and routes via this gateway)."""
        ctx = php("context", d["effect_expected"].get("family", "inet"))
        pic = ctx["picture"]
        name = d["effect_expected"]["name"]
        return default_address(pic), expected_routes(ctx.get("routes") or {}, name, (pic.get("gateways") or {}).get(name))

    def operation_check(self, d, final):
        problems = []
        st = d.get("state")
        cur = self.current(d)
        if st not in final or d.get("pf_verification_pending"):
            problems.append(f"operation not final ({st})")
        if st != "confirmed" and self.unconfirmed_active(d, cur):
            problems.append("an unconfirmed Guarded Change value is active in the configuration")
        want_default, want_routes = self._now_expected(d)
        # B6R-03: an operation that did not end confirmed must not leave its default route behind
        ok, table = kernel_picture(want_default, want_routes, d["effect_expected"].get("family", "inet"),
                                   d["effect_expected"].get("pre_default_not") if st != "confirmed" else None)
        if not ok:
            problems.append("the routing table does not agree with the configuration for this gateway")
        return problems, {"gateway": d["effect_expected"]["name"], "table": table}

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
                unclean.append({"op_id": d["op_id"], "state": d.get("state"), "gateway": d["effect_expected"]["name"],
                                "problems": problems})
        return {"problems": ["gateway operation(s) that did not end cleanly still leave unconfirmed values active"]
                if unclean else [], "operations_not_clean": unclean}

    def resolve_check(self, d):
        cur = self.current(d)
        if self.unconfirmed_active(d, cur):
            return {"verified": False, "reason": "Guarded Change's unconfirmed gateway values are still in the configuration",
                    "refused_event": "unconfirmed change still active", "comparison": self.compare(d)}
        want_default, want_routes = self._now_expected(d)
        ok = apply_and_wait(want_default, want_routes, family=d["effect_expected"].get("family", "inet"),
                            not_default=d["effect_expected"].get("pre_default_not") if cur is None or want_default is None else None)
        if not ok:
            return {"verified": False, "reason": "the routing table does not reflect the configuration",
                    "refused_event": "routing table does not reflect the configuration"}
        return {"verified": True, "resolution": {"final_gateway": cur, "kernel_ok": ok}, "event": {"gateway_present": cur is not None}}

    def compare(self, d):
        try:
            cur = self.current(d)
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        pre = d.get("pre") or {}
        post = d.get("post") or (dict(pre, **d["change"]["gateway"]) if pre and d["change"]["op"] == "set" else d["change"].get("gateway") or {})
        fields = [{"field": k, "pre": pre.get(k), "guarded_change": post.get(k), "current": (cur or {}).get(k),
                   "class": "routing", "ours": k in (d["change"].get("gateway") or {})} for k in SEM + ("descr",)
                  if not (pre.get(k) == post.get(k) == (cur or {}).get(k))]
        active = "ACTIVE (Guarded Change's values in the gateway)" if self.unconfirmed_active(d, cur) else \
            "inactive" if cur is None or _sem(cur) == _sem(d.get("pre")) else "PARTIAL / foreign values"
        return {"fields": fields, "change_active_in_config": active, "current_present": cur is not None,
                "routing": kernel_picture(*self._now_expected(d), d["effect_expected"].get("family", "inet"))[1]
                if d.get("effect_expected") else None}

    def object_ids(self, d):
        return [x for x in (d.get("uuid"), d["change"].get("uuid")) if x]

    def manual(self, state):
        return {"conflict": "Somebody else changed the gateway during the window. Guarded Change reverted NOTHING. Compare "
                            "the columns, decide in OPNsense (System > Gateways) which values are right, apply, then "
                            "resolve the conflict in OPNexus."}.get(state)
