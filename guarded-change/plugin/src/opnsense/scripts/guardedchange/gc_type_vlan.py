"""Guarded Change change type "vlan_interface" (0.1.34): a NEW VLAN network on the firewall; 0.1.43: or an existing one DELETED.

change: {"type": "vlan_interface", "op": "add", "parent": "vtnet1", "tag": "40", "ipaddr": "198.18.40.1", "subnet": "24",
         "descr": "branch 40"}

One VLAN device (Interfaces > Devices > VLAN, named <parent>_vlan<tag>) assigned as the next free optN with a static IPv4
address, enabled, applied like OPNsense does (vlan configure, interface_configure, interface registration so the new
interface is valid in rules, filter reload).

Scope (refused at arm otherwise, nothing applied): a physical parent; a tag 1..4094 not used on that parent; a /16../30
network that overlaps no network of another interface, a usable host address; not the test client's interface.
Effect proof: the configuration holds VLAN + assignment AND `ifconfig <parent>_vlan<tag>` shows the device with exactly
the address and the VLAN tag on the parent.
Rollback: only if both are still Guarded Change's (else conflict - also when somebody put rules on the new interface during
the window: removing it would take their rules' interface away); the interface is brought down, the assignment and the
VLAN removed and the device destroyed (/tmp/.vlans.removed, as OPNsense's own VLAN page does); verified: no device.

0.1.43 delete: {"type": "vlan_interface", "op": "delete", "interface": "opt3"}
Scope: the interface is assigned to a VLAN device of the VLAN model; nothing else in the configuration names it (rules,
NAT, gateways, virtual IPs, DHCP, groups, services - any hit refuses, they would point at a missing interface); no VLAN
is stacked on its device; not the test client's interface; management connections that arrive on its address or come
from its network need the management-path acknowledgement.
Effect proof: neither assignment nor VLAN in the configuration AND no device. Rollback: both re-created exactly (the
complete assignment subtree, the VLAN with its uuid) unless something else took their place (conflict), applied like an
add; verified: the device with its VLAN tag on the parent (and its static address, if it had one).
"""
import ipaddress
import json
import re
import time

import gc_common as C
import gc_types as T
from gc_types import Refused

PARENT_RE = re.compile(r"^(vtnet|em|igb|ix|ixl|igc|re|bge|vmx|mlxen|cxl|ice)\d+$")
LAST_APPLY = {}


def php(*args):
    return T.run_php("gc_vlanif.php", *args)


def device(dev):
    """`ifconfig <dev>` -> {"addrs": [a/len], "tag": n, "parent": p} or None when the device does not exist."""
    r = C.sh("/sbin/ifconfig", dev)
    if r.returncode != 0:
        return None
    addrs = [f"{m.group(1)}/{bin(int(m.group(2), 16)).count('1')}"
             for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)", r.stdout)]
    m = re.search(r"vlan: (\d+).*parent interface: (\S+)", r.stdout)
    return {"addrs": addrs, "tag": m.group(1) if m else None, "parent": m.group(2) if m else None}


def matches(e):
    got = device(e["vlanif"])
    if not e["present"]:
        return got is None
    return got is not None and (e.get("want") is None or got["addrs"] == [e["want"]]) and got["tag"] == e["tag"] and \
        got["parent"] == e["parent"]


def _static(cfg):
    a, p = (cfg or {}).get("ipaddr") or "", (cfg or {}).get("subnet") or ""
    return f"{a}/{p}" if re.match(r"^\d+\.\d+\.\d+\.\d+$", a) and p else None


@T.register
class VlanInterfaceType(T.ChangeType):
    name = "vlan_interface"
    version = 2                      # 0.1.43: + delete
    ops = ("add", "delete")

    def validate(self, ch):
        if ch.get("op") not in self.ops:
            raise Refused("unsupported_change", "vlan_interface: only 'add' (a new VLAN network) or 'delete'")
        if ch["op"] == "delete":
            if set(ch) - {"type", "op", "interface"}:
                raise Refused("bad_request", "vlan_interface delete takes only the interface (optN)")
            if not re.match(r"^opt[0-9]{1,3}$", str(ch.get("interface", ""))):
                raise Refused("bad_request", "interface: the OPNsense name of the VLAN network (optN)")
            return
        extra = set(ch) - {"type", "op", "parent", "tag", "ipaddr", "subnet", "descr"}
        if extra:
            raise Refused("bad_request", f"vlan_interface takes parent, tag, ipaddr, subnet, descr (not {sorted(extra)})")
        if not PARENT_RE.match(str(ch.get("parent", ""))):
            raise Refused("bad_request", "parent: a physical device (e.g. vtnet1, igb0)")
        if not (str(ch.get("tag", "")).isdigit() and 1 <= int(ch["tag"]) <= 4094):
            raise Refused("bad_request", "tag 1..4094")
        try:
            a = ipaddress.ip_address(str(ch.get("ipaddr", "")))
            p = int(str(ch.get("subnet", "")))
        except ValueError:
            raise Refused("bad_request", "ipaddr must be an IPv4 address and subnet a prefix length") from None
        if a.version != 4 or not 16 <= p <= 30:
            raise Refused("change_outside_scope", "IPv4 with a prefix length 16..30")
        n = ipaddress.ip_network(f"{a}/{p}", strict=False)
        if a in (n.network_address, n.broadcast_address):
            raise Refused("change_outside_scope", f"{a}/{p} is not a usable host address")
        if len(str(ch.get("descr", ""))) > 60:
            raise Refused("bad_request", "descr: at most 60 characters")
        ch["tag"], ch["ipaddr"], ch["subnet"] = str(int(ch["tag"])), str(a), str(p)

    def arm(self, d, ch, iface):
        if ch["op"] == "delete":
            return self._arm_delete(d, ch, iface)
        ctx = php("context")
        problems = []
        if ch["parent"] not in (ctx.get("parents") or []):
            problems.append(f"{ch['parent']} is not a physical device of this firewall")
        for v in (ctx.get("vlans") or {}).values():
            if v["if"] == ch["parent"] and v["tag"] == ch["tag"]:
                problems.append(f"VLAN {ch['tag']} already exists on {ch['parent']} ({v['vlanif']})")
        new = ipaddress.ip_network(f"{ch['ipaddr']}/{ch['subnet']}", strict=False)
        for k, x in (ctx.get("assigned") or {}).items():
            if x.get("ipaddr") and re.match(r"^\d+\.\d+\.\d+\.\d+$", x["ipaddr"]) and x.get("subnet"):
                if new.overlaps(ipaddress.ip_network(f"{x['ipaddr']}/{x['subnet']}", strict=False)):
                    problems.append(f"{new} overlaps the network of {k}")
        vlanif = f"{ch['parent']}_vlan{ch['tag']}"
        if vlanif == d.get("iface") or device(vlanif) is not None:
            problems.append(f"device {vlanif} exists already")
        if problems:
            raise Refused("change_outside_scope", "; ".join(problems), problems=problems)
        ch["descr"] = (ch.get("descr", "") + " " + d["marker"]).strip()
        e = {"vlanif": vlanif, "parent": ch["parent"], "tag": ch["tag"], "want": f"{ch['ipaddr']}/{ch['subnet']}", "present": True}
        return {"uuid": None, "ifname": None, "pre": None, "effect_expected": e,
                "shadow_check": {"decided": True, "shadow": None, "note": "vlan_interface: not applicable"}}

    def _arm_delete(self, d, ch, iface):
        import gc_type_interface as IFT
        import gc_type_route as RT
        ifn = ch["interface"]
        snap = php("snapshot", ifn)
        problems, mgmt = [], []
        cfg = snap.get("interface_cfg")
        if not isinstance(cfg, dict):
            raise Refused("rule_not_found", f"interface {ifn} is not assigned")
        if not snap.get("vlan_uuid"):
            problems.append(f"{ifn} ({cfg.get('if')}) is not a VLAN device of the VLAN configuration")
        vl = snap.get("vlan") or {}
        if cfg.get("if") and cfg.get("if") == d.get("iface"):
            problems.append(f"{ifn} ({cfg.get('if')}) is the test client's interface of this operation")
        for r in snap.get("references") or []:
            problems.append(f"the configuration still names {ifn} at {r}")
        for v in snap.get("stacked_on_it") or []:
            problems.append(f"the VLAN {v} is stacked on {cfg.get('if')}")
        if problems:
            raise Refused("change_outside_scope", "; ".join(problems[:12]), problems=problems)
        addr = (cfg.get("ipaddr") or "") if _static(cfg) else ""
        locals_ = IFT.management_locals()
        if addr and addr in locals_:
            mgmt.append(f"active management connections arrive on {addr} of {ifn} (from {', '.join(locals_[addr])})")
        if _static(cfg):
            net = ipaddress.ip_network(_static(cfg), strict=False)
            for peer in RT.management_peers():
                try:
                    if ipaddress.ip_address(peer) in net:
                        mgmt.append(f"the management peer {peer} is on the network of {ifn}")
                except ValueError:
                    pass
        out = {"uuid": snap["vlan_uuid"], "ifname": ifn, "pre": {"interface_cfg": cfg, "vlan": vl, "interface": snap.get("interface")}}
        out.update(T.management_gate(d, mgmt))
        out["effect_expected"] = {"vlanif": vl.get("vlanif") or cfg.get("if"), "parent": vl.get("if"), "tag": vl.get("tag"),
                                  "want": None, "present": False, "delete": True, "restore_want": _static(cfg)}
        out["shadow_check"] = {"decided": True, "shadow": None, "note": "vlan_interface: not applicable"}
        out["pre_device"] = device(out["effect_expected"]["vlanif"])
        return out

    def write(self, d):
        ch = d["change"]
        if ch["op"] == "delete":
            r = php("delete", json.dumps({"ifname": d["ifname"], "vlan_uuid": d["uuid"],
                                          "expected_interface": d["pre"]["interface_cfg"], "expected_vlan": d["pre"]["vlan"]}))
            if r.get("status") == "changed_since_arm":
                return {"status": "changed_since_arm", "fields": r.get("fields"), "raw": r}
            if r.get("status") != "ok":
                return {"status": "refused", "raw": r}
            return {"status": "ok", "journal": {"uuid": d["uuid"], "ifname": d["ifname"], "post": None}, "object_id": d["uuid"]}
        r = php("add", json.dumps({k: ch[k] for k in ("parent", "tag", "descr", "ipaddr", "subnet")}))
        if r.get("status") != "ok":
            return {"status": "refused", "raw": r}
        return {"status": "ok", "journal": {"uuid": r["vlan_uuid"], "ifname": r["ifname"], "post": r.get("interface")},
                "object_id": r["vlan_uuid"]}

    def written(self, d):
        if d["change"]["op"] == "delete":
            return self.current(d) is None
        f = php("find", d["marker"])
        return bool(f.get("vlans") or f.get("interfaces"))

    def write_in_flight(self):
        return C.sh("/bin/pgrep", "-f", "gc_vlanif.php (add|apply|remove|delete|apply_delete|restore_deleted)").returncode == 0

    def untouched(self, d):
        """0.1.46 (review H6): the RUNNING device as it was before the write?"""
        got = device(d["effect_expected"]["vlanif"])
        return got is None if d["change"]["op"] == "add" else got == d.get("pre_device")

    def after_write(self, d, result):
        e = d["effect_expected"]
        r = php("apply_delete") if (d.get("change") or {}).get("op") == "delete" else php("apply", d["ifname"])
        LAST_APPLY.clear()
        LAST_APPLY.update(status=r.get("status"))
        t0, ok = C.now(), False
        while C.now() - t0 < 45:
            if matches(e):
                ok = True
                break
            time.sleep(0.5)
        got = device(e["vlanif"])
        return {"visible": ok, "journal": {"pf_visible": ok, "post_device": got, "apply": dict(LAST_APPLY)},
                "event": {"device_matches": ok, "device": got},
                "alert": None if ok else ("applied_change_not_visible_in_pf", {"vlan": e["vlanif"]})}

    def effect_proof(self, d):
        e = d["effect_expected"]
        if d["change"]["op"] == "delete":
            saved = self.current(d) is None
            active = device(e["vlanif"]) is None
            return {"ok": saved and active, "saved": {"ok": saved, "differences": {} if saved else {"vlan_interface": "still configured"}},
                    "active": {"ok": active, "checked": f"ifconfig {e['vlanif']}: the device is gone", "device": device(e["vlanif"])},
                    "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                    "reason": None if saved and active else ("the VLAN network is still configured" if not saved else
                                                             "the device still exists")}
        g = php("get", d.get("uuid") or "-", d.get("ifname") or "-")
        saved = g.get("vlan") is not None and g.get("interface") is not None and \
            (g["interface"] or {}).get("ipaddr") == d["change"]["ipaddr"] and (g["interface"] or {}).get("if") == e["vlanif"]
        active = matches(e)
        return {"ok": saved and active, "saved": {"ok": saved, "differences": {} if saved else {"vlan_interface": "differs"}},
                "active": {"ok": active, "checked": f"ifconfig {e['vlanif']}: device, VLAN tag on {e['parent']}, address",
                           "device": device(e["vlanif"])},
                "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                "reason": None if saved and active else ("configuration differs from the request" if not saved else
                                                         "the device does not show the VLAN network as configured")}

    def current(self, d, object_id=None):
        g = php("get", d.get("uuid") or "-", d.get("ifname") or "-")
        return None if g.get("vlan") is None and g.get("interface") is None else g

    def changed_since_apply(self, d, cur):
        if d["change"]["op"] == "delete":
            return cur is not None                              # somebody re-created it
        post = d.get("post") or {}
        return cur is None or (cur.get("interface") or {}) != post

    def foreign_change(self, d):
        if not d.get("uuid"):
            return None
        if d["change"]["op"] == "delete":
            return None if self.current(d) is None else {"fields": ["(re-created)"], "present": True, "classes": ["interface"]}
        cur = self.current(d)
        if not self.changed_since_apply(d, cur):
            return None
        post = d.get("post") or {}
        now = (cur or {}).get("interface") or {}
        return {"fields": sorted(k for k in set(post) | set(now) if post.get(k) != now.get(k)), "present": cur is not None,
                "classes": ["interface"]}

    def unconfirmed_active(self, d, cur):
        if d["change"]["op"] == "delete":
            return cur is None                                  # the unconfirmed deletion is still in effect
        return cur is not None

    def rollback(self, j, boot=False):
        d = j.d
        e = d["effect_expected"]
        if d["change"]["op"] == "delete":
            return self._rollback_delete(j, boot)
        if not d.get("uuid"):
            f = php("find", d["marker"])
            if len(f.get("vlans") or []) > 1 or len(f.get("interfaces") or []) > 1:
                d["state"] = "conflict"
                C.alert(d["op_id"], "conflict_marker_ambiguous", hits=f)
                return
            d["uuid"] = (f.get("vlans") or [None])[0]
            d["ifname"] = (f.get("interfaces") or [None])[0]
        ch = d["change"]
        # after a crash between write and journal the post state is unknown: what Guarded Change requested is the reference
        post = d.get("post") or {"if": e["vlanif"], "ipaddr": ch["ipaddr"], "subnet": ch["subnet"], "descr": ch.get("descr", ""),
                                 "enable": "1"}
        r = php("remove", json.dumps({"vlan_uuid": d.get("uuid") or "-", "ifname": d.get("ifname") or "-", "vlanif": e["vlanif"],
                                      "post": post}))
        if r.get("status") != "ok":
            raise RuntimeError(f"remove refused: {r}")
        j.event("restore", **{k: v for k, v in r.items() if k != "status"})
        if r["outcome"] == "conflict":
            d["state"] = "conflict"
            C.alert(d["op_id"], "conflict_vlan_interface_changed_by_someone_else", vlan=e["vlanif"], foreign=r.get("foreign"),
                    rules_on_interface=r.get("rules_on_interface"))
            j.event("verified", config_ok=True, pf_ok=None, states=None, note="nothing removed (conflict)")
            return
        gone = {"vlanif": e["vlanif"], "present": False}
        if boot:
            ok = None
            d["pf_verification_pending"] = True
        else:
            t0, ok = C.now(), False
            while C.now() - t0 < 30:
                if device(e["vlanif"]) is None:
                    ok = True
                    break
                time.sleep(0.5)
        cfg_ok = self.current(d) is None
        d["expect_device"] = gone
        j.event("verified", config_ok=cfg_ok, pf_ok=ok, states=None, device=device(e["vlanif"]))
        if not cfg_ok or ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=ok)
            return
        d["state"] = "rolled_back"
        d["finished_at"] = C.now()

    def _rollback_delete(self, j, boot):
        d = j.d
        e, pre = d["effect_expected"], d["pre"]
        r = php("restore_deleted", json.dumps({"ifname": d["ifname"], "interface_cfg": pre["interface_cfg"],
                                               "vlan_uuid": d["uuid"], "vlan": pre["vlan"]}))
        if r.get("status") != "ok":
            raise RuntimeError(f"restore refused: {r}")
        j.event("restore", **{k: v for k, v in r.items() if k != "status"})
        if r["outcome"] == "present_different":
            d["state"] = "conflict"
            C.alert(d["op_id"], "conflict_vlan_interface_changed_by_someone_else", vlan=e["vlanif"], recreated=r)
            j.event("verified", config_ok=True, pf_ok=None, states=None, note="nothing overwritten (conflict)")
            return
        back = {"vlanif": e["vlanif"], "parent": e["parent"], "tag": e["tag"], "want": e.get("restore_want"), "present": True}
        if boot:
            ok = None
            d["pf_verification_pending"] = True
        else:
            t0, ok = C.now(), False
            while C.now() - t0 < 45:
                if matches(back):
                    ok = True
                    break
                time.sleep(0.5)
        cur = self.current(d)
        cfg_ok = cur is not None and cur.get("vlan") is not None and cur.get("interface") is not None
        d["expect_device"] = back
        j.event("verified", config_ok=cfg_ok, pf_ok=ok, states=None, device=device(e["vlanif"]))
        if not cfg_ok or ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=ok)
            return
        d["state"] = "rolled_back"
        d["finished_at"] = C.now()

    def verify_after_boot(self, d):
        if d["change"]["op"] == "delete":
            return matches(d.get("expect_device") or dict(d["effect_expected"], present=True,
                                                          want=d["effect_expected"].get("restore_want"))), True
        return device(d["effect_expected"]["vlanif"]) is None, True

    def operation_check(self, d, final):
        problems = []
        st = d.get("state")
        cur = self.current(d)
        if st not in final or d.get("pf_verification_pending"):
            problems.append(f"operation not final ({st})")
        if st != "confirmed" and self.unconfirmed_active(d, cur):
            problems.append("an unconfirmed Guarded Change VLAN deletion is still in effect" if d["change"]["op"] == "delete"
                            else "an unconfirmed Guarded Change VLAN network is still configured")
        present = cur is not None
        if present != (device(d["effect_expected"]["vlanif"]) is not None):
            problems.append("the device does not agree with the configuration for this VLAN network")
        return problems, {"vlan": d["effect_expected"]["vlanif"], "ifname": d.get("ifname")}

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
                unclean.append({"op_id": d["op_id"], "state": d.get("state"), "vlan": d["effect_expected"]["vlanif"], "problems": problems})
        return {"problems": ["VLAN network operation(s) that did not end cleanly still leave unconfirmed values active"]
                if unclean else [], "operations_not_clean": unclean}

    def resolve_check(self, d):
        cur = self.current(d)
        present_dev = device(d["effect_expected"]["vlanif"]) is not None
        if d.get("state") != "confirmed" and self.unconfirmed_active(d, cur):     # 0.1.46 (review M7)
            return {"verified": False, "reason": "the unconfirmed VLAN deletion is still in effect"
                    if d["change"]["op"] == "delete" else "the unconfirmed VLAN network is still configured",
                    "refused_event": "unconfirmed VLAN change still active"}
        if (cur is not None) != present_dev:
            return {"verified": False, "reason": "the device does not reflect the configuration",
                    "refused_event": "device does not reflect the configuration"}
        return {"verified": True, "resolution": {"vlan_present": cur is not None}, "event": {"vlan_present": cur is not None}}

    def compare(self, d):
        try:
            cur = self.current(d)
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        post = d.get("post") or {}
        now = (cur or {}).get("interface") or {}
        if d["change"]["op"] == "delete":                       # before = the deleted network, Guarded Change = none
            pre = (d.get("pre") or {}).get("interface") or {}
            fields = [{"field": k, "pre": pre.get(k), "guarded_change": None, "current": now.get(k), "class": "interface", "ours": True}
                      for k in ("if", "ipaddr", "subnet", "enable")]
            return {"fields": fields, "change_active_in_config": "ACTIVE (Guarded Change's deletion)" if cur is None else "inactive",
                    "current_present": cur is not None, "device": device(d["effect_expected"]["vlanif"])}
        fields = [{"field": k, "pre": None, "guarded_change": post.get(k), "current": now.get(k), "class": "interface", "ours": True}
                  for k in ("if", "ipaddr", "subnet", "enable") if post.get(k) != now.get(k) or True]
        return {"fields": fields, "change_active_in_config": "ACTIVE (Guarded Change's VLAN network)" if cur else "inactive",
                "current_present": cur is not None, "device": device(d["effect_expected"]["vlanif"])}

    def object_ids(self, d):
        return [x for x in (d.get("uuid"), d.get("ifname")) if x]

    def manual(self, state):
        return {"conflict": "Somebody else changed the new VLAN network during the window (or put rules on it). Guarded Change "
                            "removed NOTHING. Decide in OPNsense (Interfaces > Assignments / Devices > VLAN) whether it stays, "
                            "then resolve the conflict in OPNexus."}.get(state)
