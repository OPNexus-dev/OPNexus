"""Guarded Change change type "interface_ip" (0.1.24, Beta 2.3): the static IPv4 address of ONE assigned interface.

change: {"type": "interface_ip", "op": "set", "interface": "opt2", "ipaddr": "198.18.30.1", "subnet": "24"}
        {"type": "interface_ip", "op": "remove", "interface": "opt2"}          0.1.43: the static IPv4 address goes away
The interface may have no address yet (it gets one) or a static IPv4 address (it gets another one, or none).

Scope (refused at arm otherwise, nothing applied):
  * an assigned, enabled, non-virtual interface whose device exists; its current address is static IPv4 or none;
  * not the interface the operation's test client runs on (the probes would lose their network);
  * the new network overlaps no network of another interface, the address is a usable host address (/8../30);
  * nothing on the interface depends on the old network: no virtual IPs, no DHCP service (dnsmasq range, Kea,
    legacy dhcpd), and every gateway on the interface stays inside the new network;
  * 0.1.24 + Beta 2.4: if active management connections arrive on the interface's current address, the change needs
    the management-path acknowledgement - and the journal names the new management address: OPNexus continues on it
    after the apply and switches the host only after the confirmation.
Apply: like OPNsense's interface apply (the previous configuration in the pending-apply list, interface_reset,
interface_configure, filter reload) without restarting the web GUI.
Effect proof: the configuration holds the new address AND `ifconfig <device>` shows exactly it (the old one gone).
Rollback: the previous address (or none) only if the interface still holds Guarded Change's address (else conflict),
applied the same way, verified on the device.
"""
import ipaddress
import json
import re
import time

import gc_common as C
import gc_type_route as RT
import gc_types as T
from gc_types import Refused

IFNAME_RE = re.compile(r"^(wan|lan|opt[0-9]{1,3})$")
LAST_APPLY = {}


def php(*args):
    return T.run_php("gc_interfaces.php", *args)


def device_v4(dev):
    """`ifconfig <dev>` -> list of 'a.b.c.d/len' or None if the device does not exist."""
    r = C.sh("/sbin/ifconfig", dev)
    if r.returncode != 0:
        return None
    out = []
    for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)", r.stdout):
        out.append(f"{m.group(1)}/{bin(int(m.group(2), 16)).count('1')}")
    return out


def want_v4(rec):
    return [] if not rec or not rec.get("ipaddr") else [f"{rec['ipaddr']}/{rec['subnet']}"]


def management_locals():
    """Firewall-side addresses of the CURRENTLY ACTIVE management connections (pf states to own TCP 443 / 22)."""
    out = {}
    ports = "|".join(T.management_ports())          # 0.1.44 (B6R-15): the configured GUI/SSH ports
    for line in C.sh("/sbin/pfctl", "-ss").stdout.splitlines():
        m = re.match(r"^\S+ tcp (\S+):(" + ports + r") <- (\S+):\d+\s+ESTABLISHED", line.strip())
        if m:
            out.setdefault(m.group(1), set()).add(m.group(3))
    return {k: sorted(v) for k, v in out.items()}


def apply_interfaces(ifname=""):
    f = C.lab_faults()
    if f.get("reload_error") or f.get("skip_pf_reload"):
        LAST_APPLY.update(rc=1, out="LAB reload_error/skip_pf_reload")
        return
    r = php("apply", ifname)                  # 0.1.46 (review L2): this interface even if the pending list is gone
    LAST_APPLY.clear()
    LAST_APPLY.update(rc=0 if r.get("status") == "ok" else 1, out=json.dumps(r)[-160:])


def device_matches(dev, want):
    got = device_v4(dev)
    return got is not None and sorted(got) == sorted(want)


def apply_and_wait(dev, want, timeout=45, ifname=""):
    apply_interfaces(ifname)
    t0 = C.now()
    while C.now() - t0 < timeout:
        if device_matches(dev, want):
            return True
        time.sleep(0.5)
    return False


def _sem(r):
    return None if r is None else {"ipaddr": r.get("ipaddr", ""), "subnet": r.get("subnet", "")}


def requested(ch):
    """The address the change asks for: {"ipaddr", "subnet"} - both empty for a removal (0.1.43)."""
    return {"ipaddr": ch.get("ipaddr", ""), "subnet": ch.get("subnet", "")} if ch["op"] == "set" else {"ipaddr": "", "subnet": ""}


@T.register
class InterfaceIpType(T.ChangeType):
    name = "interface_ip"
    version = 2                      # 0.1.43: + remove
    ops = ("set", "remove")

    def validate(self, ch):
        if ch.get("op") not in self.ops:
            raise Refused("unsupported_change", "interface_ip: only 'set' or 'remove' (the static IPv4 address of one interface)")
        if not IFNAME_RE.match(str(ch.get("interface", ""))):
            raise Refused("bad_request", "interface: the OPNsense name (wan, lan, optN)")
        if ch["op"] == "remove":
            extra = set(ch) - {"type", "op", "interface"}
            if extra:
                raise Refused("bad_request", f"interface_ip remove takes only the interface (not {sorted(extra)})")
            return
        extra = set(ch) - {"type", "op", "interface", "ipaddr", "subnet"}
        if extra:
            raise Refused("bad_request", f"interface_ip takes only interface, ipaddr, subnet (not {sorted(extra)})")
        try:
            a = ipaddress.ip_address(str(ch.get("ipaddr", "")))
            p = int(str(ch.get("subnet", "")))
        except ValueError:
            raise Refused("bad_request", "ipaddr must be an IPv4 address and subnet a prefix length") from None
        if a.version != 4 or not 8 <= p <= 30:
            raise Refused("change_outside_scope", "IPv4 with a prefix length 8..30")
        n = ipaddress.ip_network(f"{a}/{p}", strict=False)
        if a in (n.network_address, n.broadcast_address) or a.is_loopback or a.is_multicast or a.is_unspecified:
            raise Refused("change_outside_scope", f"{a}/{p} is not a usable host address")
        ch["ipaddr"], ch["subnet"] = str(a), str(p)

    def _scope(self, d, ch, pre, ctx):
        problems, mgmt = [], []
        ifn = ch["interface"]
        if pre is None:
            raise Refused("change_outside_scope", f"interface {ifn} is not assigned")
        if pre.get("enable") != "1" or pre.get("virtual") == "1" or not pre.get("if"):
            problems.append(f"interface {ifn} is disabled, virtual or has no device")
        elif device_v4(pre["if"]) is None:
            problems.append(f"device {pre['if']} of {ifn} does not exist")
        if pre.get("ipaddr") and not re.match(r"^\d+\.\d+\.\d+\.\d+$", pre["ipaddr"]):
            problems.append(f"{ifn} is configured as {pre['ipaddr']!r} (only static IPv4 or none is in scope)")
        if pre.get("if") and pre["if"] == d.get("iface"):
            problems.append(f"{ifn} ({pre['if']}) is the test client's interface of this operation")
        removal = ch["op"] == "remove"
        if removal and not pre.get("ipaddr"):
            problems.append(f"{ifn} has no static IPv4 address to remove")
        new = None if removal else ipaddress.ip_network(f"{ch['ipaddr']}/{ch['subnet']}", strict=False)
        for k, o in (ctx.get("other_networks") or {}).items() if new is not None else ():
            if new.overlaps(ipaddress.ip_network(o["net"])):
                problems.append(f"{new} overlaps the network {o['net']} of {k}")
        for v in ctx.get("vips") or []:
            problems.append(f"virtual IP {v} on {ifn}")
        for s in ctx.get("dhcp") or []:
            problems.append(f"{s} on {ifn}")
        for name, g in (ctx.get("gateways") or {}).items():
            try:
                ga = ipaddress.ip_address(g.get("gateway") or "")
            except ValueError:
                continue
            if ga.version == 4 and g.get("disabled") != "1" and (new is None or ga not in new):
                problems.append(f"gateway {name} ({ga}) would no longer be inside {new}" if new is not None else
                                f"gateway {name} ({ga}) is on {ifn}: remove or move it first")
        cur = pre.get("ipaddr") or ""
        locals_ = management_locals()
        if cur and cur in locals_:
            mgmt.append(f"active management connections arrive on {cur} of {ifn} (from {', '.join(locals_[cur])})")
        if cur and pre.get("subnet"):
            old = ipaddress.ip_network(f"{cur}/{pre['subnet']}", strict=False)
            for peer in RT.management_peers():
                try:
                    pa = ipaddress.ip_address(peer)
                except ValueError:
                    continue
                if pa in old and (new is None or pa not in new):
                    mgmt.append(f"the management peer {peer} would no longer be on the network of {ifn}")
        if problems:
            raise Refused("change_outside_scope", "; ".join(problems), problems=problems)
        return mgmt, (cur if cur and cur in locals_ else None)

    def arm(self, d, ch, iface):
        ifn = ch["interface"]
        pre = php("get", ifn).get("record")
        ctx = php("context", ifn)
        req = requested(ch)
        if pre is not None and ch["op"] == "set" and _sem(pre) == req:
            raise Refused("no_change", "the interface already has this address")
        mgmt, mgmt_addr = self._scope(d, ch, pre, ctx)
        out = {"uuid": ifn, "pre": pre}
        out.update(T.management_gate(d, mgmt))
        # a removal leaves no new management address: OPNexus must reach the firewall on another one (Beta 2.4 confirm)
        out["management_address"] = {"old": mgmt_addr, "new": ch["ipaddr"], "interface": ifn} \
            if mgmt_addr and ch["op"] == "set" else None
        out["effect_expected"] = {"interface": ifn, "device": pre["if"], "want": want_v4(req), "pre_want": want_v4(pre),
                                  "remove": ch["op"] == "remove"}
        out["shadow_check"] = {"decided": True, "shadow": None, "note": "interface_ip: not applicable"}
        out["pre_device"] = device_v4(pre["if"])
        return out

    def before_write(self, d):
        return {"pre_device_at_write": device_v4(d["effect_expected"]["device"])}

    def write(self, d):
        ch = d["change"]
        r = php("set", ch["interface"], json.dumps(requested(ch)), json.dumps(d["pre"]))
        if r.get("status") == "changed_since_arm":
            return {"status": "changed_since_arm", "fields": r.get("fields"), "raw": r}
        if r.get("status") != "ok":
            return {"status": "refused", "raw": r}
        return {"status": "ok", "journal": {"uuid": ch["interface"], "post": r.get("record")}, "object_id": ch["interface"]}

    def written(self, d):
        return _sem(php("get", d["change"]["interface"]).get("record")) != _sem(d["pre"])

    def write_in_flight(self):
        return C.sh("/bin/pgrep", "-f", "gc_interfaces.php (set|restore|apply) ").returncode == 0

    def after_write(self, d, result):
        e = d["effect_expected"]
        ok = apply_and_wait(e["device"], e["want"], ifname=(d.get("change") or {}).get("interface", ""))
        got = device_v4(e["device"])
        return {"visible": ok, "journal": {"pf_visible": ok, "post_device": got, "apply": dict(LAST_APPLY)},
                "event": {"device_matches": ok, "addresses": got},
                "alert": None if ok else ("applied_change_not_visible_in_pf", {"interface": e["interface"]})}

    def effect_proof(self, d):
        e, ch = d["effect_expected"], d["change"]
        cur = php("get", ch["interface"]).get("record")
        saved = cur is not None and _sem(cur) == requested(ch)
        active = device_matches(e["device"], e["want"])
        return {"ok": saved and active, "saved": {"ok": saved, "differences": {} if saved else {"interface": "differs"}},
                "active": {"ok": active, "checked": "the device carries no IPv4 address any more" if ch["op"] == "remove"
                           else "the device carries exactly the new IPv4 address (old one gone)",
                           "addresses": device_v4(e["device"]), "expected": e["want"]},
                "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                "reason": None if saved and active else ("saved address differs from the request" if not saved else
                                                         "the device does not carry exactly the new address")}

    def current(self, d, object_id=None):
        return php("get", object_id or d["change"]["interface"]).get("record")

    def changed_since_apply(self, d, cur):
        return _sem(cur) != _sem(d.get("post"))

    def foreign_change(self, d):
        if d.get("state") != "applied":
            return None
        cur = self.current(d)
        if self.changed_since_apply(d, cur):
            return {"fields": ["ipaddr"], "present": cur is not None, "classes": {"ipaddr": "policy"}}
        return None

    def unconfirmed_active(self, d, cur):
        return cur is not None and _sem(cur) == requested(d["change"])

    def rollback(self, j, boot=False):
        d = j.d
        ch, e = d["change"], d["effect_expected"]
        post = d.get("post") or requested(ch)
        if C.lab_faults().get("restore_noop"):
            result = {"outcome": "restored"}
        else:
            result = php("restore", ch["interface"], json.dumps({"pre": _sem(d["pre"]), "post": _sem(post)}))
        if result.get("status") not in (None, "ok"):
            raise RuntimeError(f"restore refused: {result}")
        j.event("restore", **{k: v for k, v in result.items() if k not in ("status", "current")})
        oc = result["outcome"]
        if oc in ("conflict", "absent"):
            d["state"] = "conflict"
            C.alert(d["op_id"], "conflict_interface_changed_by_someone_else", interface=ch["interface"], outcome=oc)
            j.event("verified", config_ok=True, pf_ok=None, states=None, note="nothing overwritten (conflict)")
            return
        cur = self.current(d)
        cfg_ok = cur is not None and _sem(cur) == _sem(d["pre"])
        if boot:
            ok = None
            d["pf_verification_pending"] = True
        else:
            ok = apply_and_wait(e["device"], e["pre_want"], ifname=ch["interface"])
        d["expect_device"] = {"device": e["device"], "want": e["pre_want"]}
        j.event("verified", config_ok=cfg_ok, pf_ok=ok, states=None, addresses=device_v4(e["device"]),
                apply=dict(LAST_APPLY))
        if not cfg_ok or ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=ok)
            return
        d["state"] = "rolled_back"
        d["finished_at"] = C.now()
        C.log("rollback.done", op_id=d["op_id"], state="rolled_back")

    def verify_after_boot(self, d):
        x = d.get("expect_device") or {}
        return device_matches(x.get("device") or d["effect_expected"]["device"], x.get("want", d["effect_expected"]["pre_want"])), True

    def operation_check(self, d, final):
        problems = []
        st = d.get("state")
        cur = self.current(d)
        if st not in final or d.get("pf_verification_pending"):
            problems.append(f"operation not final ({st})")
        if st != "confirmed" and self.unconfirmed_active(d, cur):
            problems.append("an unconfirmed Guarded Change address is active in the configuration")
        if not device_matches(d["effect_expected"]["device"], want_v4(cur)):
            problems.append("the device does not carry the configured address")
        return problems, {"interface": d["change"]["interface"], "addresses": device_v4(d["effect_expected"]["device"])}

    def firewall_check(self, journals, alerting_final):
        unclean = []
        for d in journals:
            if d.get("unreadable") or d.get("state") not in alerting_final or (d.get("resolution") or {}).get("verified_at"):
                continue
            if d.get("state") in ("arm_failed", "apply_failed") and not d.get("post"):
                continue
            try:
                problems, _ = self.operation_check(d, {d.get("state")})
            except Exception as e:  # noqa: BLE001 - fail-closed
                problems = [f"not checkable: {type(e).__name__}: {str(e)[:120]}"]
            if problems:
                unclean.append({"op_id": d["op_id"], "state": d.get("state"), "interface": d["change"]["interface"],
                                "problems": problems})
        return {"problems": ["interface address operation(s) that did not end cleanly still leave unconfirmed values "
                             "active"] if unclean else [], "operations_not_clean": unclean}

    def resolve_check(self, d):
        cur = self.current(d)
        if self.unconfirmed_active(d, cur):
            return {"verified": False, "reason": "Guarded Change's unconfirmed address is still in the configuration",
                    "refused_event": "unconfirmed change still active", "comparison": self.compare(d)}
        ok = apply_and_wait(d["effect_expected"]["device"], want_v4(cur))
        if not ok:
            return {"verified": False, "reason": "the device does not reflect the configuration",
                    "refused_event": "device does not reflect the configuration"}
        return {"verified": True, "resolution": {"final_record": cur, "device_ok": ok}, "event": {"interface_present": cur is not None}}

    def compare(self, d):
        try:
            cur = self.current(d)
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        ch, pre = d["change"], d.get("pre") or {}
        post = d.get("post") or requested(ch)
        fields = [{"field": k, "pre": pre.get(k), "guarded_change": post.get(k), "current": (cur or {}).get(k),
                   "class": "policy", "ours": True} for k in ("ipaddr", "subnet")
                  if not (pre.get(k) == post.get(k) == (cur or {}).get(k))]
        active = "ACTIVE (Guarded Change's address on the interface)" if self.unconfirmed_active(d, cur) else \
            "inactive" if _sem(cur) == _sem(pre) else "PARTIAL / foreign values"
        return {"fields": fields, "change_active_in_config": active,
                "addresses": device_v4(d["effect_expected"]["device"]), "current_present": cur is not None}

    def object_ids(self, d):
        return [d["change"]["interface"]]

    def manual(self, state):
        return {"conflict": "Somebody else changed the interface address during the window. Guarded Change reverted "
                            "NOTHING. Compare the columns, decide in OPNsense (Interfaces) which address is right, apply, "
                            "then resolve the conflict in OPNexus."}.get(state)
