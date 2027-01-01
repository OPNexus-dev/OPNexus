"""Guarded Change change type "vip" (0.1.29, B5.5): ONE virtual IP (Interfaces > Virtual IPs), mode "ipalias" or "carp".

change: {"type": "vip", "op": "add", "vip": {"mode": "carp", "interface": "lan", "subnet": "198.18.102.56", "subnet_bits": "24",
                                             "vhid": "56", "advbase": "1", "advskew": "0", "password": "..."},
         "carp_partner": "198.18.102.6"?}
        {"type": "vip", "op": "set", "uuid": "...", "vip": {"advskew": "100"}}
        {"type": "vip", "op": "delete", "uuid": "..."}

Lessons of the VHID-130 incident (2026-10-20) built in: Guarded Change always writes complete objects through the model (a
partial write cannot drop the VHID), never changes mode/interface/VHID of an existing VIP (that is delete + add), and
listens on the wire before it uses a VHID: a VHID another device advertises on the segment is refused (except the named
CARP partner of a two-node operation). An address something already answers for (ping/ARP) is refused too.

Secrets: the CARP password is taken out of the change at arm and kept only in a 0600 file next to the journal; status
views never contain it ("secrets" is never shown). A deleted CARP VIP is restored with its old password from that file.

Synchronisation: the guard empties the HA config sync target for the window of EVERY operation (0.1.30, gc_hasync) -
an unconfirmed VIP is never copied to the backup.

Scope: IPv4, an address inside the network of an enabled interface with a static IPv4 address, not the interface address,
not the test IP; CARP: VHID 1..255 not used on the interface by this firewall nor on the wire by somebody else.
Management path: removing/moving a VIP that active management connections arrive on needs the acknowledgement.
Apply: like OPNsense's VIP apply (configctl interface vip configure; a delete through /tmp/delete_vip_<uuid>.todo).
Effect proof: the configuration holds the values AND `ifconfig <device>` shows the address with its mask (and VHID).
"""
import ipaddress
import json
import os
import re
import secrets
import time

import gc_common as C
import gc_type_interface as IFT
import gc_types as T
from gc_types import Refused

ADD_FIELDS = ("mode", "interface", "subnet", "subnet_bits", "vhid", "advbase", "advskew", "descr", "password")
SET_FIELDS = ("subnet", "subnet_bits", "advbase", "advskew", "descr")
SEM = ("mode", "interface", "subnet", "subnet_bits", "vhid", "advbase", "advskew", "noexpand", "nosync", "peer")
IFNAME_RE = re.compile(r"^(wan|lan|opt[0-9]{1,3})$")
LAST_APPLY = {}
LISTEN_S = 3.5


def php(*args):
    return T.run_php("gc_vips.php", *args)


def _sem(v):
    return None if v is None else {k: v.get(k, "") for k in SEM}


def secret_file(d, what):
    """0.1.44 (review B6R-01): one file per PART - two CARP VIPs in one change set used to share <op_id>.vippw, so a
    rollback could restore a VIP with the other one's password (both HA nodes MASTER). A part view carries its index
    (`set_part`, gc_type_changeset.view); a single operation keeps the plain name."""
    part = d.get("set_part")
    return os.path.join(C.JDIR, f"{d['op_id']}{'' if part is None else f'.p{int(part)}'}.{what}")


def write_secret(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value)
        f.flush()
        os.fsync(f.fileno())
    if secret_text(path) != value:                       # 0.1.46 (review M6): read back before anything depends on it
        raise Refused("guard_not_ready", "the CARP password could not be saved on the firewall; nothing was changed")


def secret_text(path):
    try:
        with open(path) as f:
            return f.read().rstrip("\n")
    except OSError:
        return None


def device_vips(dev):
    """`ifconfig <dev>` -> {address: {"bits": n, "vhid": "n" or ""}} and {vhid: carp state}."""
    r = C.sh("/sbin/ifconfig", dev)
    addrs, carp = {}, {}
    if r.returncode != 0:
        return None, None
    for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)(?: broadcast \S+)?(?: vhid (\d+))?", r.stdout):
        addrs[m.group(1)] = {"bits": str(bin(int(m.group(2), 16)).count("1")), "vhid": m.group(3) or ""}
    for m in re.finditer(r"carp: (\w+) vhid (\d+) advbase (\d+) advskew (\d+)", r.stdout):
        carp[m.group(2)] = {"state": m.group(1), "advbase": m.group(3), "advskew": m.group(4)}
    return addrs, carp


def wire_vhids(dev, seconds=LISTEN_S):
    """VHIDs advertised on the segment of <dev> within <seconds>: {vhid: sorted source addresses} (CARP = IP proto 112)."""
    r = C.sh("/usr/bin/timeout", str(seconds), "/usr/sbin/tcpdump", "-n", "-l", "-i", dev, "ip proto 112", timeout=seconds + 5)
    out = {}
    for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+) > \S+: (?:VRRPv2|CARPv2), Advertisement, vrid (\d+)", r.stdout or ""):
        out.setdefault(m.group(2), set()).add(m.group(1))
    return {k: sorted(v) for k, v in out.items()}


def carp_passes(dev, lines=None):
    """B5.5 (found live, CP1): OPNsense does not pass CARP advertisements by itself - without a pass rule for proto carp
    on the interface the partner is never heard and both nodes become MASTER. True: an inbound pass rule for carp (or
    for every protocol) on this interface or floating exists in the loaded ruleset (a hint, not a full analysis)."""
    import gc_shadow as SH
    lines = lines if lines is not None else C.sh("/sbin/pfctl", "-P", "-sr").stdout.splitlines()
    for l in lines:
        r = SH.parse_any(l)
        if r is None or r["decision"] != "pass" or r["dir"] == "out" or r["af"] == "inet6":
            continue
        if r["iface"] not in (None, dev) or r["iface_not"]:
            continue
        if r["proto"] in (None, "carp") or (r["proto"] or "").startswith("{") and "carp" in r["proto"]:
            return True
    return False


def apply_vips():
    f = C.lab_faults()
    if f.get("reload_error") or f.get("skip_pf_reload"):
        LAST_APPLY.update(rc=1, out="LAB reload_error/skip_pf_reload")
        return
    r = C.sh("/usr/local/sbin/configctl", "interface", "vip", "configure", timeout=120)
    LAST_APPLY.clear()
    LAST_APPLY.update(rc=r.returncode, out=(r.stdout + r.stderr).strip()[-160:])


def device_matches(dev, want):
    """want: {"present": bool, "address", "bits", "vhid"}."""
    addrs, carp = device_vips(dev)
    if addrs is None:
        return False
    got = addrs.get(want["address"])
    if not want["present"]:
        return got is None
    if got is None or got["bits"] != want["bits"] or got["vhid"] != want.get("vhid", ""):
        return False
    # 0.1.44 (review B6R-04): a CARP VIP also runs with the configured advbase/advskew (a change of only those used to
    # pass the proof and the rollback check whatever the kernel ran)
    if want.get("vhid") and want.get("advskew") is not None:
        c = (carp or {}).get(want["vhid"]) or {}
        return c.get("advbase") == want["advbase"] and c.get("advskew") == want["advskew"]
    return True


def apply_and_wait(dev, wants, timeout=30):
    apply_vips()
    t0 = C.now()
    while C.now() - t0 < timeout:
        if all(device_matches(dev, w) for w in wants):
            return True
        time.sleep(0.5)
    return False


def _want(v, present=True):
    w = {"present": present, "address": v["subnet"], "bits": str(v["subnet_bits"]),
         "vhid": str(v.get("vhid") or "") if v.get("mode") == "carp" else ""}
    if w["vhid"]:
        w.update(advbase=str(v.get("advbase") or "1"), advskew=str(v.get("advskew") or "0"))
    return w


@T.register
class VipType(T.ChangeType):
    name = "vip"
    version = 1
    ops = ("add", "set", "delete")

    # ------------------------------------------------------------------ shape
    def validate(self, ch):
        if ch.get("op") not in self.ops:
            raise Refused("unsupported_change", "vip: only 'add', 'set' or 'delete' of one virtual IP")
        if ch["op"] in ("set", "delete") and not C.UUID_RE.match(ch.get("uuid", "")):
            raise Refused("bad_request", f"{ch['op']} needs the uuid of an existing virtual IP")
        if "carp_partner" in ch and ch["carp_partner"] is not None:
            try:
                ipaddress.IPv4Address(str(ch["carp_partner"]))
            except ValueError:
                raise Refused("bad_request", "carp_partner must be an IPv4 address") from None
        v = ch.get("vip")
        if ch["op"] == "delete":
            if v:
                raise Refused("bad_request", "delete takes no vip fields")
            ch["vip"] = {}
            return
        allowed = ADD_FIELDS if ch["op"] == "add" else SET_FIELDS
        if not isinstance(v, dict) or not v or any(k not in allowed or not isinstance(x, str) or len(x) > 255 for k, x in v.items()):
            raise Refused("bad_request", f"vip fields: only {allowed} as text (mode, interface and VHID of an existing VIP "
                                         "are not changed - delete and add instead)")
        if ch["op"] == "add":
            if v.get("mode") not in ("ipalias", "carp"):
                raise Refused("change_outside_scope", "mode: 'ipalias' or 'carp' (proxy ARP / other are not in scope)")
            if not IFNAME_RE.match(v.get("interface", "")):
                raise Refused("bad_request", "interface: the OPNsense name (wan, lan, optN)")
            if not {"subnet", "subnet_bits"} <= set(v):
                raise Refused("bad_request", "add needs subnet and subnet_bits")
            if v["mode"] == "carp":
                if not (v.get("vhid", "").isdigit() and 1 <= int(v["vhid"]) <= 255):
                    raise Refused("bad_request", "carp needs a VHID 1..255")
                v.setdefault("advbase", "1")
                v.setdefault("advskew", "0")
            elif any(k in v for k in ("vhid", "advbase", "advskew", "password")):
                raise Refused("bad_request", "an IP alias takes no VHID, advbase, advskew or password")
        if "subnet" in v:
            try:
                if ipaddress.ip_address(v["subnet"]).version != 4:
                    raise ValueError
            except ValueError:
                raise Refused("change_outside_scope", "subnet: an IPv4 address (IPv6 is not in scope yet)") from None
        if "subnet_bits" in v and not (v["subnet_bits"].isdigit() and 8 <= int(v["subnet_bits"]) <= 32):
            raise Refused("bad_request", "subnet_bits 8..32")
        if "advbase" in v and not (v["advbase"].isdigit() and 1 <= int(v["advbase"]) <= 254):
            raise Refused("bad_request", "advbase 1..254")
        if "advskew" in v and not (v["advskew"].isdigit() and 0 <= int(v["advskew"]) <= 254):
            raise Refused("bad_request", "advskew 0..254")

    # ------------------------------------------------------------------ arm
    def _scope(self, d, ch, pre, resulting, ifrec, vips):
        problems, mgmt = [], []
        target = pre or resulting
        ifn = target["interface"]
        if not ifrec or ifrec.get("enable") != "1" or not ifrec.get("if"):
            raise Refused("change_outside_scope", f"interface {ifn} is not assigned, disabled or has no device")
        try:
            net = ipaddress.ip_interface(f"{ifrec.get('ipaddr')}/{ifrec.get('subnet')}").network
        except ValueError:
            raise Refused("change_outside_scope", f"interface {ifn} has no static IPv4 address") from None
        if resulting is not None:
            a = ipaddress.ip_address(resulting["subnet"])
            if a not in net or a in (net.network_address, net.broadcast_address):
                problems.append(f"{a} is not a host address in {net} of {ifn}")
            if str(a) == ifrec.get("ipaddr"):
                problems.append(f"{a} is the interface address of {ifn}")
            if str(a) == d.get("test_ip"):
                problems.append(f"{a} is the test IP of this operation")
            for u, o in vips.items():
                if u != ch.get("uuid") and o.get("subnet") == str(a):
                    problems.append(f"{a} is already a virtual IP ({u})")
                if resulting.get("mode") == "carp" and u != ch.get("uuid") and o.get("mode") == "carp" and \
                        o.get("interface") == ifn and o.get("vhid") == resulting.get("vhid"):
                    problems.append(f"VHID {resulting['vhid']} is already used on {ifn} by {o.get('subnet')}")
        if problems:
            raise Refused("change_outside_scope", "; ".join(problems), problems=problems)
        if pre is not None and (resulting is None or resulting["subnet"] != pre["subnet"]):
            locals_ = IFT.management_locals()
            if pre["subnet"] in locals_:
                mgmt.append(f"active management connections arrive on {pre['subnet']} ({', '.join(locals_[pre['subnet']])})")
        return mgmt

    def _wire_checks(self, ch, resulting, dev, src, pre_subnet=None):
        """Nothing may already answer for a new address; a new CARP VHID may not be advertised by anybody else."""
        import gc_testip as TIP
        problems, heard = [], {}
        if resulting["subnet"] != pre_subnet:
            used, why = TIP.probe(resulting["subnet"], src)
            if used:
                problems.append(f"{resulting['subnet']} is in use on the segment ({why})")
        if ch["op"] == "add" and resulting.get("mode") == "carp":
            heard = wire_vhids(dev)
            others = [ip for ip in heard.get(resulting["vhid"], []) if ip != ch.get("carp_partner")]
            if others:
                problems.append(f"VHID {resulting['vhid']} is advertised on the segment by {', '.join(others)}")
        if problems:
            raise Refused("change_outside_scope", "; ".join(problems), problems=problems)
        return heard

    def arm(self, d, ch, iface):
        try:
            return self._arm(d, ch, iface)
        except Refused:
            # 0.1.44 (review B6R-17): a refused arm leaves no password file behind
            if ch.get("op") == "add":
                try:
                    os.unlink(secret_file(d, "vippw"))
                except OSError:
                    pass
            raise

    def _arm(self, d, ch, iface):
        v = ch["vip"]
        out = {"secrets": {}}
        vips = php("list").get("vips") or {}
        if ch["op"] == "add":
            pw = v.pop("password", None)
            if v["mode"] == "carp":
                pw = pw or secrets.token_urlsafe(18)
                path = secret_file(d, "vippw")
                write_secret(path, pw)
                out["secrets"]["password_file"] = path
            v["descr"] = (v.get("descr", "") + " " + d["marker"]).strip()
            pre, resulting = None, dict(v)
            out.update(uuid=None, pre=None)
        else:
            pre = php("get", ch["uuid"])["vip"]
            if pre is None:
                raise Refused("rule_not_found", "the virtual IP does not exist")
            if pre.get("mode") not in ("ipalias", "carp"):
                raise Refused("change_outside_scope", f"mode {pre.get('mode')!r} is not in scope (ipalias, carp)")
            resulting = None if ch["op"] == "delete" else dict(pre, **v)
            if resulting is not None and _sem(resulting) == _sem(pre):
                raise Refused("no_change", "the requested values equal the current virtual IP")
            out.update(uuid=ch["uuid"], pre=pre)
            if ch["op"] == "delete" and pre.get("mode") == "carp":
                out["secrets"]["password_file"] = secret_file(d, "vippw")      # written by gc_vips.php delete
        ifrec = IFT.php("get", (pre or resulting)["interface"]).get("record")
        mgmt = self._scope(d, ch, pre, resulting, ifrec, vips)
        dev = ifrec["if"]
        out["carp_pass_rule"] = carp_passes(dev) if (resulting or pre or {}).get("mode") == "carp" else None
        out["heard_vhids"] = self._wire_checks(ch, resulting, dev, ifrec["ipaddr"], pre and pre["subnet"]) \
            if resulting is not None else {}
        out.update(T.management_gate(d, mgmt))
        if pre is None:                                            # add
            wants, pre_wants = [_want(resulting)], [_want(resulting, present=False)]
        elif resulting is None:                                    # delete
            wants, pre_wants = [_want(pre, present=False)], [_want(pre)]
        elif resulting["subnet"] == pre["subnet"]:                 # set, same address
            wants, pre_wants = [_want(resulting)], [_want(pre)]
        else:                                                      # set, the address moves
            wants = [_want(resulting), _want(pre, present=False)]
            pre_wants = [_want(pre), _want(resulting, present=False)]
        out["effect_expected"] = {"device": dev, "wants": wants, "pre_wants": pre_wants,
                                  "address": (resulting or pre)["subnet"], "mode": (pre or resulting)["mode"]}
        out["shadow_check"] = {"decided": True, "shadow": None, "note": "vip: not applicable"}
        return out

    # ------------------------------------------------------------------ write
    def before_write(self, d):
        addrs, carp = device_vips(d["effect_expected"]["device"])
        return {"pre_device": {"addresses": addrs, "carp": carp}}

    def write(self, d):
        ch = d["change"]
        pwf = (d.get("secrets") or {}).get("password_file") or ""
        if ch["op"] == "add":
            r = php("add", json.dumps(ch["vip"]), pwf)
        elif ch["op"] == "delete":
            r = php("delete", ch["uuid"], json.dumps(d["pre"]), pwf)
        else:
            r = php("set", ch["uuid"], json.dumps(ch["vip"]), json.dumps(d["pre"]))
        if r.get("status") != "ok":
            if r.get("status") == "changed_since_arm":
                return {"status": "changed_since_arm", "fields": r.get("fields"), "raw": r}
            return {"status": "refused", "raw": r}
        uuid = r.get("uuid") or ch.get("uuid")
        return {"status": "ok", "journal": {"uuid": uuid, "post": r.get("vip")}, "object_id": uuid}

    def written(self, d):
        ch = d["change"]
        if ch["op"] == "add":
            return bool(php("find", d["marker"])["uuids"])
        cur = php("get", ch["uuid"])["vip"]
        return cur is None if ch["op"] == "delete" else _sem(cur) != _sem(d["pre"])

    def write_in_flight(self):
        return C.sh("/bin/pgrep", "-f", "gc_vips.php (add|set|delete|restore|undo_add|restore_deleted) ").returncode == 0

    def after_write(self, d, result):
        e = d["effect_expected"]
        ok = apply_and_wait(e["device"], e["wants"])
        addrs, carp = device_vips(e["device"])
        return {"visible": ok, "journal": {"pf_visible": ok, "post_device": {"addresses": addrs, "carp": carp},
                                           "apply": dict(LAST_APPLY)},
                "event": {"device_matches": ok, "carp": carp},
                "alert": None if ok else ("applied_change_not_visible_in_pf", {"vip": e["address"]})}

    def after_confirm(self, d):
        """The password file is not needed any more once the change is the intended state (the HA sync target is put
        back by the guard, 0.1.30). 0.1.53: the marker leaves the description - only the configuration entry is written,
        the address is not reconfigured."""
        self._forget(d)
        T.drop_marker(d, php, "vip")

    def _forget(self, d):
        p = (d.get("secrets") or {}).get("password_file")
        if p and os.path.exists(p):
            os.unlink(p)

    def effect_proof(self, d):
        e, ch = d["effect_expected"], d["change"]
        cur = php("get", d["uuid"])["vip"] if d.get("uuid") else None
        if ch["op"] == "delete":
            saved = cur is None
        else:
            saved = cur is not None and all(cur.get(k) == x for k, x in ch["vip"].items() if k not in ("descr", "password"))
        active = all(device_matches(e["device"], w) for w in e["wants"])
        _, carp = device_vips(e["device"])
        return {"ok": saved and active, "saved": {"ok": saved, "differences": {} if saved else {"vip": "differs"}},
                "active": {"ok": active, "checked": f"ifconfig {e['device']}: address, mask and VHID", "carp": carp},
                "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                "reason": None if saved and active else ("saved virtual IP differs from the request" if not saved else
                                                         "the device does not show the virtual IP as configured")}

    # ------------------------------------------------------------------ during the window
    def current(self, d, object_id=None):
        uuid = object_id or d.get("uuid")
        return php("get", uuid)["vip"] if uuid else None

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
        return {"fields": sorted(k for k in SEM if (cur or {}).get(k) != post.get(k)) if cur else [], "present": cur is not None,
                "classes": ["address"]}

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
        pwf = (d.get("secrets") or {}).get("password_file") or ""
        pre = d.get("pre") or {}
        if op == "delete" and pre.get("mode") == "carp" and pre.get("password_set") == "1" and not secret_text(pwf) \
                and php("get", uuid)["vip"] is None:
            # 0.1.46 (review M6): a CARP VIP without its password would make both nodes MASTER. Not restored, said loudly;
            # no retry can bring the password back
            d["state"], d["finished_at"] = "failed", C.now()
            C.alert(d["op_id"], "carp_password_lost_vip_not_restored", vip=e["address"], uuid=uuid)
            j.event("verified", config_ok=False, pf_ok=None, states=None,
                    note="the password of the deleted CARP virtual IP is gone: restore the VIP by hand")
            return
        if C.lab_faults().get("restore_noop"):
            result = {"outcome": "deleted" if op == "add" else "restored"}
        elif op == "add":
            result = {"outcome": "absent"} if uuid is None else php("undo_add", uuid, json.dumps(d.get("post") or d["change"]["vip"]))
        elif op == "delete":
            result = php("restore_deleted", uuid, json.dumps(d["pre"]), pwf)
        else:
            result = php("restore", uuid, json.dumps({"pre": d["pre"], "post": d.get("post") or dict(d["pre"], **d["change"]["vip"])}))
        if result.get("status") not in (None, "ok"):
            raise RuntimeError(f"restore refused: {result}")
        j.event("restore", **{k: v for k, v in result.items() if k not in ("status", "current")})
        oc = result["outcome"]
        if oc in ("conflict", "present_different") or (oc == "absent" and op == "set"):
            d["state"] = "conflict"
            C.alert(d["op_id"], "conflict_vip_changed_by_someone_else", vip=e["address"], outcome=oc)
            j.event("verified", config_ok=True, pf_ok=None, states=None, note="nothing overwritten (conflict)")
            return
        cur = php("get", uuid)["vip"] if uuid else None
        cfg_ok = (cur is None) if op == "add" else (cur is not None and _sem(cur) == _sem(d["pre"]))
        if boot:
            ok = None
            d["pf_verification_pending"] = True
        else:
            ok = apply_and_wait(e["device"], e["pre_wants"])
        d["expect_device"] = e["pre_wants"]
        addrs, carp = device_vips(e["device"])
        j.event("verified", config_ok=cfg_ok, pf_ok=ok, states=None, device={"addresses": addrs, "carp": carp},
                apply=dict(LAST_APPLY))
        if not cfg_ok or ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=ok)
            return
        d["state"] = "rolled_back"
        d["finished_at"] = C.now()
        self._forget(d)
        C.log("rollback.done", op_id=d["op_id"], state="rolled_back")

    def verify_after_boot(self, d):
        e = d["effect_expected"]
        return all(device_matches(e["device"], w) for w in d.get("expect_device") or e["pre_wants"]), True

    # ------------------------------------------------------------------ verification
    def _now_wants(self, d):
        cur = self.current(d)
        e = d["effect_expected"]
        if cur is None:
            return [{"present": False, "address": e["address"], "bits": "", "vhid": ""}]
        return [_want(cur)]

    def operation_check(self, d, final):
        problems = []
        st = d.get("state")
        cur = self.current(d)
        if st not in final or d.get("pf_verification_pending"):
            problems.append(f"operation not final ({st})")
        if st != "confirmed" and self.unconfirmed_active(d, cur):
            problems.append("an unconfirmed Guarded Change value is active in the configuration")
        if not all(device_matches(d["effect_expected"]["device"], w) for w in self._now_wants(d)):
            problems.append("the device does not agree with the configuration for this virtual IP")
        return problems, {"vip": d["effect_expected"]["address"]}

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
                unclean.append({"op_id": d["op_id"], "state": d.get("state"), "vip": d["effect_expected"]["address"],
                                "problems": problems})
        return {"problems": ["virtual IP operation(s) that did not end cleanly still leave unconfirmed values active"]
                if unclean else [], "operations_not_clean": unclean}

    def resolve_check(self, d):
        cur = self.current(d)
        if self.unconfirmed_active(d, cur):
            return {"verified": False, "reason": "Guarded Change's unconfirmed virtual IP values are still in the configuration",
                    "refused_event": "unconfirmed change still active", "comparison": self.compare(d)}
        ok = apply_and_wait(d["effect_expected"]["device"], self._now_wants(d))
        if not ok:
            return {"verified": False, "reason": "the device does not reflect the configuration",
                    "refused_event": "device does not reflect the configuration"}
        return {"verified": True, "resolution": {"final_vip": cur, "device_ok": ok}, "event": {"vip_present": cur is not None}}

    def compare(self, d):
        try:
            cur = self.current(d)
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        pre = d.get("pre") or {}
        post = d.get("post") or (dict(pre, **d["change"]["vip"]) if pre and d["change"]["op"] == "set" else d["change"].get("vip") or {})
        fields = [{"field": k, "pre": pre.get(k), "guarded_change": post.get(k), "current": (cur or {}).get(k),
                   "class": "address", "ours": k in (d["change"].get("vip") or {})} for k in SEM + ("descr",)
                  if not (pre.get(k) == post.get(k) == (cur or {}).get(k))]
        active = "ACTIVE (Guarded Change's values in the virtual IP)" if self.unconfirmed_active(d, cur) else \
            "inactive" if cur is None or _sem(cur) == _sem(d.get("pre")) else "PARTIAL / foreign values"
        _, carp = device_vips(d["effect_expected"]["device"])           # B5.5: live CARP state (linked operations)
        return {"fields": fields, "change_active_in_config": active, "current_present": cur is not None, "carp": carp or {},
                "carp_pass_rule": d.get("carp_pass_rule")}

    def object_ids(self, d):
        return [x for x in (d.get("uuid"), d["change"].get("uuid")) if x]

    def manual(self, state):
        return {"conflict": "Somebody else changed the virtual IP during the window. Guarded Change reverted NOTHING. Compare "
                            "the columns, decide in OPNsense (Interfaces > Virtual IPs) which values are right, apply, then "
                            "resolve the conflict in OPNexus."}.get(state)
