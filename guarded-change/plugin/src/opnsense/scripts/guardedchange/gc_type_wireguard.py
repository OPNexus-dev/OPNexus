"""Guarded Change change type "wireguard_peer" (0.1.21, Beta 2.2): ONE WireGuard peer on ONE instance, add / set / delete.

Scope (refused at arm otherwise, nothing applied):
  * WireGuard is enabled, the instance exists, is enabled, its device is up and it does not depend on CARP (Beta 3);
  * tunnel addresses ("allowed IPs") are IPv4 networks with mask, none is /0, none overlaps a connected network of
    ANOTHER interface;
  * 0.1.23 (Beta 2.4): a peer whose tunnel addresses cover an address of a CURRENTLY ACTIVE management connection
    (pf states to the firewall's own TCP 443 / 22), or any peer of an instance that carries one (the management
    overlay), needs the operator's management-path acknowledgement (gc_types.management_gate);
  * the endpoint is empty or a literal IPv4 address with a port (no host name: the proof compares addresses);
  * the public key is a WireGuard key, not the instance's own, not used by another peer of the instance;
  * pre-shared keys are never written; a peer WITH one cannot be deleted (it could not be restored without storing
    the secret in the journal). The instance of an existing peer is not changed.
Apply: what the WireGuard page does (`template reload OPNsense/Wireguard`, `wireguard configure`).
Effect proof: the configuration holds the requested values AND the device (`wg show <dev> ...`, never `dump`: that
prints keys) shows the peer with exactly these allowed IPs, endpoint and keepalive (or no longer shows it), the
routing table has the peer's networks on the device (unless the instance disables routes), and - for a peer with
endpoint and keepalive - a handshake AFTER the change (the tunnel really came up).
Rollback: add -> deleted if unchanged (else disabled), set -> previous values only if the peer still holds
Guarded Change's values (else conflict), delete -> re-created with the same uuid and instance; applied and verified.
"""
import base64
import ipaddress
import json
import os
import re
import time

import gc_common as C
import gc_shadow as SH
import gc_type_route as RT
import gc_types as T
from gc_types import Refused

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
FIELDS = ("enabled", "name", "pubkey", "tunneladdress", "serveraddress", "serverport", "keepalive", "instance")
SEM = ("enabled", "pubkey", "tunneladdress", "serveraddress", "serverport", "keepalive", "instance", "psk_set")
HANDSHAKE_WAIT = 20
LAST_APPLY = {}


def php(*args):
    return T.run_php("gc_wireguard.php", *args)


def _nets(v):
    """'a/b,c/d' -> [IPv4Network] or None if any entry is not an IPv4 network with mask."""
    out = []
    for p in [x.strip() for x in str(v or "").split(",") if x.strip()]:
        if "/" not in p:
            return None
        try:
            n = ipaddress.ip_network(p, strict=False)
        except ValueError:
            return None
        if n.version != 4:
            return None
        out.append(n)
    return out or None


def _key_ok(k):
    try:
        return len(base64.b64decode(k, validate=True)) == 32 and len(k) == 44
    except Exception:  # noqa: BLE001
        return False


def _sem(r):
    return None if r is None else {k: r.get(k) for k in SEM}


def wg_show(dev):
    """Peer view of one device from the secret-free `wg show` sub-commands -> {pubkey: {...}} or None (no device)."""
    if C.sh("/sbin/ifconfig", dev).returncode != 0:
        return None
    peers = {}

    def each(what):
        r = C.sh("/usr/bin/wg", "show", dev, what)
        for line in r.stdout.splitlines():
            p = line.split("\t")
            if len(p) == 2:
                yield p[0].strip(), p[1].strip()
    for k in C.sh("/usr/bin/wg", "show", dev, "peers").stdout.split():
        peers[k] = {"allowed_ips": [], "endpoint": None, "handshake": 0, "keepalive": None}
    for k, v in each("allowed-ips"):
        if k in peers:
            peers[k]["allowed_ips"] = sorted(str(ipaddress.ip_network(x, strict=False)) for x in v.split()
                                             if x != "(none)")
    for k, v in each("endpoints"):
        if k in peers:
            peers[k]["endpoint"] = None if v == "(none)" else v
    for k, v in each("latest-handshakes"):
        if k in peers and v.isdigit():
            peers[k]["handshake"] = int(v)
    for k, v in each("persistent-keepalive"):
        if k in peers:
            peers[k]["keepalive"] = None if v == "off" else v
    return peers


def renew_session(dev, pubkey):
    """Drop the peer's runtime session and load the instance's generated config again (`wg syncconf`, what OPNsense's
    configure does): same peers and values, fresh handshake. Runtime only; the configuration is not touched."""
    conf = f"/usr/local/etc/wireguard/{dev}.conf"
    if not re.match(r"^wg\d+$", dev or "") or not os.path.exists(conf):
        return {"ok": False, "why": "no generated config"}
    a = C.sh("/usr/bin/wg", "set", dev, "peer", pubkey, "remove")
    b = C.sh("/usr/bin/wg", "syncconf", dev, conf)
    return {"ok": a.returncode == 0 and b.returncode == 0, "t": round(C.now(), 3)}


def apply_wireguard():
    f = C.lab_faults()
    if f.get("reload_error") or f.get("skip_pf_reload"):                  # LAB: nothing is applied
        LAST_APPLY.update(rc=1, out="LAB reload_error/skip_pf_reload")
        return
    a = C.sh("/usr/local/sbin/configctl", "template", "reload", "OPNsense/Wireguard", timeout=60)
    r = C.sh("/usr/local/sbin/configctl", "wireguard", "configure", timeout=120)
    LAST_APPLY.clear()
    LAST_APPLY.update(rc=a.returncode or r.returncode, out=(a.stdout + r.stdout + r.stderr).strip()[-160:])


def expected_device(peer, inst):
    """What the instance's device must show for this peer record: None = not present."""
    if peer is None or peer.get("enabled") != "1" or not inst or inst.get("enabled") != "1":
        return None
    exp = {"allowed_ips": sorted(str(n) for n in (_nets(peer.get("tunneladdress")) or []))}
    exp["endpoint"] = f"{peer['serveraddress']}:{peer.get('serverport') or '51820'}" if peer.get("serveraddress") else None
    exp["keepalive"] = peer.get("keepalive") or None
    return exp


def device_matches(dev, pubkey, want):
    got = (wg_show(dev) or {}).get(pubkey)
    if want is None:
        return got is None
    if got is None or got["allowed_ips"] != want["allowed_ips"] or got["keepalive"] != want["keepalive"]:
        return False
    return want["endpoint"] is None or got["endpoint"] == want["endpoint"]


def own_subnets(inst):
    return {str(n) for n in (_nets(inst.get("tunneladdress")) or [])}


def kernel_routes_match(peer_nets, inst, present, others=()):
    """Routes WireGuard sets for a peer (`route add -interface wgN`) - unless the instance disables routes; the
    instance's own tunnel subnet is attached anyway, networks another enabled peer still claims stay."""
    if inst.get("disableroutes") == "1":
        return True
    table, dev, skip = RT.routing_table(), inst["device"], own_subnets(inst) | set(others)
    for n in peer_nets:
        if str(n) in skip:
            continue
        hit = table.get(str(n))
        on_dev = hit is not None and hit["netif"] == dev
        if present != on_dev:
            return False
    return True


def other_claims(instances, inst_uuid, uuid):
    """Networks other enabled peers of the instance route through it (they keep their route)."""
    out = set()
    for pu in (instances.get(inst_uuid) or {}).get("peers", []):
        if pu == uuid:
            continue
        p = php("get", pu).get("peer")
        if p and p.get("enabled") == "1":
            out |= {str(n) for n in (_nets(p.get("tunneladdress")) or [])}
    return out


def objects():
    """For OPNexus pickers: instances and peers (public keys only, pre-shared key as a flag, device state)."""
    inst = php("instances").get("instances") or {}
    peers, devices = {}, {}
    for u, i in inst.items():
        devices[i["device"]] = wg_show(i["device"])
        for pu in i.get("peers", []):
            p = php("get", pu).get("peer")
            if p:
                dv = (devices[i["device"]] or {}).get(p["pubkey"]) or {}
                peers[pu] = dict(p, handshake=dv.get("handshake") or 0)
    return {"general": php("general").get("enabled"),
            "instances": {u: dict({k: v for k, v in i.items() if k != "peers"}, peers=i.get("peers", []),
                                  device_up=devices.get(i["device"]) is not None) for u, i in inst.items()},
            "peers": peers}


@T.register
class WireguardPeerType(T.ChangeType):
    name = "wireguard_peer"
    version = 1
    ops = ("add", "set", "delete")

    def validate(self, ch):
        if ch.get("op") not in self.ops:
            raise Refused("unsupported_change", "wireguard_peer: only 'add', 'set' or 'delete' of one peer")
        if ch["op"] in ("set", "delete") and not C.UUID_RE.match(ch.get("uuid", "")):
            raise Refused("bad_request", f"{ch['op']} needs the uuid of an existing peer")
        p = ch.get("peer")
        if ch["op"] == "delete":
            if p:
                raise Refused("bad_request", "delete takes no peer fields")
            ch["peer"] = {}
            return
        if not isinstance(p, dict) or not p or any(k not in FIELDS or not isinstance(v, str) or len(v) > 512
                                                   for k, v in p.items()):
            raise Refused("bad_request", f"peer fields: only {FIELDS} as text")
        if ch["op"] == "add" and not {"name", "pubkey", "tunneladdress", "instance"} <= set(p):
            raise Refused("bad_request", "add needs name, pubkey, tunneladdress and instance")
        if ch["op"] == "set" and "instance" in p:
            raise Refused("change_outside_scope", "moving a peer to another instance is not in scope")
        if "instance" in p and not C.UUID_RE.match(p["instance"]):
            raise Refused("bad_request", "instance must be the uuid of a WireGuard instance")
        if "name" in p and not NAME_RE.match(p["name"]):
            raise Refused("bad_request", "name: 1-64 letters, digits, '.', '_' or '-'")
        if "pubkey" in p and not _key_ok(p["pubkey"]):
            raise Refused("bad_request", "pubkey is not a WireGuard public key")
        if "enabled" in p and p["enabled"] not in ("0", "1"):
            raise Refused("bad_request", "enabled must be '0' or '1'")
        if "tunneladdress" in p and _nets(p["tunneladdress"]) is None:
            raise Refused("change_outside_scope", "tunnel addresses: IPv4 networks with mask, comma separated")
        if p.get("serveraddress"):
            try:
                if ipaddress.ip_address(p["serveraddress"]).version != 4:
                    raise ValueError
            except ValueError:
                raise Refused("change_outside_scope", "endpoint address: a literal IPv4 address (no host name)") from None
        for k, lo, hi in (("serverport", 1, 65535), ("keepalive", 1, 65535)):
            if p.get(k) and (not p[k].isdigit() or not lo <= int(p[k]) <= hi):
                raise Refused("bad_request", f"{k} must be a number {lo}-{hi}")

    def _scope(self, peer, inst_uuid, instances, general, uuid):
        """Raises for everything out of scope; returns the reasons that only concern the management path (2.4)."""
        problems, mgmt_reasons = [], []
        inst = instances.get(inst_uuid)
        if general != "1":
            problems.append("WireGuard is disabled (VPN > WireGuard > Settings)")
        if not inst:
            problems.append(f"instance {inst_uuid!r} does not exist")
            raise Refused("change_outside_scope", "; ".join(problems), problems=problems)
        if inst.get("enabled") != "1":
            problems.append(f"instance {inst['name']} is disabled")
        if inst.get("carp_depend_on"):
            problems.append(f"instance {inst['name']} depends on CARP (Beta 3)")
        if wg_show(inst["device"]) is None:
            problems.append(f"device {inst['device']} of instance {inst['name']} does not exist")
        if peer.get("pubkey") == inst.get("pubkey"):
            problems.append("the peer's public key is the instance's own key")
        for pu in inst.get("peers", []):
            if pu != uuid and (php("get", pu).get("peer") or {}).get("pubkey") == peer.get("pubkey"):
                problems.append(f"another peer of instance {inst['name']} already has this public key")
        nets = _nets(peer.get("tunneladdress")) or []
        ctx = SH.context()
        mgmt_peers = RT.management_peers()
        for n in nets:
            if n.prefixlen == 0:
                problems.append(f"{n}: a default route through the tunnel is not in scope (management path; Beta 2.4)")
                continue
            for dev, cidr in (ctx.get("networks") or {}).items():
                if dev != inst["device"] and n.overlaps(ipaddress.ip_network(cidr)):
                    problems.append(f"{n} overlaps the connected network {cidr} of {dev} (management path; Beta 2.4)")
            for m in mgmt_peers:
                try:
                    if ipaddress.ip_address(m) in n:
                        mgmt_reasons.append(f"{n} covers the active management connection from {m}")
                except ValueError:
                    pass
        for pu in inst.get("peers", []):                 # the overlay itself: any peer of the instance carrying OPNexus
            p = php("get", pu).get("peer") or {}
            if p.get("enabled") != "1":
                continue
            for n in _nets(p.get("tunneladdress")) or []:
                for m in mgmt_peers:
                    try:
                        if ipaddress.ip_address(m) in n:
                            mgmt_reasons.append(f"instance {inst['name']} carries the active management connection "
                                                f"from {m} (peer {p.get('name')})")
                    except ValueError:
                        pass
        if problems:
            raise Refused("change_outside_scope", "; ".join(sorted(set(problems))), problems=sorted(set(problems)))
        return mgmt_reasons

    def arm(self, d, ch, iface):
        instances = php("instances").get("instances") or {}
        general = php("general").get("enabled")
        out = {"instances_at_arm": {u: {k: v for k, v in i.items() if k != "pubkey"} for u, i in instances.items()}}
        if ch["op"] == "add":
            ch["peer"].setdefault("enabled", "1")
            resulting, pre = dict(ch["peer"], psk_set="0"), None
            for k in ("serveraddress", "serverport", "keepalive"):
                resulting.setdefault(k, "")
            inst_uuid = ch["peer"]["instance"]
            out.update(uuid=None, pre=None)
        else:
            pre = php("get", ch["uuid"])["peer"]
            if pre is None:
                raise Refused("rule_not_found", "the peer does not exist")
            if pre.get("instance") in ("", "*multiple*"):
                raise Refused("change_outside_scope", "the peer belongs to no instance or to more than one")
            if ch["op"] == "delete" and pre.get("psk_set") == "1":
                raise Refused("change_outside_scope", "deleting a peer with a pre-shared key is not in scope "
                                                      "(it could not be restored without storing the secret)")
            inst_uuid = pre["instance"]
            resulting = None if ch["op"] == "delete" else dict(pre, **ch["peer"])
            if resulting is not None and _sem(resulting) == _sem(pre):
                raise Refused("no_change", "the requested values equal the current peer")
            out.update(uuid=ch["uuid"], pre=pre)
        mgmt = []
        for r in (pre, resulting):
            if r is not None and r.get("enabled") == "1":
                mgmt += self._scope(r, inst_uuid, instances, general, ch.get("uuid"))
        out.update(T.management_gate(d, mgmt))      # 0.1.23 (Beta 2.4)
        inst = instances.get(inst_uuid) or {}
        nets = sorted({str(n) for r in (pre, resulting) if r for n in (_nets(r.get("tunneladdress")) or [])})
        out["effect_expected"] = {
            "instance": inst_uuid, "device": inst.get("device"), "instance_name": inst.get("name"),
            "pubkey": (resulting or pre)["pubkey"], "pre_pubkey": pre["pubkey"] if pre else None,
            "device_peer": expected_device(resulting, inst), "pre_device_peer": expected_device(pre, inst),
            "networks": nets, "post_networks": sorted(str(n) for n in (_nets((resulting or {}).get("tunneladdress")) or [])
                                                      if resulting and resulting.get("enabled") == "1"),
            "pre_networks": sorted(str(n) for n in (_nets((pre or {}).get("tunneladdress")) or [])
                                   if pre and pre.get("enabled") == "1"),
            "handshake_required": bool(resulting and resulting.get("enabled") == "1" and resulting.get("serveraddress")
                                       and resulting.get("keepalive")),
        }
        out["shadow_check"] = {"decided": True, "shadow": None, "note": "wireguard_peer: not applicable"}
        out["pre_device"] = (wg_show(inst.get("device") or "") or {}).get(out["effect_expected"]["pubkey"])
        return out

    def before_write(self, d):
        e = d["effect_expected"]
        return {"pre_device_at_write": (wg_show(e["device"]) or {}).get(e["pubkey"]), "write_t": round(C.now(), 3)}

    def write(self, d):
        ch = d["change"]
        if ch["op"] == "add":
            r = php("add", json.dumps(ch["peer"]))
        elif ch["op"] == "delete":
            r = php("delete", ch["uuid"], json.dumps(d["pre"]))
        else:
            r = php("set", ch["uuid"], json.dumps(ch["peer"]), json.dumps(d["pre"]))
        if r.get("status") == "changed_since_arm":
            return {"status": "changed_since_arm", "fields": r.get("fields"), "raw": r}
        if r.get("status") != "ok":
            return {"status": "refused", "raw": r}
        uuid = r.get("uuid") or ch.get("uuid")
        return {"status": "ok", "journal": {"uuid": uuid, "post": r.get("peer")}, "object_id": uuid}

    def _find_added(self, d):
        e = d["effect_expected"]
        return php("find", e["instance"], e["pubkey"])["uuids"]

    def written(self, d):
        ch = d["change"]
        if ch["op"] == "add":
            return bool(self._find_added(d))
        cur = php("get", ch["uuid"])["peer"]
        return cur is None if ch["op"] == "delete" else _sem(cur) != _sem(d["pre"])

    def write_in_flight(self):
        return C.sh("/bin/pgrep", "-f", "gc_wireguard.php (add|set|delete|restore|undo_add|restore_deleted) ").returncode == 0

    def _instance(self, d):
        return (php("instances").get("instances") or {}).get(d["effect_expected"]["instance"]) or {}

    def _device_state_ok(self, d, want_peer, want_nets, gone_nets, pubkey, gone_pubkey=None):
        inst = self._instance(d)
        if not inst:
            return False
        dev = d["effect_expected"]["device"]
        ok = device_matches(dev, pubkey, want_peer)
        if ok and gone_pubkey and gone_pubkey != pubkey:              # a set that replaced the key
            ok = device_matches(dev, gone_pubkey, None)
        others = other_claims(php("instances").get("instances") or {}, d["effect_expected"]["instance"], d.get("uuid"))
        nets_now = [ipaddress.ip_network(n) for n in want_nets]
        nets_gone = [ipaddress.ip_network(n) for n in gone_nets if n not in want_nets]
        return ok and kernel_routes_match(nets_now, inst, True) and kernel_routes_match(nets_gone, inst, False, others)

    def _apply_and_wait(self, d, want_peer, want_nets, gone_nets, pubkey, gone_pubkey=None, timeout=30):
        apply_wireguard()
        t0 = C.now()
        while C.now() - t0 < timeout:
            if self._device_state_ok(d, want_peer, want_nets, gone_nets, pubkey, gone_pubkey):
                return True
            time.sleep(0.5)
        return False

    def _handshake_after(self, d, since, wait):
        e = d["effect_expected"]
        t0 = C.now()
        while True:
            hs = ((wg_show(e["device"]) or {}).get(e["pubkey"]) or {}).get("handshake", 0)
            if hs and hs >= int(since) - 1:
                return hs
            if C.now() - t0 >= wait:
                return 0
            time.sleep(1)

    def after_write(self, d, result):
        e = d["effect_expected"]
        ok = self._apply_and_wait(d, e["device_peer"], e["post_networks"], e["pre_networks"], e["pubkey"], e["pre_pubkey"])
        hs, renewed = None, None
        if ok and e["handshake_required"]:
            since = d.get("write_t") or C.now()
            hs = self._handshake_after(d, since, 3)
            if not hs:
                # 0.1.21 (acceptance WG2): `wg syncconf` keeps the session of an unchanged key, so a changed endpoint or
                # keepalive needs no handshake - and would prove nothing. Renew the session once from OPNsense's own
                # generated file: the next handshake then really uses the new values (a dead endpoint gets none).
                renewed = renew_session(e["device"], e["pubkey"])
                hs = self._handshake_after(d, since, HANDSHAKE_WAIT)
        got = (wg_show(e["device"]) or {}).get(e["pubkey"])
        return {"visible": ok, "journal": {"pf_visible": ok, "post_device": got, "handshake_at": hs,
                                           "session_renewed": renewed, "apply": dict(LAST_APPLY)},
                "event": {"device_matches": ok, "peer": got, "handshake_at": hs, "session_renewed": renewed},
                "alert": None if ok else ("applied_change_not_visible_in_pf", {"peer": e["pubkey"], "device": e["device"]})}

    def effect_proof(self, d):
        e, ch = d["effect_expected"], d["change"]
        cur = php("get", d["uuid"])["peer"] if d.get("uuid") else None
        if ch["op"] == "delete":
            saved = cur is None
        else:
            saved = cur is not None and all(cur.get(k) == v for k, v in ch["peer"].items())
        active = self._device_state_ok(d, e["device_peer"], e["post_networks"], e["pre_networks"], e["pubkey"],
                                       e["pre_pubkey"])
        hs_ok, hs = True, None
        if e["handshake_required"]:
            hs = self._handshake_after(d, d.get("write_t") or 0, 0)
            hs_ok = bool(hs)
        ok = saved and active and hs_ok
        return {"ok": ok, "saved": {"ok": saved, "differences": {} if saved else {"peer": "differs"}},
                "active": {"ok": active and hs_ok,
                           "checked": "device shows the peer as configured (allowed IPs, endpoint, keepalive), routes "
                                      "on the device" + (", handshake after the change" if e["handshake_required"] else ""),
                           "peer": (wg_show(e["device"]) or {}).get(e["pubkey"]), "handshake_at": hs},
                "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                "reason": None if ok else ("saved peer differs from the request" if not saved else
                                           "the device does not show the expected peer" if not active else
                                           "no WireGuard handshake after the change (the tunnel did not come up)")}

    def current(self, d, object_id=None):
        uuid = object_id or d.get("uuid")
        return php("get", uuid)["peer"] if uuid else None

    def changed_since_apply(self, d, cur):
        if d["change"]["op"] == "delete":
            return cur is not None
        return _sem(cur) != _sem(d.get("post"))

    def foreign_change(self, d):
        if d.get("state") != "applied" or not d.get("uuid"):
            return None
        cur = self.current(d)
        if self.changed_since_apply(d, cur):
            return {"fields": ["peer"], "present": cur is not None, "classes": {"peer": "policy"}}
        return None

    def unconfirmed_active(self, d, cur):
        op = d["change"]["op"]
        if op == "add":
            return cur is not None and cur.get("enabled") == "1"
        if op == "delete":
            return cur is None
        return cur is not None and _sem(cur) == _sem(d.get("post") or dict(d["pre"], **d["change"]["peer"]))

    def rollback(self, j, boot=False):
        d = j.d
        op, e = d["change"]["op"], d["effect_expected"]
        uuid = d.get("uuid")
        if uuid is None and op == "add":
            hits = self._find_added(d)
            if len(hits) > 1:
                d["state"] = "conflict"
                C.alert(d["op_id"], "conflict_marker_ambiguous", hits=hits)
                return
            uuid = d["uuid"] = hits[0] if hits else None
        if C.lab_faults().get("restore_noop"):
            result = {"outcome": "deleted" if op == "add" else "restored"}
        elif op == "add":
            post = d.get("post") or dict(d["change"]["peer"], psk_set="0")
            result = {"outcome": "absent"} if uuid is None else php("undo_add", uuid, json.dumps(post))
        elif op == "delete":
            result = php("restore_deleted", uuid, json.dumps(d["pre"]))
        else:
            result = php("restore", uuid, json.dumps({"pre": d["pre"], "post": d.get("post") or dict(d["pre"], **d["change"]["peer"])}))
        if result.get("status") not in (None, "ok"):
            raise RuntimeError(f"restore refused: {result}")
        j.event("restore", **{k: v for k, v in result.items() if k not in ("status", "current")})
        oc = result["outcome"]
        if oc in ("conflict", "present_different") or (oc == "absent" and op == "set"):
            d["state"] = "conflict"
            C.alert(d["op_id"], "conflict_wireguard_peer_changed_by_someone_else", peer=e["pubkey"], outcome=oc)
            j.event("verified", config_ok=True, pf_ok=None, states=None, note="nothing overwritten (conflict)")
            return
        target = "neutralized" if oc in ("neutralized", "already_disabled") else "rolled_back"
        if target == "neutralized":
            C.alert(d["op_id"], "neutralized_foreign_edit_kept_disabled", peer=e["pubkey"])
        cur = php("get", uuid)["peer"] if uuid else None
        if op == "add":
            cfg_ok = cur is None if target == "rolled_back" else (cur is not None and cur.get("enabled") == "0")
            want_peer, want_nets, pubkey, gone_pubkey = None, [], e["pubkey"], None
        else:
            cfg_ok = cur is not None and _sem(cur) == _sem(d["pre"])
            want_peer, want_nets, pubkey = e["pre_device_peer"], e["pre_networks"], e["pre_pubkey"]
            gone_pubkey = e["pubkey"]
        gone_nets = e["post_networks"]
        if boot:
            ok = None
            d["pf_verification_pending"] = True
        else:
            ok = self._apply_and_wait(d, want_peer, want_nets, gone_nets, pubkey, gone_pubkey)
        d["expect_device"] = {"peer": want_peer, "nets": want_nets, "gone_nets": gone_nets, "pubkey": pubkey,
                              "gone_pubkey": gone_pubkey}
        j.event("verified", config_ok=cfg_ok, pf_ok=ok, states=None,
                peer=(wg_show(e["device"]) or {}).get(pubkey), apply=dict(LAST_APPLY))
        if not cfg_ok or ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=ok)
            return
        d["state"] = target
        d["finished_at"] = C.now()
        C.log("rollback.done", op_id=d["op_id"], state=target)

    def verify_after_boot(self, d):
        x = d.get("expect_device")
        if not x:
            return False, True
        return self._device_state_ok(d, x["peer"], x["nets"], x["gone_nets"], x["pubkey"], x.get("gone_pubkey")), True

    def _expect_from_config(self, d, cur):
        inst = self._instance(d)
        want = expected_device(cur, inst)
        nets = sorted(str(n) for n in (_nets((cur or {}).get("tunneladdress")) or [])) if want else []
        gone = [n for n in d["effect_expected"]["networks"] if n not in nets]
        return want, nets, gone, (cur or {}).get("pubkey") or d["effect_expected"]["pubkey"]

    def operation_check(self, d, final):
        problems = []
        st = d.get("state")
        cur = self.current(d)
        if st not in final or d.get("pf_verification_pending"):
            problems.append(f"operation not final ({st})")
        if st != "confirmed" and self.unconfirmed_active(d, cur):
            problems.append("an unconfirmed Guarded Change value is active in the configuration")
        want, nets, gone, pk = self._expect_from_config(d, cur)
        if not self._device_state_ok(d, want, nets, gone, pk):
            problems.append("the WireGuard device does not agree with the configuration for this peer")
        return problems, {"device": d["effect_expected"]["device"], "peer": (wg_show(d["effect_expected"]["device"]) or {}).get(pk)}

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
                unclean.append({"op_id": d["op_id"], "state": d.get("state"), "device": d["effect_expected"]["device"],
                                "problems": problems})
        return {"problems": ["WireGuard peer operation(s) that did not end cleanly still leave unconfirmed values active"]
                if unclean else [], "operations_not_clean": unclean}

    def resolve_check(self, d):
        cur = self.current(d)
        if self.unconfirmed_active(d, cur):
            return {"verified": False, "reason": "Guarded Change's unconfirmed peer values are still in the configuration",
                    "refused_event": "unconfirmed change still active", "comparison": self.compare(d)}
        want, nets, gone, pk = self._expect_from_config(d, cur)
        ok = self._apply_and_wait(d, want, nets, gone, pk)
        if not ok:
            return {"verified": False, "reason": "the WireGuard device does not reflect the configuration",
                    "refused_event": "WireGuard device does not reflect the configuration"}
        return {"verified": True, "resolution": {"final_peer": cur, "device_ok": ok}, "event": {"peer_present": cur is not None}}

    def compare(self, d):
        try:
            cur = self.current(d)
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        pre = d.get("pre") or {}
        post = d.get("post") or (dict(d["pre"], **d["change"]["peer"]) if d.get("pre") and d["change"]["op"] == "set"
                                 else d["change"].get("peer") or {})
        fields = [{"field": k, "pre": pre.get(k), "guarded_change": post.get(k), "current": (cur or {}).get(k),
                   "class": "policy", "ours": k in (d["change"].get("peer") or {})} for k in FIELDS + ("psk_set",)
                  if not (pre.get(k) == post.get(k) == (cur or {}).get(k))]
        active = "ACTIVE (Guarded Change's values in the peer)" if self.unconfirmed_active(d, cur) else \
            "inactive" if cur is None or _sem(cur) == _sem(d.get("pre")) else "PARTIAL / foreign values"
        e = d["effect_expected"]
        return {"fields": fields, "change_active_in_config": active,
                "device_peer": (wg_show(e["device"] or "") or {}).get(e["pubkey"]), "current_present": cur is not None}

    def object_ids(self, d):
        return [x for x in (d.get("uuid"), d["change"].get("uuid")) if x]

    def manual(self, state):
        return {"conflict": "Somebody else changed the WireGuard peer during the window. Guarded Change reverted NOTHING. "
                            "Compare the columns, decide in OPNsense (VPN > WireGuard > Peers) which values are right, "
                            "apply, then resolve the conflict in OPNexus."}.get(state)
