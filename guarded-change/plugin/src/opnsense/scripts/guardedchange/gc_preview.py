"""Guarded Change 0.1.30 (B5.6): preview of the IMPACT of a rule change - read-only, BEFORE anything is armed or applied.

What it answers (from the loaded ruleset `pfctl -sr`, the rule model and the state table `pfctl -ss`):
  shadow       another rule decides this traffic before the new rule can (the shadow check of 1.2 at the predicted position)
  takes_over   rules AFTER the new rule's position with ANOTHER decision whose traffic the new rule now decides
               ("full": the new rule certainly matches all of it, "partial": it certainly matches some, "maybe": not
               decidable from the rule text - tables, negations, port operators)
  falls_back   for a delete or a rule that is disabled: which rule decides that traffic afterwards
  live         current connections (pf states) inside the area of the changed rule: how many, from how many hosts,
               a sample - for a new block rule: "existing connections stay (pf keeps state), NEW ones are blocked"
  probes       suggested post-tests derived from the rule (the changed flow, with the opposite baseline)
Conservative like the shadow check: what cannot be decided from the text is shown as "maybe", never hidden.
"""
import ipaddress
import re

import gc_common as C
import gc_effect as E
import gc_shadow as SH
import gc_types as T

MAX_ITEMS = 12


def _php(*args):
    return T.run_php("gc_rules.php", *args)


# ------------------------------------------------------------------ overlap of two match areas

def _net_overlap(a, b, ctx):
    if a == "any" or b == "any" or a == b:
        return True
    if SH._undecidable(a) or SH._undecidable(b):
        return None
    an, bn = SH._net(a, ctx), SH._net(b, ctx)
    if an is None or bn is None:
        return None
    return an.version == bn.version and an.overlaps(bn)


def _port_overlap(a, b, proto):
    if a is None or b is None:
        return True
    ar, br = SH._range(a, proto), SH._range(b, proto)
    if ar == "?" or br == "?":
        return None
    return not (ar[1] < br[0] or br[1] < ar[0])


def overlap(r, s, ctx):
    """True: some packet certainly matches both; False: certainly none; None: not decidable from the text."""
    r_dir = r.get("dir", "in")
    if (s["dir"] is not None and r_dir is not None and s["dir"] != r_dir) or \
            (s["af"] is not None and s["af"] != r.get("af", "inet")):
        return False
    parts = []
    # 0.1.41: R may act on several interfaces or every interface - some packet of both on ONE interface is enough
    ifaces = SH._r_ifaces(r)
    if ifaces is None or s["iface"] is None:
        iface = True if not s.get("iface_not") else None
    else:
        per = [SH.covers_iface(s, i, ctx) for i in ifaces]
        iface = True if True in per else None if None in per else False
    parts.append(iface)
    any_proto = False
    for p in r["protos"]:
        if s["proto"] is None:
            ok = True
        elif s["proto"].startswith("{"):
            ok = p is None or p in s["proto"].strip("{} ").split()
        else:
            ok = p is None or s["proto"] == p
        if ok:
            any_proto = True
            parts.append(_port_overlap(s["sport"], r["sport"], p))
            parts.append(_port_overlap(s["dport"], r["dport"], p))
    if not any_proto:
        return False
    parts += [_net_overlap(s["src"], r["src"], ctx), _net_overlap(s["dst"], r["dst"], ctx)]
    if s["narrow"]:
        parts.append(None)
    if False in parts:
        return False
    return None if None in parts else True


def _as_coverer(r):
    """The changed rule (gc_shadow.rule_from_expected form) in the form gc_shadow.covers expects for its FIRST argument."""
    protos = [p for p in r["protos"] if p]
    proto = None if not protos or None in r["protos"] else protos[0] if len(protos) == 1 else "{ " + " ".join(protos) + " }"
    ifaces = SH._r_ifaces(r)
    return {"decision": r["decision"], "dir": r.get("dir", "in"), "af": r.get("af", "inet"), "quick": r["quick"],
            "iface": ifaces[0] if ifaces and len(ifaces) == 1 else None,
            "ifaces": ifaces if ifaces and len(ifaces) > 1 else None, "iface_not": False,
            "proto": proto, "src": r["src"], "sport": r["sport"], "dst": r["dst"], "dport": r["dport"], "narrow": False}


def _as_covered(s):
    """A parsed pf line in the form gc_shadow.covers expects for its SECOND argument."""
    return dict(s, protos=E._line_protos(s["proto"]) if s["proto"] else [None], ifaces=[s["iface"]] if s["iface"] else None)


# ------------------------------------------------------------------ live connections

STATE_RE = re.compile(r"^(\S+) (\w+) (\S+?)(?::(\d+))?(?: \((\S+?)(?::(\d+))?\))? (<-|->) (\S+?)(?::(\d+))?(?: \((\S+?)(?::(\d+))?\))?\s+(\S+)")


_V6_STATE_RE = re.compile(r"^(\S+) (\w+) ([0-9a-fA-F:.]+)(?:#(\d+))?(?: \(([0-9a-fA-F:.]+)(?:#(\d+))?\))? (<-|->) "
                          r"([0-9a-fA-F:.]+)(?:#(\d+))?(?: \(([0-9a-fA-F:.]+)(?:#(\d+))?\))?\s+(\S+)")


def states(outbound=False):
    """Inbound states (`<-`: created by a packet INTO the firewall): proto, dst, dport, src, sport, state, dir. With
    `outbound` (0.1.41, the live count of a rule) also outbound states (`->`) with the addresses an outbound rule sees
    (after NAT: the translated source)."""
    out = []
    for line in C.sh("/sbin/pfctl", "-ss").stdout.splitlines():
        # 0.1.42: pfctl writes IPv6 endpoints as addr[port] (the port marked with # for the IPv6 pattern)
        line = line.strip()
        v6 = re.sub(r"([0-9a-fA-F]*:[0-9a-fA-F:.]*)\[(\d+)\]", r"\1#\2", line)
        m = _V6_STATE_RE.match(v6) if (v6 != line or re.match(r"^\S+ \w+ [0-9a-fA-F]*:", line)) else STATE_RE.match(line)
        if not m:
            continue
        if m.group(7) == "<-":
            out.append({"if": m.group(1), "proto": m.group(2), "dst": m.group(3), "dport": m.group(4), "src": m.group(8),
                        "sport": m.group(9), "st": m.group(12), "dir": "in"})
        elif outbound:
            out.append({"if": m.group(1), "proto": m.group(2), "src": m.group(3), "sport": m.group(4), "dst": m.group(8),
                        "dport": m.group(9), "st": m.group(12), "dir": "out",
                        "orig_src": m.group(5)})
    return out


def _addr_in(a, tok, ctx):
    if tok == "any":
        return True
    if SH._undecidable(tok):
        return None
    n = SH._net(tok, ctx)
    if n is None:
        return None
    try:
        return ipaddress.ip_address(a) in n
    except ValueError:
        return False


def _port_in(p, tok, proto):
    if tok is None:
        return True
    rng = SH._range(tok, proto)
    if rng == "?" or p is None:
        return None
    return rng[0] <= int(p) <= rng[1]


def live(r, ctx, test_ip=None):
    hits, maybe = [], 0
    r_dir = r.get("dir", "in")
    for s in states(outbound=r_dir != "in"):
        if r_dir is not None and s["dir"] != r_dir:
            continue
        if r["protos"] != [None] and s["proto"] not in r["protos"]:
            continue
        if test_ip in (s["src"], s.get("orig_src")):
            continue
        checks = [_addr_in(s["src"], r["src"], ctx), _addr_in(s["dst"], r["dst"], ctx), _port_in(s["dport"], r["dport"], s["proto"]),
                  _port_in(s["sport"], r["sport"], s["proto"])]
        if False in checks:
            continue
        if None in checks:
            maybe += 1
            continue
        hits.append(s)
    srcs = sorted({h["src"] for h in hits})
    return {"connections": len(hits), "hosts": len(srcs), "maybe": maybe,
            "sample": [f"{h['src']}:{h['sport']} -> {h['dst']}:{h['dport']} {h['proto']} {h['st']}" for h in hits[:MAX_ITEMS]],
            "interface_note": None if r["src"] != "any" else "source 'any': connections of every interface are counted",
            "direction": {"in": "inbound", "out": "outbound", None: "both"}[r_dir]}


# ------------------------------------------------------------------ the preview

def _name(label, rules_by_uuid, raw):
    r = rules_by_uuid.get(label or "") or {}
    if r:
        return f"rule '{r.get('description') or label}' (sequence {r.get('sequence')}, {r.get('interface') or 'floating'})"
    return f"automatic or legacy rule ({raw[:120]})"


def _probe_from(rule, r, action):
    """One post-test for the changed flow when the rule names one host and one port (tcp/udp) or is ICMP."""
    try:
        dst = ipaddress.ip_network(rule.get("destination_net") or "", strict=False)
    except ValueError:
        return None
    if dst.version != 4 or dst.prefixlen != 32 or rule.get("destination_not") == "1":
        return None
    proto = (rule.get("protocol") or "").lower()
    expect = {"pass": "answered", "block": "drop", "reject": "reject"}.get(action)
    if expect is None:
        return None
    before = {"answered": None, "drop": "answered", "reject": "answered"}[expect]
    if proto in ("tcp", "udp") and (rule.get("destination_port") or "").isdigit():
        p = {"id": f"auto-{proto}-{rule['destination_port']}", "kind": proto, "dst": str(dst.network_address),
             "port": int(rule["destination_port"]), "expect": expect, "expect_rule": "$CHANGED"}
        if proto == "tcp":
            p["mode"] = "connect"
    elif proto == "icmp":
        p = {"id": "auto-icmp", "kind": "icmp", "dst": str(dst.network_address), "expect": expect, "expect_rule": "$CHANGED"}
    else:
        return None
    if before:
        p["expect_before"] = before
    return p


def preview_rule(ch, iface, test_ip=None):
    devs = T.logical_interfaces()
    lines = C.sh("/sbin/pfctl", "-P", "-sr").stdout.splitlines()
    rules_by_uuid = _php("dump").get("rules") or {}
    ctx = SH.context()
    out = {"type": "rule", "op": ch["op"], "shadow": None, "takes_over": [], "falls_back": None, "live": None, "probes": [],
           "notes": []}
    pre = None
    if ch["op"] in ("set", "delete"):
        pre = _php("get", ch["uuid"])["rule"]
        if pre is None:
            out["notes"].append("the rule does not exist")
            return out
    resulting = None if ch["op"] == "delete" else dict(pre or {}, **ch["rule"])
    new_r = None
    if resulting is not None and resulting.get("enabled", "1") == "1":
        try:
            new_r = SH.rule_from_expected(E.expected(resulting, iface, devs))
        except E.NotProvable as e:
            out["notes"].append(f"the new rule cannot be analysed from its text: {e}")
    if new_r is not None:
        earlier, later, pos = SH.predicted_position(resulting.get("sequence"), _php("list")["rules"], lines,
                                                    priority=200000 if E.is_floating(resulting) else 400000,
                                                    exclude=ch.get("uuid"))
        # 0.1.41: where the rule acts, in words OPNexus translates (note codes)
        if new_r["dir"] != "in":
            out["notes"].append("outbound: the rule decides traffic LEAVING the firewall on "
                                + (", ".join(new_r["ifaces"]) if new_r["ifaces"] else "every interface")
                                + " - the post-tests show its effect only if the test flow leaves there")
        if E.is_floating(resulting):
            out["notes"].append("floating: the rule is loaded before all interface rules")
        out["position"] = pos
        if earlier is None:
            out["notes"].append("the position in the loaded ruleset cannot be told (no MVC rule to anchor on)")
        else:
            sh = SH.find(new_r, lines, earlier, later, ctx, own_label=ch.get("uuid"))
            if sh["shadow"]:
                out["shadow"] = dict(sh["shadow"], name=_name(sh["shadow"].get("label"), rules_by_uuid, sh["shadow"]["line"]))
            if new_r["quick"]:
                own = set(SH.label_index(lines).get(ch.get("uuid")) or []) if ch.get("uuid") else set()
                for i in later:
                    if i in own:
                        continue
                    s = SH.parse_any(lines[i])
                    if s is None or s["decision"] == new_r["decision"]:
                        continue
                    ov = overlap(new_r, s, ctx)
                    if ov is False:
                        continue
                    full = SH.covers(_as_coverer(new_r), _as_covered(s), ctx) if ov else None
                    out["takes_over"].append({"name": _name(s["label"], rules_by_uuid, s["raw"]), "decision": s["decision"],
                                              "becomes": new_r["decision"], "extent": "full" if full is True else
                                              "partial" if ov is True else "maybe", "line": s["raw"][:200]})
                    if len(out["takes_over"]) >= MAX_ITEMS:
                        break
            else:
                out["notes"].append("the rule is not 'quick': the last matching rule decides - takeover not analysed")
        out["live"] = live(new_r, ctx, test_ip)
        p = _probe_from(resulting, new_r, resulting.get("action", "pass"))
        if p:
            out["probes"].append(p)
    if pre is not None and (resulting is None or resulting.get("enabled") == "0" or new_r is None):
        idx = SH.label_index(lines).get(ch["uuid"]) or []
        old = SH.parse_any(lines[idx[0]]) if idx else None
        if old is not None:
            old_r = _as_covered(old)
            nxt = None
            for i in range(max(idx) + 1, len(lines)):
                s = SH.parse_any(lines[i])
                if s is None:
                    continue
                ov = overlap(old_r, s, ctx)
                if ov is not False:
                    nxt = {"name": _name(s["label"], rules_by_uuid, s["raw"]), "decision": s["decision"],
                           "extent": "certain" if SH.covers(s, old_r, ctx) is True else "maybe", "line": s["raw"][:200]}
                    if s["quick"] or nxt["extent"] == "certain":
                        break
            out["falls_back"] = nxt or {"name": "the default policy (no later rule matches)", "decision": "block", "extent": "maybe"}
            out["live"] = out["live"] or live(old_r, ctx, test_ip)
    return out


# ------------------------------------------------------------------ other change types (0.1.33)

def _touching(nets, test_ip=None, field=("src", "dst")):
    """Inbound states whose source or destination lies in one of `nets` (ip_network list): count, hosts, sample."""
    hits = []
    for st in states():
        if st["src"] == test_ip:
            continue
        for k in field:
            try:
                a = ipaddress.ip_address(st[k])
            except ValueError:
                continue
            if any(a.version == n.version and a in n for n in nets):
                hits.append(st)
                break
    return {"connections": len(hits), "hosts": len({h["src"] for h in hits}), "maybe": 0, "interface_note": None,
            "sample": [f"{h['src']}:{h['sport']} -> {h['dst']}:{h['dport']} {h['proto']} {h['st']}" for h in hits[:MAX_ITEMS]]}


def _route_of(addr, table):
    """The most specific kernel route that carries `addr` (destination string) or None."""
    a = ipaddress.ip_address(addr)
    best = None
    for dst in table:
        n = ipaddress.ip_network(dst)
        if a.version == n.version and a in n and (best is None or n.prefixlen > best.prefixlen):
            best = n
    return str(best) if best else None


def preview_alias(ch, iface, test_ip):
    import gc_type_alias as A
    a = (A.php("get", ch["name"]) or {}).get("alias")
    if a is None:
        return {"type": "alias", "notes": [f"alias {ch['name']!r} does not exist"]}
    pre = A.entries(a.get("content")) or []
    new = sorted({A.norm_entry(x) or x for x in ch.get("content") or []})
    added, removed = [x for x in new if x not in pre], [x for x in pre if x not in new]
    inside, outside = A.references(ch["name"], iface)
    rules = _php("dump").get("rules") or {}
    used = [{"name": _name(u, rules, u), "decision": "pass" if A.references.actions.get(u, "pass") == "pass" else "block"}
            for u in inside]
    nets = [ipaddress.ip_network(x, strict=False) for x in added + removed]
    return {"type": "alias", "added": added, "removed": removed, "used_by": used, "used_elsewhere": outside[:MAX_ITEMS],
            "live": _touching(nets, test_ip) if nets else None, "probes": [], "notes": []}


def preview_route(ch, test_ip):
    import gc_type_route as RT
    gws = RT.php("gateways").get("gateways") or {}
    pre = RT.php("get", ch["uuid"])["route"] if ch.get("uuid") else None
    post = None if ch["op"] == "delete" else dict(pre or {}, **(ch.get("route") or {}))
    if post is not None and ch["op"] == "add":
        post.setdefault("enabled", "1")                  # as the route type arms a new route
    rows, nets = [], []
    for r_, when in ((pre, "before"), (post, "after")):
        if r_ and r_.get("network"):
            n = str(ipaddress.ip_network(r_["network"], strict=False))
            nets.append(ipaddress.ip_network(n))
            rows.append({"when": when, "network": n, "via": RT.expected_kernel(r_, gws)})
    table = RT.routing_table()
    for row in rows:
        row["now"] = (table.get(row["network"]) or {}).get("gateway")
    mgmt = [p for p in RT.management_peers() if any(ipaddress.ip_address(p) in n for n in nets)]
    return {"type": "route", "routes": rows, "management_peers": mgmt, "live": _touching(nets, test_ip, ("dst",)) if nets else None,
            "probes": [], "notes": [] if not mgmt else ["active management connections use this network"]}


def preview_gateway(ch, test_ip):
    import json as _json
    import gc_type_gateway as GW
    g = ch.get("gateway") or {}
    cur = None
    if ch["op"] != "add":
        cur = GW.php("get", ch["uuid"])["gateway"]
        if cur is None:
            return {"type": "gateway", "notes": ["the gateway does not exist"]}
    fam = GW.family_of(g if ch["op"] == "add" else cur)          # 0.1.42: IPv4 or IPv6 gateway
    ctx = GW.php("context", fam)
    pic = ctx["picture"]
    if ch["op"] == "add":
        name = g.get("name")
        predicted = GW.php("predict", "-", _json.dumps(dict(g, ipprotocol=fam)), fam)["picture"]
    else:
        name = cur["name"]
        predicted = GW.php("predict", ch["uuid"], _json.dumps({"__delete": True} if ch["op"] == "delete" else g), fam)["picture"]
    routes = ctx.get("routes") or {}
    before = GW.expected_routes(routes, name, (pic.get("gateways") or {}).get(name))
    after = GW.expected_routes(routes, name, (predicted.get("gateways") or {}).get(name))
    d_before, d_after = (pic.get("default") or {}).get("gateway"), (predicted.get("default") or {}).get("gateway")
    table = GW.RT.routing_table()
    changed = [ipaddress.ip_network(n) for n in set(before) | set(after) if before.get(n) != after.get(n)]
    live = _touching(changed, test_ip, ("dst",)) if changed else None
    if d_before != d_after:                     # connections whose destination leaves through the default route
        hits = [s_ for s_ in states() if s_["src"] != test_ip and _route_of(s_["dst"], table) == GW.DEFAULT[fam]]
        live = {"connections": len(hits), "hosts": len({h["src"] for h in hits}), "maybe": 0, "interface_note": "via the default route",
                "sample": [f"{h['src']}:{h['sport']} -> {h['dst']}:{h['dport']} {h['proto']} {h['st']}" for h in hits[:MAX_ITEMS]]}
    return {"type": "gateway", "name": name, "family": fam, "default": {"before": d_before, "after": d_after},
            "routes": [{"network": n, "before": before.get(n), "after": after.get(n)} for n in sorted(set(before) | set(after))],
            "live": live, "probes": [], "notes": []}


def preview_vip(ch, test_ip):
    import gc_type_interface as IFT
    import gc_type_vip as V
    if ch["op"] == "add":
        v, pre = ch.get("vip") or {}, None
    else:
        pre = V.php("get", ch["uuid"])["vip"]
        if pre is None:
            return {"type": "vip", "notes": ["the virtual IP does not exist"]}
        v = dict(pre, **(ch.get("vip") or {}))
    addr = (pre or v)["subnet"]
    mgmt = IFT.management_locals().get(addr, [])
    hits = [s_ for s_ in states() if s_["dst"] == addr and s_["src"] != test_ip]
    notes = []
    if mgmt and ch["op"] != "add":
        notes.append("active management connections arrive on this address")
    return {"type": "vip", "address": addr, "mode": v.get("mode"), "vhid": v.get("vhid"), "management_peers": mgmt,
            "live": {"connections": len(hits), "hosts": len({h["src"] for h in hits}), "maybe": 0, "interface_note": None,
                     "sample": [f"{h['src']}:{h['sport']} -> {h['dst']}:{h['dport']} {h['proto']} {h['st']}" for h in hits[:MAX_ITEMS]]},
            "probes": [], "notes": notes}


def preview_interface_ip(ch, test_ip):
    """What changes when an interface gets another address: the old and the new network, connections to the old
    address (they break), active management connections on it (OPNexus moves to the new address only after the
    confirmation)."""
    import gc_type_interface as IFT
    rec = (IFT.php("get", ch["interface"]) or {}).get("record") or {}
    old = f"{rec['ipaddr']}/{rec['subnet']}" if rec.get("ipaddr") and re.match(r"^\d+\.\d+\.\d+\.\d+$", rec["ipaddr"]) else None
    new = f"{ch['ipaddr']}/{ch['subnet']}" if ch.get("op") != "remove" else None       # 0.1.43: removal
    hits = [s_ for s_ in states() if old and s_["dst"] == rec["ipaddr"] and s_["src"] != test_ip]
    mgmt = IFT.management_locals().get(rec.get("ipaddr") or "", [])
    return {"type": "interface_ip", "interface": ch["interface"], "device": rec.get("if"), "old": old, "new": new,
            "management_peers": mgmt,
            "live": {"connections": len(hits), "hosts": len({h["src"] for h in hits}), "maybe": 0, "interface_note": "to the old address",
                     "sample": [f"{h['src']}:{h['sport']} -> {h['dst']}:{h['dport']} {h['proto']} {h['st']}" for h in hits[:MAX_ITEMS]]},
            "probes": [], "notes": ["connections to the old address end with the change"] if hits else []}


def preview_wireguard(ch, test_ip):
    """Which networks the tunnel routes before/after (allowed IPs of the peer) and the connections into them."""
    import gc_type_wireguard as WG
    inst = WG.php("instances").get("instances") or {}
    pre = WG.php("get", ch["uuid"]).get("peer") if ch.get("uuid") else None
    post = None if ch["op"] == "delete" else dict(pre or {}, **(ch.get("peer") or {}))
    if post is not None and ch["op"] == "add":
        post.setdefault("enabled", "1")
    iu = (post or pre or {}).get("instance")
    i = inst.get(iu) or {}
    before = WG.expected_device(pre, i) if pre else None
    after = WG.expected_device(post, i) if post else None
    nets = {ipaddress.ip_network(n) for x in (before, after) if x for n in x["allowed_ips"]}
    hits = [s_ for s_ in states() if s_["src"] != test_ip and any(ipaddress.ip_address(s_["dst"]) in n for n in nets
                                                                    if ipaddress.ip_address(s_["dst"]).version == n.version)] if nets else []
    return {"type": "wireguard_peer", "instance": i.get("name"), "device": i.get("device"),
            "routes": [{"network": n, "before": "tunnel" if before and n in before["allowed_ips"] else None,
                        "after": "tunnel" if after and n in after["allowed_ips"] else None} for n in sorted(str(x) for x in nets)],
            "endpoint": {"before": (before or {}).get("endpoint"), "after": (after or {}).get("endpoint")},
            "live": {"connections": len(hits), "hosts": len({h["src"] for h in hits}), "maybe": 0, "interface_note": None,
                     "sample": [f"{h['src']}:{h['sport']} -> {h['dst']}:{h['dport']} {h['proto']} {h['st']}" for h in hits[:MAX_ITEMS]]},
            "probes": [], "notes": []}


def run(change, iface, test_ip=None):
    t = T.type_name(change)
    T.get(t).validate(change)
    if t == "rule":
        return {"supported": True, **preview_rule(change, iface, test_ip)}
    if t == "alias":
        return {"supported": True, **preview_alias(change, iface, test_ip)}
    if t == "route":
        return {"supported": True, **preview_route(change, test_ip)}
    if t == "gateway":
        return {"supported": True, **preview_gateway(change, test_ip)}
    if t == "vip":
        return {"supported": True, **preview_vip(change, test_ip)}
    if t == "vlan_interface" and change.get("op") == "delete":           # 0.1.43
        import gc_type_vlan as VT
        snap = VT.php("snapshot", change["interface"])
        cfg = snap.get("interface_cfg") or {}
        st = VT._static(cfg)
        nets = [ipaddress.ip_network(st, strict=False)] if st else []
        refs = snap.get("references") or []
        return {"supported": True, "type": "vlan_interface", "op": "delete", "device": cfg.get("if"), "old": st, "new": None,
                "references": refs[:MAX_ITEMS], "live": _touching(nets, test_ip) if nets else None, "probes": [],
                "notes": (["the configuration still names the interface: Guarded Change refuses the deletion"] if refs else []) +
                         (["connections into this network end with the change"] if nets else [])}
    if t == "vlan_interface":
        net = str(ipaddress.ip_network(f"{change['ipaddr']}/{change['subnet']}", strict=False))
        return {"supported": True, "type": "vlan_interface", "device": f"{change['parent']}_vlan{change['tag']}", "new": net,
                "live": None, "probes": [], "notes": ["a new network: no existing connection is affected"]}
    if t == "interface_ip":
        return {"supported": True, **preview_interface_ip(change, test_ip)}
    if t == "wireguard_peer":
        return {"supported": True, **preview_wireguard(change, test_ip)}
    if t == "changeset":
        parts = []
        for p in change.get("parts") or []:
            try:
                parts.append(run(p, iface, test_ip))
            except Exception as e:  # noqa: BLE001 - one part that cannot be previewed does not hide the others
                parts.append({"type": T.type_name(p), "supported": False, "notes": [f"{type(e).__name__}: {str(e)[:160]}"]})
        return {"supported": True, "type": "changeset", "parts": parts, "notes": []}
    return {"type": t, "supported": False, "notes": [f"impact preview for '{t}' changes is not available yet "
                                                     "(the effect proof and the post-tests still apply)"]}
