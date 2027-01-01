#!/usr/local/bin/python3
"""Guarded Change 0.1.7 (parser rebuilt from real pfctl output in 0.1.10): mandatory proof that a change became effective - separately for

  saved   the configuration after the write holds exactly the requested values (OPNsense model read back)
  active  the LOADED pf ruleset holds the rule with the expected representation (action, direction, quick, log,
          interface, address family, protocol, source/destination incl. negation and ports, keep state) and in the
          expected position relative to its neighbours in configuration order

The functional requirements (post-tests) and the behaviour test are checked by OPNexus on top of this.

What this proves and what not: it compares the active RULE REPRESENTATION with the expected one. It is not a full
semantic analysis of the ruleset (it does not decide whether an earlier rule on another interface, a floating rule or
NAT changes what actually happens to a packet); the behaviour test covers that where it can be derived safely.

No side effects: pure functions plus read-only `pfctl -sr` / `gc_rules.php list|get`.
"""
import functools
import ipaddress
import json
import os
import re
import socket
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# rule fields whose effect the active-ruleset proof checks (plus `enabled` = presence and `sequence` = order)
VERIFIED = {"action", "direction", "quick", "log", "interface", "ipprotocol", "protocol", "source_net", "source_not",
            "source_port", "destination_net", "destination_not", "destination_port", "statetype", "enabled", "sequence"}
# fields without any effect in pf (nothing to prove beyond "saved")
NO_PF_EFFECT = {"description", "categories", "audit", "sort_order", "prio_group"}
# fields that change pf but this proof cannot verify: a non-default value is refused at arm (nothing applied)
DEFAULTS_UNVERIFIABLE = {"tcpflags1": "", "tcpflags2": "", "tcpflags_any": "0", "tos": "", "tag": "", "tagged": "",
                         "sched": "", "max": "", "max-src-nodes": "", "max-src-conn": "", "max-src-states": "",
                         "max-src-conn-rate": "", "max-src-conn-rates": "", "max-pkt-rate-number": "",
                         "max-pkt-rate-seconds": "", "overload": "", "adaptivestart": "", "adaptiveend": "",
                         "statetimeout": "", "state-policy": "", "prio": "", "set-prio": "", "set-prio-low": "",
                         "allowopts": "0", "nopfsync": "0", "icmptype": "", "icmp6type": "", "shaper1": "",
                         "shaper2": "", "udp-first": "", "udp-multiple": "", "udp-single": "", "received-on": "",
                         "received-on-not": "0", "disablereplyto": "0", "divert-to": "", "gateway": "", "replyto": "",
                         "nosync": "0", "interfacenot": "0"}
PROTO = {"tcp": "tcp", "udp": "udp", "icmp": "icmp", "tcp/udp": "{ tcp udp }", "any": None, "": None,
         "ipv6-icmp": "ipv6-icmp"}          # B5.8 (0.1.31): OPNsense's protocol name for ICMPv6, pf prints the same
ACTION = {"pass": "pass", "block": "block drop", "reject": "block return"}


class NotProvable(Exception):
    """The expected pf representation cannot be derived for this rule (refused at arm, nothing applied)."""


def _addr(value, negate, devs, af="inet"):
    v = (value or "").strip()
    if v in ("", "any"):
        out = "any"
    elif v.endswith("ip") and v[:-2] in devs:                    # e.g. "lanip" -> the interface address
        out = f"({devs[v[:-2]]})"
    elif v in devs:                                             # e.g. "lan" -> the interface network
        out = f"({devs[v]}:network)"
    elif v == "(self)":
        out = "(self)"
    else:
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            if re.fullmatch(r"[A-Za-z0-9_]{1,31}", v):         # alias -> table
                out = f"<{v}>"
            else:
                raise NotProvable(f"address {v!r}")
        else:
            want = 6 if af == "inet6" else 4
            if net.version != want:
                raise NotProvable(f"address {v!r} is not IPv{want} like the rule")
            host = 128 if want == 6 else 32
            out = str(net.network_address) if net.prefixlen == host else str(net)
    if negate == "1":
        if out == "any":
            raise NotProvable("negated any")
        out = "! " + out
    return out


def _port(value):
    v = (value or "").strip()
    if not v:
        return None
    if re.fullmatch(r"\d{1,5}", v):
        return f"= {int(v)}"
    m = re.fullmatch(r"(\d{1,5})[-:](\d{1,5})", v)
    if m:
        return f"{int(m.group(1))}:{int(m.group(2))}"
    raise NotProvable(f"port {v!r} (aliases and lists are not provable)")


DIRECTION = {"in": "in", "out": "out", "any": None}


def interface_names(rule):
    return [x for x in (rule.get("interface") or "").split(",") if x]


def is_floating(rule):
    """OPNsense's own rule (FilterRuleField::getPriority): not exactly one interface, or an inverted interface, is a
    floating rule (priority 200000, loaded before every interface rule)."""
    return len(interface_names(rule)) != 1 or str(rule.get("interfacenot") or "0") == "1" or \
        str(rule.get("floating") or "0") == "1"


def rule_ifaces(rule, iface, devs):
    """0.1.41: the pf interfaces of the rule - None = every interface (floating rule without interface), else the
    devices in configuration order. A single name that is not a known logical interface keeps the caller's `iface`
    (the tested source interface; the alpha behaviour)."""
    names = interface_names(rule)
    if not names:
        return None
    if len(names) == 1 and names[0] not in devs:
        if not iface:
            raise NotProvable(f"interface {names[0]!r} is not a known interface")
        return [iface]
    unknown = [n for n in names if n not in devs]
    if unknown:
        raise NotProvable(f"interface(s) {unknown} (interface groups and unknown interfaces are not provable)")
    return [devs[n] for n in names]


def expected(rule, iface, devs):
    """The pf representation the rule must have once it is active. Raises NotProvable."""
    for k, default in DEFAULTS_UNVERIFIABLE.items():
        if str(rule.get(k) or default) != default:
            raise NotProvable(f"field {k}={rule.get(k)!r} changes pf but is not verifiable by the active-ruleset proof")
    action = ACTION.get(rule.get("action", "pass"))
    if action is None:
        raise NotProvable(f"action {rule.get('action')!r}")
    proto_key = (rule.get("protocol") or "any").lower()
    if proto_key not in PROTO:
        raise NotProvable(f"protocol {rule.get('protocol')!r}")
    proto = PROTO[proto_key]
    if (rule.get("source_port") or rule.get("destination_port")) and proto_key not in ("tcp", "udp", "tcp/udp"):
        raise NotProvable("ports without tcp/udp")
    af = rule.get("ipprotocol") or "inet"                     # B5.8: one address family per rule (inet46 = two lines)
    if af not in ("inet", "inet6"):
        raise NotProvable(f"ipprotocol {af!r} (inet or inet6)")
    if (proto_key == "icmp" and af == "inet6") or (proto_key == "ipv6-icmp" and af == "inet"):
        raise NotProvable(f"protocol {rule.get('protocol')!r} does not fit {af}")
    # 0.1.41: inbound, outbound and both directions; floating rules (no interface or several) - built from real
    # captures of OPNsense 26.7.10p2 (tests/fixtures/pf_26_7_10p2_floating.json)
    direction = rule.get("direction") or "in"
    if direction not in DIRECTION:
        raise NotProvable(f"direction {direction!r} (in, out or any)")
    if rule.get("interfacenot") == "1":
        raise NotProvable("inverted interface")
    ifaces = rule_ifaces(rule, iface, devs)
    # `tcp_flags`: pf adds `flags S/SA` to a stateful pass rule on every line that can match TCP (proto tcp or no proto)
    return {"action": action, "log": rule.get("log") == "1", "quick": rule.get("quick", "1") == "1",
            "iface": ifaces[0] if ifaces and len(ifaces) == 1 else None, "ifaces": ifaces, "dir": DIRECTION[direction],
            "floating": is_floating(rule), "af": af,
            "proto": proto, "src": _addr(rule.get("source_net"), rule.get("source_not"), devs, af),
            "sport": _port(rule.get("source_port")), "dst": _addr(rule.get("destination_net"), rule.get("destination_not"), devs, af),
            "dport": _port(rule.get("destination_port")), "keep_state": rule.get("action", "pass") == "pass",
            "tcp_flags": rule.get("action", "pass") == "pass",
            "present": rule.get("enabled", "1") == "1"}


def provable_change(change_op, pre, spec, iface, devs):
    """At arm: can the effect of THIS change be proven? Returns the expected representation of the resulting rule."""
    rule = dict(pre or {}, **spec) if change_op == "set" else dict(spec)
    exp = expected(rule, iface, devs)
    if change_op == "set":
        delta = [k for k, v in spec.items() if (pre or {}).get(k) != v]
        unprovable = [k for k in delta if k not in VERIFIED and k not in NO_PF_EFFECT]
        if unprovable:
            raise NotProvable(f"changed fields {unprovable} are not verifiable in the active ruleset")
    return exp


# 0.1.10 (review R6R-08): built from real `pfctl -sr` captures of OPNsense 26.7.10 (tests/fixtures/pf_26_7_10.json):
# ports are printed as service names (`port = https`, also for source ports), any-to-any without ports as `all`, a
# rule without protocol has no `proto`, TCP/UDP is expanded into one line per protocol, tables may carry `:<count>`.
_PORT = r"(?:= \S+|\S+:\S+)"
_ADDR = r"(?:! )?\S+"          # pf prints one token per address (tables for aliases), optionally negated
LINE_RE = re.compile(
    r"^(?P<action>pass|block drop|block return|block)(?: (?P<dir>in|out))?(?P<log> log(?: \([^)]*\))?)?(?P<quick> quick)?"
    r"(?: on (?P<if>\S+))?(?: reply-to (?P<replyto>\([^)]*\)|\S+))? (?P<af>inet6?)"
    r"(?: proto (?P<proto>\{[^}]*\}|\S+))?"
    r"(?: (?P<all>all)| from (?P<src>" + _ADDR + r")(?: port (?P<sport>" + _PORT + r"))? to (?P<dst>" + _ADDR + r")(?: port (?P<dport>" + _PORT + r"))?)"
    r"(?P<rest>(?: [^\"]*?)?) label \"(?P<label>[^\"]+)\"\s*$")
SERVICES = {}          # tests only: name -> port, consulted before the system's services database


@functools.lru_cache(maxsize=None)
def _port_names(proto):
    """{service name: ports} as `pfctl -sr` without -P names them (getservbyport), for the ports /etc/services lists."""
    out = {}
    try:
        with open("/etc/services", encoding="utf-8", errors="replace") as f:
            listed = {int(p) for p in re.findall(rf"^[^\s#]+\s+(\d+)/{proto}\b", f.read(), re.M)}
    except OSError:
        return out
    for port in sorted(listed):
        try:
            out.setdefault(socket.getservbyport(port, proto), set()).add(port)
        except OSError:
            continue
    return out


def _service(name, proto):
    """A port as pfctl prints it -> number. 0.1.58: the loaded rules are read with -P (numbers only); names are left
    only in snapshots of older versions. A name of several ports (http-alt is 591 and 8080) or an unknown one: None
    (not provable) - never the first match, which took port 8080 for 591."""
    if re.fullmatch(r"\d{1,5}", name):
        return int(name)
    if name in SERVICES:
        return SERVICES[name]
    ports = set().union(*(_port_names(p).get(name, ()) for p in ([proto] if proto in ("tcp", "udp") else ["tcp", "udp"])))
    return ports.pop() if len(ports) == 1 else None


def _norm_port(tok, proto):
    """'= https' -> '= 443', 'a:b' -> 'a:b' numerically; unknown names stay as they are (they then differ)."""
    if not tok:
        return None
    if tok.startswith("= "):
        n = _service(tok[2:], proto)
        return f"= {n}" if n is not None else tok
    a, _, b = tok.partition(":")
    na, nb = _service(a, proto), _service(b, proto)
    return f"{na}:{nb}" if na is not None and nb is not None else tok


def _norm_addr(a):
    return re.sub(r"<([A-Za-z0-9_]+):\d+>", r"<\1>", a.strip()) if a else a


def parse(line):
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    g = m.groupdict()
    g["log"], g["quick"] = bool(g["log"]), bool(g["quick"])
    g["proto"] = g["proto"].replace(",", " ") if g["proto"] else None
    if g["proto"] and g["proto"].startswith("{"):
        g["proto"] = "{ " + " ".join(g["proto"].strip("{} ").split()) + " }"
    if g.pop("all"):
        g["src"], g["dst"], g["sport"], g["dport"] = "any", "any", None, None
    g["src"], g["dst"] = _norm_addr(g["src"]), _norm_addr(g["dst"])
    g["sport"], g["dport"] = _norm_port(g["sport"], g["proto"]), _norm_port(g["dport"], g["proto"])
    return g


def _line_protos(exp_proto):
    """The protocol(s) pf shows per line for the expected protocol: '{ tcp udp }' is expanded into one line each."""
    if exp_proto and exp_proto.startswith("{"):
        return exp_proto.strip("{} ").split()
    return [exp_proto]


def _exp_ifaces(exp):
    return exp["ifaces"] if "ifaces" in exp else [exp.get("iface")]


def _exp_lines(exp):
    """The (interface, protocol) pairs pf prints one line each for: one line per interface (none = every interface)
    and per protocol of `{ tcp udp }`."""
    return sorted((str(i), str(p)) for i in (_exp_ifaces(exp) or [None]) for p in _line_protos(exp["proto"]))


def compare(exp, got):
    """Differences of ONE active line against the expectation (interface and protocol per line; that the lines
    together carry every expected interface/protocol pair is checked in compare_lines)."""
    diffs = {}
    for k, gk in (("action", "action"), ("log", "log"), ("quick", "quick"), ("af", "af"),
                  ("src", "src"), ("sport", "sport"), ("dst", "dst"), ("dport", "dport")):
        if exp.get(k, "inet" if k == "af" else None) != got.get(gk, "inet" if gk == "af" else None):
            diffs[k] = {"expected": exp[k], "active": got[gk]}
    if exp.get("dir", "in") != got.get("dir"):
        diffs["dir"] = {"expected": exp.get("dir", "in") or "both", "active": got.get("dir") or "both"}
    ifaces = _exp_ifaces(exp)
    if (got.get("if") is not None if ifaces is None else got.get("if") not in ifaces):
        diffs["iface"] = {"expected": ifaces or "every interface", "active": got.get("if") or "every interface"}
    if got["proto"] not in _line_protos(exp["proto"]):
        diffs["proto"] = {"expected": exp["proto"], "active": got["proto"]}
    rest = got.get("rest") or ""
    if exp["keep_state"] != ("keep state" in rest):
        diffs["state"] = {"expected": "keep state" if exp["keep_state"] else "no state", "active": rest.strip()}
    want_flags = exp["tcp_flags"] and got["proto"] in ("tcp", None)
    if want_flags != ("flags S/SA" in rest):
        diffs["tcp_flags"] = {"expected": "flags S/SA" if want_flags else "no flags", "active": rest.strip()}
    return diffs


def compare_lines(exp, parsed):
    """All active lines of the rule: each matches, and together they carry exactly the expected (interface, protocol)
    pairs - one line per interface and protocol."""
    diffs = [compare(exp, p) for p in parsed]
    want, have = _exp_lines(exp), sorted((str(p.get("if")), str(p["proto"])) for p in parsed)
    if want != have:
        diffs.append({"lines": {"expected_interface_protocols": want, "active_interface_protocols": have}})
    return diffs


def order_check(label, rules_cfg, pf_lines, iface_name):
    """Position of our rule relative to its neighbours in configuration order (same interface or both floating,
    enabled, present in pf by their uuid label). Returns (ok, detail)."""
    idx = {}
    for i, l in enumerate(pf_lines):
        m = re.search(r'label "([0-9a-f-]{36})"', l)
        if m:
            idx.setdefault(m.group(1), []).append(i)
    if label not in idx:
        return False, {"reason": "rule not in the loaded ruleset"}

    def key(r):
        # 0.1.9 (R6-03): the real ruleset order is (priority, position in pf.inc's sortedBy(['sequence']) iteration);
        # sort_order alone ties for equal sequence numbers and OPNsense breaks those ties by uuid, not config position
        if r.get("pf_pos") is not None and r.get("priority") is not None:
            return (0, int(r["priority"]), int(r["pf_pos"]))
        try:
            return (1, float(r.get("sort_order") or 0), 0)
        except ValueError:
            return (1, 0.0, 0)
    # 0.1.41: compared with the rules of the same group OPNsense loads together - interface rules of the same
    # interface (any direction), or all floating rules (priority 200000, before every interface rule)
    mine = next((r for r in rules_cfg if r.get("uuid") == label), None)
    floating = is_floating(mine) if mine is not None else False
    same_if = mine.get("interface") if mine is not None else iface_name
    same = sorted([r for r in rules_cfg if r.get("enabled") == "1" and
                   (is_floating(r) if floating else (not is_floating(r) and r.get("interface") == same_if))], key=key)
    order = [r["uuid"] for r in same]
    if label not in order:
        return False, {"reason": "rule not found in configuration order"}
    pos = order.index(label)
    pred = next((u for u in reversed(order[:pos]) if u in idx), None)
    succ = next((u for u in order[pos + 1:] if u in idx), None)
    mine = idx[label]
    ok = (pred is None or max(idx[pred]) < min(mine)) and (succ is None or min(idx[succ]) > max(mine))
    return ok, {"predecessor": pred, "successor": succ, "pf_index": mine, "pf_index_predecessor": idx.get(pred),
                "pf_index_successor": idx.get(succ), "neighbours_compared": [u for u in (pred, succ) if u]}


# Fields whose value OPNsense normalises in case (the protocol option list keys are upper case, OPNexus sends lower case).
CASE_INSENSITIVE = {"protocol"}


def saved_check(change_op, spec, post):
    """The configuration read back after the write carries the requested values (cosmetic `description` of an add
    has the marker appended, so it is compared as a prefix)."""
    diffs = {}
    for k, v in spec.items():
        if k == "audit":
            continue
        cur = (post or {}).get(k)
        if k == "description" and change_op == "add":
            if not (cur or "").startswith((v or "").split(" [gc:")[0]):
                diffs[k] = {"requested": v, "saved": cur}
        elif k in CASE_INSENSITIVE:                        # 0.1.45: OPNsense stores "TCP" for a requested "tcp"
            if str(cur if cur is not None else "").lower() != str(v if v is not None else "").lower():
                diffs[k] = {"requested": v, "saved": cur}
        elif cur != v:
            diffs[k] = {"requested": v, "saved": cur}
    return not diffs and post is not None, diffs


def active_proof(uuid_, exp, rules_cfg, pf_text, iface_name):
    """The active part of the proof against one `pfctl -sr` snapshot."""
    lines = pf_text.splitlines()
    mine = [l for l in lines if f'label "{uuid_}"' in l]
    if not exp["present"]:
        return {"ok": not mine, "checked": "rule disabled: must be absent from the loaded ruleset",
                "active_lines": mine[:4]}
    if not mine:
        return {"ok": False, "reason": "rule not in the loaded ruleset", "active_lines": []}
    parsed = [parse(l) for l in mine]
    if any(p is None for p in parsed):
        return {"ok": False, "reason": "active rule representation not recognised (not provable)", "active_lines": mine[:4]}
    diffs = compare_lines(exp, parsed)
    ok_fields = all(not d for d in diffs)
    ok_order, order = order_check(uuid_, rules_cfg, lines, iface_name)
    return {"ok": ok_fields and ok_order, "fields_ok": ok_fields, "order_ok": ok_order, "field_differences": diffs,
            "order": order, "active_lines": mine[:4], "expected": exp,
            "checked": "active rule representation and position compared (not a full semantic analysis)"}


if __name__ == "__main__":                                 # tiny CLI for the lab: parse one pf line
    print(json.dumps(parse(sys.argv[1])))
