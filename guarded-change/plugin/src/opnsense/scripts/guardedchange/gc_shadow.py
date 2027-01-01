"""Guarded Change 0.1.14 (Beta 1.2): shadow check - is the changed rule decided by ANOTHER rule before it can act?

Found in r7 (report r7 6.1): on a freshly installed OPNsense 26.7 the default "allow LAN to any" rules are MVC rules with
sequence 1 - a block rule OPNexus adds with a higher sequence never acts; the same behind a floating pass rule. The
effect proof compared only the rule's own representation and position, the post-test caught it and rolled back, and
the operator read "post-test failed" without the reason.

Decision (conservative on purpose): another rule SHADOWS the changed rule R only if it CERTAINLY matches every packet R
matches and decides differently (pass vs block):
  * R is `quick`: an EARLIER `quick` rule (first match wins);
  * R is not `quick`: an earlier `quick` rule, or ANY later rule (last match wins).
Anything that cannot be decided from the rule text alone (tables/aliases, negations, `(self)`, address lists, port
operators other than `=` and ranges, match conditions like icmp-type/tagged/received-on, unknown interfaces) counts as
"not certain" and never refuses a change: the post-test stays the safety net, this check only turns an avoidable
apply + rollback into a clear refusal that names the rule.

Pure functions plus `ctx` (interface networks/addresses/groups from `ifconfig -a`, built by `context()`).
"""
import ipaddress
import re

import gc_effect as E

DECIDE = {"pass": "pass", "block": "block"}
# match conditions that narrow a rule beyond what this check models: such a rule is never "certainly covering"
NARROWING = {"icmp-type", "icmp6-type", "tos", "tagged", "received-on", "user", "group", "os", "probability", "prio"}
SKIP_WITH_ARG = {"reply-to", "route-to", "dup-to", "rtable", "label", "tag", "set", "queue", "max-pkt-rate"}


def tokens(line):
    """pfctl -sr line -> tokens; `{ ... }`, `( ... )` and quoted strings stay one token each."""
    out, i, s = [], 0, line.strip()
    while i < len(s):
        c = s[i]
        if c.isspace():
            i += 1
            continue
        if c in "{(\"":
            close = {"{": "}", "(": ")", "\"": "\""}[c]
            j = s.find(close, i + 1)
            j = len(s) - 1 if j < 0 else j
            out.append(s[i:j + 1])
            i = j + 1
            continue
        j = i
        while j < len(s) and not s[j].isspace() and s[j] not in "{(\"":
            j += 1
        out.append(s[i:j])
        i = j
    return out


def _port_tok(toks, i):
    """At toks[i] == 'port': returns (port token as E._norm_port expects, next index) or (None, ...) when the operator
    cannot be modelled (>, <, !=, ><, <>, lists)."""
    a = toks[i + 1] if i + 1 < len(toks) else ""
    if a == "=" and i + 2 < len(toks):
        return "= " + toks[i + 2], i + 3
    if re.fullmatch(r"[A-Za-z0-9_-]+:[A-Za-z0-9_-]+", a):
        return a, i + 2
    if a in ("!=", "<", ">", "<=", ">="):
        return "?", i + 3
    if i + 3 < len(toks) and toks[i + 2] in ("><", "<>"):
        return "?", i + 4
    return "?", i + 2


def parse_any(line):
    """Any pass/block line of `pfctl -sr` -> dict (None for scrub/anchor/match/nat and anything unrecognised)."""
    t = tokens(line)
    if not t or t[0] not in ("pass", "block"):
        return None
    r = {"raw": line.strip(), "decision": DECIDE[t[0]], "dir": None, "quick": False, "iface": None, "iface_not": False,
         "af": None, "proto": None, "src": "any", "sport": None, "dst": "any", "dport": None, "narrow": False,
         "label": None}
    i = 1
    if t[0] == "block" and i < len(t) and t[i] in ("drop", "return", "return-rst", "return-icmp", "return-icmp6"):
        i += 1
    side = None
    while i < len(t):
        k = t[i]
        if k in ("in", "out"):
            r["dir"] = k
        elif k == "log":
            if i + 1 < len(t) and t[i + 1].startswith("("):
                i += 1
        elif k == "quick":
            r["quick"] = True
        elif k == "on":
            if t[i + 1] == "!":
                r["iface_not"], i = True, i + 1
            r["iface"], i = t[i + 1], i + 1
        elif k in ("inet", "inet6"):
            r["af"] = k
        elif k == "proto":
            p = t[i + 1]
            r["proto"] = ("{ " + " ".join(p.strip("{} ").replace(",", " ").split()) + " }") if p.startswith("{") else p
            i += 1
        elif k == "all":
            r["src"], r["dst"] = "any", "any"
        elif k in ("from", "to"):
            side = "src" if k == "from" else "dst"
            a = t[i + 1]
            if a == "!":
                a, i = "! " + t[i + 2], i + 1
            r[side], i = E._norm_addr(a), i + 1
        elif k == "port" and side:
            tok, nxt = _port_tok(t, i)
            r["sport" if side == "src" else "dport"] = tok
            i = nxt - 1
        elif k in NARROWING:
            r["narrow"] = True
        elif k == "label" and i + 1 < len(t):
            r["label"], i = t[i + 1].strip("\""), i + 1
        elif k in SKIP_WITH_ARG and i + 1 < len(t):
            i += 1
        i += 1
    # ports are kept as pfctl prints them (service names); normalised per protocol when compared
    return r


# ------------------------------------------------------------------ coverage

def _net(a, ctx):
    """An address token -> ip_network, or None when it cannot be resolved from the text + interface context."""
    m = re.fullmatch(r"\(([A-Za-z0-9_.]+):network\)", a or "")
    if m:
        n = (ctx.get("networks") or {}).get(m.group(1))
        return ipaddress.ip_network(n, strict=False) if n else None
    m = re.fullmatch(r"\(([A-Za-z0-9_.]+)\)", a or "")
    if m:
        addrs = (ctx.get("addresses") or {}).get(m.group(1)) or []
        return ipaddress.ip_network(addrs[0] + "/32") if len(addrs) == 1 else None
    try:
        return ipaddress.ip_network(a, strict=False)
    except (ValueError, TypeError):
        return None


def _undecidable(a):
    return a is None or a.startswith("! ") or a.startswith("<") or a.startswith("{") or a in ("(self)", "self",
                                                                                                "no-route", "urpf-failed")


def covers_addr(s, r, ctx):
    if s == "any" or s == r:
        return True
    if _undecidable(s):
        return None
    if r == "any":
        return False                                   # a specific address never covers "any"
    if _undecidable(r):
        return None
    sn, rn = _net(s, ctx), _net(r, ctx)
    if sn is None or rn is None:
        return None
    if sn.version != rn.version:
        return False
    return rn.subnet_of(sn)


def _range(tok, proto):
    if tok is None:
        return None
    t = E._norm_port(tok, proto) if tok != "?" else "?"
    m = re.fullmatch(r"= (\d+)", t or "")
    if m:
        return int(m.group(1)), int(m.group(1))
    m = re.fullmatch(r"(\d+):(\d+)", t or "")
    if m:
        return int(m.group(1)), int(m.group(2))
    return "?"


def covers_port(s, r, proto):
    if s is None:
        return True
    if r is None:
        return False                                   # S restricts the port, R matches every port
    sr, rr = _range(s, proto), _range(r, proto)
    if sr == "?" or rr == "?":
        return None
    return sr[0] <= rr[0] and rr[1] <= sr[1]


def covers_iface(s, r_iface, ctx):
    """Does S's interface certainly include the interface R_IFACE (a device; None = every interface)? S may name one
    interface (`iface`) or several (`ifaces`, the changed rule as coverer in gc_preview)."""
    if s.get("ifaces") is None and s["iface"] is None:
        return True
    if r_iface is None:                                # R acts on every interface: only an S without interface covers
        return False if not s.get("iface_not") else None
    groups = set((ctx.get("groups") or {}).get(r_iface) or [])
    if s.get("ifaces") is not None:
        return r_iface in s["ifaces"] or bool(groups & set(s["ifaces"]))
    hit = s["iface"] == r_iface or s["iface"] in groups
    if s["iface_not"]:
        return not hit
    if hit:
        return True
    return False if s["iface"] in (ctx.get("known_ifaces") or ()) or not ctx.get("known_ifaces") else None


def _r_ifaces(r):
    """R's interfaces: `ifaces` (None = every interface) when given, else the single `iface` (alpha form)."""
    return r["ifaces"] if "ifaces" in r else [r.get("iface")]


def covers_dir(s_dir, r_dir):
    """S (None = both directions) matches every packet of R (None = both directions)?"""
    return s_dir is None or (r_dir is not None and s_dir == r_dir)


def covers(s, r, ctx):
    """True: S certainly matches every packet R matches; False: certainly not; None: not decidable from the text.
    0.1.41: R may be outbound or both directions (`dir`, default in) and act on several or every interface."""
    if not covers_dir(s["dir"], r.get("dir", "in")) or (s["af"] is not None and s["af"] != r.get("af", "inet")):
        return False                                   # B5.8: another address family never matches (af None = both)
    ifaces = _r_ifaces(r)
    parts = [covers_iface(s, i, ctx) for i in (ifaces if ifaces is not None else [None])]
    for p in r["protos"]:
        if s["proto"] is None:
            ok = True
        elif s["proto"].startswith("{"):
            ok = p is not None and p in s["proto"].strip("{} ").split()
        else:
            ok = p is not None and s["proto"] == p
        parts.append(ok)
        parts.append(covers_port(s["sport"], r["sport"], p))
        parts.append(covers_port(s["dport"], r["dport"], p))
    parts += [covers_addr(s["src"], r["src"], ctx), covers_addr(s["dst"], r["dst"], ctx)]
    if s["narrow"]:
        parts.append(None)
    if False in parts:
        return False
    return None if None in parts else True


def rule_from_expected(exp):
    """The changed rule as the shadow check sees it (from gc_effect.expected)."""
    return {"decision": "pass" if exp["action"].startswith("pass") else "block", "quick": exp["quick"], "af": exp.get("af", "inet"),
            "iface": exp["iface"], "ifaces": exp["ifaces"] if "ifaces" in exp else [exp["iface"]],
            "dir": exp.get("dir", "in"), "protos": E._line_protos(exp["proto"]), "src": exp["src"], "sport": exp["sport"],
            "dst": exp["dst"], "dport": exp["dport"]}


def find(r, pf_lines, earlier, later, ctx, own_label=None):
    """First certain shadow among the given line indexes. `earlier`/`later`: iterables of indexes into pf_lines.
    `own_label`: lines of the changed rule itself (its current version, for a `set`) are never a shadow of it.
    Returns {"shadow": {...} | None, "undecided": [...]} (undecided = rules with another decision that may cover R)."""
    undecided = []
    own = set(label_index(pf_lines).get(own_label) or []) if own_label else set()
    cands = [(i, "earlier") for i in earlier if i not in own] + \
        ([(i, "later") for i in later if i not in own] if not r["quick"] else [])
    for i, where in cands:
        s = parse_any(pf_lines[i])
        if s is None or s["decision"] == r["decision"]:
            continue
        if where == "earlier" and not s["quick"]:
            continue                                   # an earlier non-quick rule is overridden by R (quick or last)
        c = covers(s, r, ctx)
        if c is True:
            return {"shadow": {"index": i, "position": where, "line": s["raw"][:300], "label": s["label"],
                               "decision": s["decision"], "quick": s["quick"]}, "undecided": undecided[:10]}
        if c is None:
            undecided.append({"index": i, "position": where, "line": s["raw"][:200]})
    return {"shadow": None, "undecided": undecided[:10]}


# ------------------------------------------------------------------ positions

_UUID_LABEL = re.compile(r'label "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"')


def label_index(pf_lines):
    idx = {}
    for i, l in enumerate(pf_lines):
        m = _UUID_LABEL.search(l)
        if m:
            idx.setdefault(m.group(1), []).append(i)
    return idx


def predicted_position(sequence, rules_cfg, pf_lines, priority=400000, exclude=None):
    """BEFORE apply: where would a rule with this sequence and priority (one interface: 400000, floating: 200000) be loaded?
    OPNsense registers MVC rules by (priority, sequence, uuid). Returns (earlier, later, detail) as index lists, or
    (None, None, detail) when the position cannot be told (no MVC rule of the ruleset is loaded to anchor on)."""
    idx = label_index(pf_lines)
    try:
        seq = int(sequence)
    except (TypeError, ValueError):
        return None, None, {"reason": f"sequence {sequence!r} is not a number"}
    before, after, ties = [], [], []
    for r in rules_cfg:
        if r.get("uuid") == exclude or r.get("uuid") not in idx:
            continue
        try:
            key = (int(r.get("priority")), int(r.get("sequence") or 0))
        except (TypeError, ValueError):
            continue
        if key < (priority, seq):
            before.append(r["uuid"])
        elif key > (priority, seq):
            after.append(r["uuid"])
        else:
            ties.append(r["uuid"])                     # same priority + sequence: ordered by uuid, not knowable yet
    last_before = max((max(idx[u]) for u in before), default=None)
    first_after = min((min(idx[u]) for u in after + ties), default=None)
    n = len(pf_lines)
    if last_before is not None:
        earlier = list(range(0, last_before + 1))
    elif first_after is not None:
        earlier = list(range(0, first_after))
    else:
        return None, None, {"reason": "no MVC rule loaded to anchor the position on"}
    later = list(range(min((min(idx[u]) for u in after), default=n), n))
    return earlier, later, {"after_rule": max(before, key=lambda u: max(idx[u]), default=None),
                            "before_rule": min(after, key=lambda u: min(idx[u]), default=None),
                            "same_sequence": ties}


def actual_position(label, pf_lines):
    idx = label_index(pf_lines).get(label)
    if not idx:
        return None, None
    return list(range(0, min(idx))), list(range(max(idx) + 1, len(pf_lines)))


# ------------------------------------------------------------------ live context

def parse_ifconfig(text):
    """`ifconfig -a` -> {"networks": {dev: cidr}, "addresses": {dev: [ip]}, "groups": {dev: [...]}, "known_ifaces"}."""
    ctx = {"networks": {}, "addresses": {}, "groups": {}, "known_ifaces": set()}
    dev = None
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_.]+): flags=", line)
        if m:
            dev = m.group(1)
            ctx["known_ifaces"].add(dev)
            continue
        if dev is None:
            continue
        m = re.match(r"^\s+inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)", line)
        if m:
            ctx["addresses"].setdefault(dev, []).append(m.group(1))
            if dev not in ctx["networks"]:
                plen = bin(int(m.group(2), 16)).count("1")
                ctx["networks"][dev] = str(ipaddress.ip_network(f"{m.group(1)}/{plen}", strict=False))
        # 0.1.42: global/ULA IPv6 networks per device (link-local fe80::/10 left out) - `networks6` {dev: [cidr]}
        m = re.match(r"^\s+inet6 ([0-9a-fA-F:]+)(?:%\S+)? prefixlen (\d+)", line)
        if m and not m.group(1).lower().startswith("fe80"):
            try:
                n6 = str(ipaddress.ip_network(f"{m.group(1)}/{m.group(2)}", strict=False))
                ctx.setdefault("networks6", {}).setdefault(dev, [])
                if n6 not in ctx["networks6"][dev]:
                    ctx["networks6"][dev].append(n6)
            except ValueError:
                pass
        m = re.match(r"^\s+groups: (.*)$", line)
        if m:
            ctx["groups"][dev] = m.group(1).split()
            for g in ctx["groups"][dev]:
                ctx["known_ifaces"].add(g)
    return ctx


def context():
    import gc_common as C
    return parse_ifconfig(C.sh("/sbin/ifconfig", "-a").stdout)


def describe_parts(shadow, rules_by_uuid):
    """0.1.15: the shadowing rule as fields (OPNexus words the message in the user's language)."""
    lab = shadow.get("label") or ""
    r = rules_by_uuid.get(lab)
    if r is not None:
        iface = r.get("interface") or ""
        return {"kind": "rule", "uuid": lab, "description": r.get("description") or "", "sequence": r.get("sequence"),
                "interface": "" if not iface or "," in iface else iface, "floating": not iface or "," in iface}
    return {"kind": "automatic_or_legacy", "line": shadow["line"][:160]}


def describe(shadow, rules_by_uuid):
    """Human-readable (English) name of the shadowing rule: MVC description, or the pf line for automatic/legacy rules."""
    p = describe_parts(shadow, rules_by_uuid)
    if p["kind"] == "rule":
        return f"rule '{p['description'] or p['uuid']}' (sequence {p['sequence']}, " \
               f"{'floating' if p['floating'] else p['interface']})"
    return f"automatic or legacy rule `{p['line']}`"
