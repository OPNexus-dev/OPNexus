"""Guarded Change 0.1.57: would this loaded rule match this connection? Used by the rollbacks that end connections.

A rollback ends the connections of the window that the restored ruleset would not have allowed. Before 0.1.57 the alias
rollback ended every window connection of a removed address as soon as ANY block rule used the alias (an ICMP rule cost
a TCP session), and the rule rollback could not read a rule with an alias and ended nothing.

`matches()` compares one concrete connection with one line of `pfctl -sr` and answers True, False or None (not
decidable: an unknown table, a match condition like `tagged`, a port operator, ...). The callers treat None like "would
be blocked": a dropped connection is opened again, a connection that stays open past a block is not noticed.
Tables (aliases) are read from pf, so their contents count, also negated ones.
"""
import ipaddress
import re

import gc_common as C
import gc_shadow as SH

YOUNG = 4            # s: states this young before the write cannot be told from window states by their age afterwards
KEEP_MAX = 2000      # states remembered in the journal at most

_TABLE = re.compile(r"<([A-Za-z0-9_]+)(?::\d+)?>")


# ------------------------------------------------------------------ what the rule text refers to

class Table:
    """Entries of a pf table; the most specific entry decides, `!` entries exclude."""
    def __init__(self, entries):
        self.nets = {}
        for e in entries:
            neg = e.startswith("!")
            n = ipaddress.ip_network(e.lstrip("! ").strip(), strict=False)
            self.nets.setdefault((n.version, n.prefixlen), {})[int(n.network_address)] = not neg
        self.lens = sorted(self.nets, reverse=True)

    def __contains__(self, ip):
        bits = ip.max_prefixlen
        for version, plen in self.lens:
            if version == ip.version:
                hit = self.nets[(version, plen)].get(int(ip) >> (bits - plen) << (bits - plen))
                if hit is not None:
                    return hit
        return False


def load_tables(rule_lines):
    """{name: Table} of the tables the lines name; a table that cannot be read is left out (= not decidable)."""
    out = {}
    for name in sorted({m for l in rule_lines for m in _TABLE.findall(l)}):
        r = C.sh("/sbin/pfctl", "-t", name, "-T", "show")
        if r.returncode != 0:
            continue
        try:
            out[name] = Table([l.strip() for l in r.stdout.splitlines() if l.strip()])
        except ValueError:
            pass
    return out


def interface_addresses(text):
    """`ifconfig -a` -> {device: [ip_interface]}, every address of every device (gc_shadow's context keeps only the
    first IPv4 network, which is not enough to say "certainly not in this network"). A line that cannot be read: {} (then
    nothing that depends on own addresses is decidable)."""
    out, dev = {}, None
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_.]+): flags=", line)
        if m:
            dev = m.group(1)
            out[dev] = []
            continue
        m = re.match(r"^\s+inet6? ([0-9a-fA-F:.]+)(?:%\S+)?(?: --> \S+)? (?:netmask|prefixlen) (\S+)", line)
        if m and dev:
            try:
                plen = bin(int(m.group(2), 16)).count("1") if m.group(2).startswith("0x") else m.group(2)
                out[dev].append(ipaddress.ip_interface(f"{m.group(1)}/{plen}"))
            except ValueError:
                return {}
    return out


def context():
    text = C.sh("/sbin/ifconfig", "-a").stdout
    return dict(SH.parse_ifconfig(text), ifaddrs=interface_addresses(text))


# ------------------------------------------------------------------ one connection, one rule line

def _ip(s):
    try:
        return ipaddress.ip_address((s or "").split("%")[0])
    except ValueError:
        return None


def _addr(tok, ip, ctx, tables):
    if tok == "any":
        return True
    if ip is None or tok is None:
        return None
    if tok.startswith("! "):
        r = _addr(tok[2:], ip, ctx, tables)
        return None if r is None else not r
    m = _TABLE.fullmatch(tok)
    if m:
        return ip in tables[m.group(1)] if m.group(1) in tables else None
    own = ctx.get("ifaddrs") or {}
    if tok in ("(self)", "self"):
        return any(ip == a.ip for l in own.values() for a in l) if own else None
    m = re.fullmatch(r"\(([A-Za-z0-9_.]+)(:network)?\)", tok)
    if m:
        if m.group(1) not in own:                              # an interface group or a device that is gone
            return None
        return any(ip in a.network if m.group(2) else ip == a.ip for a in own[m.group(1)])
    try:
        net = ipaddress.ip_network(tok, strict=False)
    except ValueError:
        return None
    return ip.version == net.version and ip in net


def _port(tok, port, proto):
    if tok is None:
        return True
    rng = SH._range(tok, proto)
    if rng == "?" or port is None:
        return None
    return rng[0] <= int(port) <= rng[1]


def _iface(r, dev, ctx):
    if r["iface"] is None:
        return True
    if dev is None or not ctx.get("known_ifaces"):
        return None
    hit = SH.covers_iface(r, dev, ctx)
    if hit is None and dev in ctx["known_ifaces"] and any(r["iface"] in g for g in (ctx.get("groups") or {}).values()):
        return False                       # 0.1.58: a group that exists and that this device does not belong to
    return hit


def matches(r, st, ctx, tables):
    """Parsed rule line (gc_shadow.parse_any) against one state (gc_type_rule.parse_states). pf checks an outbound
    packet after NAT, so the outbound half of a connection is compared with its translated source."""
    src, sport = (st["src"], st["sport"]) if st["inbound"] or not st.get("nat_src") else st["nat_src"]
    sip, dip = _ip(src), _ip(st["dst"])
    ver = (sip or dip).version if (sip or dip) else None
    protos = None if r["proto"] is None else r["proto"].strip("{} ").split()
    parts = [r["dir"] is None or r["dir"] == ("in" if st["inbound"] else "out"),
             True if r["af"] is None else None if ver is None else r["af"] == ("inet" if ver == 4 else "inet6"),
             protos is None or st["proto"] in protos,
             _iface(r, st["origif"], ctx),
             _addr(r["src"], sip, ctx, tables), _addr(r["dst"], dip, ctx, tables),
             _port(r["sport"], sport, st["proto"]), _port(r["dport"], st["dport"], st["proto"]),
             None if r["narrow"] else True]
    return False if False in parts else None if None in parts else True


def may_match(rules, st, ctx, tables):
    """At least one of the parsed rules matches the connection or might (not decidable)."""
    return any(matches(r, st, ctx, tables) is not False for r in rules)


def parsed(rule_lines, decision=None):
    return [r for r in map(SH.parse_any, rule_lines) if r and decision in (None, r["decision"])]


# ------------------------------------------------------------------ connections of the window

def in_window(st, since_ts, now_ts, keep_ids=()):
    """Opened since the change was written? pf counts ages in whole seconds and `since_ts` is taken after the write,
    hence 2 s of tolerance; the states seen right before the write (`keep_ids`) are certainly older."""
    return st["age"] is not None and st["id"] not in keep_ids and (not since_ts or st["age"] <= now_ts - since_ts + 2)


def before_write(states_txt, parse, relevant):
    """Ids of the young states right before the write that a rollback could mistake for connections of the window."""
    young = [st for st in parse(states_txt) if st["id"] and st["age"] is not None and st["age"] <= YOUNG and relevant(st)]
    return [st["id"] for st in sorted(young, key=lambda s: s["age"])[:KEEP_MAX]]
