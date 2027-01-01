"""The management check judges packets with ``engine.Verdicts`` (no steps, remembered field results). It must say exactly what
``eval_leg`` says: compared here over many generated rule sets, with every kind of "unknown" a field can give."""
import ipaddress
import random

from app.services.rule_analysis.context import Context, IfInfo
from app.services.rule_analysis.engine import Query, Verdicts, eval_leg
from app.services.rule_analysis.model import Endpoint, NormRule

ip, net = ipaddress.ip_address, ipaddress.ip_network
ADDRESSES = ["10.0.0.5", "10.0.0.1", "198.18.1.7", "192.0.2.9", "203.0.113.57", "2001:db8::5", "2001:db8:1::1"]
ITEMS = ["any", "10.0.0.0/24", "10.0.0.5", "198.18.1.1-198.18.1.9", "192.0.2.0/24", "2001:db8::/64", "lan", "lanip", "wanip", "(self)",
         "opt1", "__lan_network", "admins", "nested", "cycle", "excl", "fqdn", "nothing_of_that_name"]
PORTS = ["", "any", "443", "22", "80-443", "https", "web", "webnest", "notaport", "addresses", "1024-65535", "2000-3000"]
NAMES = ["lan", "wan", "opt1", "inner", "openvpn", "unknown_group"]


def context(rng) -> Context:
    interfaces = {
        "lan": IfInfo("lan", "em0", "LAN", nets=[net("10.0.0.0/24"), net("2001:db8::/64")], addrs=[ip("10.0.0.1")], vips=[ip("10.0.0.2")]),
        "wan": IfInfo("wan", "em1", "WAN", nets=[net("203.0.113.0/24")], addrs=[ip("203.0.113.57")], has_gateway=True),
        "opt1": IfInfo("opt1", "em2", "DMZ", nets=[net("198.18.1.0/24")], addrs=[ip("198.18.1.1")]),
    }
    alias = lambda kind, content: {"type": kind, "content": content}
    aliases = {"admins": alias("host", "10.0.0.5\n192.0.2.9"), "nested": alias("network", "admins\n198.18.1.0/24"),
               "cycle": alias("host", "cycle"), "excl": alias("network", "10.0.0.0/8\n!10.0.0.5"), "fqdn": alias("host", "host.example.org"),
               "web": alias("port", "80\n443"), "webnest": alias("port", "web\n8443"), "addresses": alias("host", "10.0.0.1")}
    return Context(rows=[], pf=None, interfaces=interfaces, port_forwards=[], aliases=aliases,
                   groups=rng.choice([None, {"inner": {"lan", "opt1"}, "openvpn": set()}]),
                   refs=rng.choice([{}, {"10.0.0.5": ["admins", "lan"], "192.0.2.9": None}]))


def endpoint(rng) -> Endpoint:
    if rng.random() < 0.4:
        return Endpoint("any")
    items = rng.sample(ITEMS, rng.choice([1, 1, 1, 2, 3]))
    return Endpoint(",".join(items), rng.random() < 0.2, items)


def rule(rng, n) -> NormRule:
    maybe = lambda value, p: value if rng.random() < p else ""
    return NormRule(
        uuid=str(n), label="", description="", order=(1, n), order_known=True, section="interface",
        enabled=rng.random() < 0.9, action=rng.choice(["pass", "pass", "block", "block", "reject", None]),
        quick=rng.choice([True, True, False, False, None]),
        interfaces=set(rng.sample(NAMES, rng.choice([0, 1, 1, 1, 2]))), if_not=rng.random() < 0.1,
        direction=rng.choice(["in", "in", "out", "any"]), af=rng.choice([{4}, {6}, {4, 6}, {4, 6}]),
        protos=rng.choice([None, None, {"6"}, {"17"}, {"1"}, {"6", "17"}]), src=endpoint(rng), dst=endpoint(rng),
        sport=maybe(rng.choice(PORTS), 0.2), dport=maybe(rng.choice(PORTS), 0.6),
        icmptypes=rng.choice([None, None, None, {"echoreq"}]), tag=maybe("t", 0.15), tagged=maybe("t", 0.1),
        received_on=maybe(rng.choice(["lan", "wan"]), 0.08), loaded=rng.choice([None, None, True, True, False]))


def query(rng) -> Query:
    src = ip(rng.choice(ADDRESSES))
    dst = ip(rng.choice([a for a in ADDRESSES if ip(a).version == src.version]))
    proto = rng.choice(["6", "6", "6", "17", "1", "47"])
    return Query(src=src, dst=dst, proto=proto, proto_label=proto, sport=rng.choice([None, None, 1234, 443]),
                 dport=rng.choice([443, 22, 80, 2500, None]), icmptype=rng.choice([None, "8"]) if proto == "1" else None)


def test_the_fast_verdict_says_exactly_what_the_full_evaluation_says():
    seen = set()
    for seed in range(1500):
        rng = random.Random(seed)
        ctx = context(rng)
        rules = [rule(rng, n) for n in range(rng.choice([0, 1, 3, 6, 12, 25, 60]))]
        fast = Verdicts(rules, ctx)          # one for all packets: what it remembers must not leak between them
        packets = [query(rng) for _ in range(6)]
        for q in packets * 2:
            direction, iface = rng.choice(["in", "in", "out"]), rng.choice(["lan", "wan", "opt1"])
            first = rng.choice([None, "lan"]) if direction == "out" else None
            full = eval_leg(rules, q, ctx, direction, iface, first_leg_iface=first)
            action, confidence, decisive = fast.leg(q, direction, iface, first_leg_iface=first)
            assert (action, confidence, decisive) == (full.action, full.confidence, full.decisive), (seed, direction, iface, q)
            seen.add((action, confidence, decisive is None))
    assert len(seen) >= 7, seen      # the generator reaches the different outcomes, not only "no rule matches"
