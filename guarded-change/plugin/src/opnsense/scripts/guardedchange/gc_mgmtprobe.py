"""Guarded Change management probe (0.1.23, Beta 2.4).

OPNexus asks over a NEW connection (every request of OPNexus opens one; through the management overlay the hub's
proxy opens one per request). The API controller passes the peer address and port of THIS request as the web
server saw them (never taken from the request body). The probe finds the pf state of exactly this connection
(`pfctl -ss -vv`, "<self>:<server port> <- <peer>:<peer port>") and its age:

  created_after_apply  the state was created after Guarded Change applied the change, i.e. this management connection
                       was admitted by the NEW ruleset over the NEW routes / tunnel - not an old connection that a
                       change blocking new connections would let live on.

For an operation that changes the management path (gc_types.management_gate) the firewall accepts a confirmation
only after such a probe (gc_guard.cmd_confirm). The result is recorded in the journal.
"""
import ipaddress
import re

import gc_common as C

# pfctl prints IPv4 as addr:port and IPv6 as addr[port] (0.1.49: the IPv6 form was not read)
_END = r"(\S+?)(?::(\d+)|\[(\d+)\])(?: \(\S+\))?"
HEAD = re.compile(r"^\S+ tcp " + _END + r" <- " + _END + r"\s+(\S+)\s*$")
AGE = re.compile(r"\bage (\d+):(\d\d):(\d\d)\b")
RULE = re.compile(r"\brule (\d+)\b")
RLABEL = re.compile(r"\brlabel (\S+?),?(?:\s|$)")


def parse_verbose(text):
    """`pfctl -ss -vv` -> TCP states with local/peer address and port, state, age in seconds, rule, rlabel."""
    out, cur = [], None
    for line in text.splitlines():
        if not line[:1].isspace():                       # a state header; detail lines are indented
            m = HEAD.match(line.strip())
            cur = {"local": m.group(1), "lport": int(m.group(2) or m.group(3)), "peer": m.group(4),
                   "pport": int(m.group(5) or m.group(6)), "st": m.group(7), "age_s": None, "rule": None,
                   "rlabel": None} if m else None
            if cur:
                out.append(cur)
            continue
        if cur is None:
            continue
        a = AGE.search(line)
        if a and cur["age_s"] is None:
            cur["age_s"] = int(a.group(1)) * 3600 + int(a.group(2)) * 60 + int(a.group(3))
        r = RULE.search(line)
        if r and cur["rule"] is None:
            cur["rule"] = int(r.group(1))
        lb = RLABEL.search(line)
        if lb and cur["rlabel"] is None:
            cur["rlabel"] = lb.group(1)
    return out


def norm_addr(a):
    """One spelling per address: no zone, an IPv4-mapped IPv6 address as IPv4."""
    try:
        ip = ipaddress.ip_address(str(a).split("%")[0])
    except ValueError:
        return a
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def find_state(states, peer, pport, lport):
    peer = norm_addr(peer)
    hits = [s for s in states if norm_addr(s["peer"]) == peer and s["pport"] == pport and s["lport"] == lport]
    return hits[0] if len(hits) == 1 else None


def evaluate(state, applied_at, now):
    """True only if the state certainly began after the change: pf reports whole seconds (truncated), so the
    creation lies in (now - age - 1, now - age]; it must not reach back before applied_at."""
    if state is None or state.get("age_s") is None or not applied_at:
        return None
    return now - state["age_s"] - 1 >= applied_at


def probe(peer, pport, lport, applied_at=None):
    peer = str(peer or "").split("%")[0]
    if not re.match(r"^[0-9a-fA-F.:]{3,45}$", peer) or not (0 < int(pport or 0) < 65536) or \
            not (0 < int(lport or 0) < 65536):
        return {"ok": False, "why": "peer address/port of this request unknown"}
    now = C.now()
    states = parse_verbose(C.sh("/sbin/pfctl", "-ss", "-vv").stdout)
    st = find_state(states, peer, int(pport), int(lport))
    res = {"peer": f"{peer}:{pport}", "server_port": int(lport), "t": round(now, 3), "state": st,
           "applied_at": applied_at, "since_apply_s": round(now - applied_at, 1) if applied_at else None,
           "created_after_apply": evaluate(st, applied_at, now)}
    res["ok"] = st is not None
    if st is None:
        res["why"] = "no pf state for this connection found"
    return res
