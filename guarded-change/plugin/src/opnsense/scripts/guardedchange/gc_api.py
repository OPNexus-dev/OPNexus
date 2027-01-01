#!/usr/local/bin/python3
"""configd entry point of the Guarded Change API (actions_guardedchange.conf): gc_api.py <action> [<base64url JSON>]

Always exits 0 and prints exactly one JSON object; {"status": "refused"|"failed", "code", "detail"} on refusal.
The authenticated OPNsense API (ServiceController.php, ACL page-guardedchange) is the only caller besides root.
"""
import base64
import json
import re
import os
import sys
import traceback

sys.dont_write_bytecode = True       # no __pycache__ next to the package files (pkg delete must leave nothing)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402

ACTIONS = {"info", "preflight", "probe_start", "probe_result", "arm", "apply", "confirm", "abort", "ack", "resolve", "status",
           "list", "alerts", "lockcheck", "verify", "selftest", "objects", "mgmtprobe", "testip", "preview"}


def interfaces():
    """0.1.39: the assigned interfaces for the source-interface choice: device, name, description, the live IPv4/IPv6
    address (ifconfig, not only the configuration) and whether it can be a test source at all (enabled, own IPv4,
    not a bridge member - the pre-check decides for good). Read-only."""
    import gc_preflight as PF
    import gc_types as T
    r = T.run_php("gc_interfaces.php", "list")
    bridged = set()
    for br in PF.sh("/sbin/ifconfig", "-g", "bridge").split():
        bridged |= set(re.findall(r"member: (\S+) ", PF.sh("/sbin/ifconfig", br)))
    out = []
    for i in r.get("interfaces") or []:
        dev = i.get("device") or ""
        if not re.match(r"^[a-z][a-z0-9_.]{1,30}$", dev):
            continue
        inet, inet6 = PF.iface_inet(dev), PF.iface_inet6(dev)
        why = ("disabled" if i.get("enable") != "1" else "no IPv4 address" if not inet else
               "bridge member" if dev in bridged else None)
        out.append({"name": i.get("name"), "device": dev, "descr": i.get("descr") or "", "inet": inet, "inet6": inet6,
                    "usable": why is None, "why": why})
    return out


def decode(arg):
    if not arg:
        return {}
    raw = base64.urlsafe_b64decode(arg + "=" * (-len(arg) % 4))
    if len(raw) > 64 * 1024:
        raise G.Refused("bad_request", "payload too large")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise G.Refused("bad_request", "payload must be a JSON object")
    return data


def need_op(p):
    op_id = p.get("op_id", "")
    if not C.OP_ID_RE.match(op_id):
        raise G.Refused("bad_request", "op_id must be a lowercase UUID")
    if not os.path.exists(G.jpath(op_id)):
        raise G.Refused("unknown_operation", "no such operation on this firewall")
    return op_id


def handle(action, p):
    if action == "info":
        cap = C.capability()
        journals = G.all_journals()                  # 0.1.46: read once (was twice; the history grows)
        cap["open_operations"] = [G.status_view(d) for d in journals if d.get("state") not in G.FINAL]
        cap["needs_attention"] = [d["op_id"] for d in journals if d.get("state") in ("conflict", "neutralized", "failed", "unreadable")
                                  and not d.get("acks")]
        cap["live_alarms"] = G.live_alarms()  # 0.1.46: computed now - a full disk leaves no room for journal or alarm
        return cap
    if action == "preflight":
        import gc_preflight
        level = p.get("level") or "full"
        if level not in G.LEVELS:
            raise G.Refused("bad_request", "level must be 'full' or 'basic'")
        if level == "basic":
            return gc_preflight.run_basic()
        res = gc_preflight.run(p.get("iface", ""), p.get("test_ip"), "inet" if p.get("family", "inet") == "inet" else "inet6")
        pb = gc_preflight.protection_blockers()          # 0.1.49: "tests impossible" is not "protection impossible"
        res["basic"] = {"supported": not pb, "blockers": pb}
        return res
    if action == "probe_start":
        import gc_probe
        C.ensure_dirs()
        os.makedirs(gc_probe.JOBS, mode=0o700, exist_ok=True)
        tmp = os.path.join(gc_probe.JOBS, f"incoming-{os.getpid()}.json")
        C.write_json_atomic(tmp, p)
        try:
            return gc_probe.cmd_start(tmp)
        finally:
            os.remove(tmp)
    if action == "probe_result":
        import gc_probe
        return gc_probe.cmd_result(p.get("job_id", ""), p.get("wait", 0))
    if action == "arm":
        return {"operation": G.cmd_arm(p)}
    if action == "apply":
        return {"operation": G.cmd_apply(need_op(p), p.get("token", ""))}
    if action == "confirm":
        return {"operation": G.cmd_confirm(need_op(p), p.get("token", ""), p.get("ruleset_fingerprint", ""))}
    if action == "abort":
        return {"operation": G.cmd_abort(need_op(p), p.get("token", ""), str(p.get("reason", ""))[:200])}
    if action == "ack":
        return {"operation": G.cmd_ack(need_op(p), p.get("token", ""), str(p.get("note", ""))[:500])}
    if action == "resolve":
        return G.cmd_resolve(need_op(p), p.get("token", ""), str(p.get("note", ""))[:500])
    if action == "status":
        return {"operation": G.status_view(G.read(need_op(p)))}
    if action == "list":
        js = sorted(G.all_journals(), key=lambda d: d.get("created", 0), reverse=True)[:50]
        return {"operations": [{**{k: d.get(k) for k in ("op_id", "state", "created", "deadline_ts", "finished_at", "uuid",
                                                          "rollback_reason")}, "level": G.level_of(d)} for d in js]}
    if action == "alerts":
        if str(p.get("after_seq", "")).strip() != "" or p.get("stream"):
            try:
                after = int(p.get("after_seq") or 0)
            except ValueError:
                raise G.Refused("bad_request", "after_seq must be an integer")
            stream = str(p.get("stream") or "")
            if stream and not re.fullmatch(r"[0-9a-f]{32}", stream):
                raise G.Refused("bad_request", "stream")
            return C.alerts_after(after, stream or None)
        try:
            since = float(p.get("since", 0) or 0)                   # pre-0.1.7 form, kept for compatibility
        except ValueError:
            raise G.Refused("bad_request", "since must be a number")
        # 0.1.11: tolerant of broken lines; an unreadable line has no time and is always listed
        return {"alerts": [a for a in C.alerts_tail(200)
                           if a.get("alert") == "alert_line_unreadable" and a.get("seq") is None or (a.get("t") or 0) > since]}
    if action == "verify":
        op = p.get("op_id") or None
        if op is not None:
            op = need_op(p)
        return G.cmd_verify(op)
    if action == "selftest":
        # 0.1.18 (Beta 1.6): never while an operation is open; under the guard lock (no arm can start meanwhile)
        import gc_selftest
        with C.FileLock(G.GUARD_LOCK, timeout=G.LOCK_TIMEOUT):
            if G.open_ops():
                raise G.Refused("operation_open", "a Guarded Change operation is open; the self-test waits until it ended")
            return {"selftest": gc_selftest.run(str(p.get("iface", "")))}
    if action == "mgmtprobe":
        # 0.1.23 (Beta 2.4): peer address/port come from the API controller (the web server's view of THIS request)
        import gc_mgmtprobe
        op = p.get("op_id") or None
        if op is not None:
            op = need_op(p)
        return G.cmd_mgmtprobe(op, str(p.get("peer_addr", "")), p.get("peer_port", 0), p.get("server_port", 0))
    if action == "testip":
        # 0.1.25: free addresses of the source network for the test client (read-only, one ARP/ping per candidate)
        import gc_testip
        dev = str(p.get("iface", ""))
        if not re.match(r"^[A-Za-z0-9_.]{1,40}$", dev):
            raise G.Refused("bad_request", "iface: a device name")
        avoid = [a for a in (p.get("avoid") or []) if isinstance(a, str) and re.match(r"^\d+\.\d+\.\d+\.\d+$", a)][:200]
        if p.get("family") == "inet6":                    # 0.1.35: IPv6 test client
            avoid6 = [a for a in (p.get("avoid") or []) if isinstance(a, str) and re.match(r"^[0-9a-f:]{2,39}$", a)][:200]
            return {"suggestion": gc_testip.suggest6(dev, avoid6)}
        return {"suggestion": gc_testip.suggest(dev, avoid)}
    if action == "preview":
        # 0.1.30 (B5.6): impact preview of a change - read-only (ruleset, rule model, state table), nothing is written
        import gc_preview
        dev = str(p.get("iface", ""))
        if not re.match(r"^[A-Za-z0-9_.]{1,40}$", dev):
            raise G.Refused("bad_request", "iface: a device name")
        tip = str(p.get("test_ip") or "")
        ch = p.get("change")
        if not isinstance(ch, dict) or not ch:
            raise G.Refused("bad_request", "change missing")
        return {"preview": gc_preview.run(ch, dev, tip if re.match(r"^\d+\.\d+\.\d+\.\d+$", tip) else None)}
    if action == "objects":
        # 0.1.21 (Beta 2.2): read-only list of what the newer change types work on (no keys, no secrets)
        import gc_type_wireguard
        return {"wireguard": gc_type_wireguard.objects(), "interfaces": interfaces()}
    if action == "lockcheck":
        return G.cmd_lockcheck(p.get("uuid", ""))
    raise G.Refused("bad_request", "unknown action")


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        if action not in ACTIONS:
            raise G.Refused("bad_request", "unknown action")
        res = handle(action, decode(sys.argv[2] if len(sys.argv) > 2 else ""))
        out = {"status": res.pop("status", "ok") if isinstance(res, dict) else "ok", **res}
    except G.Refused as e:
        C.log("api.refused", action=action, code=e.code, detail=e.detail)
        out = {"status": "refused", "code": e.code, "detail": e.detail, **e.kv}
    except Exception as e:  # noqa: BLE001 - never an empty answer
        C.log("api.error", action=action, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
        out = {"status": "failed", "code": "internal_error", "detail": f"{type(e).__name__}: {e}"[:400]}
    print(json.dumps(out, default=str))


if __name__ == "__main__":
    main()
