"""Guarded Change 0.1.18 (Beta 1.6): self-test of an OPNsense version the plugin was not tested on.

Until now every OPNsense update needed a new plugin (the effect proof must understand that version's `pfctl -sr`). The
self-test runs, on request, the same check the lab does with real captures: it adds a set of rules covering the forms
the effect proof reads, loads them, and verifies that every active line is parsed and matches its expected
representation; then it removes everything again. Passed -> this version counts as "supported by self-test" (shown
separately from "tested"); the result is bound to OPNsense version, FreeBSD kernel and plugin version.

The rules can never touch real traffic: every one has the source 192.0.2.250 or a destination in 192.0.2.0/24
(TEST-NET-1, documentation addresses), and none is any-to-any.
"""
import json
import os
import subprocess

import gc_common as C
import gc_effect as E
import gc_types as T

RESULT = os.path.join(C.JDIR, "selftest.json")
MARK = "GUARDED CHANGE SELFTEST"
ALIAS = "GC_SELFTEST"
SRC = "192.0.2.250/32"
CASES = {
    "tcp_443_log": dict(action="pass", protocol="TCP", destination_net="192.0.2.10", destination_port="443", log="1"),
    "tcpudp_53": dict(action="pass", protocol="TCP/UDP", destination_net="192.0.2.11", destination_port="53"),
    "alias_dst": dict(action="pass", protocol="TCP", destination_net=ALIAS, destination_port="18090"),
    "port_range": dict(action="pass", protocol="TCP", destination_net="192.0.2.12", destination_port="18100-18110"),
    "block_neg_dst": dict(action="block", protocol="TCP", destination_net="192.0.2.13", destination_not="1",
                          destination_port="18091"),
    "net_src_udp_123": dict(action="pass", protocol="UDP", source_net="@lan", destination_net="192.0.2.14",
                            destination_port="123"),
    "reject_22_log": dict(action="reject", protocol="TCP", destination_net="192.0.2.15", destination_port="22", log="1"),
    "udp_sport": dict(action="pass", protocol="UDP", source_port="5353", destination_net="192.0.2.16"),
    "icmp": dict(action="pass", protocol="ICMP", destination_net="192.0.2.17"),
    "ifip_dst": dict(action="pass", protocol="TCP", destination_net="@lanip", destination_port="18092"),
    "block_any_dst_net": dict(action="block", protocol="any", destination_net="192.0.2.0/28"),
    "tcp_80_neg_src_alias": dict(action="pass", protocol="TCP", source_net=ALIAS, source_not="1",
                                 destination_net="192.0.2.18", destination_port="80"),
    # 0.1.41: floating rules (no interface = every interface) and outbound rules
    "float_every_in_log": dict(interface="", action="block", protocol="TCP", destination_net="192.0.2.30",
                               destination_port="443", log="1"),
    "float_every_both_noproto": dict(interface="", direction="any", action="block", protocol="any",
                                     destination_net="192.0.2.36"),
    "out_block_log": dict(direction="out", action="block", protocol="TCP", destination_net="192.0.2.32",
                          destination_port="18087", log="1"),
    "float_every_out_pass_noquick": dict(interface="", direction="out", action="pass", protocol="TCP",
                                         destination_net="192.0.2.34", destination_port="18088", quick="0"),
}
ALIAS_PHP = ('require_once("legacy_bindings.inc"); use OPNsense\\Core\\Config; Config::getInstance()->lock(); '
             '$m=new OPNsense\\Firewall\\Alias(); '
             'if($argv[1]=="add"){ $n=$m->aliases->alias->add(); $n->setNodes(["enabled"=>"1","name"=>"' + ALIAS + '",'
             '"type"=>"host","content"=>"192.0.2.20\\n192.0.2.21","description"=>"' + MARK + '"]); } '
             'else { foreach($m->aliases->alias->iterateItems() as $u=>$a){ if((string)$a->name=="' + ALIAS + '"){ '
             '$m->aliases->alias->del($u);} } } '
             '$m->serializeToConfig(false,true); Config::getInstance()->save(); echo json_encode(["status"=>"ok"]);')


def _php(*args):
    return T.run_php("gc_rules.php", *args)


def _alias(mode):
    r = subprocess.run([C.PHP, "-r", ALIAS_PHP, mode], capture_output=True, text=True, timeout=T.PHP_TIMEOUT)
    return r.returncode == 0 and '"ok"' in r.stdout


def _reload():
    C.sh("/usr/local/sbin/configctl", "filter", "reload", timeout=120)
    C.sh("/usr/local/sbin/configctl", "filter", "refresh_aliases", timeout=120)


def _leftovers():
    rules = _own_rules()
    out = subprocess.run([C.PHP, "-r", 'require_once("legacy_bindings.inc"); $m=new OPNsense\\Firewall\\Alias(); '
                          'foreach($m->aliases->alias->iterateItems() as $u=>$a){ if((string)$a->name=="' + ALIAS + '") '
                          'echo "alias"; }'], capture_output=True, text=True, timeout=T.PHP_TIMEOUT).stdout
    return {"rules": rules, "alias": "alias" in out}


def _own_rules():
    """0.1.46 (review L5): exactly the rules this self-test writes - not every rule whose description mentions it."""
    ours = {f"{MARK} {name}" for name in CASES}
    rules = _php("dump").get("rules") or {}
    return [u for u, r in rules.items() if (r or {}).get("description") in ours]


def cleanup():
    for u in _own_rules():
        subprocess.run([C.PHP, "-r", 'require_once("legacy_bindings.inc"); use OPNsense\\Core\\Config; '
                        'Config::getInstance()->lock(); $m=new OPNsense\\Firewall\\Filter(); $m->rules->rule->del($argv[1]); '
                        '$m->serializeToConfig(false,true); Config::getInstance()->save();', u],
                       capture_output=True, text=True, timeout=T.PHP_TIMEOUT)
    _alias("del")
    _reload()
    left = _leftovers()
    return left


def run(iface_dev):
    """Add the rules on the logical interface of `iface_dev`, load, verify, remove. Returns the result (also stored)."""
    devs = T.logical_interfaces()
    names = [n for n, d in devs.items() if d == iface_dev]
    if len(names) != 1:
        raise T.Refused("bad_request", f"interface {iface_dev!r} is not exactly one configured interface")
    lname = names[0]
    refused = C.selftest_admissible(C.opnsense_version())        # 0.1.46: never a new or an old series
    if refused:
        raise T.Refused("unsupported_firewall", refused)
    if C.firmware_busy():
        raise T.Refused("firmware_busy", "OPNsense is installing or updating packages; try again when it is done")
    pending = T.pending_unapplied()                              # 0.1.46: the reload below would activate them
    if pending:
        raise T.Refused("pending_changes", "changes saved on the firewall but not applied yet would be activated by the "
                        "self-test: " + "; ".join(pending) + " - apply or revert them in OPNsense first", problems=pending)
    leftover = _leftovers()
    if leftover["rules"] or leftover["alias"]:
        cleanup()
    cases, uuids = {}, {}
    try:
        if not _alias("add"):
            raise RuntimeError("self-test alias could not be created")
        for name, c in CASES.items():
            rule = {"enabled": "1", "quick": "1", "interface": lname, "direction": "in", "ipprotocol": "inet",
                    "log": "0", "statetype": "keep", "source_net": SRC, "sequence": "65000",
                    "description": f"{MARK} {name}"}
            rule.update({k: (v.replace("@lanip", lname + "ip").replace("@lan", lname) if isinstance(v, str) else v)
                         for k, v in c.items()})
            r = _php("add", json.dumps(rule))
            if r.get("status") != "ok":
                raise RuntimeError(f"{name}: OPNsense refused the rule: {r}")
            uuids[name] = r["uuid"]
            cases[name] = {"rule": r["rule"]}
        _reload()
        pf = C.sh("/sbin/pfctl", "-P", "-sr").stdout.splitlines()
        for name, u in uuids.items():
            lines = [l for l in pf if f'label "{u}"' in l]
            post = cases[name]["rule"]
            try:
                exp = E.expected(post, iface_dev, devs)
                parsed = [E.parse(l) for l in lines]
                diffs = E.compare_lines(exp, parsed) if parsed and all(parsed) else [{"parse": "line not recognised"}]
                ok = bool(lines) and not any(diffs)
            except E.NotProvable as e:
                diffs, ok = [{"not_provable": str(e)}], False
            cases[name].update(pf_lines=lines[:4], ok=ok, differences=[d for d in diffs if d][:4])
            cases[name].pop("rule", None)
    finally:
        left = cleanup()
    passed = bool(cases) and len(cases) == len(CASES) and all(c.get("ok") for c in cases.values()) and \
        not left["rules"] and not left["alias"]
    res = {"opnsense_version": C.opnsense_version(), "freebsd_version": C.freebsd_version(),
           "plugin_version": C.PLUGIN_VERSION, "passed": passed, "t": round(C.now(), 3), "interface": iface_dev,
           "forms": len(CASES), "forms_ok": sum(1 for c in cases.values() if c.get("ok")), "cases": cases,
           "cleanup_left": left}
    C.write_json_atomic(RESULT, res)
    if left["rules"] or left["alias"]:
        C.alert("selftest", "selftest_cleanup_incomplete", left=left)
    C.log("selftest", passed=passed, forms_ok=res["forms_ok"], version=res["opnsense_version"])
    return res


def stored():
    try:
        with open(RESULT) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def valid_for(ver, fbsd):
    """The stored result counts only for exactly this OPNsense version, kernel and plugin version."""
    r = stored()
    return bool(r and r.get("passed") and r.get("opnsense_version") == ver and r.get("freebsd_version") == fbsd
                and r.get("plugin_version") == C.PLUGIN_VERSION)
