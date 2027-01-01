#!/usr/local/bin/python3
"""Guarded Change alpha: refuse configurations the injected test does not reproduce faithfully.

  gc_preflight.py --iface vtnet1_vlan10 --test-ip 198.18.102.199 [--family inet|inet6]

Sources: the LOADED ruleset (pfctl -vvsr / -sn, the runtime truth), /tmp/rules.debug and config.xml (global state
policy, IDS/IPS, HA sync), interface groups, bridges, CARP, ipfw and the processes that hold /dev/netmap.
Deliberately conservative: a rule is "relevant" when it can apply to the source interface (no `on` clause, the
interface itself or one of its groups); the exact packet match is not evaluated. Every check that cannot be
evaluated is itself a blocker (unknown never means supported).

Output: {"supported", "blockers", "warnings", "info", "coverage_fingerprint", "ruleset_fingerprint", "iface_cidr"}.

0.1.49: the checks of run() ask whether an injected TEST reproduces the real traffic. Level "basic" injects nothing;
run_basic() refuses only what makes the PROTECTION itself impossible (protection_blockers). The local rollback, the boot
hooks, the locks and the effect proof are the same for both levels.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys

sys.dont_write_bytecode = True       # no __pycache__ next to the package files (pkg delete must leave nothing)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gc_common as C  # noqa: E402


def sh(*c):
    return C.sh(*c).stdout


def iface_groups(iface):
    m = re.search(r"groups: (.*)", sh("/sbin/ifconfig", iface))
    return set(m.group(1).split()) if m else set()


def iface_inet6(iface):
    """B5.8: the first global or ULA IPv6 address of the interface as address/prefixlen (link-local never)."""
    for m in re.finditer(r"inet6 ([0-9a-f:]+) prefixlen (\d+)(?P<rest>.*)", sh("/sbin/ifconfig", iface, "inet6")):
        a = ipaddress.ip_address(m.group(1))
        if not a.is_link_local and "tentative" not in m.group("rest") and "deprecated" not in m.group("rest"):
            return f"{a}/{m.group(2)}"
    return None


def iface_inet(iface):
    out = sh("/sbin/ifconfig", iface, "inet")
    for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)(?: broadcast \S+)?(?P<rest>.*)", out):
        if "vhid" in m.group("rest"):
            continue                                  # a CARP VIP is not the interface's own address
        prefix = bin(int(m.group(2), 16)).count("1")
        return f"{m.group(1)}/{prefix}"
    return None


def on_clause(rule):
    m = re.search(r" on (\{[^}]*\}|\S+)", rule)
    if not m:
        return None                                   # no `on` -> every interface
    return set(m.group(1).strip("{} ").replace(",", " ").split())


def ids_config(cfg):
    """OPNsense IDS model (OPNsense/IDS/general): enabled, mode (pcap/netmap/divert; `ips` before 26.1), interfaces."""
    m = re.search(r"<IDS(?:\s[^>]*)?>(.*?)</IDS>", cfg, re.S)
    if not m:
        return {"present": False, "enabled": False, "ips": False, "mode": "", "interfaces": []}
    g = (re.search(r"<general>(.*?)</general>", m.group(1), re.S) or [None, ""])[1]

    def tag(t):
        mm = re.search(rf"<{t}>([^<]*)</{t}>", g)
        return mm.group(1).strip() if mm else ""
    mode = tag("mode").lower()
    return {"present": True, "enabled": tag("enabled") == "1", "mode": mode,
            "ips": mode in ("netmap", "divert") or tag("ips") == "1",
            "interfaces": [i for i in tag("interfaces").split(",") if i]}


def netmap_holders():
    """Processes with /dev/netmap open (inline IPS such as Suricata IPS mode or Zenarmor). None = cannot tell."""
    r = C.sh("/usr/bin/fstat", "/dev/netmap")
    if r.returncode != 0 and not r.stdout:
        return None
    holders = []
    for line in r.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3:
            holders.append({"user": parts[0], "cmd": parts[1], "pid": parts[2]})
    return holders


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True)
    ap.add_argument("--test-ip", default=None)
    ap.add_argument("--family", default="inet", choices=["inet", "inet6"])
    a = ap.parse_args()
    print(json.dumps(run(a.iface, a.test_ip, a.family)))


def run(iface, test_ip=None, family="inet"):
    res = {"iface": iface, "test_ip": test_ip, "family": family, "blockers": [], "warnings": [], "info": []}
    B, W, I = res["blockers"].append, res["warnings"].append, res["info"].append

    def guarded(name, fn):
        try:
            fn()
        except Exception as e:  # noqa: BLE001 - unknown is never "supported"
            B({"code": "check_failed", "check": name, "why": f"{type(e).__name__}: {e}"[:300]})

    if not re.match(r"^[a-z][a-z0-9_.]{1,30}$", iface or "") or C.sh("/sbin/ifconfig", iface).returncode != 0:
        B({"code": "iface_unknown", "why": f"interface {iface!r} does not exist"})
        return finish(res, {})
    names = {iface} | iface_groups(iface)
    I({"iface_and_groups": sorted(names)})
    cidr = iface_inet(iface)
    res["iface_cidr"] = cidr
    if not cidr:
        B({"code": "iface_no_ipv4", "why": "source interface has no IPv4 address of its own (needed also for IPv6: "
           "the divert reinjection names the interface by it)"})
    v6 = family == "inet6" or (test_ip and ":" in test_ip)
    if v6:
        # B5.8 (0.1.31): IPv6 test client (beta) - the injection path is the IPv4 one with the tun address family header;
        # every probe verdict still needs its evidence (state, egress, pflog), so a path that does not work is
        # INCONCLUSIVE, never a false PASS
        res["iface_cidr6"] = iface_inet6(iface)
        if not res["iface_cidr6"]:
            B({"code": "iface_no_ipv6", "why": "source interface has no global/ULA IPv6 address of its own"})
        W({"code": "ipv6_beta", "why": "IPv6 test client: beta (validated in the lab on 26.7.10p2 only)"})

    def check_test_ip():
        if not test_ip:
            return
        tip = ipaddress.ip_address(test_ip)
        if tip.version == 6:
            c6 = res.get("iface_cidr6")
            if c6 and tip not in ipaddress.ip_interface(c6).network:
                B({"code": "test_ip_not_in_iface_net", "why": f"{tip} not in {ipaddress.ip_interface(c6).network}"})
            if test_ip in [a.split("%")[0] for a in re.findall(r"inet6 (\S+)", sh("/sbin/ifconfig", "-a", "inet6"))]:
                B({"code": "test_ip_is_local", "why": f"{tip} is an address of this firewall"})
            nd = sh("/usr/sbin/ndp", "-n", test_ip)
            if test_ip in nd and "no entry" not in nd and "incomplete" not in nd.lower():
                B({"code": "test_ip_in_use", "why": f"NDP entry: {nd.strip()[:120]}"})
            return
        if cidr and tip not in ipaddress.ip_interface(cidr).network:
            B({"code": "test_ip_not_in_iface_net", "why": f"{tip} not in {ipaddress.ip_interface(cidr).network}"})
        # own addresses only: "inet A --> B" (point-to-point, e.g. an active test client's return tun) lists B as the
        # PEER, not as an address of this firewall
        if test_ip in re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", sh("/sbin/ifconfig", "-a", "inet")):
            B({"code": "test_ip_is_local", "why": f"{tip} is an address of this firewall"})
        arp = sh("/usr/sbin/arp", "-n", test_ip)
        if "no entry" not in arp and test_ip in arp and "(incomplete)" not in arp:
            B({"code": "test_ip_in_use", "why": f"resolved ARP entry: {arp.strip()[:120]}"})
        I({"reservation": "the test ip must be reserved in the address plan; this check only catches obvious use"})

    guarded("test_ip", check_test_ip)
    cfg = open("/conf/config.xml").read()
    rules_debug = open("/tmp/rules.debug").read()
    digests = {}

    def check_state_policy():
        system = (re.search(r"<system>(.*?)</system>", cfg, re.S) or [None, ""])[1]
        if re.search(r"^set state-policy if-bound", rules_debug, re.M) or re.search(r"<state-policy>[^<]+</state-policy>", system):
            B({"code": "global_if_bound", "why": "global state-policy if-bound: replies leave via the tun return path "
               "and do not match interface-bound states (proven, C8a/C8b)"})
        digests["state_policy"] = bool(re.search(r"<state-policy>[^<]+</state-policy>", system))
        for m in re.finditer(r"^set skip on (.*)$", rules_debug, re.M):
            if names & set(m.group(1).strip("{} ").split()):
                B({"code": "pf_skip_on_iface", "why": m.group(0)})

    guarded("state_policy", check_state_policy)

    def check_bridge():
        for br in sh("/sbin/ifconfig", "-g", "bridge").split():
            if br == iface or re.search(rf"member: {re.escape(iface)} ", sh("/sbin/ifconfig", br)):
                B({"code": "bridge_unvalidated", "why": f"{iface} is/belongs to bridge {br}"})

    guarded("bridge", check_bridge)

    def check_ips():
        ids = ids_config(cfg)
        digests["ids"] = ids
        holders = netmap_holders()
        procs = sh("/bin/ps", "-axo", "comm")
        running = sorted({p for p in ("suricata", "eastpect", "zenarmor", "sensei") if re.search(rf"^{p}", procs, re.M)})
        I({"ids_config": ids, "netmap_holders": holders, "inspection_processes": running})
        if holders is None:
            B({"code": "ips_state_unknown", "why": "cannot list /dev/netmap users (fstat failed)"})
        elif holders:
            B({"code": "ips_inline_active", "why": "processes hold /dev/netmap (inline inspection below the IP stack: "
               "injected packets bypass it, real ones do not) - unvalidated", "holders": holders})
        if ids["enabled"] and ids["ips"]:
            B({"code": "ips_enabled_in_config", "why": f"IDS/IPS configured in IPS (inline) mode "
               f"({ids['mode'] or 'ips'}) on {ids['interfaces']}"})
        elif ids["enabled"]:
            if "suricata" not in running:
                B({"code": "ids_state_unclear", "why": "IDS enabled in the configuration but Suricata is not running"})
            else:
                W({"code": "ids_passive_not_covered", "why": "passive IDS sees real client packets (pcap) but not the "
                   "injected ones: alerts are not part of the test"})
        elif running and not ids["enabled"]:
            B({"code": "ips_state_unclear", "why": f"inspection process(es) {running} running although IDS is disabled "
               "in the configuration (another inspection product or a stale process)"})
        for pkg in ("os-sensei", "os-zenarmor"):
            if C.sh("/usr/sbin/pkg", "info", "-e", pkg).returncode == 0:
                B({"code": "inspection_package_installed", "why": f"{pkg} installed (not validated, state not readable "
                   "from config.xml)"})

    guarded("ips", check_ips)

    def check_ipfw():
        loaded = C.sh("/sbin/kldstat", "-q", "-m", "ipfw").returncode == 0
        if not loaded:
            digests["ipfw"] = "not loaded"
            return
        rules = [l for l in sh("/sbin/ipfw", "list").splitlines() if l.strip() and not re.match(r"^65535 ", l)]
        digests["ipfw"] = hashlib.sha256("\n".join(rules).encode()).hexdigest()
        if rules:
            B({"code": "ipfw_rules_unvalidated", "why": f"ipfw has {len(rules)} rule(s) (shaper/captive portal): not "
               "validated with injected packets", "sample": rules[:3]})

    guarded("ipfw", check_ipfw)

    def check_carp():
        for m in re.finditer(r"carp: (\w+) vhid (\d+)", sh("/sbin/ifconfig", iface)):
            if m.group(1) != "MASTER":
                B({"code": "carp_not_master_on_source_iface", "why": f"CARP vhid {m.group(2)} is {m.group(1)}: clients "
                   "do not route through this firewall, the test would not represent their path"})
            else:
                I({"carp": f"vhid {m.group(2)} MASTER"})

    guarded("carp", check_carp)

    def check_ha_sync():
        mm = re.search(r"<hasync[^>]*>.*?<synchronizetoip>([^<]+)</synchronizetoip>", cfg, re.S)
        cron = bool(re.search(r"<command>system ha_reconfigure_backup</command>", cfg))
        # 0.1.30 (B5.5): the guard holds (empties) the sync target for the window of every operation and puts it back at
        # the confirmation or after the rollback - a warning, no longer a blocker. Not part of the coverage digest: the
        # held (empty) target during a window must not look like a coverage change.
        if mm or cron:
            W({"code": "ha_config_sync_held", "why": f"HA configuration sync configured (peer={mm.group(1).strip() if mm else None}, "
               f"cron={cron}): Guarded Change empties the sync target for the window and restores it at the confirmation or "
               "after the rollback - nothing unconfirmed reaches the peer"})

    guarded("ha_sync", check_ha_sync)

    def check_rules():
        rules = sh("/sbin/pfctl", "-P", "-vvsr")
        if re.search(r"\bdivert-to\b", rules):              # 0.1.46: inline inspection by divert - not validated
            B({"code": "pf_divert_to", "why": "the loaded ruleset diverts traffic to an inspection service (divert-to): "
               "whether injected test packets take the same way is unknown"})
        if not rules.strip():
            B({"code": "no_ruleset_loaded", "why": "pfctl -vvsr returned nothing"})
        for line in rules.splitlines():
            m = re.match(r"^@(\d+) (.*)$", line)
            if not m:
                continue
            num, text = int(m.group(1)), m.group(2)
            on = on_clause(text)
            if on is not None and not (on & names):
                continue
            lab = re.search(r'label "([^"]+)"', text)
            ref = {"rule": num, "label": lab.group(1) if lab else None, "text": text[:160]}
            direction = "out" if " out " in f" {text} " else "in" if " in " in f" {text} " else "both"
            is_pass = text.startswith("pass")
            if "if-bound" in text:
                B({"code": "rule_if_bound", "why": "interface-bound state: replies via the tun do not match it (proven)", **ref})
            if is_pass and direction in ("in", "both") and "no state" in text:
                B({"code": "rule_no_state", "why": "replies are evaluated by rules on the return interface instead "
                   "of a state", **ref})
            if "reply-to" in text and direction in ("in", "both"):
                B({"code": "rule_reply_to_unvalidated", "why": "reply would be routed by reply-to, not via the tun", **ref})
            if direction in ("out", "both") and not is_pass and on is not None:
                W({"code": "out_rule_on_source_iface", "why": "no effect on state-matched replies with floating states "
                   "(proven, C8c)", **ref})
            if direction in ("out", "both") and not is_pass and on is None and "label" in text and "Default deny" not in text:
                W({"code": "floating_out_block_all_ifaces", "why": "matches the tun return path too; harmless only "
                   "while replies match a floating state", **ref})
            if "sloppy" in text:
                B({"code": "rule_sloppy_state", "why": "sloppy state tracking not validated", **ref})
        nat = sh("/sbin/pfctl", "-sn")
        for line in nat.splitlines():
            on = on_clause(line)
            if on and on & names and re.match(r"^(nat|binat|rdr) ", line):
                W({"code": "nat_on_source_iface_unvalidated", "text": line[:160]})

    guarded("rules", check_rules)
    return finish(res, digests)


def protection_blockers():
    """0.1.49: without a loaded and enforcing pf ruleset a change can neither be proven effective nor can a management
    connection be proven. Unknown counts as a blocker."""
    out = []
    try:
        si = C.sh("/sbin/pfctl", "-si")
        if si.returncode != 0 or "Status:" not in si.stdout:
            out.append({"code": "check_failed", "check": "pf_status", "why": (si.stderr or "pfctl -si").strip()[:200]})
        elif "Status: Enabled" not in si.stdout:
            out.append({"code": "pf_disabled", "why": "the packet filter is disabled"})
        if not sh("/sbin/pfctl", "-P", "-sr").strip():
            out.append({"code": "no_ruleset_loaded", "why": "pfctl -sr returned nothing"})
    except Exception as e:  # noqa: BLE001
        out.append({"code": "check_failed", "check": "pf_status", "why": f"{type(e).__name__}: {e}"[:300]})
    return out


def run_basic():
    """0.1.49: the preflight of level "basic". Same answer shape as run(); `iface`/`test_ip` are None."""
    res = {"level": "basic", "iface": None, "test_ip": None, "blockers": protection_blockers(), "warnings": [],
           "info": []}
    try:
        backup = sorted({int(v) for v in re.findall(r"carp: BACKUP vhid (\d+)", sh("/sbin/ifconfig"))})
        if backup:
            res["info"].append({"carp_backup_vhids": backup})
        cfg = open("/conf/config.xml").read()
        if re.search(r"<hasync[^>]*>.*?<synchronizetoip>([^<]+)</synchronizetoip>", cfg, re.S):
            res["warnings"].append({"code": "ha_config_sync_held", "why": "HA configuration sync is configured: "
                                    "Guarded Change empties the sync target for the window and restores it afterwards"})
    except Exception as e:  # noqa: BLE001 - information only, the guard reads the sync target itself (and fails closed)
        res["info"].append({"not_readable": f"{type(e).__name__}: {e}"[:200]})
    return finish(res, {})


def finish(res, digests):
    res["supported"] = not res["blockers"]
    cov = {"blockers": sorted((b["code"], b.get("label") or b.get("check") or "") for b in res["blockers"]),
           "warnings": sorted((w["code"], w.get("label") or w.get("text", "")) for w in res["warnings"]),
           "iface_cidr": res.get("iface_cidr"), "digests": digests}
    if res.get("level") == "basic":                 # nothing a test depends on: a CARP or sync change is not "stale"
        cov = {"level": "basic", "blockers": cov["blockers"]}
    res["coverage_fingerprint"] = hashlib.sha256(json.dumps(cov, sort_keys=True, default=str).encode()).hexdigest()
    try:
        res["ruleset_fingerprint"] = C.ruleset_fingerprint()
    except Exception as e:  # noqa: BLE001
        res["ruleset_fingerprint"] = None
        res["blockers"].append({"code": "check_failed", "check": "ruleset_fingerprint", "why": str(e)[:200]})
        res["supported"] = False
    res["checked_at"] = round(C.now(), 3)
    return res


if __name__ == "__main__":
    main()
