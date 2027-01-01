"""Guarded Change test IP suggestion (0.1.25, Beta).

The firewall plays a client of the source network (a jail with the test IP, nothing is deployed into the network), so
the test IP must be an address no real device uses. This proposes such addresses for one interface:

  * candidates from the top of the interface's IPv4 network downwards (most networks hand out addresses from below);
  * never: the network/broadcast address, an address of this firewall (incl. VIPs), anything inside a DHCP range
    (dnsmasq, Kea, ISC dhcpd), a fixed DHCP reservation, an address with an ARP entry, a gateway address, or an address
    OPNexus passes in as already used by another test profile (several firewalls can share a LAN);
  * each remaining candidate is probed ACTIVELY: one ICMP echo makes the firewall resolve the address by ARP - every
    device answers ARP even if it drops pings. A resolved ARP entry or an echo reply = in use.

Read-only for the configuration; the only traffic is one ARP request (and one ping) per probed candidate. What this
leaves behind for a free address - the unresolved neighbour entry and the pf state of the probe - is removed again
(0.1.54).
"""
import ipaddress
import json
import re

import gc_common as C
import gc_type_rule as R
import gc_types as T

MAX_PROBE = 16


def iface_name(device):
    """OPNsense interface name (lan, optN, ...) of a device, from the configuration."""
    out = C.sh("/usr/local/bin/php", "-r", "require_once('config.inc'); global $config; foreach ($config['interfaces'] as "
               "$k=>$i) { if (($i['if'] ?? '') === $argv[1]) { echo $k; break; } }", device).stdout.strip()
    return out or None


def local_addresses():
    return set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", C.sh("/sbin/ifconfig", "-a", "inet").stdout))


def arp_table():
    """ip -> 'resolved' | 'incomplete' (`arp -an`)."""
    out = {}
    for line in C.sh("/usr/sbin/arp", "-an").stdout.splitlines():
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at (\S+)", line)
        if m:
            out[m.group(1)] = "incomplete" if "incomplete" in m.group(2) else "resolved"
    return out


def gateway_addresses():
    return set(re.findall(r"^\S+\s+(\d+\.\d+\.\d+\.\d+)\s+UG", C.sh("/usr/bin/netstat", "-rn", "-f", "inet").stdout, re.M))


def in_ranges(ip, ranges):
    a = ipaddress.ip_address(ip)
    for _, lo, hi in ranges:
        try:
            if ipaddress.ip_address(lo) <= a <= ipaddress.ip_address(hi):
                return True
        except ValueError:
            continue
    return False


def probe(ip, src):
    """True = something answers for this address (ARP resolved or echo reply)."""
    r = C.sh("/sbin/ping", "-c", "1", "-t", "1", "-S", src, ip)
    if r.returncode == 0:
        return True, "answers ping"
    st = arp_table().get(ip)
    if st == "resolved":
        return True, "answers ARP"
    return False, "no ARP answer, no echo reply"


def forget_unanswered(ips, src):
    """0.1.54: probing a free address leaves an unresolved neighbour entry and the pf state of the ping, and a test
    started right after is refused for them ("the test ip has an ARP entry", "pf already has state(s)"). Removed are
    only the outbound ICMP states from the probing address to these addresses - by id, `pfctl -k <src> -k <dst>` does
    not match them - and only an unresolved entry: a resolved one means a device answers."""
    if not ips:
        return
    for st in R.parse_states(C.sh("/sbin/pfctl", "-vvss").stdout):
        if st["id"] and not st["inbound"] and "icmp" in st["proto"] and st["src"] == src and st["dst"] in ips:
            C.sh("/sbin/pfctl", "-k", "id", "-k", st["id"])
    v6 = ":" in src
    table = ndp_table() if v6 else arp_table()
    for ip in ips:
        if table.get(ip) == "incomplete":
            C.sh("/usr/sbin/ndp" if v6 else "/usr/sbin/arp", "-d", ip)


def suggest(device, avoid=(), count=3):
    ifn = iface_name(device)
    if not ifn:
        return {"ok": False, "why": f"{device} is not an assigned interface"}
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)", C.sh("/sbin/ifconfig", device).stdout)
    if not m:
        return {"ok": False, "why": f"{device} has no IPv4 address"}
    own = m.group(1)
    net = ipaddress.ip_network(f"{own}/{bin(int(m.group(2), 16)).count('1')}", strict=False)
    if net.num_addresses < 8:
        return {"ok": False, "why": f"{net} is too small"}
    dhcp = T.run_php("gc_interfaces.php", "dhcp", ifn)
    ranges, fixed = dhcp.get("ranges") or [], set(dhcp.get("fixed") or [])
    errors = dhcp.get("errors") or []                  # 0.1.46: a DHCP configuration that could not be read is said
    taken = local_addresses() | gateway_addresses() | fixed | {str(a) for a in avoid}
    arp = arp_table()
    out, skipped, probed = [], {"own_or_gateway_or_reserved": 0, "dhcp_range": 0, "arp_entry": 0, "in_use": []}, 0
    for host in reversed(list(net.hosts())):
        ip = str(host)
        if ip in taken:
            skipped["own_or_gateway_or_reserved"] += 1
            continue
        if in_ranges(ip, ranges):
            skipped["dhcp_range"] += 1
            continue
        if arp.get(ip) == "resolved":
            skipped["arp_entry"] += 1
            continue
        if probed >= MAX_PROBE:
            break
        probed += 1
        used, why = probe(ip, own)
        if used:
            skipped["in_use"].append(ip)
            continue
        out.append({"ip": ip, "checks": ["inside " + str(net), "not an address of this firewall or a gateway",
                                         "DHCP ranges NOT completely checked" if errors else
                                         "outside every DHCP range" if ranges else "no DHCP range on this network",
                                         "no fixed DHCP reservation", "not used by another test profile", why]})
        if len(out) >= count:
            break
    forget_unanswered([c["ip"] for c in out], own)
    return {"ok": bool(out), "interface": ifn, "device": device, "network": str(net), "dhcp_ranges": ranges,
            "warnings": [f"the DHCP configuration could not be read completely ({e})" for e in errors],
            "candidates": out, "skipped": skipped, "probed": probed,
            "why": None if out else "no free address found among the probed candidates"}


def ndp_table():
    """IPv6 neighbours `ndp -an`: ip -> 'resolved' | 'incomplete'."""
    out = {}
    for line in C.sh("/usr/sbin/ndp", "-an").stdout.splitlines()[1:]:
        p = line.split()
        if len(p) >= 2:
            out[p[0].split("%")[0]] = "incomplete" if "incomplete" in p[1] else "resolved"
    return out


def probe6(ip, src):
    r = C.sh("/sbin/ping", "-6", "-c", "1", "-t", "1", "-S", src, ip)
    if r.returncode == 0:
        return True, "answers ping6"
    if ndp_table().get(ip) == "resolved":
        return True, "answers NDP"
    return False, "no NDP answer, no echo reply"


def suggest6(device, avoid=(), count=3):
    """0.1.35: free IPv6 test addresses from the interface's global/ULA prefix: from the top of a reserved-looking block
    (::ffff:ff00 .. down), never an address of this firewall, nothing answers by NDP or ping6. SLAAC/DHCPv6 clients use
    random or EUI-64 interface ids, so the probed block is practically never handed out - but it is still probed."""
    ifn = iface_name(device)
    if not ifn:
        return {"ok": False, "why": f"{device} is not an assigned interface"}
    own = None
    for m in re.finditer(r"inet6 ([0-9a-f:]+) prefixlen (\d+)(.*)", C.sh("/sbin/ifconfig", device, "inet6").stdout):
        a = ipaddress.ip_address(m.group(1))
        if not a.is_link_local and "tentative" not in m.group(3):
            own, plen = a, int(m.group(2))
            break
    if own is None:
        return {"ok": False, "why": f"{device} has no global/ULA IPv6 address"}
    net = ipaddress.ip_network(f"{own}/{plen}", strict=False)
    if plen > 120:
        return {"ok": False, "why": f"{net} is too small"}
    taken = {str(a) for a in avoid} | {a.split("%")[0] for a in re.findall(r"inet6 (\S+)", C.sh("/sbin/ifconfig", "-a", "inet6").stdout)}
    nd = ndp_table()
    out, probed, skipped = [], 0, {"own_or_reserved": 0, "ndp_entry": 0, "in_use": []}
    base = int(net.network_address) + 0xFFFFFF00 if plen <= 96 else int(net.broadcast_address) - 1
    for k in range(64):
        ip = str(ipaddress.ip_address(base - k))
        if ip in taken:
            skipped["own_or_reserved"] += 1
            continue
        if nd.get(ip) == "resolved":
            skipped["ndp_entry"] += 1
            continue
        if probed >= MAX_PROBE:
            break
        probed += 1
        used, why = probe6(ip, str(own))
        if used:
            skipped["in_use"].append(ip)
            continue
        out.append({"ip": ip, "checks": ["inside " + str(net), "not an address of this firewall", "not used by another test profile", why]})
        if len(out) >= count:
            break
    forget_unanswered([c["ip"] for c in out], str(own))
    return {"ok": bool(out), "interface": ifn, "device": device, "network": str(net), "candidates": out, "skipped": skipped,
            "probed": probed, "why": None if out else "no free address found among the probed candidates"}


if __name__ == "__main__":
    import sys
    print(json.dumps(suggest(sys.argv[1], sys.argv[2:])))
