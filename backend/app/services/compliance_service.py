"""Security posture of a firewall: hardening checks and rule hygiene.

The checks read the firewall's own config.xml (one read-only download, parsed
in memory with defusedxml, never stored) plus two facts OPNexus already knows:
whether firmware updates are pending and how old the newest local backup is.
The XML layout was verified against real OPNsense 26.7 configs: rules live in
``OPNsense/Firewall/Filter/rules/rule`` (MVC) or, on installs not yet migrated,
in ``filter/rule`` (legacy). Both are normalised to the same shape below.

``evaluate`` is pure (bytes in, findings out). A finding is
``{id, severity, passed, params}``; ``passed`` is None when a check could not be
decided. The score starts at 100 and loses a penalty per failed check, so one
critical finding (an any-any pass rule on the WAN) already turns the host red.
"""
import asyncio
import ipaddress
import re
from datetime import datetime, timezone
from xml.etree.ElementTree import Element

import defusedxml.ElementTree as safe_ET
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.compliance_result import ComplianceResult
from app.models.host import OpnsenseHost
from app.services import backup_store, rule_hit_service
from app.services import opnsense_client as client
from app.services.opnsense_client import OpnsenseAPIError
from app.services.rule_analysis import coverage

MAX_CONFIG_BYTES = 32 * 1024 * 1024
BACKUP_MAX_AGE_DAYS = 7
PENALTY = {"critical": 30, "high": 15, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
MAX_EXAMPLES = 5
# German titles for notifications (the UI translates the check ids itself).
TITLES_DE = {
    "webgui_https": "Web-Oberfläche nur über HTTPS", "ssh_hardened": "SSH abgesichert", "snmp_community": "SNMP-Community nicht „public“",
    "wan_any_any": "Keine Allow-all-Regel am WAN", "internal_any_any": "Keine Allow-all-Regel mit beliebiger Quelle (intern)",
    "rules_shadowed": "Keine verdeckten Regeln", "rules_duplicate": "Keine doppelten Regeln", "rules_documented": "Regeln sind beschriftet",
    "rules_unused": "Regeln in Benutzung", "ntp_configured": "Zeitserver gesetzt", "remote_logging": "Logs liegen auch woanders",
    "ids_enabled": "Einbruchserkennung aktiv", "firmware_current": "Firmware aktuell", "backup_recent": "Aktuelles Backup",
    "dns_open_resolver": "DNS-Resolver nicht offen im Internet", "dns_rebind_protection": "DNS-Rebind-Schutz aktiv",
    "dns_dot_verify": "DNS over TLS prüft das Zertifikat", "dns_identity": "DNS-Resolver verrät Namen und Version nicht",
    "dns_dnssec": "DNSSEC an", "dns_query_logging": "DNS-Anfragen werden nicht protokolliert",
    "dhcp_on_wan": "Kein DHCP-Server am WAN", "dhcp_huge_lease": "DHCP-Lease-Dauer höchstens 7 Tage",
}
SEVERITIES_DE = {"critical": "kritisch", "high": "hoch", "medium": "mittel", "low": "niedrig", "info": "Hinweis"}


def grade(score: int) -> str:
    return "good" if score >= 90 else "fair" if score >= 70 else "poor"


def _text(el: Element | None, path: str) -> str | None:
    node = el.find(path) if el is not None else None
    if node is None or node.text is None or not node.text.strip():
        return None
    return node.text.strip()


# ── Rule normalisation ───────────────────────────────────────────────────

def _endpoint(node: Element | None) -> tuple[str, bool, str | None]:
    """(network, negated, port) of a legacy <source>/<destination> element."""
    if node is None:
        return "any", False, None
    negated = node.find("not") is not None
    port = _text(node, "port")
    if node.find("any") is not None:
        return "any", negated, port
    for tag in ("network", "address"):
        value = _text(node, tag)
        if value:
            return value, negated, port
    return "any", negated, port


def _mvc_rule(rule: Element) -> dict:
    return {
        "enabled": _text(rule, "enabled") != "0",
        "action": (_text(rule, "action") or "pass").lower(),
        "interfaces": [i for i in (_text(rule, "interface") or "").split(",") if i],
        "direction": _text(rule, "direction") or "in",
        "ipprotocol": _text(rule, "ipprotocol") or "inet",
        "protocol": (_text(rule, "protocol") or "any").lower(),
        "src": _text(rule, "source_net") or "any", "src_not": _text(rule, "source_not") == "1",
        "sport": _text(rule, "source_port"),
        "dst": _text(rule, "destination_net") or "any", "dst_not": _text(rule, "destination_not") == "1",
        "dport": _text(rule, "destination_port"),
        "if_not": _text(rule, "interfacenot") == "1",
        "floating": False,  # decided in extract_rules (needs the list of interfaces)
        "quick": _text(rule, "quick") != "0",
        "descr": _text(rule, "description") or "",
        "order": int(_text(rule, "sequence") or 0),
        "sched": _text(rule, "sched") or "", "tagged": _text(rule, "tagged") or "",
        "received_on": _text(rule, "received-on") or "",
        "icmptype": ",".join(filter(None, [_text(rule, "icmptype"), _text(rule, "icmp6type")])),
        "limited": any(_text(rule, tag) for tag in ("max-src-conn-rate", "max-pkt-rate-number", "overload", "tcpflags1")),
    }


def _legacy_rule(rule: Element, index: int) -> dict:
    src, src_not, sport = _endpoint(rule.find("source"))
    dst, dst_not, dport = _endpoint(rule.find("destination"))
    return {
        "enabled": rule.find("disabled") is None,
        "action": (_text(rule, "type") or "pass").lower(),
        "interfaces": [i for i in (_text(rule, "interface") or "").split(",") if i],
        "direction": _text(rule, "direction") or "in",
        "ipprotocol": _text(rule, "ipprotocol") or "inet",
        "protocol": (_text(rule, "protocol") or "any").lower(),
        "src": src, "src_not": src_not, "sport": sport, "dst": dst, "dst_not": dst_not, "dport": dport,
        "if_not": rule.find("interfacenot") is not None,
        "floating": _text(rule, "floating") == "yes",
        # Legacy rules: an interface rule is always evaluated "quick"; only a floating rule has the option,
        # and it is off unless <quick> says yes.
        "quick": _text(rule, "floating") != "yes" or (_text(rule, "quick") or "").lower() in ("yes", "1"),
        "descr": _text(rule, "descr") or "",
        "order": index,
        "sched": _text(rule, "sched") or "", "tagged": _text(rule, "tagged") or "",
        "received_on": _text(rule, "received-on") or "", "icmptype": _text(rule, "icmptype") or "",
        "limited": any(_text(rule, tag) for tag in ("max-src-conn-rate", "max-pkt-rate-number", "overload", "tcpflags1")),
    }


def extract_rules(root: Element) -> list[list[dict]]:
    """Rule lists in evaluation order, one per source (MVC, legacy)."""
    mvc = [_mvc_rule(r) for r in root.findall("OPNsense/Firewall/Filter/rules/rule")]
    known = {node.tag for node in root.findall("interfaces/*")}
    for rule in mvc:  # same rule as OPNsense: not exactly one interface (or "not") = floating
        rule["floating"] = len(rule["interfaces"]) != 1 or rule["if_not"]
        rule["group"] = not rule["floating"] and rule["interfaces"][0] not in known
    mvc.sort(key=coverage.config_order)
    legacy = [_legacy_rule(r, i) for i, r in enumerate(root.findall("filter/rule"))]
    legacy.sort(key=coverage.config_order)
    return [group for group in (mvc, legacy) if group]


def wan_interfaces(root: Element) -> set[str]:
    """Interfaces facing the outside: the one named wan*, or any with an upstream gateway."""
    result = set()
    for node in root.findall("interfaces/*"):
        if node.tag.lower().startswith("wan") or _text(node, "gateway"):
            result.add(node.tag)
    return result


def _is_any_any(rule: dict) -> bool:
    return (
        rule["enabled"] and rule["action"] == "pass" and rule["src"] == "any" and not rule["src_not"]
        and rule["dst"] == "any" and not rule["dst_not"] and rule["protocol"] == "any"
        and not rule["sport"] and not rule["dport"]
    )



def _label(rule: dict) -> str:
    return rule["descr"] or f"{rule['action']} {rule['src']} → {rule['dst']}"


def analyse_rules(groups: list[list[dict]]) -> dict:
    """Shadowed and duplicate rules. The coverage logic lives in rule_analysis/coverage.py (shared with the
    cleanup candidates); the rules of one list are compared in evaluation order."""
    shadowed, duplicates = [], []
    for rules in groups:
        ordered = sorted(rules, key=coverage.config_order)
        norm = [coverage.from_config_rule(rule) for rule in ordered]
        by_identity = {id(n): r for n, r in zip(norm, ordered)}
        for overlap in coverage.analyse(norm):
            if overlap.by.order == overlap.rule.order:
                continue  # equal position in config.xml: the real order is unknown, claim nothing
            (duplicates if overlap.kind == "duplicate" else shadowed).append(_label(by_identity[id(overlap.rule)]))
    return {"shadowed": shadowed, "duplicates": duplicates}


# ── Checks ───────────────────────────────────────────────────────────────

def _finding(check_id: str, severity: str, passed: bool | None, **params) -> dict:
    return {"id": check_id, "severity": severity, "passed": passed, "params": params}


def _listing(items: list[str]) -> dict:
    return {"count": len(items), "examples": items[:MAX_EXAMPLES]}


def evaluate(xml_bytes: bytes, *, firmware_status: str | None, newest_backup_age_s: float | None,
             unused_rules: dict | None = None) -> list[dict]:
    if len(xml_bytes) > MAX_CONFIG_BYTES or not xml_bytes.strip():
        raise ValueError("config.xml missing or too large")
    root = safe_ET.fromstring(xml_bytes)
    if root.tag != "opnsense":
        raise ValueError("not an OPNsense config.xml")
    findings: list[dict] = []

    # Management access
    protocol = _text(root, "system/webgui/protocol")
    findings.append(_finding("webgui_https", "high", protocol == "https", protocol=protocol or "http"))

    ssh = root.find("system/ssh")
    ssh_enabled = ssh is not None and _text(ssh, "enabled") in ("enabled", "1")
    root_login = ssh_enabled and _text(ssh, "permitrootlogin") == "1"
    password_login = ssh_enabled and _text(ssh, "passwordauth") == "1"
    if root_login and password_login:
        findings.append(_finding("ssh_hardened", "high", False, reason="root_password"))
    elif password_login:
        findings.append(_finding("ssh_hardened", "medium", False, reason="password"))
    else:
        findings.append(_finding("ssh_hardened", "high", True))

    community = _text(root, "snmpd/rocommunity")
    if root.find("snmpd") is not None:
        findings.append(_finding("snmp_community", "high", (community or "").lower() not in ("", "public")))

    # Rules
    wans = wan_interfaces(root)
    groups = extract_rules(root)
    all_rules = [rule for group in groups for rule in group]
    wan_open = [_label(r) for r in all_rules if _is_any_any(r) and set(r["interfaces"]) & wans]
    findings.append(_finding("wan_any_any", "critical", not wan_open, **_listing(wan_open)))
    inner_open = [_label(r) for r in all_rules if _is_any_any(r) and r["interfaces"] and not set(r["interfaces"]) & wans]
    findings.append(_finding("internal_any_any", "medium", not inner_open, **_listing(inner_open)))
    analysis = analyse_rules(groups)
    findings.append(_finding("rules_shadowed", "medium", not analysis["shadowed"], **_listing(analysis["shadowed"])))
    findings.append(_finding("rules_duplicate", "low", not analysis["duplicates"], **_listing(analysis["duplicates"])))
    undocumented = [f"{r['action']} {r['src']} → {r['dst']}" for r in all_rules if r["enabled"] and not r["descr"]]
    findings.append(_finding("rules_documented", "low", not undocumented, **_listing(undocumented)))

    # Usage (from the pf counters OPNexus has been sampling; None = no data yet)
    if unused_rules is not None:
        names = unused_rules["unused"]
        findings.append(_finding("rules_unused", "low", None if (not names and unused_rules["collecting"]) else not names, **_listing(names)))

    # Operations
    findings.append(_finding("ntp_configured", "low", bool(_text(root, "system/timeservers"))))
    syslog_targets = [d for d in root.findall("OPNsense/Syslog/destinations/destination") if _text(d, "enabled") != "0"]
    findings.append(_finding("remote_logging", "low", bool(syslog_targets) or bool(_text(root, "syslog/remoteserver"))))
    findings.append(_finding("ids_enabled", "info", _text(root, "OPNsense/IDS/general/enabled") == "1"))

    # DNS and DHCP (1.44): each group only appears when the service is on
    findings += _dns_findings(root, wans, all_rules)
    findings += _dhcp_findings(root, wans)

    # From what OPNexus already knows
    findings.append(_finding("firmware_current", "medium", None if firmware_status is None else firmware_status != "update"))
    if newest_backup_age_s is None:
        findings.append(_finding("backup_recent", "medium", False, age_days=None))
    else:
        age_days = int(newest_backup_age_s // 86400)
        findings.append(_finding("backup_recent", "medium", age_days < BACKUP_MAX_AGE_DAYS, age_days=age_days))
    return findings


# ── DNS and DHCP (1.44) ──────────────────────────────────────────────────
# Read from the same config.xml as everything above, no further API call. Field names: Unbound from the live config of the lab
# firewalls (tests/fixtures/opnsense_26_7/config_unboundplus.xml) and Unbound.xml / unbound.inc of OPNsense core 26.7.10;
# dnsmasq (Dnsmasq.xml, mount /dnsmasq: ranges are <dhcp_ranges> directly below <dnsmasq>), Kea (KeaDhcpv4.xml, mount
# OPNsense/Kea/dhcp4) and ISC (os-isc-dhcp, <dhcpd><INTERFACE><enable/>) from the model files, not read from a live config:
# the lab has no ISC, and its dnsmasq/Kea sections were not captured. unchecked: whether Unbound keeps the first or the last
# of two access-control lines for the same net (so a deny-by-default plus an `allow 0.0.0.0/0` list entry is read literally,
# as open), and whether a config.xml with an <dhcpd> section but without the os-isc-dhcp plugin runs a server at all.

HUGE_LEASE_S = 7 * 86400
_ALLOWING = ("allow", "allow_snoop")
_SERVICE_NAMES = {"isc": "ISC DHCP", "dnsmasq": "dnsmasq", "kea": "Kea"}


def _is_net(token: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(token.strip(), strict=False)
    except ValueError:
        return None


def _csv(value: str | None) -> list[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def _unbound_allows_everyone(root: Element) -> bool:
    """The default action is `allow` (also when the field is missing: that is the model default), or an enabled access-list entry
    with an allowing action covers the whole address space."""
    base = "OPNsense/unboundplus/acls"
    if (_text(root, f"{base}/default_action") or "allow").lower() in _ALLOWING:
        return True
    for acl in root.findall(f"{base}/acl"):
        if _text(acl, "enabled") == "0":
            continue
        if (_text(acl, "action") or "allow").lower() in _ALLOWING and {"0.0.0.0/0", "::/0"} & set(_csv(_text(acl, "networks"))):
            return True
    return False


def _unbound_listens_on_wan(root: Element, wans: set[str]) -> bool:
    """No interface selected means all of them (unbound.inc: `interface: 0.0.0.0`, `interface: ::`)."""
    active = set(_csv(_text(root, "OPNsense/unboundplus/general/active_interface")))
    return not active or bool(active & wans)


def _port_53(spec: str | None) -> str:
    """'yes' (any port or 53 is in the list), 'no', or 'alias' (a name this check does not resolve)."""
    if not spec or spec.lower() == "any":
        return "yes"
    result = "no"
    for token in _csv(spec):
        match = re.fullmatch(r"([0-9]{1,5})(?:[-:]([0-9]{1,5}))?", token)
        if match is None:
            result = "alias"
        elif int(match[1]) <= 53 <= int(match[2] or match[1]):
            return "yes"
    return result


def _endpoint_state(rule: dict, side: str, interfaces: set[str], own: set[str], *, target_is_firewall: bool) -> str:
    """Does the source (or destination) of a rule cover everyone (source) or the firewall itself (destination)?
    'yes', 'no' (a literal address, network or interface net: restricted) or 'alias' (a name the check does not resolve)."""
    value, negated = rule[side], rule[f"{side}_not"]
    low = value.lower()
    if negated:
        return "alias"  # "everything except ..." covers almost everyone; not worth guessing
    if low == "any":
        return "yes"
    if target_is_firewall:
        if low == "(self)" or value in own:
            return "yes"
        match = re.fullmatch(r"(\w+?)ip", low)
        if match and match[1] in interfaces:
            return "yes"  # "wanip", "lanip": the firewall's own address on that interface
    net = _is_net(value)
    if net is not None:
        return "yes" if net.prefixlen == 0 and not target_is_firewall else "no"
    if low in interfaces or low.startswith("("):
        return "no"  # an interface net ("lan") or another built-in keyword
    return "alias"


def _open_resolver(root: Element, wans: set[str], rules: list[dict]) -> dict:
    """Unbound listens on the WAN (or everywhere) and answers everyone. `certainty` is "sure" (high) when an active pass rule on the WAN
    lets DNS (UDP or TCP, port 53 or any port) from anywhere reach the firewall itself, "possible" (medium) when such a rule goes
    through an alias, a schedule or a negation, and "none_found" (a note, no points lost) when no rule on the WAN comes into question: the
    default block of the WAN then holds, although Unbound itself would answer anyone. Rule ORDER is not evaluated: a block rule
    in front of the pass rule is not noticed."""
    if not (_unbound_listens_on_wan(root, wans) and _unbound_allows_everyone(root)):
        return _finding("dns_open_resolver", "high", True)
    interfaces = {node.tag.lower() for node in root.findall("interfaces/*")}
    own = {a for a in (_text(node, "ipaddr") for node in root.findall("interfaces/*")) if a and _is_net(a) is not None}
    sure, possible = [], []
    for rule in (r for r in rules if r["enabled"] and r["action"] == "pass"):
        if rule["interfaces"] and not set(rule["interfaces"]) & wans:
            continue
        if rule["protocol"] not in ("any", "", "udp", "tcp", "tcp/udp") or rule["direction"] not in ("in", "any"):
            continue
        states = [_endpoint_state(rule, "src", interfaces, own, target_is_firewall=False),
                  _endpoint_state(rule, "dst", interfaces, own, target_is_firewall=True), _port_53(rule["dport"])]
        if rule["sched"]:
            states.append("alias")  # only active at certain times: may or may not be open right now
        if "no" in states:
            continue
        (possible if "alias" in states else sure).append(_label(rule))
    if sure:
        return _finding("dns_open_resolver", "high", False, certainty="sure", reason="open_resolver_sure", **_listing(sure))
    if possible:
        return _finding("dns_open_resolver", "medium", False, certainty="possible", reason="open_resolver_possible", **_listing(possible))
    # No rule on the WAN comes into question at all: the default block of the WAN holds. Unbound is configured so that it WOULD answer anyone
    # (default action "Allow" or "Allow" for everything, listening everywhere), which is worth a note, but it is no finding that costs points:
    # every firewall with the factory settings of Unbound is in this state (review M-2).
    return _finding("dns_open_resolver", "info", False, certainty="none_found", reason="open_resolver_no_rule", **_listing([]))


def _dns_findings(root: Element, wans: set[str], rules: list[dict]) -> list[dict]:
    """Only when Unbound is switched on; a firewall that resolves with dnsmasq or not at all gets none of these."""
    base = "OPNsense/unboundplus"
    if _text(root, f"{base}/general/enabled") != "1":
        return []
    findings = [_open_resolver(root, wans, rules)]
    # Field missing = model default (the private ranges), field there but empty = no protection.
    private = root.find(f"{base}/advanced/privateaddress")
    findings.append(_finding("dns_rebind_protection", "medium", private is None or bool((private.text or "").strip())))
    weak_dot = [_text(dot, "domain") or _text(dot, "server") or "?" for dot in root.findall(f"{base}/dots/dot")
                if _text(dot, "enabled") != "0" and _text(dot, "type") != "forward" and not _text(dot, "verify")]
    findings.append(_finding("dns_dot_verify", "medium", not weak_dot, **_listing(weak_dot)))
    findings.append(_finding("dns_identity", "low", _text(root, f"{base}/advanced/hideidentity") == "1"
                             and _text(root, f"{base}/advanced/hideversion") == "1"))
    findings.append(_finding("dns_dnssec", "info", _text(root, f"{base}/general/dnssec") == "1"))
    findings.append(_finding("dns_query_logging", "info", _text(root, f"{base}/advanced/logqueries") != "1"))
    return findings


def _lease_seconds(value: str | None, *, zero_is_infinite: bool) -> float | None:
    """Seconds, or None when unset/unreadable; `inf` for an infinite lease (dnsmasq: 0)."""
    text = (value or "").strip()
    # ASCII decimal digits only ("²" passes isdigit() but int() raises) and a length cap (int() refuses more than 4300 digits)
    if not text or len(text) > 12 or not (text.isascii() and text.isdecimal()):
        return None
    seconds = int(text)
    return float("inf") if seconds == 0 and zero_is_infinite else seconds


def _dhcp_servers(root: Element, wans: set[str]) -> tuple[list[tuple[str, str]], list[tuple[str, str, float]]]:
    """([(service, interface)] of every active DHCP server, [(service, interface, seconds)] of every lease time set)."""
    servers: list[tuple[str, str]] = []
    leases: list[tuple[str, str, float]] = []

    for node in root.findall("dhcpd/*"):  # ISC: one child per interface, the tag is the interface identifier
        enable = node.find("enable")
        if enable is None or (enable.text or "").strip() == "0":
            continue
        servers.append(("isc", node.tag))
        values = [_lease_seconds(_text(node, tag), zero_is_infinite=False) for tag in ("defaultleasetime", "maxleasetime")]
        if any(v is not None for v in values):
            leases.append(("isc", node.tag, max(v for v in values if v is not None)))

    dnsmasq = root.find("dnsmasq")
    if dnsmasq is not None and _text(dnsmasq, "enable") == "1":
        for rng in dnsmasq.findall("dhcp_ranges"):
            interface = _text(rng, "interface")
            if interface is None:  # "Any": it serves where the address range belongs to an interface net
                start = _is_net(_text(rng, "start_addr") or "")
                interface = next((tag for tag in sorted(wans) if start is not None and (n := _wan_net(root, tag)) is not None
                                  and start.version == n.version and start.network_address in n), "")
            servers.append(("dnsmasq", interface))
            lease = _lease_seconds(_text(rng, "lease_time"), zero_is_infinite=True)
            if lease is not None:
                leases.append(("dnsmasq", interface, lease))

    kea = root.find("OPNsense/Kea/dhcp4")
    if kea is not None and _text(kea, "general/enabled") == "1":
        servers.extend(("kea", interface) for interface in (_csv(_text(kea, "general/interfaces")) or [""]))
        for path in ("general/valid_lifetime", "subnets/subnet4/valid_lifetime"):
            for node in kea.findall(path):
                lease = _lease_seconds(node.text, zero_is_infinite=False)
                if lease:
                    leases.append(("kea", "", lease))
    return servers, leases


def _wan_net(root: Element, tag: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    node = root.find(f"interfaces/{tag}")
    address, prefix = (_text(node, "ipaddr"), _text(node, "subnet")) if node is not None else (None, None)
    return _is_net(f"{address}/{prefix}") if address and prefix and prefix.isascii() and prefix.isdecimal() else None


def _dhcp_findings(root: Element, wans: set[str]) -> list[dict]:
    """Only when some DHCP server is switched on (ISC, dnsmasq or Kea; IPv4 and, for ISC/dnsmasq ranges, what the model has)."""
    servers, leases = _dhcp_servers(root, wans)
    if not servers:
        return []
    on_wan = sorted({f"{_SERVICE_NAMES[service]} ({interface})" for service, interface in servers if interface in wans})
    huge = []
    for service, interface, seconds in leases:
        if seconds > HUGE_LEASE_S:
            where = f" ({interface})" if interface else ""
            huge.append(f"{_SERVICE_NAMES[service]}{where}: " + ("∞" if seconds == float("inf") else f"{-int(-seconds // 86400)} d"))
    return [_finding("dhcp_on_wan", "high", not on_wan, **_listing(on_wan)),
            _finding("dhcp_huge_lease", "info", not huge, **_listing(sorted(set(huge))))]


def score(findings: list[dict]) -> int:
    return max(0, 100 - sum(PENALTY[f["severity"]] for f in findings if f["passed"] is False))


def counts(findings: list[dict]) -> dict:
    result = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        if finding["passed"] is False:
            result[finding["severity"]] += 1
    return result


# ── Running it for a host ────────────────────────────────────────────────

async def check_host(db: AsyncSession, host: OpnsenseHost) -> ComplianceResult:
    """Download the config, evaluate, store (one row per host, replaced each time)."""
    row = await db.scalar(select(ComplianceResult).where(ComplianceResult.host_id == host.id))
    if row is None:
        row = ComplianceResult(host_id=host.id)
        db.add(row)
    row.checked_at = datetime.now(timezone.utc)
    try:
        xml = await client.download_backup(host)
        try:
            firmware_status = (await client.get_firmware_status(host)).get("status")
        except OpnsenseAPIError:
            firmware_status = None
        snapshots = backup_store.list_snapshots(host.id)
        age = (datetime.now(timezone.utc) - snapshots[0]["created_at"]).total_seconds() if snapshots else None
        try:
            await rule_hit_service.sample_host(db, host)
        except OpnsenseAPIError:
            pass  # usage data is a bonus; the check does not depend on it
        # Untrusted XML, O(n^2) rule analysis: keep it off the event loop, and treat ANY parse failure as 'invalid'.
        findings = await asyncio.to_thread(
            evaluate, xml, firmware_status=firmware_status, newest_backup_age_s=age,
            unused_rules=await rule_hit_service.unused_summary(db, host.id),
        )
        row.findings, row.score, row.error = findings, score(findings), None
    except OpnsenseAPIError as exc:
        row.findings, row.score, row.error = [], None, "unreachable"
        row.error_detail = str(exc)[:300]
    except Exception as exc:  # ParseError is a SyntaxError, not a ValueError; one bad config must not stop the other hosts
        row.findings, row.score, row.error = [], None, "invalid_config"
        row.error_detail = f"{type(exc).__name__}: {exc}"[:300]
    await db.commit()
    return row


async def check_all(db: AsyncSession) -> int:
    hosts = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all()
    for host in hosts:
        await check_host(db, host)
    return len(hosts)
