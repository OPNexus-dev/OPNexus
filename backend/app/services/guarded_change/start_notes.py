"""What the person should know BEFORE starting a guarded change (review M13). Computed from the change, the test profile,
the host, the management ports of the settings and what OPNexus deployed there - nothing is read from the firewall. Two cases
can be told from them:

  no_probe_for_change  no probe can be shown to test the change itself: it is confirmed when the other probes pass
  management_port      a rule change may take the administrator's GUI, SSH or VPN access away: OPNexus proves its own new
                       connection only. The server refuses to keep such a change without a click (``auto_keep_refused``)

The second one errs on the side of the warning (review R2): only what is PROVEN to leave the management and VPN ports alone
stays silent. Port numbers and ranges can prove it, a name never does, and the destination never does - OPNexus does not know here which addresses, aliases or networks are the
firewall's own.

The limits that hold for every change (pending changes of others are applied too; a conflict means no rollback) are fixed
texts of the interface.
"""
import ipaddress
import re
from urllib.parse import urlsplit

from sqlalchemy import select

from app.models.governance import GovernanceSettings
from app.models.rule_deployment import RuleDeployment
from app.services.guarded_change.service import CHANGED_RULE, parts_of

# protocols without ports that carry neither the GUI, SSH nor a VPN port (ESP, AH and GRE: a named limit, see the handbook)
NO_PORTS = {"ICMP", "ICMPV6", "IPV6-ICMP", "ESP", "AH", "GRE", "IGMP"}
# UDP ports an administrator outside commonly comes in through: IKE, IPsec NAT-T, OpenVPN, WireGuard (review D3)
VPN_PORTS = (500, 4500, 1194, 51820)
# fields of a pass rule that cannot take access away; anything else (a gateway, reply-to, state limits) may
PASS_FIELDS = {"enabled", "action", "quick", "interface", "direction", "ipprotocol", "protocol", "source_net", "source_port",
               "source_not", "destination_net", "destination_port", "destination_not", "description", "log", "sequence",
               "placement", "categories"}
BLOCKING = ("block", "reject")


def _net(value):
    try:
        return ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return None


def _inside(address, networks: list) -> bool:
    a = _net(address)
    return a is not None and any(n.version == a.version and a.subnet_of(n) for n in networks)


def _rule_is_tested(rule: dict, probes: list, test_ip: str) -> bool:
    dst, port = _net(rule.get("destination_net")), str(rule.get("destination_port") or "")
    if dst is None:
        return False                       # any, an alias or unchanged: not knowable here
    single = dst.num_addresses == 1 and port.isdigit()
    if single and str(rule.get("protocol") or "").upper() == "TCP":
        src = str(rule.get("source_net") or "any")
        if src == "any" or _inside(test_ip, [n for n in [_net(src)] if n]):
            return True                    # the engine derives a behaviour test from such a rule
    return any(_inside(p.get("dst"), [dst]) and (not port or str(p.get("port") or "") == port) for p in probes)


def _part_is_tested(part: dict, probes: list, test_ip: str) -> bool:
    kind = part.get("type") or "rule"
    if kind == "rule" and part.get("op") in ("add", "set"):
        return _rule_is_tested(part.get("rule") or {}, probes, test_ip)
    if kind == "alias":
        networks = [n for n in map(_net, part.get("content") or []) if n]
        return _inside(test_ip, networks) or any(_inside(p.get("dst"), networks) for p in probes)
    if kind == "route":
        network = _net((part.get("route") or {}).get("network"))
        return network is not None and any(_inside(p.get("dst"), [network]) for p in probes)
    return False


def management_ports(base_url: str, extra=()) -> list[int]:
    """The GUI port OPNexus reaches the firewall on, 443, 22 and the ports of the settings (a GUI or SSH port moved away)."""
    parts = urlsplit(base_url or "")
    default = 80 if parts.scheme == "http" else 443
    try:
        api = parts.port or default
    except ValueError:
        api = default
    return list(dict.fromkeys([api, 443, 22, *(int(p) for p in extra or () if str(p).isdigit())]))


def _covered(spec: str, ports: list[int]) -> int | None:
    """The port of ``ports`` this destination port field may cover; None only when numbers and ranges prove it covers none."""
    for item in spec.split(","):
        numbers = re.fullmatch(r"(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?", item.strip())
        if numbers is None:          # empty or a name: a port alias may be called like a service ("HTTP") and hold anything (review D2)
            return ports[0]
        low, high = int(numbers[1]), int(numbers[2] or numbers[1])
        if high < low:
            return ports[0]
        hit = next((p for p in ports if low <= p <= high), None)
        if hit is not None:
            return hit
    return None


def _port_hit(rule: dict, ports: list[int], udp: list[int]) -> int | None:
    """The port of an administrator's way in (``ports``: GUI and SSH over TCP, ``udp``: VPN) this rule may apply to inbound;
    None only when it is proven that it applies to none."""
    if str(rule.get("enabled") or "") == "0" or rule.get("direction") == "out":
        return None
    protocol = str(rule.get("protocol") or "any").upper()
    if protocol in NO_PORTS:
        return None
    watched = {"TCP": (ports,), "UDP": (udp,), "TCP/UDP": (ports, udp)}.get(protocol)
    if watched is None:              # any protocol: a port restricts nothing
        return ports[0]
    spec = str(rule.get("destination_port") or "").strip()
    return next((hit for group in watched if (hit := _covered(spec, group)) is not None), None)


def _management_hit(part: dict, ports: list[int], udp: list[int], deployed: dict) -> int | None:
    """The management port whose access this rule change may take away, or None. ``deployed``: uuid -> the rule as OPNexus
    wrote it there; a changed or deleted rule that is not in it is unknown and may be the one that lets the administrator in."""
    op, fields = part.get("op"), part.get("rule") or {}
    before = {}
    if op in ("set", "delete"):
        before = deployed.get(str(part.get("uuid") or ""))
        if before is None:
            return ports[0]
        if before.get("action") not in BLOCKING and (hit := _port_hit(before, ports, udp)) is not None:
            return hit                                          # it lets the management ports in: narrowed, moved or gone
    if op == "delete":
        return None
    rule = {**before, **fields}                                 # "set" keeps every field it does not send
    if rule.get("action") != "pass":
        return _port_hit(rule, ports, udp)
    if any(value not in (None, "") and key not in PASS_FIELDS for key, value in rule.items()):
        return ports[0]
    return None


def notes_for(change: dict, profile: dict | None, base_url: str, *, ports=(), deployed: dict | None = None) -> list[dict]:
    """``change`` is validated. A profile with its own probe of the changed rule counts for rules. No profile (basic
    protection): nothing is tested, so nothing is said about probes. ``ports``, ``deployed``: see ``notes_on_host``."""
    probes, test_ip = (profile or {}).get("probes") or [], (profile or {}).get("test_ip") or ""
    parts = parts_of(change)
    own = any(p.get("expect_rule") == CHANGED_RULE for p in probes)
    rules = [p for p in parts if (p.get("type") or "rule") == "rule" and p.get("op") in ("add", "set")]
    untested = [p for p in parts if not (own and len(rules) == 1 and p is rules[0]) and not _part_is_tested(p, probes, test_ip)]
    notes = [{"code": "no_probe_for_change"}] if untested and profile is not None else []
    watched = management_ports(base_url, ports)
    udp = list(dict.fromkeys([*(int(p) for p in ports or () if str(p).isdigit()), *VPN_PORTS]))    # a moved VPN port: the settings
    for p in parts:
        if (p.get("type") or "rule") == "rule" and (port := _management_hit(p, watched, udp, deployed or {})) is not None:
            notes.append({"code": "management_port", "port": port})
            break
    return notes


async def _deployed_rules(db, host_id, change: dict) -> dict:
    """uuid -> what OPNexus wrote last, for the rules this change sets or deletes and whose state there is settled."""
    uuids = [str(p.get("uuid") or "") for p in parts_of(change) if (p.get("type") or "rule") == "rule" and p.get("op") in ("set", "delete")]
    if not uuids:
        return {}
    rows = (await db.execute(select(RuleDeployment.opnsense_rule_uuid, RuleDeployment.status, RuleDeployment.last_payload)
                             .where(RuleDeployment.host_id == host_id, RuleDeployment.opnsense_rule_uuid.in_(uuids))
                             .order_by(RuleDeployment.deployed_at))).all()
    newest = {str(uuid_): (status, payload) for uuid_, status, payload in rows}
    return {u: payload for u, (status, payload) in newest.items() if status in ("success", "reverted") and isinstance(payload, dict)}


async def notes_on_host(db, host, change: dict, profile: dict | None) -> list[dict]:
    """``notes_for`` with what OPNexus knows: the one answer of the start dialog and of the server's refusals."""
    ports = await db.scalar(select(GovernanceSettings.cleanup_management_ports).limit(1))
    return notes_for(change, profile, host.base_url, ports=ports or (), deployed=await _deployed_rules(db, host.id, change))


async def auto_keep_refused(db, host, change: dict) -> bool:
    """May this change NOT be kept without a click? Anything but filter rules is not judged here, so it counts as "may affect"."""
    if any((p.get("type") or "rule") != "rule" for p in parts_of(change)):
        return True
    return any(n["code"] == "management_port" for n in await notes_on_host(db, host, change, None))
