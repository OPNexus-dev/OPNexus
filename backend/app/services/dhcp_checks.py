"""DHCP check catalogue of one firewall (1.44, WP-16): what OPNsense itself does not check, over all three services.

`evaluate` is a pure function: configuration in, findings out, no I/O, nothing stored, nothing logged. Same shape as the findings of the
security posture (`compliance_service.evaluate`): `{id, severity, passed, params}`, one finding per check, always all of them.

    passed True  = nothing found
    passed False = found; `params.count` objects, `params.items` the first MAX_ITEMS of them
    passed None  = could not be decided; `params.reason` says why (a section could not be read, the leases are not available)

Severities (plan 1.44 WP-16, DHCP design 2.2): error = the setting cannot work as intended; warning = probably a mistake; info = a note, no
action needed. On the real firewalls of the design (DHCP design 1.4) *every* reservation lies inside the dynamic range, so
`reservation_in_pool` is an info and never more. A MAC address twice on two interfaces is a device in two networks and no finding.

Rules that apply to every check:

* Objects of a service that is known to be switched off (`services.<name>.enabled is False`) are **not** checked: they have no effect, and
  `orphan_config` names them once. A service whose state is unknown (None) is checked, so a failed detection hides nothing.
* IPv4 only. IPv6 ranges (dnsmasq constructor/RA ranges) and addresses that are not IPv4 are skipped without a verdict.
* An address, pool or network that cannot be read is skipped without a verdict (the firewall's own validation speaks).
* A check whose input section could not be read (`HostNetwork.unavailable`) says "None" instead of "passed", unless it found something.
* **No personal data in a finding.** No MAC address, no host name, no lease content. An item names the object (kind, uuid or ISC interface)
  and its address. The static assignments of ISC are personal data hidden from callers without `hosts.leases` (WP-14): for them an item
  names the ISC interface only (`DhcpInventory.show_isc_assignments`).

UNCHECKED (no Kea and no ISC leases in the lab, DHCP design section 8): that a Kea subnet without a link to an interface is served on the
interface whose network contains it (relayed subnets would be flagged by `range_outside_interface_net`, a warning), the exact row keys of
`option_data_autocollect` in `searchSubnet`, and whether overlapping dnsmasq ranges with different tags are legitimate (the plan makes the
overlap an error, also across services).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from app.schemas.dhcp import DhcpFinding, DhcpInventory, DhcpServices, IscConfig, NetLease
from app.schemas.network import HostNetwork

MAX_ITEMS = 20
IDS = (
    "dhcp.range_outside_interface_net", "dhcp.pool_outside_subnet", "dhcp.range_overlap", "dhcp.reservation_outside_subnet",
    "dhcp.reservation_in_pool", "dhcp.reservation_lease_conflict", "dhcp.duplicate_mac_same_net", "dhcp.duplicate_ip",
    "dhcp.reservation_collides_interface_or_vip", "dhcp.reservation_no_ip", "dhcp.orphan_config", "dhcp.kea_autocollect",
    "dhcp.device_holds_other_address",
    "dhcp.option_unused", "dhcp.boot_without_tftp",      # P2-14: they need reads the inventory does not hold (dhcp_option_checks)
    "dhcp.kea_and_dnsmasq",                              # live 1.44 (LBC-1): appended last, after the option checks
    "dhcp.isc_and_other",                                # live 1.44 (LD-1): ISC next to Kea or dnsmasq
)
# Which section of HostNetwork.unavailable belongs to which service ("vips" and "isc" are special, see _unreadable).
_SECTION_SERVICE = {"dhcp_hosts": "dnsmasq", "dhcp_ranges": "dnsmasq", "kea_subnets": "kea", "kea_reservations": "kea", "isc": "isc"}
_POOL_SPLIT = re.compile(r"[,\r\n]+")
_MAC_SPLIT = re.compile(r"[,;\s]+")


# ── small parsers ──────────────────────────────────────────────────────────────────────────────────────────────────

def _ip4(text) -> ipaddress.IPv4Address | None:
    try:
        ip = ipaddress.ip_address(str(text or "").strip())
    except ValueError:
        return None
    return ip if isinstance(ip, ipaddress.IPv4Address) else None


def _first_ip4(text) -> ipaddress.IPv4Address | None:
    """A dnsmasq host may carry several addresses (comma separated, IPv4 and IPv6): the first IPv4 one."""
    for part in str(text or "").split(","):
        ip = _ip4(part)
        if ip:
            return ip
    return None


def _net4(text) -> ipaddress.IPv4Network | None:
    try:
        net = ipaddress.ip_network(str(text or "").strip(), strict=False)
    except ValueError:
        return None
    return net if isinstance(net, ipaddress.IPv4Network) else None


def _iface4(text) -> ipaddress.IPv4Interface | None:
    try:
        face = ipaddress.ip_interface(str(text or "").strip())
    except ValueError:
        return None
    return face if isinstance(face, ipaddress.IPv4Interface) else None


def _span(first, last) -> tuple[int, int] | None:
    a, b = _ip4(first), _ip4(last)
    return (int(a), int(b)) if a and b and int(a) <= int(b) else None


def _pool(text: str) -> tuple[int, int] | None:
    """A Kea pool: "a - b" or a CIDR. None for anything else (including IPv6)."""
    text = text.strip()
    if "-" in text:
        first, last = text.split("-", 1)
        return _span(first.strip(), last.strip())
    net = _net4(text)
    return (int(net.network_address), int(net.broadcast_address)) if net else None


def _macs(text) -> tuple[str, ...]:
    out = []
    for part in _MAC_SPLIT.split(str(text or "").strip().lower().replace("-", ":")):
        if part and part not in out:
            out.append(part)
    return tuple(out)


def _text(first: int, last: int) -> str:
    return f"{ipaddress.IPv4Address(first)} - {ipaddress.IPv4Address(last)}"


# ── what the checks look at (built once from the inventory) ───────────────────────────────────────────────────────

@dataclass(frozen=True)
class _Range:
    service: str
    ref: dict
    first: int
    last: int
    interface: str | None        # identifier of the interface the range is meant for ("lan"), None = not named


@dataclass(frozen=True)
class _Reservation:
    service: str
    ref: dict
    ip: ipaddress.IPv4Address | None
    ip_given: bool               # an address field that is not empty (it may be IPv6: then `ip` is None, but there is no "no address")
    macs: tuple[str, ...]
    interface: str | None        # ISC knows the interface of the assignment, the others do not


class _World:
    def __init__(self, inv: DhcpInventory):
        self.inv = inv
        services = inv.services
        self.state = {n: getattr(services, n) if services else None for n in ("dnsmasq", "kea", "isc")}
        self.interface_nets: dict[str, list[ipaddress.IPv4Network]] = {}
        self.own: dict[int, str] = {}          # own IPv4 addresses of the firewall -> "interface" | "vip"
        for iface in inv.interfaces:
            for address in iface.addresses:
                face = _iface4(address.address)
                if face:
                    self.own.setdefault(int(face.ip), "interface")
                    if iface.identifier:
                        self.interface_nets.setdefault(iface.identifier, [])
                        if face.network not in self.interface_nets[iface.identifier]:
                            self.interface_nets[iface.identifier].append(face.network)
        for vip in inv.vips:
            face = _iface4(vip.address)
            if face:
                self.own.setdefault(int(face.ip), "vip")
        self.ranges: list[_Range] = []
        self.reservations: list[_Reservation] = []
        self.kea_pools: list[tuple[dict, str, int, int]] = []        # (subnet ref, subnet text, first, last), for pool_outside_subnet
        self._collect()

    def evaluated(self, name: str) -> bool:
        state = self.state[name]
        return state is None or state.enabled is not False

    def networks(self, interface: str | None) -> list[ipaddress.IPv4Network]:
        if interface:
            return self.interface_nets.get(interface, [])
        return [n for nets in self.interface_nets.values() for n in nets]

    def interface_of(self, ip: ipaddress.IPv4Address) -> str | None:
        """The interface whose network contains `ip` (the narrowest one), None when there is none."""
        best: tuple[int, str] | None = None
        for identifier, nets in self.interface_nets.items():
            for net in nets:
                if ip in net and (best is None or net.prefixlen > best[0]):
                    best = (net.prefixlen, identifier)
        return best[1] if best else None

    def _collect(self) -> None:
        inv = self.inv
        if self.evaluated("dnsmasq"):
            for r in inv.dhcp_ranges:
                span = _span(r.start_addr, r.end_addr)
                if span:
                    ref = {"service": "dnsmasq", "kind": "dhcp_range", "uuid": r.uuid, "interface": r.interface, "text": _text(*span)}
                    self.ranges.append(_Range("dnsmasq", ref, span[0], span[1], r.interface or None))
            for h in inv.dhcp_hosts:
                ip = _first_ip4(h.ip)
                ref = {"service": "dnsmasq", "kind": "dhcp_host", "uuid": h.uuid, **({"address": str(ip)} if ip else {})}
                self.reservations.append(_Reservation("dnsmasq", ref, ip, bool(h.ip.strip()), _macs(h.hwaddr), None))
        if self.evaluated("kea"):
            for s in inv.kea_subnets:
                ref = {"service": "kea", "kind": "kea_subnet", "uuid": s.uuid, "text": s.subnet}
                for pool in _POOL_SPLIT.split(s.pools or ""):
                    span = _pool(pool)
                    if span:
                        pref = {**ref, "text": _text(*span)}
                        self.ranges.append(_Range("kea", pref, span[0], span[1], None))
                        self.kea_pools.append((ref, s.subnet, span[0], span[1]))
            for r in inv.kea_reservations:
                ip = _ip4(r.ip_address)
                ref = {"service": "kea", "kind": "kea_reservation", "uuid": r.uuid, **({"address": str(ip)} if ip else {})}
                self.reservations.append(_Reservation("kea", ref, ip, bool(r.ip_address.strip()), _macs(r.hw_address), None))
        if self.evaluated("isc") and inv.isc is not None:
            for i in inv.isc.interfaces:
                if not i.enabled:
                    continue
                span = _span(i.range_from, i.range_to)
                if span:
                    ref = {"service": "isc", "kind": "isc_range", "interface": i.if_, "text": _text(*span)}
                    self.ranges.append(_Range("isc", ref, span[0], span[1], i.if_))
                for m in i.staticmaps:
                    ip = _ip4(m.ipaddr)
                    ref = {"service": "isc", "kind": "isc_staticmap", "interface": i.if_}
                    if ip and inv.show_isc_assignments:
                        ref["address"] = str(ip)
                    self.reservations.append(_Reservation("isc", ref, ip, bool(m.ipaddr.strip()), _macs(m.mac), i.if_))


def _in_any(net_list: list[ipaddress.IPv4Network], first: int, last: int) -> bool:
    return any(int(n.network_address) <= first and last <= int(n.broadcast_address) for n in net_list)


# ── the checks: each returns the items found ──────────────────────────────────────────────────────────────────────

def _range_outside_interface_net(w: _World) -> list[dict]:
    items = []
    for r in w.ranges:
        if r.service == "kea":
            continue                 # a Kea pool is checked against its subnet (pool_outside_subnet), the subnet against the interfaces below
        nets = w.networks(r.interface)
        if not nets:
            items.append({**r.ref, "reason": "no_ipv4"})
        elif not _in_any(nets, r.first, r.last):
            items.append({**r.ref, "reason": "outside"})
    if w.evaluated("kea"):
        for s in w.inv.kea_subnets:
            net = _net4(s.subnet)
            if net is None:
                continue
            nets = w.networks(None)
            if not any(net.subnet_of(n) for n in nets):
                items.append({"service": "kea", "kind": "kea_subnet", "uuid": s.uuid, "text": s.subnet, "reason": "outside" if nets else "no_ipv4"})
    return items


def _pool_outside_subnet(w: _World) -> list[dict]:
    items = []
    for ref, subnet_text, first, last in w.kea_pools:
        net = _net4(subnet_text)
        if net is not None and not (int(net.network_address) <= first and last <= int(net.broadcast_address)):
            items.append({**ref, "pool": _text(first, last)})
    return items


def _range_overlap(w: _World) -> list[dict]:
    items = []
    rs = w.ranges
    for i, a in enumerate(rs):
        for b in rs[i + 1:]:
            if max(a.first, b.first) <= min(a.last, b.last):
                items.append({"a": a.ref, "b": b.ref})
    return items


def _reservation_outside_subnet(w: _World) -> list[dict]:
    items = []
    nets = w.networks(None)
    for r in w.reservations:
        if r.service == "kea" or r.ip is None:
            continue                 # Kea refuses a reservation outside its subnet itself
        if not any(r.ip in n for n in nets):
            items.append(dict(r.ref))
    return items


def _in_pool(w: _World) -> tuple[list[dict], int]:
    items, total = [], 0
    for r in w.reservations:
        if r.ip is None:
            continue
        total += 1
        if any(g.first <= int(r.ip) <= g.last for g in w.ranges):
            items.append(dict(r.ref))
    return items, total


def _duplicate_mac_same_net(w: _World) -> list[dict]:
    groups: dict[tuple[str, str], list[_Reservation]] = {}
    for r in w.reservations:
        net = r.interface or (w.interface_of(r.ip) if r.ip else None)
        if net is None:
            continue                 # no network known: the same MAC elsewhere is no verdict
        for mac in r.macs:
            groups.setdefault((net, mac), []).append(r)
    return [{"a": g[0].ref, "b": g[1].ref, "n": len(g), "interface": key[0]} for key, g in groups.items() if len(g) > 1]


def _duplicate_ip(w: _World) -> list[dict]:
    groups: dict[int, list[_Reservation]] = {}
    for r in w.reservations:
        if r.ip is not None:
            groups.setdefault(int(r.ip), []).append(r)
    return [{"a": g[0].ref, "b": g[1].ref, "n": len(g)} for g in groups.values() if len(g) > 1]


def _collides(w: _World) -> list[dict]:
    items = []
    for r in w.reservations:
        if r.ip is not None and int(r.ip) in w.own:
            items.append({**r.ref, "own": w.own[int(r.ip)]})
    for g in w.ranges:
        hit = next((a for a in sorted(w.own) if g.first <= a <= g.last), None)
        if hit is not None:
            items.append({**g.ref, "address": str(ipaddress.IPv4Address(hit)), "own": w.own[hit]})
    return items


def _no_ip(w: _World) -> list[dict]:
    return [dict(r.ref) for r in w.reservations if r.service != "kea" and not r.ip_given]


def _orphans(w: _World) -> list[dict]:
    inv = w.inv
    items = []
    if w.state["dnsmasq"] is not None and w.state["dnsmasq"].enabled is False:
        # Hosts without a hardware address are DNS entries of dnsmasq, not DHCP objects: only the ranges and the reservations count.
        ranges = sum(1 for r in inv.dhcp_ranges if _span(r.start_addr, r.end_addr))
        reservations = sum(1 for h in inv.dhcp_hosts if h.hwaddr.strip())
        if ranges or reservations:
            items.append({"service": "dnsmasq", "ranges": ranges, "reservations": reservations})
    if w.state["kea"] is not None and w.state["kea"].enabled is False and (inv.kea_subnets or inv.kea_reservations):
        items.append({"service": "kea", "ranges": len(inv.kea_subnets), "reservations": len(inv.kea_reservations)})
    gone = _gone_isc_sections(inv)
    if w.state["isc"] is not None and w.state["isc"].enabled is False and inv.isc is not None:
        used = [i for i in inv.isc.interfaces if i.enabled and i not in gone and (_span(i.range_from, i.range_to) or i.staticmaps)]
        if used:
            items.append({"service": "isc", "ranges": sum(1 for i in used if _span(i.range_from, i.range_to)),
                          "reservations": sum(len(i.staticmaps) for i in used)})
    if gone:
        # 1.46 (LE-9): OPNsense does not remove the DHCP section of the old ISC server when its interface is deleted; it stays in the configuration under the old
        # name. Named whether ISC is on or off (the entry says which interfaces it was).
        items.append({"service": "isc", "ranges": sum(1 for i in gone if _span(i.range_from, i.range_to)), "reservations": sum(len(i.staticmaps) for i in gone),
                      "interfaces": ", ".join(i.if_ for i in gone)})
    return items


def _gone_isc_sections(inv: DhcpInventory) -> list:
    """The switched-on ISC sections that have a range or assignments and belong to an interface the firewall no longer has. Nothing is claimed when the
    interface list or the ISC configuration could not be read (an empty list is no list)."""
    if inv.isc is None or not inv.interfaces or "interfaces" in inv.unavailable:
        return []
    known = {i.identifier for i in inv.interfaces if i.identifier}
    return [i for i in inv.isc.interfaces if i.enabled and i.if_ not in known and (_span(i.range_from, i.range_to) or i.staticmaps)]


def _autocollect(w: _World) -> tuple[list[dict], bool]:
    """(subnets that collect options, whether some subnet did not say)."""
    if not w.evaluated("kea"):
        return [], False
    items = [{"service": "kea", "kind": "kea_subnet", "uuid": s.uuid, "text": s.subnet} for s in w.inv.kea_subnets if s.option_data_autocollect is True]
    unknown = any(s.option_data_autocollect is None for s in w.inv.kea_subnets)
    return items, unknown


def _two_services(w: _World) -> tuple[list[dict], bool]:
    """(the item when Kea and dnsmasq DHCP are both active, whether it is open because one of them could not be told). Both bind UDP port 67: the second
    one to start has no socket (live 1.44 LBC-1: Kea ran without a socket, or dnsmasq stayed down). ISC is the check `_isc_and_other`."""
    kea, dnsmasq = w.state["kea"], w.state["dnsmasq"]
    if kea is not None and dnsmasq is not None and kea.enabled is True and dnsmasq.enabled is True:
        return [{"service": "kea", "with": "dnsmasq"}], False
    unknown = [s for s in (kea, dnsmasq) if s is None or s.enabled is None]
    other_on = any(s is not None and s.enabled is True for s in (kea, dnsmasq))
    return [], bool(unknown) and other_on


def _isc_and_other(w: _World) -> tuple[list[dict], bool]:
    """(one item per service that is on together with ISC, whether it is open because that cannot be told). ISC dhcpd holds UDP port 67 on every address, so
    Kea or dnsmasq next to it, on whatever interface, has no socket (live 1.44 LD-1)."""
    isc = w.state["isc"]
    others = [(name, w.state[name]) for name in ("kea", "dnsmasq")]
    if isc is not None and isc.enabled is True:
        items = [{"service": "isc", "with": name} for name, state in others if state is not None and state.enabled is True]
        if items:
            return items, False
        return [], any(state is None or state.enabled is None for _, state in others)
    other_on = any(state is not None and state.enabled is True for _, state in others)
    return [], (isc is None or isc.enabled is None) and other_on


def _lease_conflicts(w: _World, leases: list[NetLease], now: datetime) -> list[dict]:
    """An active lease of the reserved address that belongs to a device with another MAC address. The lease itself (MAC, name) does not
    leave this function: the item names the reservation, the address and the service that holds the lease."""
    by_ip: dict[int, list[NetLease]] = {}
    for lease in leases:
        ip = _ip4(lease.address)
        if ip is None or not lease.held or (lease.expires_at is not None and lease.expires_at < now):
            continue
        by_ip.setdefault(int(ip), []).append(lease)
    items = []
    for r in w.reservations:
        if r.ip is None or not r.macs:
            continue
        for lease in by_ip.get(int(r.ip), []):
            mac = _macs(lease.mac)
            if mac and mac[0] not in r.macs:
                items.append({**r.ref, "address": str(r.ip), "lease_service": lease.backend})
                break
    return items


def _device_elsewhere(w: _World, leases: list[NetLease], now: datetime) -> list[dict]:
    """The other way round (hint): a device that has a reservation holds an active lease for ANOTHER address of the same network. That happens right after
    a reservation was made (the device keeps what it has until its next renewal) and when the reservation is not the one the device uses. A device that
    is reserved with several addresses, or one that holds a lease in a network where it has no reservation, is no finding. The lease (MAC, name) does
    not leave this function, like in `_lease_conflicts`."""
    by_mac: dict[str, list[tuple[int, str]]] = {}
    for lease in leases:
        ip = _ip4(lease.address)
        if ip is None or not lease.held or (lease.expires_at is not None and lease.expires_at < now):
            continue
        for mac in _macs(lease.mac):
            by_mac.setdefault(mac, []).append((int(ip), lease.backend))
    reserved_by_mac: dict[str, set[int]] = {}
    for r in w.reservations:
        if r.ip is not None:
            for mac in r.macs:
                reserved_by_mac.setdefault(mac, set()).add(int(r.ip))
    items = []
    for r in w.reservations:
        if r.ip is None or not r.macs:
            continue
        net = w.interface_of(r.ip)
        for mac in r.macs:
            held = [(a, backend) for a, backend in by_mac.get(mac, []) if a not in reserved_by_mac[mac]
                    and net is not None and w.interface_of(ipaddress.IPv4Address(a)) == net]
            if held:
                items.append({**r.ref, "address": str(r.ip), "lease_service": held[0][1]})
                break
    return items


# ── assembling ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _unreadable(w: _World, sections: tuple[str, ...]) -> list[str]:
    """The sections this check needs that could not be read. A section of a service that is off or not installed does not count."""
    missing = []
    for section in sections:
        if section not in w.inv.unavailable:
            continue
        service = _SECTION_SERVICE.get(section)
        if service:
            state = w.state[service]
            if state is not None and (state.installed is False or state.enabled is False):
                continue
        missing.append(section)
    return missing


def _finding(w: _World, id_: str, severity: str, items: list[dict], needs: tuple[str, ...], **extra) -> DhcpFinding:
    params: dict = {"count": len(items), **extra}
    if items:
        params["items"] = items[:MAX_ITEMS]
        if len(items) > MAX_ITEMS:
            params["more"] = len(items) - MAX_ITEMS
        return DhcpFinding(id=id_, severity=severity, passed=False, params=params)      # a found problem stands, whatever could not be read
    missing = _unreadable(w, needs)
    if missing:
        return DhcpFinding(id=id_, severity=severity, passed=None, params={"reason": "section_unavailable", "sections": missing})
    return DhcpFinding(id=id_, severity=severity, passed=True, params=params)


def evaluate(inv: DhcpInventory, leases: list[NetLease] | None, *, leases_reason: str = "needs_hosts_leases",
             leases_partial: bool = False, now: datetime | None = None, options=None) -> list[DhcpFinding]:
    """All checks of the catalogue, in the order of `IDS`.

    `leases` is None when the caller must not or could not read them: `reservation_lease_conflict` is then undecided with
    `params.reason = leases_reason` ("needs_hosts_leases" without the permission; "throttled", "leases_unavailable" otherwise).
    `leases_partial` (a service did not answer, or the list was cut): no conflict found is then undecided, one found still counts.
    `options` (P2-14, ``dhcp_option_checks.OptionChecks``): the facts of the two option checks; None = not read, both are undecided ("not_read").
    They are only checked while Kea is not known to be switched off, like every object of a service."""
    w = _World(inv)
    now = now or datetime.now(timezone.utc)
    in_pool, with_ip = _in_pool(w)
    collect, collect_unknown = _autocollect(w)
    out = [
        _finding(w, IDS[0], "warning", _range_outside_interface_net(w), ("dhcp_ranges", "kea_subnets", "isc")),
        _finding(w, IDS[1], "error", _pool_outside_subnet(w), ("kea_subnets",)),
        _finding(w, IDS[2], "error", _range_overlap(w), ("dhcp_ranges", "kea_subnets", "isc")),
        _finding(w, IDS[3], "warning", _reservation_outside_subnet(w), ("dhcp_hosts", "isc")),
        _finding(w, IDS[4], "info", in_pool, ("dhcp_hosts", "kea_reservations", "dhcp_ranges", "kea_subnets", "isc"), of=with_ip),
    ]
    if leases is None:
        out.append(DhcpFinding(id=IDS[5], severity="warning", passed=None, params={"reason": leases_reason}))
    else:
        conflicts = _lease_conflicts(w, leases, now)
        if conflicts or not leases_partial:
            out.append(_finding(w, IDS[5], "warning", conflicts, ("dhcp_hosts", "kea_reservations", "isc")))
        else:
            out.append(DhcpFinding(id=IDS[5], severity="warning", passed=None, params={"reason": leases_reason or "leases_unavailable"}))
    out += [
        _finding(w, IDS[6], "error", _duplicate_mac_same_net(w), ("dhcp_hosts", "kea_reservations", "isc")),
        _finding(w, IDS[7], "error", _duplicate_ip(w), ("dhcp_hosts", "kea_reservations", "isc")),
        _finding(w, IDS[8], "error", _collides(w), ("dhcp_hosts", "kea_reservations", "dhcp_ranges", "kea_subnets", "isc", "vips")),
        _finding(w, IDS[9], "info", _no_ip(w), ("dhcp_hosts", "isc")),
        _finding(w, IDS[10], "info", _orphans(w), ()),
    ]
    if collect or not collect_unknown:
        out.append(_finding(w, IDS[11], "info", collect, ("kea_subnets",)))
    else:
        out.append(DhcpFinding(id=IDS[11], severity="info", passed=None, params={"reason": "field_unknown"}))
    if leases is None:
        out.append(DhcpFinding(id=IDS[12], severity="info", passed=None, params={"reason": leases_reason}))
    else:
        elsewhere = _device_elsewhere(w, leases, now)
        if elsewhere or not leases_partial:
            out.append(_finding(w, IDS[12], "info", elsewhere, ("dhcp_hosts", "kea_reservations", "dhcp_ranges", "kea_subnets", "isc")))
        else:
            out.append(DhcpFinding(id=IDS[12], severity="info", passed=None, params={"reason": leases_reason or "leases_unavailable"}))
    out += _option_findings(w, options)
    both, both_unknown = _two_services(w)
    if both_unknown:
        out.append(DhcpFinding(id=IDS[15], severity="error", passed=None, params={"reason": "unknown"}))
    else:
        out.append(_finding(w, IDS[15], "error", both, ()))
    with_isc, with_isc_unknown = _isc_and_other(w)
    if with_isc_unknown:
        out.append(DhcpFinding(id=IDS[16], severity="error", passed=None, params={"reason": "unknown"}))
    else:
        out.append(_finding(w, IDS[16], "error", with_isc, ()))
    return out


def _option_findings(w: _World, options) -> list[DhcpFinding]:
    """The two checks of own options and network boot (P2-14), from the facts the route read; see ``dhcp_option_checks``."""
    out = []
    for id_, items, reason in ((IDS[13], getattr(options, "unused", None), getattr(options, "unused_reason", "")),
                               (IDS[14], getattr(options, "boot", None), getattr(options, "boot_reason", ""))):
        if not w.evaluated("kea"):
            out.append(DhcpFinding(id=id_, severity="info", passed=True, params={"count": 0}))      # Kea is off or missing: its objects have no effect, `orphan_config` says so
        elif options is None:
            out.append(DhcpFinding(id=id_, severity="info", passed=None, params={"reason": "not_read"}))
        elif items is None:
            out.append(DhcpFinding(id=id_, severity="info", passed=None, params={"reason": reason or "unknown"}))
        else:
            out.append(_finding(w, id_, "info", items, ()))
    return out


def build_inventory(net: HostNetwork, services: DhcpServices | None, isc: IscConfig | None, isc_status: str,
                    *, show_isc_assignments: bool) -> DhcpInventory:
    """The inventory of one firewall from what the pages already read. `unavailable` is the unreadable DHCP sections of `net` plus "isc"
    when the plugin is installed but its configuration could not be read (isc_status "throttled" or "unavailable")."""
    unreadable = [s for s in net.unavailable if s in ("dhcp_hosts", "dhcp_ranges", "kea_subnets", "kea_reservations", "vips")]
    if isc_status in ("throttled", "unavailable"):
        unreadable.append("isc")
    return DhcpInventory(
        services=services, interfaces=net.interfaces, vips=net.vips, dhcp_hosts=net.dhcp_hosts, dhcp_ranges=net.dhcp_ranges,
        kea_subnets=net.kea_subnets, kea_reservations=net.kea_reservations, isc=isc, isc_status=isc_status,
        unavailable=sorted(unreadable), show_isc_assignments=show_isc_assignments)


def needs_leases(inv: DhcpInventory) -> bool:
    """Whether reading the leases can change an answer: only a reservation with an address and a MAC address can conflict with one.
    The route skips the (costly) lease read otherwise."""
    w = _World(inv)
    return any(r.ip is not None and r.macs for r in w.reservations)
