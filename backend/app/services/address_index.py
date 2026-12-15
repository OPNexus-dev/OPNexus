"""Address overview (1.44 Phase 2, P2-11, IPAM light): who has which address, across all firewalls, from what OPNexus already holds.

Pure functions (entries from the caches, the query, the search, the free addresses) and one loader. **Nothing is asked of a firewall and nothing new is
stored**: the sources are the DHCP cache (P2-07: interfaces, virtual IPs, Kea reservations, dnsmasq hosts, ISC assignments from the newest local backup),
the DNS cache (host overrides), the central NAT objects and the registered firewalls themselves.

Privacy (Q7-08/09/10, plan P17/P18). A MAC address and every ISC assignment (a device name with its MAC address) are personal data: without
`hosts.leases` they are taken out of the entries BEFORE the query runs (`visible`), so a search by MAC address finds nothing and the number of hits
cannot tell what is hidden. Reservations of Kea and dnsmasq stay visible with their name and address as on the network pages (Q7-08, documented), but
their MAC address is shown only with `hosts.leases`. Leases themselves are NOT part of this module (`routers/addresses.py` reads them live, audited,
never stored). R21: every loader takes `host_ids` (the set of firewalls to read from) - today all enabled ones; filter the set before reading.

UNCHECKED: ISC `pool` sections beyond the first range are not parsed (isc_dhcp_config), so the free addresses of an ISC interface know its first range only.
"""
from __future__ import annotations

import bisect
import ipaddress
import re
import uuid
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.models.network_inventory import NetworkInventory
from app.models.one_to_one import OneToOneRule
from app.models.port_forward import PortForwardRule
from app.schemas.addresses import AddressHit, AddressSourceInfo
from app.schemas.dhcp import HostDhcpCopy
from app.schemas.dns import DnsOverride
from app.services import dhcp_inventory, dns_inventory

MAX_HITS = 500
MIN_QUERY = 2
MAX_FREE = 50
MIN_PREFIX = 16        # a free-address search over more than a /16 (65 534 addresses) is refused
SOURCE_ORDER = {"firewall": 0, "interface": 1, "vip": 2, "kea_reservation": 3, "dnsmasq_host": 4, "isc_staticmap": 5, "dns_override": 6, "nat_target": 7}
PERSONAL_SOURCES = ("isc_staticmap",)


# ── small helpers (pure) ────────────────────────────────────────────────────────────────────────────────────────

def ip_of(text: str | None):
    """The address in `text` ("192.0.2.1", "192.0.2.1/24", "fe80::1%vtnet0") or None."""
    if not text:
        return None
    try:
        return ipaddress.ip_address(text.strip().split("/")[0].split("%")[0])
    except ValueError:
        return None


def _fqdn(name: str, domain: str) -> str:
    return ".".join(part for part in (name, domain) if part)


def parse_pools(text: str) -> list[tuple[int, int]]:
    """IPv4 ranges of a Kea `pools` text ("a-b", "a - b" or a CIDR, separated by comma or line break). What cannot be read is left out."""
    out: list[tuple[int, int]] = []
    for part in re.split(r"[,\n;]", text or ""):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                low, high = (ipaddress.ip_address(p.strip()) for p in part.split("-", 1))
                if low.version == 4 and high.version == 4 and int(low) <= int(high):
                    out.append((int(low), int(high)))
            elif "/" in part:
                net = ipaddress.ip_network(part, strict=False)
                if net.version == 4:
                    out.append((int(net.network_address), int(net.broadcast_address)))
        except ValueError:
            continue
    return out


# ── entries from the sources (pure) ─────────────────────────────────────────────────────────────────────────────

def dhcp_entries(copy: HostDhcpCopy) -> list[AddressHit]:
    """Every address the DHCP cache of one firewall holds, with MAC addresses and ISC assignments (filter with `visible`)."""
    data, base = copy.data, dict(host_id=copy.host_id, host_name=copy.host_name)
    out: list[AddressHit] = []
    vip_addresses = {str(ip) for v in data.vips if (ip := ip_of(v.address))}
    for iface in data.interfaces:
        for text in iface.addresses:
            ip = ip_of(text)
            if ip is not None and str(ip) not in vip_addresses:
                out.append(AddressHit(address=str(ip), name=iface.description or iface.identifier or iface.device, source="interface",
                                      object_ref=iface.identifier or iface.device, **base))
    for vip in data.vips:
        if (ip := ip_of(vip.address)) is not None:
            out.append(AddressHit(address=str(ip), name=vip.description or vip.mode, description=f"{vip.mode} {vip.interface}".strip(), source="vip",
                                  object_ref=vip.uuid, **base))
    for res in data.kea_reservations:
        if (ip := ip_of(res.ip_address)) is not None:
            out.append(AddressHit(address=str(ip), mac=res.hw_address or None, name=res.hostname, description=res.description, source="kea_reservation",
                                  object_ref=res.uuid, **base))
    for host in data.dnsmasq_hosts:
        for part in (host.ip or "").split(","):
            if (ip := ip_of(part)) is not None:
                out.append(AddressHit(address=str(ip), mac=host.hwaddr or None, name=_fqdn(host.host, host.domain), description=host.description,
                                      source="dnsmasq_host", object_ref=host.uuid, **base))
    for iface in data.isc:
        for item in iface.staticmaps:
            if (ip := ip_of(item.ipaddr)) is not None:
                out.append(AddressHit(address=str(ip), mac=item.mac or None, name=item.hostname, description=item.description, source="isc_staticmap",
                                      object_ref=iface.if_, **base))
    return out


def dns_entries(host: OpnsenseHost, overrides: Iterable[DnsOverride]) -> list[AddressHit]:
    out = []
    for o in overrides:
        if o.rr in ("A", "AAAA") and o.enabled and (ip := ip_of(o.server)) is not None:
            out.append(AddressHit(address=str(ip), name=dns_inventory.fqdn(o.hostname, o.domain), description=o.description, host_id=str(host.id),
                                  host_name=host.name, source="dns_override", object_ref=o.uuid))
    return out


def nat_entries(port_forwards: Iterable[PortForwardRule], one_to_ones: Iterable[OneToOneRule]) -> list[AddressHit]:
    """NAT targets (central objects, no firewall): the internal address of a port forward and the external address of a 1:1 rule, when they are a single address."""
    out = []
    for rule in port_forwards:
        if (ip := ip_of(rule.target)) is not None and "/" not in rule.target:
            out.append(AddressHit(address=str(ip), name=rule.description, source="nat_target", object_ref=f"port-forward:{rule.id}"))
    for rule in one_to_ones:
        if (ip := ip_of(rule.external)) is not None and "/" not in rule.external:
            out.append(AddressHit(address=str(ip), name=rule.description, source="nat_target", object_ref=f"one-to-one:{rule.id}"))
    return out


def firewall_address(host: OpnsenseHost) -> str | None:
    """The address OPNexus reaches a firewall at, when its base URL names an IP address (not a DNS name)."""
    try:
        ip = ip_of(urlsplit(host.base_url).hostname or "")
    except ValueError:
        return None
    return str(ip) if ip is not None else None


def firewall_entries(hosts: Iterable[OpnsenseHost]) -> list[AddressHit]:
    return [AddressHit(address=address, name=host.name, host_id=str(host.id), host_name=host.name, source="firewall",
                       object_ref=str(host.id)) for host in hosts if (address := firewall_address(host))]


def visible(entries: Iterable[AddressHit], may_leases: bool) -> list[AddressHit]:
    """What a caller may see: without `hosts.leases` no ISC assignment and no MAC address (copies, the entries stay as they are)."""
    if may_leases:
        return list(entries)
    return [hit.model_copy(update={"mac": None}) for hit in entries if hit.source not in PERSONAL_SOURCES]


# ── the query and the search (pure) ─────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Query:
    kind: str                 # "ip", "net", "mac", "text"
    ip: object = None
    net: object = None
    text: str = ""            # the MAC digits for "mac", the lower-case text for "text"


_MAC_FRAGMENT = re.compile(r"^(?:[0-9a-f]{1,2}[:-])+[0-9a-f]{0,2}$")


def parse_query(q: str) -> Query:
    text = q.strip().lower()
    if (ip := ip_of(text)) is not None and "/" not in text:
        return Query("ip", ip=ip)
    if "/" in text:
        try:
            return Query("net", net=ipaddress.ip_network(text, strict=False))
        except ValueError:
            pass
    digits = re.sub(r"[^0-9a-f]", "", text)
    if (_MAC_FRAGMENT.match(text) and len(digits) >= 4) or re.fullmatch(r"[0-9a-f]{12}", text):
        return Query("mac", text=digits)
    return Query("text", text=text)


def matches(hit: AddressHit, query: Query) -> bool:
    if query.kind == "ip":
        return ip_of(hit.address) == query.ip
    if query.kind == "net":
        ip = ip_of(hit.address)
        return ip is not None and ip.version == query.net.version and ip in query.net
    if query.kind == "mac":
        return bool(hit.mac) and query.text in re.sub(r"[^0-9a-f]", "", hit.mac.lower())
    return query.text in hit.address.lower() or query.text in hit.name.lower() or query.text in hit.description.lower()


def _sort_key(hit: AddressHit):
    ip = ip_of(hit.address)
    return (ip.version, int(ip), hit.host_name or "", SOURCE_ORDER.get(hit.source, 9), hit.name, hit.object_ref)


def search(entries: Iterable[AddressHit], q: str, *, may_leases: bool, limit: int = MAX_HITS) -> tuple[list[AddressHit], bool]:
    """(hits, truncated). Shorter than MIN_QUERY characters finds nothing. Without `may_leases` the personal data is out before the query runs."""
    if len(q.strip()) < MIN_QUERY:
        return [], False
    query = parse_query(q)
    found = sorted((hit for hit in visible(entries, may_leases) if matches(hit, query)), key=_sort_key)
    return found[:limit], len(found) > limit


# ── free addresses (pure) ───────────────────────────────────────────────────────────────────────────────────────

def merged(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for low, high in sorted(ranges):
        if out and low <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], high)
        else:
            out.append([low, high])
    return [(a, b) for a, b in out]


def pool_ranges(copy: HostDhcpCopy) -> list[tuple[int, int]]:
    """Every IPv4 pool the firewall's services hand out from: Kea pools, dnsmasq ranges, the ISC range (first range only, UNCHECKED beyond it).
    A switched-off service counts too: its pool is still reserved on paper."""
    data, out = copy.data, []
    for subnet in data.kea_subnets:
        out += parse_pools(subnet.pools)
    for rng in data.dnsmasq_ranges:
        low, high = ip_of(rng.start_addr), ip_of(rng.end_addr)
        if low is not None and high is not None and low.version == high.version == 4 and int(low) <= int(high):
            out.append((int(low), int(high)))
    for iface in data.isc:
        low, high = ip_of(iface.range_from), ip_of(iface.range_to)
        if low is not None and high is not None and low.version == high.version == 4 and int(low) <= int(high):
            out.append((int(low), int(high)))
    return out


def used_addresses(copy: HostDhcpCopy) -> set[int]:
    """IPv4 addresses that are taken by configuration: interfaces, virtual IPs, reservations, ISC assignments."""
    data = copy.data
    texts = [a for i in data.interfaces for a in i.addresses] + [v.address for v in data.vips] + [r.ip_address for r in data.kea_reservations]
    texts += [p for h in data.dnsmasq_hosts for p in h.ip.split(",")] + [m.ipaddr for i in data.isc for m in i.staticmaps]
    return {int(ip) for t in texts if (ip := ip_of(t)) is not None and ip.version == 4}


def free_addresses(copy: HostDhcpCopy, network: ipaddress.IPv4Network, count: int, *, extra_used: Iterable[int] = ()) -> list[str]:
    """The first `count` addresses of `network` that are no pool address, no interface or virtual IP, no reservation or assignment and none of
    `extra_used` (active leases, when the caller read them)."""
    used = used_addresses(copy) | set(extra_used)
    pools = merged(pool_ranges(copy))           # sorted and disjoint: one binary search per address instead of a walk over every pool
    starts = [low for low, _ in pools]
    out: list[str] = []
    for ip in network.hosts():
        n = int(ip)
        at = bisect.bisect_right(starts, n) - 1
        if n in used or (at >= 0 and n <= pools[at][1]):
            continue
        out.append(str(ip))
        if len(out) >= min(count, MAX_FREE):
            break
    return out


def is_wan(iface) -> bool:
    """An interface that is the firewall's uplink: assigned as `wan`, or described as WAN."""
    return (iface.identifier or "").lower() == "wan" or (iface.description or "").strip().lower() == "wan"


def known_networks(copies: Iterable[HostDhcpCopy]) -> list[tuple[ipaddress.IPv4Network, list[str], bool]]:
    """The IPv4 networks some firewall has an interface in (enabled interfaces, from their CIDR addresses), each with the names of those firewalls and
    whether the network is WAN-only (every interface in it is a WAN interface), sorted: LAN-side networks first, then WAN-only ones, each by address.
    Host routes and networks larger than a free-address search accepts are left out."""
    found: dict[ipaddress.IPv4Network, tuple[set[str], list[bool]]] = {}
    for copy in copies:
        for iface in copy.data.interfaces:
            if not iface.enabled:
                continue
            for text in iface.addresses:
                try:
                    net = ipaddress.ip_interface(text.strip().split("%")[0]).network
                except ValueError:
                    continue
                if net.version == 4 and MIN_PREFIX <= net.prefixlen <= 30 and not net.is_link_local:
                    names, wans = found.setdefault(net, (set(), []))
                    names.add(copy.host_name)
                    wans.append(is_wan(iface))
    rows = [(net, sorted(names), all(wans)) for net, (names, wans) in found.items()]
    return sorted(rows, key=lambda r: (r[2], int(r[0].network_address), r[0].prefixlen))


def hosts_in_network(copies: Iterable[HostDhcpCopy], network: ipaddress.IPv4Network) -> list[HostDhcpCopy]:
    """The firewalls that have an enabled interface inside `network`."""
    out = []
    for copy in copies:
        for iface in copy.data.interfaces:
            if iface.enabled and any((ip := ip_of(a)) is not None and ip.version == 4 and ip in network for a in iface.addresses):
                out.append(copy)
                break
    return out


def free_in_network(copies: Iterable[HostDhcpCopy], entries: Iterable[AddressHit], network: ipaddress.IPv4Network, count: int, *,
                    extra_used: Iterable[int] = ()) -> list[str]:
    """Network-wide: the first `count` addresses of `network` that no firewall knows as taken. Taken = an address in ANY entry (interfaces, virtual IPs,
    reservations, DNS overrides, NAT targets, the management address of every firewall) or in a pool of ANY firewall, or one of `extra_used` (live
    leases). One firewall alone does not know the interface address of its neighbour, so the old per-firewall answer offered it as free."""
    used = {int(ip) for hit in entries if (ip := ip_of(hit.address)) is not None and ip.version == 4} | set(extra_used)
    ranges = [r for copy in copies for r in pool_ranges(copy)]
    pools = merged(ranges)
    starts = [low for low, _ in pools]
    out: list[str] = []
    for ip in network.hosts():
        n = int(ip)
        at = bisect.bisect_right(starts, n) - 1
        if n in used or (at >= 0 and n <= pools[at][1]):
            continue
        out.append(str(ip))
        if len(out) >= min(count, MAX_FREE):
            break
    return out


# ── loading (reads the database only) ───────────────────────────────────────────────────────────────────────────

def source_info(copies: Iterable[HostDhcpCopy]) -> list[AddressSourceInfo]:
    return [AddressSourceInfo(host_id=c.host_id, host_name=c.host_name, fetched_at=c.fetched_at.isoformat() if c.fetched_at else None, isc_state=c.data.isc_state,
                              isc_backup_at=c.data.isc_backup_at.isoformat() if c.data.isc_backup_at else None, error=c.error) for c in copies]


# Per firewall, in this process: the DHCP copy with its entries, and the DNS entries, each built once per stored read. The palette searches on every
# keystroke: parsing every inventory each time (and reading up to 2 MiB of JSON per firewall from the database to do it) would be the cost of a fan-out
# (Q7-06). So `load` first reads only host, `fetched_at` and `error` of the stored rows and fetches the data of the firewalls whose key changed.
# Out of date when the stored copy, the name or the cluster of the firewall changed.
_built: dict[uuid.UUID, tuple[tuple, HostDhcpCopy, list[AddressHit]]] = {}
_dns_built: dict[uuid.UUID, tuple[tuple, list[AddressHit]]] = {}


async def _hosts(db: AsyncSession, host_ids: list | None) -> list[OpnsenseHost]:
    query = select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name)
    if host_ids is not None:
        query = query.where(OpnsenseHost.id.in_(host_ids))
    return list((await db.scalars(query)).all())


async def _keys(db: AsyncSession, ids: set[uuid.UUID]) -> dict[tuple[uuid.UUID, str], tuple]:
    """(host id, area) -> (fetched_at, error) of the stored rows; the `data` column is not read."""
    if not ids:
        return {}
    rows = await db.execute(select(NetworkInventory.host_id, NetworkInventory.area, NetworkInventory.fetched_at, NetworkInventory.error)
                            .where(NetworkInventory.host_id.in_(ids), NetworkInventory.area.in_((dhcp_inventory.AREA, dns_inventory.AREA))))
    return {(row.host_id, row.area): (row.fetched_at, row.error) for row in rows}


async def _rows(db: AsyncSession, area: str, ids: list[uuid.UUID]) -> dict[uuid.UUID, NetworkInventory]:
    if not ids:
        return {}
    found = await db.scalars(select(NetworkInventory).where(NetworkInventory.area == area, NetworkInventory.host_id.in_(ids)))
    return {row.host_id: row for row in found}


async def load(db: AsyncSession, host_ids: list | None = None, *, include_nat: bool = False) -> tuple[list[AddressHit], list[HostDhcpCopy]]:
    """(entries, DHCP copies) of the firewalls in `host_ids` (None = every enabled one; R21: the caller narrows the set before this reads). NAT targets only
    when `include_nat` (the caller may read rules). No firewall is asked. The copies are shared (do not change them)."""
    hosts = await _hosts(db, host_ids)
    present = {host.id for host in hosts}
    if host_ids is None:
        for cache in (_built, _dns_built):
            for gone in [key for key in cache if key not in present]:
                del cache[gone]
    keys = await _keys(db, present)
    stale_dhcp = {h.id for h in hosts if (known := _built.get(h.id)) is None or known[0] != (*keys.get((h.id, dhcp_inventory.AREA), (None, None)), h.name, h.cluster_name)}
    stale_dns = [h.id for h in hosts if (h.id, dns_inventory.AREA) in keys and ((known := _dns_built.get(h.id)) is None or known[0] != (keys[(h.id, dns_inventory.AREA)][0], h.name))]
    dhcp_rows = await _rows(db, dhcp_inventory.AREA, list(stale_dhcp))
    dns_rows = await _rows(db, dns_inventory.AREA, stale_dns)
    copies: list[HostDhcpCopy] = []
    entries: list[AddressHit] = []
    for host in hosts:
        key = (*keys.get((host.id, dhcp_inventory.AREA), (None, None)), host.name, host.cluster_name)
        if host.id in stale_dhcp:
            copy = dhcp_inventory.copy_of(host, dhcp_rows.get(host.id))
            _built[host.id] = (key, copy, dhcp_entries(copy))
        copies.append(_built[host.id][1])
        entries += _built[host.id][2]
        if (host.id, dns_inventory.AREA) not in keys:
            _dns_built.pop(host.id, None)
            continue
        dns_key = (keys[(host.id, dns_inventory.AREA)][0], host.name)
        if host.id in dns_rows:
            row = dns_rows[host.id]
            slim = dns_inventory._overrides_of(host, row)           # the DNS search's own slim copy: one parse of a stored read for both
            overrides = slim.overrides if slim else []
            _dns_built[host.id] = (dns_key, dns_entries(host, overrides))
        entries += _dns_built[host.id][1] if host.id in _dns_built else []
    entries += firewall_entries(hosts)
    if include_nat:
        forwards = (await db.scalars(select(PortForwardRule).where(PortForwardRule.enabled.is_(True)))).all()
        binats = (await db.scalars(select(OneToOneRule).where(OneToOneRule.enabled.is_(True)))).all()
        entries += nat_entries(forwards, binats)
    return entries, copies


def lease_matches(lease, query: Query) -> bool:
    """The same query for a live lease row (address, MAC, name, interface, vendor)."""
    if query.kind == "ip":
        return ip_of(lease.address) == query.ip
    if query.kind == "net":
        ip = ip_of(lease.address)
        return ip is not None and ip.version == query.net.version and ip in query.net
    if query.kind == "mac":
        return bool(lease.mac) and query.text in re.sub(r"[^0-9a-f]", "", lease.mac.lower())
    return any(query.text in text.lower() for text in (lease.address, lease.hostname, lease.interface, lease.vendor))
