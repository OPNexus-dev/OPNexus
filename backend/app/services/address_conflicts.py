"""Hints about conflicting addresses and names (1.44 Phase 2, P2-11). Pure: caches in, hints out; nothing is read, stored or written.

Four hints, never a verdict (OPNexus cannot see the network, only what the firewalls are configured with):

* `addr.same_ip_two_macs_in_cluster`: the same IPv4 address is reserved for different MAC addresses on the nodes of ONE cluster (this includes two
  reservations on one node). A firewall without a cluster is compared with itself only: `addr.same_ip_two_macs_on_firewall`.
* `addr.dhcp_two_servers_same_net`: two nodes of one cluster both hand out addresses from overlapping pools, and no HA joins them. Kea with `ha.enabled` on
  both nodes is HA; ISC is not judged at all (its failover setting is read from the config only since P2-13: UNCHECKED, a pair with failover would be a
  false alarm); dnsmasq has no HA.
* `addr.reservation_is_firewall_address`: a reservation (or assignment) uses an address of the firewall itself or of a node of its cluster (management address,
  interface, VIP). Other sites are not compared (plan: the same private network at two sites is no finding).
* `dns.name_collision` (A2): the name of a reservation equals a host override of the SAME firewall but points to another address.

Same private networks at different sites are NO finding: every rule compares inside one cluster or one firewall.

Privacy: the hints carry addresses, firewall and cluster names, numbers and (collision) the DNS name; never a MAC address. ISC assignments take part only
when the caller may see them (`may_leases`), so the same caller always sees the same hints as the rest of the overview. UNCHECKED: live (step L-A).
"""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import Iterable

from app.schemas.addresses import AddressConflict
from app.schemas.dhcp import HostDhcpCopy
from app.schemas.dns import HostDns
from app.services import address_index
from app.services.address_index import ip_of


def _mac(text: str) -> str:
    return "".join(ch for ch in (text or "").lower() if ch in "0123456789abcdef")


def _reservations(copy: HostDhcpCopy, may_leases: bool) -> list[tuple[str, str, str, str]]:
    """(ip, mac digits, name, kind) of every reservation of the firewall; ISC only for a caller who may see assignments."""
    data, out = copy.data, []
    for r in data.kea_reservations:
        if (ip := ip_of(r.ip_address)) is not None and ip.version == 4:
            out.append((str(ip), _mac(r.hw_address), r.hostname, "kea"))
    for h in data.dnsmasq_hosts:
        for part in (h.ip or "").split(","):
            if (ip := ip_of(part)) is not None and ip.version == 4:
                out.append((str(ip), _mac(h.hwaddr), h.host, "dnsmasq"))
    if may_leases:
        for iface in data.isc:
            for m in iface.staticmaps:
                if (ip := ip_of(m.ipaddr)) is not None and ip.version == 4:
                    out.append((str(ip), _mac(m.mac), m.hostname, "isc"))
    return out


def _clusters(copies: Iterable[HostDhcpCopy]) -> dict[str, list[HostDhcpCopy]]:
    by: dict[str, list[HostDhcpCopy]] = defaultdict(list)
    for copy in copies:
        if copy.cluster_name:
            by[copy.cluster_name].append(copy)
    return by


def same_ip_two_macs(copies: list[HostDhcpCopy], may_leases: bool) -> list[AddressConflict]:
    out = []
    groups: list[tuple[str | None, list[HostDhcpCopy]]] = sorted(_clusters(copies).items())
    groups += [(None, [copy]) for copy in copies if not copy.cluster_name]       # no cluster: the firewall is compared with itself, never with another one
    for cluster, members in groups:
        macs: dict[str, set[str]] = defaultdict(set)
        where: dict[str, set[str]] = defaultdict(set)
        for copy in members:
            for ip, mac, _, _ in _reservations(copy, may_leases):
                if mac:
                    macs[ip].add(mac)
                    where[ip].add(copy.host_id)
        for ip in sorted(macs, key=lambda a: int(ipaddress.ip_address(a))):
            if len(macs[ip]) >= 2:
                names = sorted(c.host_name for c in members if c.host_id in where[ip])
                if cluster is None:
                    out.append(AddressConflict(id="addr.same_ip_two_macs_on_firewall", host_ids=sorted(where[ip]),
                                               params={"address": ip, "host": members[0].host_name, "macs": len(macs[ip])}))
                else:
                    out.append(AddressConflict(id="addr.same_ip_two_macs_in_cluster", host_ids=sorted(where[ip]),
                                               params={"cluster": cluster, "address": ip, "hosts": names, "macs": len(macs[ip])}))
    return out


def _active_pools(copy: HostDhcpCopy) -> tuple[str, list[tuple[int, int]]] | None:
    """(service, pools) of the one service a firewall hands out addresses with; None when none is on, more than one is, or ISC (not judged)."""
    services = copy.data.services
    if services is None or services.backend not in ("dnsmasq", "kea"):
        return None
    mine = copy.model_copy(deep=True)
    if services.backend == "kea":
        mine.data.dnsmasq_ranges, mine.data.isc = [], []
    else:
        mine.data.kea_subnets, mine.data.isc = [], []
    pools = address_index.merged(address_index.pool_ranges(mine))
    return (services.backend, pools) if pools else None


def two_servers(copies: list[HostDhcpCopy]) -> list[AddressConflict]:
    out = []
    for cluster, members in sorted(_clusters(copies).items()):
        active = [(c, *p) for c in members if (p := _active_pools(c)) is not None]
        for i, (a, svc_a, pools_a) in enumerate(active):
            for b, svc_b, pools_b in active[i + 1:]:
                if svc_a == svc_b == "kea" and (a.data.kea_ha is None or b.data.kea_ha is None or (a.data.kea_ha and b.data.kea_ha)):
                    continue            # Kea HA on both nodes: they are meant to share the subnet; HA state unknown on a side: no claim
                overlap = next(((max(x1, y1), min(x2, y2)) for x1, x2 in pools_a for y1, y2 in pools_b if max(x1, y1) <= min(x2, y2)), None)
                if overlap:
                    out.append(AddressConflict(id="addr.dhcp_two_servers_same_net", host_ids=sorted([a.host_id, b.host_id]),
                                               params={"cluster": cluster, "hosts": sorted([a.host_name, b.host_name]), "services": sorted({svc_a, svc_b}),
                                                       "from": str(ipaddress.ip_address(overlap[0])), "to": str(ipaddress.ip_address(overlap[1]))}))
    return out


def firewall_addresses(members: Iterable[HostDhcpCopy], management: dict[str, str]) -> dict[str, tuple[str, str]]:
    """address -> (firewall id, firewall name) of every address that belongs to one of these firewalls: management address, interfaces, virtual IPs."""
    out: dict[str, tuple[str, str]] = {}
    for copy in members:
        if copy.host_id in management:
            out.setdefault(management[copy.host_id], (copy.host_id, copy.host_name))
        for text in [a for i in copy.data.interfaces for a in i.addresses] + [v.address for v in copy.data.vips]:
            if (ip := ip_of(text)) is not None and ip.version == 4:
                out.setdefault(str(ip), (copy.host_id, copy.host_name))
    return out


def reservation_is_firewall(copies: list[HostDhcpCopy], management: dict[str, str], may_leases: bool) -> list[AddressConflict]:
    """A reservation on an address of the firewall itself or of a node of its cluster. Other sites are not compared: the same private network at two
    sites is no finding."""
    out = []
    for copy in copies:
        mates = [c for c in copies if c.host_id == copy.host_id or (copy.cluster_name and c.cluster_name == copy.cluster_name)]
        own = firewall_addresses(mates, management)
        seen = set()
        for ip, _, _, _ in _reservations(copy, may_leases):
            if ip in own and ip not in seen:
                seen.add(ip)
                fw_id, fw_name = own[ip]
                out.append(AddressConflict(id="addr.reservation_is_firewall_address", host_ids=sorted({copy.host_id, fw_id}),
                                           params={"address": ip, "host": copy.host_name, "firewall": fw_name}))
    return out


def name_collisions(copies: list[HostDhcpCopy], dns: dict[str, HostDns], may_leases: bool) -> list[AddressConflict]:
    """A reservation name that is also a host override name of the same firewall, with another address (A2). Names are compared as labels; when both carry
    a domain the domains must match too."""
    out = []
    for copy in copies:
        overrides = [o for o in (dns.get(copy.host_id).overrides if dns.get(copy.host_id) else []) if o.enabled and o.rr in ("A", "AAAA") and ip_of(o.server)]
        if not overrides:
            continue
        data = copy.data
        named = [(r.hostname, "", ip_of(r.ip_address)) for r in data.kea_reservations] + [(h.host, h.domain, ip_of(h.ip.split(",")[0])) for h in data.dnsmasq_hosts]
        if may_leases:
            named += [(m.hostname, "", ip_of(m.ipaddr)) for i in data.isc for m in i.staticmaps]
        seen = set()
        for name, domain, ip in named:
            if not name or ip is None:
                continue
            label = name.lower().split(".")[0]
            for o in overrides:
                same_label = o.hostname.lower() == label
                same_domain = not domain or not o.domain or domain.lower() == o.domain.lower()
                other = ip_of(o.server)
                if same_label and same_domain and other is not None and other != ip and (label, str(ip), str(other)) not in seen:
                    seen.add((label, str(ip), str(other)))
                    out.append(AddressConflict(id="dns.name_collision", host_ids=[copy.host_id],
                                               params={"host": copy.host_name, "name": o.hostname if not o.domain else f"{o.hostname}.{o.domain}",
                                                       "reservation_address": str(ip), "override_address": str(other)}))
    return out


def evaluate(copies: list[HostDhcpCopy], dns: dict[str, HostDns], management: dict[str, str], *, may_leases: bool) -> list[AddressConflict]:
    """All hints, in a fixed order. `dns`: host id -> cached DNS inventory; `management`: host id -> its management IP address (only firewalls whose
    base URL names one)."""
    return (same_ip_two_macs(copies, may_leases) + two_servers(copies) + reservation_is_firewall(copies, management, may_leases)
            + name_collisions(copies, dns, may_leases))
