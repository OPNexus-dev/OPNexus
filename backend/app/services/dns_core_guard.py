"""Who uses this firewall as a DNS server (1.46 S3-1): the read side of the DNS core calculation. Nothing here writes to a firewall.

The question a person asks before switching Unbound or dnsmasq off, moving one of them to another port or limiting it to some interfaces: who would
notice? The answer comes from what the configuration says, never from the clients:

  * what the DHCP and router advertisement services of this firewall tell their clients (dnsmasq, Kea, ISC DHCP, radvd): "use this firewall" is the
    default of dnsmasq (`dhcp-option=6,0.0.0.0`, `option6:23,[::]`, core 26.7.10 dnsmasq.conf, unless an own option 6 / 23 without tag replaces it) and
    of Kea with "collect options automatically"; ISC and radvd name the firewall only while a service answers on port 53,
  * which of the two DNS services answers on port 53 of which interface (the `served` functions: Unbound binds `lo0` whenever it has a list of
    interfaces, dnsmasq `interface` limits DNS and DHCP),
  * forwards of this firewall that point back at itself, forwards and system DNS lists of the OTHER managed firewalls that point at it,
  * its own resolver list (`system/dnsserver`, `dnslocalhost`) and the way OPNexus reaches it (a name in the address, the source address),
  * the HA partner (a node of the same cluster is marked, its forwards are listed like the others).

What it does not see is part of the answer (`not_seen`, `unread`): clients in other networks, fixed DNS entries, VPN pushes, firewalls OPNexus does not
manage, ISC DHCPv6, the DNS option of Kea DHCPv6. It states nothing about whether a service RUNS: the test of `dns_core_probe` asks the firewall.

`dns_port` of dnsmasq is no switch (OPNsense computes it from `port`, empty = 53): it is shown only. Pure functions first (they are what the tests
exercise), the reads at the bottom. The result is kept in this process for 30 seconds per firewall.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import time
import uuid as uuid_mod
from dataclasses import dataclass, field
from datetime import datetime, timezone

import defusedxml.ElementTree as safe_ET
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.schemas.dhcp import DhcpMore, DhcpServices, IscConfig
from app.schemas.dns import HostDns
from app.schemas.dns_core import (
    CoreAddress, CoreAnswer, CoreCounts, CoreDnsmasq, CoreGives, CoreInterface, CoreLoopbackForward, CoreOpnexus, CoreOtherFirewall, CoreSelf,
    CoreUnbound, DnsCoreUsage,
)
from app.schemas.network import HostNetwork
from app.services import backup_store, dhcp_more_service, dhcp_service, dns_inventory, isc_source, network_service, opnsense_client
from app.services.network_kinds_dns import base_url_hostname
from app.services.opnsense_client import OpnsenseAPIError

DNS_PORT = 53
CACHE_SECONDS = 30
MAX_OTHER_BACKUPS = 100          # the system DNS lists of other firewalls come from their newest backup file; more firewalls than this are not looked at
# Always returned: what the calculation does not look at. Texts are in the interface (`network.dnsCore.notSeen.<code>`).
NOT_SEEN = ("clients_routed", "clients_fixed", "vpn_push", "firewalls_unmanaged", "isc6_kea6", "vip_nobind", "opnexus_resolver", "service_state")

_cache: dict[str, tuple[float, DnsCoreUsage]] = {}


def forget(host_id) -> None:
    _cache.pop(str(host_id), None)


# ── Addresses ────────────────────────────────────────────────────────────────────────────────────────────────────────

def _ip(text) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(text or "").strip().strip("[]").split("%")[0].split("/")[0])
    except ValueError:
        return None


def _interface_of(text: str):
    try:
        return ipaddress.ip_interface(str(text or "").strip().split("%")[0])
    except ValueError:
        return None


def _is_static(type_text: str | None) -> bool | None:
    return None if not type_text else type_text.strip().lower().startswith("static")


def _label(iface) -> str:
    return (iface.description or iface.identifier or iface.device or "").strip()


def interface_rows(net: HostNetwork) -> list[CoreInterface]:
    """The assigned, enabled interfaces with their addresses (link-local addresses and the loopback left out); virtual IPs are added to the interface they
    sit on. Dynamic addresses (DHCP, SLAAC) are marked: they can change."""
    rows: list[CoreInterface] = []
    for iface in net.interfaces:
        if not iface.identifier or not iface.enabled or iface.device.startswith("lo"):
            continue
        row = CoreInterface(identifier=iface.identifier, label=_label(iface))
        seen: set = set()
        for address in iface.addresses:
            parsed = _interface_of(address.address)
            if parsed is None or parsed.ip.is_loopback or parsed.ip.is_link_local or parsed.ip in seen:
                continue
            seen.add(parsed.ip)
            static = _is_static(iface.ipv4_type if parsed.version == 4 else iface.ipv6_type)
            kind = "vip" if address.vhid else "unknown" if static is None else "static" if static else "dynamic"
            row.addresses.append(CoreAddress(address=address.address, kind=kind, vhid=address.vhid))
        for vip in net.vips:
            parsed = _interface_of(vip.address)
            if vip.interface == iface.identifier and parsed is not None and parsed.ip not in seen:
                seen.add(parsed.ip)
                row.addresses.append(CoreAddress(address=vip.address, kind="vip", vhid=vip.vhid))
        rows.append(row)
    return rows


def own_addresses(rows: list[CoreInterface]) -> set:
    return {ip for row in rows for a in row.addresses if (ip := _ip(a.address)) is not None}


def _interface_networks(row: CoreInterface) -> list:
    return [parsed.network for a in row.addresses if (parsed := _interface_of(a.address)) is not None]


def interface_for(rows: list[CoreInterface], address: str):
    """The interface whose network holds `address`, or None."""
    ip = _ip(address)
    if ip is None:
        return None
    for row in rows:
        if any(ip in network for network in _interface_networks(row) if network.version == ip.version):
            return row
    return None


def interface_by_label(rows: list[CoreInterface], label: str):
    """An interface named by the text the firewall shows ("LAN", the description) or by its identifier ("lan")."""
    wanted = (label or "").strip().lower()
    return next((r for r in rows if wanted and wanted in (r.identifier.lower(), r.label.lower())), None) if wanted else None


# ── Who answers on port 53 (pure) ─────────────────────────────────────────────────────────────────────────────────────

def unbound_serves(unbound: CoreUnbound | None, identifier: str | None, port: int = DNS_PORT, *, loopback: bool = False) -> bool:
    """Does Unbound answer on `port` of this interface (or on the loopback)? With a list of interfaces Unbound binds those AND lo0 (unbound.inc,
    core 26.7.10), so the loopback is served whenever Unbound runs on that port; without a list it listens on every address."""
    if unbound is None or not unbound.enabled or unbound.port != port:
        return False
    return loopback or not unbound.interfaces or identifier in unbound.interfaces


def dnsmasq_serves(dnsmasq: CoreDnsmasq | None, identifier: str | None, port: int = DNS_PORT, *, loopback: bool = False) -> bool:
    """Does dnsmasq answer DNS on `port` of this interface? Port 0 switches its DNS off (DHCP stays); an empty `port` is 53. Its `interface` list limits
    DNS and DHCP alike; an empty list means every address. None (not read yet) is read as every interface."""
    if dnsmasq is None or not dnsmasq.enabled or dnsmasq.dns_port == 0 or dnsmasq.dns_port != port:
        return False
    return loopback or not dnsmasq.interfaces or identifier in dnsmasq.interfaces


def answers_on(unbound, dnsmasq, identifier: str | None, port: int = DNS_PORT, *, loopback: bool = False) -> list[CoreAnswer]:
    out = []
    if unbound_serves(unbound, identifier, port, loopback=loopback):
        out.append(CoreAnswer(service="unbound", port=port))
    if dnsmasq_serves(dnsmasq, identifier, port, loopback=loopback):
        out.append(CoreAnswer(service="dnsmasq", port=port))
    return out


def dnsmasq_dhcp_on(dnsmasq: CoreDnsmasq | None, identifier: str) -> bool:
    """Does dnsmasq give DHCP and router advertisements on this interface? Its `interface` list and `dhcp.no_interface` decide (Dnsmasq.xml, dnsmasq.conf)."""
    if dnsmasq is None or not dnsmasq.enabled:
        return False
    if dnsmasq.no_dhcp_interfaces and identifier in dnsmasq.no_dhcp_interfaces:
        return False
    return not dnsmasq.interfaces or identifier in dnsmasq.interfaces


def state_unbound(dns: HostDns | None) -> CoreUnbound | None:
    if dns is None or dns.settings is None:
        return None
    s = dns.settings
    return CoreUnbound(enabled=s.enabled, port=s.port or DNS_PORT, interfaces=list(s.active_interfaces), outgoing_interfaces=s.outgoing_interfaces)


def state_dnsmasq(dns: HostDns | None) -> CoreDnsmasq | None:
    if dns is None or dns.dnsmasq is None:
        return None
    d = dns.dnsmasq
    return CoreDnsmasq(enabled=d.enabled, port=d.port, dns_port=DNS_PORT if d.port is None else d.port, interfaces=d.interfaces,
                       no_dhcp_interfaces=d.no_dhcp_interfaces)


# ── What the DHCP and RA services tell their clients (pure) ──────────────────────────────────────────────────────────

_FIREWALL_WILDCARDS = {ipaddress.ip_address("0.0.0.0"), ipaddress.ip_address("::")}


def _addresses_in(text) -> list[str]:
    """The IP addresses in a list entered by a person (comma, blank or semicolon between them; brackets around an IPv6 address are removed)."""
    out = []
    for part in re.split(r"[,\s;]+", str(text or "")):
        ip = _ip(part)
        if ip is not None:
            out.append(str(ip))
    return out


def classify(servers: list[str], own: set) -> str:
    """firewall: the list names this firewall (an address of it, or the wildcard dnsmasq turns into its own address); other; none (an empty list)."""
    if not servers:
        return "none"
    parsed = [_ip(s) for s in servers]
    return "firewall" if any(ip is not None and (ip in own or ip in _FIREWALL_WILDCARDS) for ip in parsed) else "other"


def dnsmasq_option_servers(options: list[dict], identifier: str, *, v6: bool) -> tuple[list[str] | None, bool]:
    """(servers, tagged): the DNS servers an own dnsmasq option names for this interface, None when there is none (dnsmasq then gives the firewall itself).
    An option for the interface beats one without interface; an option with a tag is not judged (it applies to some clients only) and is reported in
    `tagged`. Option 6 for DHCPv4, `option6` 23 for DHCPv6 (dnsmasq.conf of core 26.7.10: `has_default_v4` / `has_default_v6`)."""
    rows = [o for o in options if str(o.get("type") or "") == "set"
            and (str(o.get("option6") or "") == "23" if v6 else str(o.get("option") or "") == "6" and not str(o.get("option6") or ""))]
    plain = [o for o in rows if not str(o.get("tag") or "")]
    tagged = any(str(o.get("interface") or "") in ("", identifier) for o in rows if str(o.get("tag") or ""))
    chosen = [o for o in plain if str(o.get("interface") or "") == identifier] or [o for o in plain if not str(o.get("interface") or "")]
    if not chosen:
        return None, tagged
    return [a for o in chosen for a in _addresses_in(o.get("value"))], tagged


def _gives(source, family, target, *, automatic=False, servers=None, active=True, detail="") -> CoreGives:
    return CoreGives(source=source, family=family, target=target, automatic=automatic, servers=servers or [], active=active, detail=detail)


@dataclass
class Inputs:
    host_id: uuid_mod.UUID
    host_name: str
    cluster_name: str | None
    net: HostNetwork
    dns: HostDns | None = None
    services: DhcpServices | None = None
    options: list[dict] | None = None                  # dnsmasq own options (search_option); None = not readable
    domains: list[dict] | None = None                  # dnsmasq domain overrides; None = not readable
    more: DhcpMore | None = None
    isc: IscConfig | None = None
    isc_state: str = "none"
    system: CoreSelf = field(default_factory=CoreSelf)
    localhost_off: bool = False                        # `system/dnslocalhost` is set: 127.0.0.1 does not lead the resolver list
    others: list[tuple] = field(default_factory=list)  # (OpnsenseHost, HostDns, [system servers] | None)
    others_unread: int = 0
    base_url_name: str | None = None
    source_address: str | None = None
    source_read: bool = False
    unread: list[str] = field(default_factory=list)


def _add_dnsmasq(rows, inp: Inputs, dnsmasq: CoreDnsmasq | None, any_on_53: bool, own: set) -> None:
    """The DHCPv4 and DHCPv6 ranges of dnsmasq, and for each interface what its own option 6 / 23 says."""
    services = inp.services
    active = None if services is None or services.dnsmasq.enabled is None else services.dnsmasq.enabled
    if active is False:
        return
    by_range: dict[str, list] = {}
    for rng in inp.net.dhcp_ranges:
        v6 = ":" in rng.start_addr
        row = interface_by_label(rows, rng.interface) if rng.interface else None
        if row is None and v6 and inp.more is not None and inp.more.dnsmasq_ra.status == "ok":
            # a constructor range (::1000-::2000) takes its network from the interface named as constructor
            hit = next((r for r in inp.more.dnsmasq_ra.rows if r.start_addr == rng.start_addr and r.end_addr == rng.end_addr), None)
            row = interface_by_label(rows, hit.constructor or hit.interface) if hit else None
        if row is None and not v6:
            row = interface_for(rows, rng.start_addr)
        if row is not None:
            by_range.setdefault(row.identifier, []).append((rng, v6))
    for row in rows:
        mine = by_range.get(row.identifier, [])
        if mine and not dnsmasq_dhcp_on(dnsmasq, row.identifier):
            row.dhcp_excluded = bool(dnsmasq and dnsmasq.no_dhcp_interfaces and row.identifier in dnsmasq.no_dhcp_interfaces)
            continue
        for v6 in (False, True):
            ranges = [r for r, is6 in mine if is6 == v6]
            if not ranges:
                continue
            detail = ", ".join(f"{r.start_addr}-{r.end_addr}" if r.end_addr else r.start_addr for r in ranges[:3])
            if inp.options is None:
                row.gives.append(_gives("dnsmasq6" if v6 else "dnsmasq", "v6" if v6 else "v4", "unknown", active=active, detail=detail))
                continue
            servers, _tagged = dnsmasq_option_servers(inp.options, row.identifier, v6=v6)
            if servers is None:           # no own option: dnsmasq gives the address of this firewall
                row.gives.append(_gives("dnsmasq6" if v6 else "dnsmasq", "v6" if v6 else "v4", "firewall", automatic=True, active=active, detail=detail))
            else:
                row.gives.append(_gives("dnsmasq6" if v6 else "dnsmasq", "v6" if v6 else "v4", classify(servers, own), servers=servers, active=active, detail=detail))


def _add_kea(rows, inp: Inputs, own: set) -> None:
    services = inp.services
    if services is None or services.kea.enabled is not False:       # Kea DHCPv4 (a service that is known to be off adds nothing)
        active = None if services is None else services.kea.enabled
        for subnet in inp.net.kea_subnets:
            try:
                network = ipaddress.ip_network(subnet.subnet.strip(), strict=False)
            except ValueError:
                continue
            row = next((r for r in rows if any(n.version == network.version and n.overlaps(network) for n in _interface_networks(r))), None)
            if row is None:
                continue
            servers = _addresses_in(subnet.dns_servers)
            if subnet.option_data_autocollect:
                row.gives.append(_gives("kea", "v4", "firewall", automatic=True, active=active, detail=subnet.subnet))
            elif servers:
                row.gives.append(_gives("kea", "v4", classify(servers, own), servers=servers, active=active, detail=subnet.subnet))
            else:
                # without the switch and without an entry Kea sends no DNS option; a row that does not carry the switch cannot be told
                row.gives.append(_gives("kea", "v4", "none" if subnet.option_data_autocollect is False else "unknown", active=active, detail=subnet.subnet))
    more = inp.more
    if more is not None and more.kea_v6.status == "ok" and more.kea_v6.enabled:
        for subnet in more.kea_v6.subnets:
            row = interface_by_label(rows, subnet.interface)
            if row is not None:       # the DNS option of the v6 subnets is not read: shown as unknown, not as a verdict
                row.gives.append(_gives("kea6", "v6", "unknown", active=True, detail=subnet.subnet))


def _automatic_target(any_on_53: bool) -> str:
    # ISC and radvd without an entry: the interface address while some service answers on 53, otherwise the system DNS servers (plugins.inc.d/dhcpd.inc, radvd.inc)
    return "firewall" if any_on_53 else "system"


def _add_isc(rows, inp: Inputs, any_on_53: bool, own: set) -> None:
    services = inp.services
    if services is None or services.isc.enabled is not True or inp.isc is None:
        return
    for iface in inp.isc.interfaces:
        row = next((r for r in rows if r.identifier == iface.if_), None)
        if row is None or not iface.enabled:
            continue
        detail = f"{iface.range_from}-{iface.range_to}" if iface.range_from else ""
        servers = [a for s in iface.dns_servers for a in _addresses_in(s)]
        if servers:
            row.gives.append(_gives("isc", "v4", classify(servers, own), servers=servers, detail=detail))
        else:
            row.gives.append(_gives("isc", "v4", _automatic_target(any_on_53), automatic=True, detail=detail))


def _add_radvd(rows, inp: Inputs, any_on_53: bool, own: set) -> None:
    more = inp.more
    if more is None or more.ra.status != "ok":
        return
    for entry in more.ra.rows:
        row = interface_by_label(rows, entry.interface)
        if row is None or not entry.enabled:
            continue
        servers = _addresses_in(entry.rdnss)
        if servers:
            row.gives.append(_gives("radvd", "v6", classify(servers, own), servers=servers, detail=entry.mode))
        else:
            row.gives.append(_gives("radvd", "v6", _automatic_target(any_on_53), automatic=True, detail=entry.mode))


def _forwards_to_self(inp: Inputs, unbound: CoreUnbound | None, dnsmasq: CoreDnsmasq | None, rows, own: set) -> list[CoreLoopbackForward]:
    """Forwards of Unbound and domain overrides of dnsmasq whose target is this firewall (loopback or one of its own addresses): who answers there."""
    out: list[CoreLoopbackForward] = []

    def served(server: str, port: int) -> str:
        ip = _ip(server)
        loop = ip is not None and ip.is_loopback
        owner = None if loop else interface_for(rows, server)
        ident = owner.identifier if owner else None
        if unbound_serves(unbound, ident, port, loopback=loop):
            return "unbound"
        return "dnsmasq" if dnsmasq_serves(dnsmasq, ident, port, loopback=loop) else "nobody"

    for fwd in inp.net.dns_forwards:
        ip = _ip(fwd.server)
        if not fwd.enabled or ip is None or not (ip.is_loopback or ip in own):
            continue
        port = int(fwd.port) if str(fwd.port).strip().isdigit() else (853 if fwd.kind == "dot" else DNS_PORT)
        out.append(CoreLoopbackForward(origin="unbound", domain=fwd.domain, server=str(ip), port=port, served_by=served(str(ip), port)))
    for row in inp.domains or []:
        ip = _ip(row.get("ip"))
        if ip is None or not (ip.is_loopback or ip in own):
            continue
        port = int(str(row.get("port"))) if str(row.get("port") or "").strip().isdigit() else DNS_PORT
        out.append(CoreLoopbackForward(origin="dnsmasq", domain=str(row.get("domain") or "")[:253], server=str(ip), port=port, served_by=served(str(ip), port)))
    return out


def _others(inp: Inputs, unbound, dnsmasq, rows, own: set) -> list[CoreOtherFirewall]:
    out: list[CoreOtherFirewall] = []

    def answered(address: str, port: int) -> bool:
        owner = interface_for(rows, address)
        ident = owner.identifier if owner else None
        return bool(answers_on(unbound, dnsmasq, ident, port))

    for other, dns, system in inp.others:
        partner = bool(inp.cluster_name and other.cluster_name == inp.cluster_name)
        for fwd in dns.forwards:
            ip = _ip(fwd.server)
            if not fwd.enabled or ip is None or ip.is_loopback or ip not in own:
                continue
            port = fwd.port or (853 if fwd.kind == "dot" else DNS_PORT)
            out.append(CoreOtherFirewall(host_id=other.id, host_name=other.name, partner=partner, via=fwd.kind, domain=fwd.domain, address=str(ip), port=port,
                                         answered=answered(str(ip), port), as_of=dns.fetched_at))
        for server in system or []:
            ip = _ip(server)
            if ip is not None and not ip.is_loopback and ip in own:
                out.append(CoreOtherFirewall(host_id=other.id, host_name=other.name, partner=partner, via="system", address=str(ip), port=DNS_PORT,
                                             answered=answered(str(ip), DNS_PORT)))
    out.sort(key=lambda o: (not o.partner, o.host_name.lower(), o.via, o.address))
    return out


def _opnexus(inp: Inputs, rows: list[CoreInterface], dns: HostDns | None, own_name: str) -> CoreOpnexus:
    out = CoreOpnexus(by_name=bool(inp.base_url_name), name=inp.base_url_name or "")
    if inp.base_url_name:
        wanted = inp.base_url_name.lower().rstrip(".")
        names = {own_name.lower()} if own_name else set()
        local_known = dns is not None and dns.settings is not None
        if local_known:
            for o in dns.overrides:
                if o.enabled:
                    names.add(dns_inventory.fqdn(o.hostname, o.domain))
                    names.update(dns_inventory.fqdn(a.hostname, a.domain) for a in o.aliases if a.enabled)
        names.update(dns_inventory.fqdn(h.host, h.domain) for h in inp.net.dhcp_hosts if h.host)
        out.name_is_local = True if wanted in names else (False if local_known else None)
    if inp.source_address:
        out.source_address = inp.source_address
        row = interface_for(rows, inp.source_address)
        if row is not None:
            out.source_network_interface = row.identifier
            out.source_network_told_firewall = any(g.target == "firewall" and g.active is not False for g in row.gives) if row.gives else False
    return out


def compute(inp: Inputs, *, now: datetime | None = None) -> DnsCoreUsage:
    """The whole calculation from what was read. Pure: no call, no clock but `now`."""
    rows = interface_rows(inp.net)
    own = own_addresses(rows)
    unbound, dnsmasq = state_unbound(inp.dns), state_dnsmasq(inp.dns)
    unread = list(inp.unread)
    if unbound is None and dnsmasq is None and "dns" not in unread:
        unread.append("dns")
    any_on_53 = any(answers_on(unbound, dnsmasq, r.identifier) for r in rows) or bool(answers_on(unbound, dnsmasq, None, loopback=True))
    for row in rows:
        row.answers = answers_on(unbound, dnsmasq, row.identifier)
        if unbound is not None and unbound.enabled and unbound.port != DNS_PORT and (not unbound.interfaces or row.identifier in unbound.interfaces):
            row.other_ports.append(CoreAnswer(service="unbound", port=unbound.port))
        if dnsmasq is not None and dnsmasq.enabled and dnsmasq.dns_port not in (0, DNS_PORT) and (not dnsmasq.interfaces or row.identifier in dnsmasq.interfaces):
            row.other_ports.append(CoreAnswer(service="dnsmasq", port=dnsmasq.dns_port))
    _add_dnsmasq(rows, inp, dnsmasq, any_on_53, own)
    _add_kea(rows, inp, own)
    _add_isc(rows, inp, any_on_53, own)
    _add_radvd(rows, inp, any_on_53, own)
    for row in rows:
        row.gives.sort(key=lambda g: (g.family, g.source))
        row.addresses.sort(key=lambda a: (":" in a.address, a.kind == "vip", a.address))
        told = any(g.target == "firewall" and g.active is not False for g in row.gives)
        # only said when both DNS services were read: with one unknown "nobody answers" cannot be told
        row.told_but_unserved = told and not row.answers and unbound is not None and dnsmasq is not None
    system = inp.system
    if system.source == "backup":      # 127.0.0.1 leads the resolver list only while a service answers on 53 and `dnslocalhost` is not set (system.inc, core 26.7.10)
        system = system.model_copy(update={"local_resolver_first": any_on_53 and not inp.localhost_off})
    out = DnsCoreUsage(
        host_id=inp.host_id, host_name=inp.host_name, generated_at=now or datetime.now(timezone.utc),
        inventory_at=inp.dns.fetched_at if inp.dns else None, unbound=unbound, dnsmasq=dnsmasq, interfaces=rows,
        loopback_answers=answers_on(unbound, dnsmasq, None, loopback=True), loopback_forwards=_forwards_to_self(inp, unbound, dnsmasq, rows, own),
        others=_others(inp, unbound, dnsmasq, rows, own), others_unread=inp.others_unread, firewall_self=system,
        opnexus=_opnexus(inp, rows, inp.dns, f"{system.hostname}.{system.domain}" if system.hostname and system.domain else ""),
        unread=sorted(set(unread)), not_seen=list(NOT_SEEN))
    out.counts = CoreCounts(interfaces=len(rows), told_firewall=sum(1 for r in rows if any(g.target == "firewall" and g.active is not False for g in r.gives)),
                            answering=sum(1 for r in rows if r.answers), told_but_unserved=sum(1 for r in rows if r.told_but_unserved),
                            other_firewalls=len({o.host_id for o in out.others}))
    return out


# ── Reading ──────────────────────────────────────────────────────────────────────────────────────────────────────────

def _system_dns_of(content: bytes | None) -> tuple[str, str, list[str], bool] | None:
    """(hostname, domain, system DNS servers, dnslocalhost set) of a config.xml; None when it cannot be read. Only these elements are looked at."""
    if not content:
        return None
    try:
        root = safe_ET.fromstring(content)
    except Exception:       # noqa: BLE001 - whatever is wrong with the file, there is nothing to read
        return None
    system = root.find("./system")
    if system is None:
        return None
    servers = [ip for node in system.findall("dnsserver") for ip in _addresses_in(node.text)]
    return ((system.findtext("hostname") or "").strip().lower(), (system.findtext("domain") or "").strip().lower(), servers,
            bool((system.findtext("dnslocalhost") or "").strip()))


def read_system(host_id: uuid_mod.UUID) -> tuple[CoreSelf, bool]:
    """The firewall's own resolver settings from its newest backup (blocking: run in a thread). (result, dnslocalhost)."""
    try:
        snapshots = backup_store.list_snapshots(host_id)
    except OSError:
        return CoreSelf(source="unreadable"), False
    if not snapshots:
        return CoreSelf(source="none"), False
    parsed = _system_dns_of(backup_store.read_snapshot(host_id, snapshots[0]["id"]))
    if parsed is None:
        return CoreSelf(source="unreadable", backup_at=snapshots[0]["created_at"]), False
    hostname, domain, servers, localhost_off = parsed
    return CoreSelf(source="backup", backup_at=snapshots[0]["created_at"], hostname=hostname, domain=domain, system_servers=servers), localhost_off


_other_system: dict[str, tuple[str, list[str]]] = {}      # host id -> (backup id, servers): read again only when a newer backup exists


def _system_servers_of_other(host_id: uuid_mod.UUID) -> list[str] | None:
    try:
        snapshots = backup_store.list_snapshots(host_id)
    except OSError:
        return None
    if not snapshots:
        return None
    key, newest = str(host_id), snapshots[0]["id"]
    known = _other_system.get(key)
    if known and known[0] == newest:
        return known[1]
    parsed = _system_dns_of(backup_store.read_snapshot(host_id, newest))
    if parsed is None:
        return None
    _other_system[key] = (newest, parsed[2])
    return parsed[2]


async def _best_effort(call, unread: list[str], code: str):
    try:
        return await call
    except OpnsenseAPIError:
        unread.append(code)
        return None


async def _read_isc(host: OpnsenseHost, services: DhcpServices | None, unread: list[str]) -> tuple[IscConfig | None, str]:
    if services is None or services.isc.enabled is not True:
        return None, "none"
    config, _at, state = await asyncio.to_thread(isc_source.from_backup_state, host.id)
    if state != "ok":
        unread.append("isc")
    return config, state


async def collect(db: AsyncSession, host: OpnsenseHost) -> Inputs:
    """Everything the calculation needs, read from the firewall (interfaces, DHCP and RA settings, own options) and from OPNexus's own copies (DNS
    inventory, other firewalls, backups). Raises OpnsenseAPIError when the interface list itself cannot be read; every other part that cannot be read
    is named in `unread`."""
    net = await network_service.get_host_network(host)
    unread: list[str] = [s for s in ("kea_subnets", "dhcp_ranges", "vips", "dns_forwards") if s in net.unavailable]
    dns = await dns_inventory.get(db, host)
    if dns.error and dns.fetched_at is None:
        dns = None
    elif dns.settings is not None and (dns.settings.outgoing_interfaces is None or (dns.dnsmasq is not None and dns.dnsmasq.interfaces is None)):
        dns = await dns_inventory.refresh_host(db, host)      # a copy written before 1.46 S3-1: read once more for the new fields (throttled, never an error)
    if dns is not None:
        unread += [f"dns_{s}" for s in dns.unavailable if s in ("settings", "dnsmasq")]
    services, options, more, domains, source = await asyncio.gather(
        dhcp_service.detect(host), _best_effort(opnsense_client.search_network_objects(host, "dnsmasq_option"), unread, "dnsmasq_options"),
        dhcp_more_service.read(host), _best_effort(opnsense_client.search_network_objects(host, "dnsmasq_domain"), unread, "dnsmasq_domains"),
        _best_effort(opnsense_client.own_source_address(host), unread, "own_address"))
    if services.unavailable:
        unread.append("dhcp_services")
    unread += [code for code, section in (("ra", more.ra), ("kea6", more.kea_v6)) if section.status != "ok"]
    isc, isc_state = await _read_isc(host, services, unread)
    system, localhost_off = await asyncio.to_thread(read_system, host.id)
    others, others_unread = [], 0
    hosts = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True), OpnsenseHost.id != host.id).order_by(OpnsenseHost.name))).all()
    inventories = {h.id: inv for h, inv in await dns_inventory.cached_inventories(db)}
    for other in hosts[:MAX_OTHER_BACKUPS]:
        inv = inventories.get(other.id)
        if inv is None or inv.fetched_at is None:
            others_unread += 1
            continue
        others.append((other, inv, await asyncio.to_thread(_system_servers_of_other, other.id)))
    others_unread += max(0, len(hosts) - MAX_OTHER_BACKUPS)
    if others_unread:
        unread.append("others")
    return Inputs(host_id=host.id, host_name=host.name, cluster_name=host.cluster_name, net=net, dns=dns, services=services, options=options,
                 domains=domains, more=more, isc=isc, isc_state=isc_state, system=system, others=others, others_unread=others_unread,
                 base_url_name=base_url_hostname(host), source_address=source, source_read="own_address" not in unread, unread=unread,
                  localhost_off=localhost_off)


async def usage(db: AsyncSession, host: OpnsenseHost, *, fresh: bool = False) -> DnsCoreUsage:
    """The calculation for one firewall; kept 30 seconds per firewall in this process (`fresh` reads again). Raises OpnsenseAPIError when the firewall is not reachable."""
    key = str(host.id)
    cached = _cache.get(key)
    if cached and not fresh and time.monotonic() - cached[0] < CACHE_SECONDS:
        return cached[1].model_copy(deep=True)
    inp = await collect(db, host)
    result = compute(inp)
    _cache[key] = (time.monotonic(), result)
    return result.model_copy(deep=True)
