"""Inventory of the DHCP-related services OPNexus does not manage (1.44 Phase 2, P2-10): router advertisements (radvd), DHCP relay, Kea DHCPv6 and
Kea DHCP-DDNS, plus the IPv6/RA view of the dnsmasq ranges and the DDNS zones of the Kea v4 subnets. Read only; OPNexus never writes any of it.

Every section is read on its own and carries a status: "ok", or "unavailable" when the firewall refused it (403, the API user lacks the privilege)
or does not have it (404, an older OPNsense or the service is not part of it) or answered something unusable. One unreadable section never hides
the others. Only named fields are kept (a whitelist per object); the three Kea DDNS secrets (`ddns_domain_key_secret` of a subnet, the TSIG keys
of the DDNS daemon) are removed already in `opnsense_client` and never get here. Nothing is stored or logged.

UNCHECKED: the action name of the relay destinations (`searchDest`, from the OPNsense 26.7.10 source, not captured live: the lab has no relay) and
the ddns field names of the Kea v4 subnet rows (taken from the v6 rows, which were captured as an envelope only).
"""
from __future__ import annotations

import asyncio
import ipaddress

from app.models.host import OpnsenseHost
from app.schemas.dhcp import (
    DhcpMore, MoreDdnsSection, MoreDdnsZone, MoreDnsmasqRa, MoreDnsmasqRaSection, MoreKeaV6Section, MoreKeaV6Subnet, MoreRa, MoreRaSection, MoreRelay,
    MoreRelayDest, MoreRelaySection, MoreV4Ddns, MoreV4DdnsSection,
)
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError
from app.services.text_clean import text_clean

MAX_ROWS = 200           # per list; a firewall with more is cut (the lists here are short in practice)


def _flag(value) -> bool:
    return value in ("1", 1, True)


def _t(value, limit: int = 128) -> str:
    return text_clean(value, limit)


def _rows(answer) -> list[dict]:
    rows = answer.get("rows", []) if isinstance(answer, dict) else []
    return [r for r in rows if isinstance(r, dict)][:MAX_ROWS]


def _label(row: dict, key: str) -> str:
    """The interface as the firewall shows it (`%interface`: "LAN"), else the identifier."""
    return _t(row.get(f"%{key}")) or _t(row.get(key))


def _port(value) -> int | None:
    try:
        number = int(str(value).strip())
    except ValueError:
        return None
    return number if 0 < number < 65536 else None


# ── parsers (pure) ───────────────────────────────────────────────────────────────────────────────────────────────

def parse_ra(answer) -> list[MoreRa]:
    return [MoreRa(enabled=_flag(r.get("enabled")), interface=_label(r, "interface"), mode=_t(r.get("%mode")) or _t(r.get("mode")),
                   rdnss=_t(r.get("RDNSS"), 256), dnssl=_t(r.get("DNSSL"), 256), preference=_t(r.get("AdvDefaultPreference"), 32),
                   min_interval=_t(r.get("MinRtrAdvInterval"), 16), max_interval=_t(r.get("MaxRtrAdvInterval"), 16)) for r in _rows(answer)]


def parse_relays(answer) -> list[MoreRelay]:
    return [MoreRelay(enabled=_flag(r.get("enabled")), interface=_label(r, "interface"), destination=_t(r.get("%destination")) or _t(r.get("destination")),
                      agent_info=_flag(r.get("agent_info"))) for r in _rows(answer)]


def parse_destinations(answer) -> list[MoreRelayDest]:
    return [MoreRelayDest(name=_t(r.get("name")), servers=[s for s in (_t(p, 64) for p in str(r.get("server") or "").split(",")) if s][:10])
            for r in _rows(answer)]


def _zone(row: dict) -> MoreDdnsZone | None:
    zone = MoreDdnsZone(forward_zone=_t(row.get("ddns_forward_zone"), 255), reverse_zone=_t(row.get("ddns_reverse_zone"), 255),
                        dns_server=_t(row.get("ddns_dns_server"), 64), dns_port=_port(row.get("ddns_dns_port")))
    return zone if zone.forward_zone or zone.reverse_zone or zone.dns_server else None


def parse_v6_subnets(answer) -> list[MoreKeaV6Subnet]:
    return [MoreKeaV6Subnet(subnet=_t(r.get("subnet"), 64), pools=_t(r.get("pools"), 256), interface=_label(r, "interface"),
                            description=_t(r.get("description")), ddns=_zone(r)) for r in _rows(answer)]


def parse_v4_ddns(answer) -> list[MoreV4Ddns]:
    out = []
    for r in _rows(answer):
        zone = _zone(r)
        if zone is not None:
            out.append(MoreV4Ddns(subnet=_t(r.get("subnet"), 64), ddns=zone))
    return out


def _ipv6(text) -> bool:
    for part in str(text or "").split(","):
        try:
            if isinstance(ipaddress.ip_address(part.strip()), ipaddress.IPv6Address):
                return True
        except ValueError:
            continue
    return False


def parse_dnsmasq_ra(answer) -> list[MoreDnsmasqRa]:
    """The dnsmasq ranges that are IPv6 ranges, constructor ranges or carry an RA mode; the plain IPv4 ranges are on the page already."""
    out = []
    for r in _rows(answer):
        ra, constructor = _t(r.get("ra_mode"), 32), _t(r.get("constructor"))
        if not (ra or constructor or _ipv6(r.get("start_addr"))):
            continue
        out.append(MoreDnsmasqRa(interface=_label(r, "interface"), start_addr=_t(r.get("start_addr"), 64), end_addr=_t(r.get("end_addr"), 64),
                                 constructor=_label(r, "constructor"), mode=_t(r.get("mode"), 32), prefix_len=_t(r.get("prefix_len"), 8), ra_mode=ra))
    return out


# ── reading ──────────────────────────────────────────────────────────────────────────────────────────────────────

async def _try(call):
    """(answer, True) or (None, False): a refusal, a missing endpoint or a broken answer is the same to the page - not available."""
    try:
        return await call, True
    except OpnsenseAPIError:
        return None, False


async def read(host: OpnsenseHost) -> DhcpMore:
    (ra, ra_ok), (relays, relay_ok), (dests, dest_ok), (v6s, v6s_ok), (v6, v6_ok), (ddns, ddns_ok), (v4, v4_ok), (ranges, ranges_ok) = await asyncio.gather(
        _try(opnsense_client.radvd_search_entries(host)), _try(opnsense_client.dhcrelay_search_relays(host)),
        _try(opnsense_client.dhcrelay_search_destinations(host)), _try(opnsense_client.kea_dhcpv6_search_subnets(host)),
        _try(opnsense_client.kea_dhcpv6_settings(host)), _try(opnsense_client.kea_ddns_settings(host)),
        _try(opnsense_client.kea_search_subnet_ddns(host)), _try(opnsense_client.search_dhcp_ranges(host)))
    relay_ready = relay_ok and dest_ok
    v6_ready = v6s_ok and v6_ok and bool(v6)           # an empty reduced answer = not usable
    ddns_ok = ddns_ok and bool(ddns)
    return DhcpMore(
        host_id=str(host.id),
        ra=MoreRaSection(status="ok" if ra_ok else "unavailable", rows=parse_ra(ra) if ra_ok else []),
        relay=MoreRelaySection(status="ok" if relay_ready else "unavailable", rows=parse_relays(relays) if relay_ready else [],
                               destinations=parse_destinations(dests) if relay_ready else []),
        kea_v6=MoreKeaV6Section(status="ok" if v6_ready else "unavailable", enabled=_flag((v6 or {}).get("enabled")) if v6_ready else None,
                                interfaces=list((v6 or {}).get("interfaces") or []) if v6_ready else [], subnets=parse_v6_subnets(v6s) if v6_ready else []),
        kea_ddns=MoreDdnsSection(status="ok" if ddns_ok else "unavailable", enabled=_flag((ddns or {}).get("enabled")) if ddns_ok else None,
                                 server_ip=_t((ddns or {}).get("server_ip"), 64) if ddns_ok else "", server_port=_port((ddns or {}).get("server_port")) if ddns_ok else None),
        kea_v4_ddns=MoreV4DdnsSection(status="ok" if v4_ok else "unavailable", rows=parse_v4_ddns(v4) if v4_ok else []),
        dnsmasq_ra=MoreDnsmasqRaSection(status="ok" if ranges_ok else "unavailable", rows=parse_dnsmasq_ra(ranges) if ranges_ok else []),
    )
