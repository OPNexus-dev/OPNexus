"""DNS consistency report (1.44, WP-19): hints over the cached Unbound inventories of all firewalls.

`evaluate` is a pure function on what the inventory cache holds (plus the names of the central host aliases); it asks no firewall. It produces
hints and nothing else (plan E13): split horizon, a deliberate shadowing or a name that is meant to differ are not visible from the outside, so
nothing here blocks, writes or repairs.

Rules (codes in schemas/dns.py `DnsFindingCode`)
  name_different_targets      The same name and type answers different targets on firewalls that are NOT partners of one cluster. Partners are never
                              compared with each other (the pair comparison of the cluster page owns that, with the knowledge of the HA sync); a cluster
                              whose members disagree about a name is left out of that name's comparison, because the disagreement is the pair's drift,
                              not a difference between sites. A firewall that does not hold the name at all says nothing about it.
  duplicate                   One firewall holds the same name, type and target twice (override or alias name). Several DIFFERENT targets for one
                              name are no duplicate: Unbound answers all of them (several A records).
  ambiguous_ptr               Two overrides with PTR (addptr) for the same address under different names on one firewall.
  override_under_forward      An override or alias name lies under a domain the firewall forwards (enabled forward or DoT entry with a domain): local
                              data wins over the forward, which is sometimes the point (split horizon).
  forward_to_dnsmasq_dns_off  An enabled forward to a loopback address on the dnsmasq DNS port (53053 as OPNsense sets it, or the port dnsmasq is
                              configured with) while dnsmasq does not answer DNS (service off or DNS port 0): the lookups of that domain fail.
  override_hits_central_alias An override resolves a name that a CENTRAL host alias of OPNexus holds as content (a FQDN). A change of that override
                              changes what the rules using the alias enforce. The check sees central aliases only; aliases created on the firewall
                              itself are not known to OPNexus (unchecked: whether the firewall resolves alias names with its own Unbound).

Not done on purpose: "target outside the connected networks" (routed targets are normal), "target does not answer" (that would be a scan), anything on
the effective local data of Unbound (mostly built-in zones).

R21 (access scopes by host group, planned): a finding names firewalls. Once a scope exists, `GET /dns/consistency` shows an account with a partial scope
only the firewalls it may see in the entries of a finding and the rest as "differs from a firewall outside your scope" (DESIGN-DNS 3.8). There is no
such scope in 1.44.
"""
import ipaddress
from collections import defaultdict
from typing import Iterable, Mapping
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alias import FirewallAlias
from app.schemas.dns import DnsConsistency, DnsConsistencyHost, DnsFinding, DnsFindingEntry, HostDnsData
from app.services import dns_inventory

DEFAULT_DNSMASQ_PORT = 53053     # where OPNsense lets Unbound forward the local domain to dnsmasq (lab firewalls, DESIGN-DNS 1.5)
_CODE_ORDER = ("name_different_targets", "duplicate", "ambiguous_ptr", "override_under_forward", "forward_to_dnsmasq_dns_off",
               "override_hits_central_alias")


def _name(hostname: str, domain: str) -> str:
    return ".".join(part for part in (hostname.strip(), domain.strip()) if part).lower().rstrip(".")


def _address(text: str) -> str:
    """An address in its canonical form, so "2001:DB8::1" and "2001:db8:0::1" are one; anything else as typed (lower case)."""
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return text.strip().lower()


def _target(rr: str, server: str, mx: str, mxprio: int | None, txtdata: str) -> str:
    if rr in ("A", "AAAA"):
        return _address(server)
    if rr == "MX":
        return f"{mxprio if mxprio is not None else ''} {mx.strip().lower()}".strip()
    if rr == "TXT":
        return txtdata
    return server.strip().lower() or txtdata


def _records(data: HostDnsData) -> list[tuple[str, str, str]]:
    """(name, type, target) of every enabled record of a firewall: its overrides and the names of their enabled aliases (same type and target)."""
    out = []
    for o in data.overrides:
        if not o.enabled:
            continue
        target = _target(o.rr, o.server, o.mx, o.mxprio, o.txtdata)
        out.append((_name(o.hostname, o.domain), o.rr, target))
        out.extend((_name(a.hostname, a.domain), o.rr, target) for a in o.aliases if a.enabled)
    return [r for r in out if r[0]]


def _under(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _is_loopback(server: str) -> bool:
    server = server.strip().lower()
    try:
        return ipaddress.ip_address(server).is_loopback
    except ValueError:
        return server == "localhost"


# ── The rules ───────────────────────────────────────────────────────────────────────────────────────────────────────

def _different_targets(inventories: Mapping[UUID, HostDnsData], clusters: Mapping[UUID, str | None]) -> list[DnsFinding]:
    per_host: dict[UUID, dict[tuple[str, str], set[str]]] = {}
    for host_id, data in inventories.items():
        names: dict[tuple[str, str], set[str]] = defaultdict(set)
        for name, rr, target in _records(data):
            names[(name, rr)].add(target)
        per_host[host_id] = names
    sites: dict[str, list[UUID]] = defaultdict(list)       # a cluster is one site, a firewall without cluster is a site of its own
    for host_id in inventories:
        sites[clusters.get(host_id) or f"host:{host_id}"].append(host_id)
    keys = {key for names in per_host.values() for key in names}
    out = []
    for key in sorted(keys):
        compared: list[tuple[frozenset[str], list[UUID]]] = []
        for members in sites.values():
            sets = {frozenset(per_host[m].get(key, ())) for m in members}
            if len(sets) == 1:                              # partners that disagree are the drift check's business: not compared here
                only = next(iter(sets))
                if only:
                    compared.append((only, members))
        if len({targets for targets, _ in compared}) > 1:
            out.append(DnsFinding(code="name_different_targets", name=key[0], rr=key[1], entries=[
                DnsFindingEntry(host_id=m, value=", ".join(sorted(targets))) for targets, members in compared for m in members]))
    return out


def _duplicates(inventories: Mapping[UUID, HostDnsData]) -> list[DnsFinding]:
    grouped: dict[tuple[str, str], list[DnsFindingEntry]] = defaultdict(list)
    for host_id, data in inventories.items():
        seen: dict[tuple[str, str, str], int] = defaultdict(int)
        for record in _records(data):
            seen[record] += 1
        for (name, rr, target), count in seen.items():
            if count > 1:
                grouped[(name, rr)].append(DnsFindingEntry(host_id=host_id, value=target))
    return [DnsFinding(code="duplicate", name=name, rr=rr, entries=entries) for (name, rr), entries in sorted(grouped.items())]


def _ambiguous_ptr(inventories: Mapping[UUID, HostDnsData]) -> list[DnsFinding]:
    grouped: dict[str, list[DnsFindingEntry]] = defaultdict(list)
    for host_id, data in inventories.items():
        names: dict[str, set[str]] = defaultdict(set)
        for o in data.overrides:
            if o.enabled and o.addptr and o.rr in ("A", "AAAA") and o.server.strip():
                names[_address(o.server)].add(_name(o.hostname, o.domain))
        for address, held in names.items():
            if len(held) > 1:
                grouped[address] += [DnsFindingEntry(host_id=host_id, value=name) for name in sorted(held)]
    return [DnsFinding(code="ambiguous_ptr", name=address, entries=entries) for address, entries in sorted(grouped.items())]


def _under_forward(inventories: Mapping[UUID, HostDnsData]) -> list[DnsFinding]:
    grouped: dict[str, list[DnsFindingEntry]] = defaultdict(list)
    for host_id, data in inventories.items():
        if "forwards" in data.unavailable:
            continue
        domains = {d for f in data.forwards if f.enabled and (d := f.domain.strip().lower().strip(".")) }
        for name in sorted({record[0] for record in _records(data)}):
            hits = [d for d in domains if _under(name, d)]
            if hits:
                grouped[name].append(DnsFindingEntry(host_id=host_id, value=max(hits, key=len)))   # the most specific forward decides
    return [DnsFinding(code="override_under_forward", name=name, entries=entries) for name, entries in sorted(grouped.items())]


def _forward_to_dnsmasq(inventories: Mapping[UUID, HostDnsData]) -> list[DnsFinding]:
    grouped: dict[str, list[DnsFindingEntry]] = defaultdict(list)
    for host_id, data in inventories.items():
        dnsmasq = data.dnsmasq
        if dnsmasq is None or "forwards" in data.unavailable or "dnsmasq" in data.unavailable:
            continue                                        # what dnsmasq does is not known: no statement
        answers = dnsmasq.enabled and (dnsmasq.port or 0) > 0
        for f in data.forwards:
            port = f.port or 53
            if not f.enabled or not _is_loopback(f.server) or port == 53:
                continue
            to_dnsmasq = port == DEFAULT_DNSMASQ_PORT or (bool(dnsmasq.port) and port == dnsmasq.port)
            if to_dnsmasq and not answers:
                grouped[f"{f.server.strip()}:{port}"].append(DnsFindingEntry(host_id=host_id, value=f.domain.strip().lower().strip(".")))
    return [DnsFinding(code="forward_to_dnsmasq_dns_off", name=name, entries=entries) for name, entries in sorted(grouped.items())]


def _central_alias_names(aliases: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Name (lower case) -> name of the central alias, for every FQDN entry of the content. IP addresses, networks and entries without a dot are no FQDN."""
    out: dict[str, str] = {}
    for alias_name, content in aliases:
        for line in (content or "").splitlines():
            entry = line.strip().lower().rstrip(".")
            if not entry or "/" in entry or "." not in entry:
                continue
            try:
                ipaddress.ip_address(entry)
            except ValueError:
                out.setdefault(entry, alias_name)
    return out


def _hits_central_alias(inventories: Mapping[UUID, HostDnsData], aliases: Iterable[tuple[str, str]]) -> list[DnsFinding]:
    held = _central_alias_names(aliases)
    if not held:
        return []
    grouped: dict[str, list[DnsFindingEntry]] = defaultdict(list)
    for host_id, data in inventories.items():
        for name in sorted({record[0] for record in _records(data)}):
            if name in held:
                grouped[held[name]].append(DnsFindingEntry(host_id=host_id, value=name))
    return [DnsFinding(code="override_hits_central_alias", name=name, entries=entries) for name, entries in sorted(grouped.items())]


def evaluate(inventories: Mapping[UUID, HostDnsData], clusters: Mapping[UUID, str | None], aliases: Iterable[tuple[str, str]]) -> list[DnsFinding]:
    """Hints over `inventories` (host id -> cached inventory; only firewalls that were read), `clusters` (host id -> cluster name or None) and
    the central host aliases as (name, content). Pure: no database, no firewall. Sorted by rule, then by name."""
    aliases = list(aliases)
    findings = [*_different_targets(inventories, clusters), *_duplicates(inventories), *_ambiguous_ptr(inventories), *_under_forward(inventories),
                *_forward_to_dnsmasq(inventories), *_hits_central_alias(inventories, aliases)]
    findings.sort(key=lambda f: (_CODE_ORDER.index(f.code), f.name, f.rr))
    for f in findings:
        f.entries.sort(key=lambda e: (str(e.host_id), e.value))
    return findings


async def report(db: AsyncSession, *, central_aliases: bool = True) -> DnsConsistency:
    """The report from the database only: the cached inventories of the enabled firewalls and the central host aliases. No call to a firewall.
    `central_aliases=False` (the caller lacks `policy.read`): the central aliases are not even read, the rule `override_hits_central_alias` is
    skipped and listed in `rules_not_checked`, because its findings carry the names of central aliases and the FQDNs in their content."""
    cached = await dns_inventory.cached_inventories(db)
    read = [(host, dns) for host, dns in cached if dns.fetched_at is not None]    # fetched_at empty = never read: nothing to say about it
    aliases = (await db.execute(select(FirewallAlias.name, FirewallAlias.content).where(FirewallAlias.type == "host", FirewallAlias.enabled.is_(True)))).all() \
        if central_aliases else []
    findings = evaluate({host.id: dns for host, dns in read},
                        {host.id: host.cluster_name for host, _ in read}, [(name, content) for name, content in aliases])
    return DnsConsistency(
        findings=findings,
        checked=[DnsConsistencyHost(host_id=host.id, host_name=host.name) for host, _ in read],
        unchecked=[DnsConsistencyHost(host_id=host.id, host_name=host.name) for host, dns in cached if dns.fetched_at is None],
        rules_not_checked=[] if central_aliases else ["override_hits_central_alias"])
