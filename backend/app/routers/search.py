from typing import Callable
from urllib.parse import quote

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import case, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from app import permissions
from app.database import get_db
from app.models.alias import FirewallAlias
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile
from app.models.ipsec_tunnel import IpsecTunnel
from app.models.managed_certificate import ManagedCertificate
from app.models.category import FirewallCategory
from app.models.fleet_job import FleetJob
from app.models.fw_account import FwAccount, FwGroup
from app.models.npt import NptRule
from app.models.one_to_one import OneToOneRule
from app.models.openvpn_instance import OpenVpnInstance
from app.models.outbound_nat import OutboundNatRule
from app.models.policy import DeviceGroup
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.port_forward import PortForwardRule
from app.models.rule import FirewallRule
from app.models.wireguard_tunnel import WireguardTunnel
from app.schemas.dns import DnsOverride
from app.schemas.search import SearchHit
from app.services import address_index, alias_secrets, dns_inventory

router = APIRouter(prefix="/search", tags=["search"])

# Below this, ILIKE '%q%' on a handful of local tables is instant and a
# shorter query mostly returns noise — not a real limit on data volume.
MIN_QUERY_LENGTH = 2

# One spec = one queryable model within a result category. A category with
# several specs (NAT's port-forward/one-to-one/outbound rules; VPN's
# IPsec/OpenVPN/WireGuard) competes on relevance across all of them together
# — see _search_models — rather than giving each sub-type its own `limit`
# slots regardless of how well it actually matches.
Spec = tuple[type, list[ColumnElement], object, Callable[..., SearchHit]]

# The search route itself needs only hosts.read (route_permissions.py); every result category additionally needs the read permission of
# the pages it links to, so a role that may read firewalls but not rules, VPN or certificates (R29 custom roles) finds none of them.
# The names are the same read permissions the list routes of those pages need (test_search_permissions checks this against the route table).
CATEGORY_PERMISSION = {
    "hosts": "hosts.read",
    "rules": "policy.read",
    "aliases": "policy.read",
    "nat": "policy.read",
    "vpn": "vpn.read",
    "certificates": "certificates.read",
    "groups": "policy.read",
    "policy-hierarchy": "policy.read",
    "dns": "hosts.read",   # host overrides come from the cache of the DNS page (network_inventory), whose routes need hosts.read
    "plugin-jobs": "maintenance.read",   # 1.47 B-4: the page of the plugin jobs (GET /api/plugin-jobs); not for the assistant (MCP_SEARCH_CATEGORIES)
    "ids": "hosts.read",   # IDS/IPS profiles: the pages under /ids read with hosts.read (route_permissions.py)
    "accounts": "hosts.accounts",   # 1.47 B-2a: names of firewall users and groups are personal data (not offered to MCP: the tool lists its own categories)
    "addresses": "hosts.read",   # P2-11: addresses from the DHCP/DNS caches; never a MAC address or an ISC assignment here (see _search_addresses)
}


# The addresses of a URL alias may carry a token: they are not searched at all (a match would tell the token piece by piece).
_SEARCHABLE_ALIAS_CONTENT = case((FirewallAlias.type.in_(("url", "urltable")), ""), else_=FirewallAlias.content).label("searchable_content")


def _strip_scheme(base_url: str) -> str:
    return base_url.removeprefix("https://").removeprefix("http://")


def _match_score(text: str | None, q: str) -> int:
    """Cheap relevance heuristic — no fuzzy/edit-distance matching, just
    reward tighter matches so e.g. a rule *named* "vpn-uplink" outranks one
    that merely mentions "vpn" in its destination net. `q` must already be
    lowercased; `text` may be `None` for optional columns."""
    if not text:
        return 0
    t = text.lower()
    if t == q:
        return 100
    if t.startswith(q):
        return 80
    idx = t.find(q)
    if idx == -1:
        return 0
    if idx == 0 or not t[idx - 1].isalnum():
        return 60
    return 40


async def _search_models(
    db: AsyncSession,
    specs: list[Spec],
    q: str,
    limit: int,
    category: str,
    request: Request,
) -> list[SearchHit]:
    if not permissions.has(request, CATEGORY_PERMISSION[category]):
        return []   # not even queried: neither the hits nor their number may tell what the role may not read
    like = f"%{q}%"
    # Widen the per-spec candidate pool beyond `limit` so the cross-spec
    # rescore below has enough to choose from — otherwise an early spec's
    # weaker matches could crowd out a later spec's stronger ones just by
    # being fetched first.
    candidate_limit = min(max(limit * 2, 10), 30)
    scored: list[tuple[int, object, Callable[..., SearchHit]]] = []
    for model, columns, order_by, to_hit in specs:
        rows = (
            await db.scalars(
                select(model).where(or_(*[c.ilike(like) for c in columns])).order_by(order_by).limit(candidate_limit)
            )
        ).all()
        for row in rows:
            score = max(_match_score(getattr(row, c.key), q) for c in columns)
            scored.append((score, row, to_hit))
    scored.sort(key=lambda item: item[0], reverse=True)
    return [to_hit(row) for _, row, to_hit in scored[:limit]]


async def _search_plugin_jobs(db: AsyncSession, q: str, limit: int, request: Request) -> list[SearchHit]:
    """Plugin jobs by the name of the plugin (the newest hundred jobs; the plugin sits in a JSON field, so it is matched here)."""
    if not permissions.has(request, CATEGORY_PERMISSION["plugin-jobs"]):
        return []
    jobs = (await db.scalars(select(FleetJob).where(FleetJob.kind.like("plugin_%")).order_by(FleetJob.created_at.desc()).limit(100))).all()
    scored = [(_match_score((job.subject or {}).get("plugin"), q), job) for job in jobs]
    scored = sorted((item for item in scored if item[0] > 0), key=lambda item: item[0], reverse=True)[:limit]
    return [
        SearchHit(
            category="plugin-jobs", id=str(job.id), title=str((job.subject or {}).get("plugin")),
            subtitle=f"{job.kind.removeprefix('plugin_')} · {job.status}", href=f"/plugins/jobs?job={job.id}",
        )
        for _, job in scored
    ]


def _dns_hit(host: OpnsenseHost, override: DnsOverride, q: str) -> tuple[int, tuple[str, str, str], SearchHit] | None:
    """The hit of one host override (or None): the name that matches best is the title, an alias name when it matches better than the
    override's own name. Searched: the names, the target (address, or the mail server of an MX), the description. Never the text of a TXT
    record, never anything the cache does not hold."""
    own = dns_inventory.fqdn(override.hostname, override.domain)
    names = [(_match_score(own, q), own)] + [(_match_score(name, q), name) for name in
                                              (dns_inventory.fqdn(a.hostname, a.domain) for a in override.aliases)]
    others = max(_match_score(text, q) for text in (override.server, override.mx, override.description))
    best, title = max(names, key=lambda item: item[0])
    score = max(best, others)
    if score == 0:
        return None
    target = override.mx if override.rr == "MX" else override.server
    subtitle = f"{host.name} · {override.rr} → {target}" if target else f"{host.name} · {override.rr}"
    if title != own:
        subtitle += f" · {own}"
    hit = SearchHit(
        category="dns",
        # both nodes of an HA pair carry the same override UUID (config sync): the id names the firewall as well
        id=f"{host.id}:{override.uuid}",
        title=title,
        subtitle=subtitle,
        href=f"/network/dns?host={host.id}&q={quote(title, safe='')}",
    )
    return score, (title, host.name, override.uuid), hit


async def _search_dns(db: AsyncSession, q: str, limit: int, category: str, request: Request) -> list[SearchHit]:
    """The host overrides and alias names of all firewalls, from the cache of the DNS page: no firewall is asked, and leases are no part of
    it. Ranked like the other categories (`_match_score`), ties by name."""
    if not permissions.has(request, CATEGORY_PERMISSION[category]):
        return []   # not even read: neither the hits nor their number may tell what the role may not read
    found = [
        scored
        for host, overrides in await dns_inventory.cached_overrides(db)
        for override in overrides
        if (scored := _dns_hit(host, override, q)) is not None
    ]
    found.sort(key=lambda item: (-item[0], item[1]))
    return [hit for _, _, hit in found[:limit]]


async def _search_accounts(db: AsyncSession, q: str, limit: int, category: str, request) -> list[SearchHit]:
    """1.47 B-2a: only the NAMES of the firewall accounts and groups (never an e-mail address, a comment or a key)."""
    return await _search_models(
        db,
        [
            (FwAccount, [FwAccount.username, FwAccount.full_name], FwAccount.updated_at.desc(),
             lambda a: SearchHit(category="accounts", id=str(a.id), title=a.username, subtitle=a.full_name or None, href=f"/accounts/{a.id}")),
            (FwGroup, [FwGroup.name], FwGroup.updated_at.desc(),
             lambda g: SearchHit(category="accounts", id=str(g.id), title=g.name, subtitle=None, href="/accounts/groups")),
        ],
        q, limit, category, request,
    )


async def _search_addresses(db: AsyncSession, q: str, limit: int, category: str, request: Request) -> list[SearchHit]:
    """Addresses from the caches (P2-11), for the palette. Searched like the page, but ALWAYS without personal data: no MAC address, no ISC assignment, and a
    MAC address finds nothing - the palette searches on every keystroke, looking at personal data is a deliberate act on the address page (audited there)."""
    if not permissions.has(request, CATEGORY_PERMISSION[category]):
        return []   # not even read: neither the hits nor their number may tell what the role may not read
    entries, _ = await address_index.load(db, None, include_nat=permissions.has(request, "policy.read"))
    hits, _ = address_index.search(entries, q, may_leases=False, limit=limit)
    return [
        SearchHit(
            category="addresses",
            id=f"{hit.host_id or 'central'}:{hit.source}:{hit.object_ref}:{hit.address}",
            title=hit.address,
            subtitle=" · ".join(part for part in (hit.name, hit.host_name) if part) or None,
            source=hit.source,
            href=f"/addresses?q={quote(hit.address, safe='')}",
        )
        for hit in hits
    ]


@router.get("", response_model=list[SearchHit])
async def search(
    request: Request,
    q: str = Query(default=""),
    limit: int = Query(default=5, ge=1, le=25),
    categories: str = Query(default="", description="Comma separated whitelist of result categories; empty = all (the MCP tool names its own)."),
    db: AsyncSession = Depends(get_db),
):
    q = q.strip().lower()
    if len(q) < MIN_QUERY_LENGTH:
        return []
    wanted = {c.strip() for c in categories.split(",") if c.strip()} or None
    hits: list[SearchHit] = []

    hits += await _search_models(
        db,
        [
            (
                OpnsenseHost,
                [OpnsenseHost.name, OpnsenseHost.base_url, OpnsenseHost.cluster_name],
                OpnsenseHost.name,
                lambda host: SearchHit(
                    category="hosts",
                    id=str(host.id),
                    title=host.name,
                    subtitle=host.cluster_name or _strip_scheme(host.base_url),
                    href=f"/hosts/{host.id}",
                ),
            ),
        ],
        q,
        limit,
        "hosts",
        request,
    )

    hits += await _search_models(
        db,
        [
            (
                FirewallRule,
                [FirewallRule.description, FirewallRule.source_net, FirewallRule.destination_net],
                FirewallRule.updated_at.desc(),
                lambda r: SearchHit(
                    category="rules",
                    id=str(r.id),
                    title=r.description or f"{r.source_net} → {r.destination_net}",
                    subtitle=f"{r.interface} · {r.action}",
                    href=f"/rules?rule={r.id}",
                ),
            ),
        ],
        q,
        limit,
        "rules",
        request,
    )

    hits += await _search_models(
        db,
        [
            (
                FirewallAlias,
                [FirewallAlias.name, _SEARCHABLE_ALIAS_CONTENT, FirewallAlias.description],
                FirewallAlias.updated_at.desc(),
                lambda a: SearchHit(
                    category="aliases",
                    id=str(a.id),
                    title=a.name,
                    subtitle=alias_secrets.mask_content(a.content) or a.description or None,
                    href=f"/aliases?alias={a.id}",
                ),
            ),
            (
                FirewallCategory,
                [FirewallCategory.name],
                FirewallCategory.updated_at.desc(),
                lambda c: SearchHit(
                    category="aliases",
                    id=str(c.id),
                    title=c.name,
                    subtitle="Category",
                    href=f"/categories?category={c.id}",
                ),
            ),
        ],
        q,
        limit,
        "aliases",
        request,
    )

    hits += await _search_models(
        db,
        [
            (
                PortForwardRule,
                [PortForwardRule.description, PortForwardRule.destination_net, PortForwardRule.target],
                PortForwardRule.updated_at.desc(),
                lambda r: SearchHit(
                    category="nat",
                    id=str(r.id),
                    title=r.description or f"{r.destination_net} → {r.target}",
                    subtitle="Port Forward",
                    href=f"/nat?rule={r.id}",
                ),
            ),
            (
                OneToOneRule,
                [OneToOneRule.description, OneToOneRule.source_net, OneToOneRule.external],
                OneToOneRule.updated_at.desc(),
                lambda r: SearchHit(
                    category="nat",
                    id=str(r.id),
                    title=r.description or f"{r.source_net} ↔ {r.external}",
                    subtitle="1:1 NAT",
                    href=f"/nat/one-to-one?rule={r.id}",
                ),
            ),
            (
                NptRule,
                [NptRule.description, NptRule.source_net, NptRule.destination_net],
                NptRule.updated_at.desc(),
                lambda r: SearchHit(
                    category="nat",
                    id=str(r.id),
                    title=r.description or f"{r.source_net} → {r.destination_net or r.trackif}",
                    subtitle="NPTv6",
                    href=f"/nat/npt?rule={r.id}",
                ),
            ),
            (
                OutboundNatRule,
                [OutboundNatRule.description, OutboundNatRule.source_net, OutboundNatRule.target],
                OutboundNatRule.updated_at.desc(),
                lambda r: SearchHit(
                    category="nat",
                    id=str(r.id),
                    title=r.description or f"{r.source_net} → {r.target}",
                    subtitle="Outbound NAT",
                    href=f"/nat/outbound?rule={r.id}",
                ),
            ),
        ],
        q,
        limit,
        "nat",
        request,
    )

    hits += await _search_models(
        db,
        [
            (
                IpsecTunnel,
                [IpsecTunnel.description, IpsecTunnel.remote_address, IpsecTunnel.remote_identity],
                IpsecTunnel.updated_at.desc(),
                lambda t: SearchHit(
                    category="vpn",
                    id=str(t.id),
                    title=t.description or t.remote_address,
                    subtitle=f"IPsec · {t.remote_address}",
                    href=f"/ipsec?tunnel={t.id}",
                ),
            ),
            (
                OpenVpnInstance,
                [OpenVpnInstance.description, OpenVpnInstance.remote, OpenVpnInstance.server_network],
                OpenVpnInstance.updated_at.desc(),
                lambda i: SearchHit(
                    category="vpn",
                    id=str(i.id),
                    title=i.description,
                    subtitle=f"OpenVPN · {i.role}",
                    href=f"/openvpn?instance={i.id}",
                ),
            ),
            (
                WireguardTunnel,
                [WireguardTunnel.server_name, WireguardTunnel.peer_name, WireguardTunnel.peer_allowed_ips],
                WireguardTunnel.updated_at.desc(),
                lambda t: SearchHit(
                    category="vpn",
                    id=str(t.id),
                    title=f"{t.server_name} · {t.peer_name}",
                    subtitle="WireGuard",
                    href=f"/wireguard?tunnel={t.id}",
                ),
            ),
        ],
        q,
        limit,
        "vpn",
        request,
    )

    hits += await _search_models(
        db,
        [
            (
                ManagedCertificate,
                [ManagedCertificate.description, ManagedCertificate.commonname],
                ManagedCertificate.updated_at.desc(),
                lambda c: SearchHit(
                    category="certificates",
                    id=str(c.id),
                    title=c.description or c.commonname,
                    subtitle=c.commonname or None,
                    href=f"/certificates/trust?cert={c.id}",
                ),
            ),
        ],
        q,
        limit,
        "certificates",
        request,
    )

    hits += await _search_models(
        db,
        [
            (
                DeviceGroup,
                [DeviceGroup.name, DeviceGroup.description],
                DeviceGroup.name,
                lambda g: SearchHit(
                    category="groups",
                    id=str(g.id),
                    title=g.name,
                    subtitle=g.description or None,
                    href=f"/groups?group={g.id}",
                ),
            ),
        ],
        q,
        limit,
        "groups",
        request,
    )

    hits += await _search_models(
        db,
        [
            (
                PolicyHierarchyRule,
                [PolicyHierarchyRule.description, PolicyHierarchyRule.source_net, PolicyHierarchyRule.destination_net],
                PolicyHierarchyRule.updated_at.desc(),
                lambda r: SearchHit(
                    category="policy-hierarchy",
                    id=str(r.id),
                    title=r.description or f"{r.source_net} → {r.destination_net}",
                    subtitle=f"{r.rulebase} · {r.interface}",
                    href=f"/policy-hierarchy?group={r.hierarchy_group_id}",
                ),
            ),
        ],
        q,
        limit,
        "policy-hierarchy",
        request,
    )

    hits += await _search_models(
        db,
        [
            (
                IdsProfile,
                [IdsProfile.name, IdsProfile.description],
                IdsProfile.updated_at.desc(),
                lambda p: SearchHit(
                    category="ids",
                    id=str(p.id),
                    title=p.name,
                    subtitle="IDS/IPS",
                    href=f"/ids/profiles/{p.id}",
                ),
            ),
        ],
        q,
        limit,
        "ids",
        request,
    )

    hits += await _search_dns(
        db,
        q,
        limit,
        "dns",
        request,
    )

    if wanted is None or "plugin-jobs" in wanted:
        hits += await _search_plugin_jobs(db, q, limit, request)

    if wanted is None or "addresses" in wanted:
        hits += await _search_addresses(db, q, limit, "addresses", request)

    if wanted is None or "accounts" in wanted:
        hits += await _search_accounts(db, q, limit, "accounts", request)

    return hits if wanted is None else [h for h in hits if h.category in wanted]
