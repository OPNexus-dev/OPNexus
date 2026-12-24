"""Which node of an HA pair receives which configuration section by OPNsense's own config sync (1.44, WP-03).

OPNsense's "System > High Availability > Settings" sync copies whole sections from one node (the source) to the other (the receiver)
on every sync. For a section that is part of the sync, a change made on the receiver is lost at the next sync, so OPNexus must not
write there (Unbound, plan 1.44 F-DNS-3, `dns_ha_sync_target`) or at least say so (dnsmasq, `dhcp_ha_sync_target`).

Facts used (answer of ``core/hasync/get``, fixtures core_hasync_get_source.json / core_hasync_get_receiver.json):
  * ``hasync.synchronizetoip`` is the address the node syncs TO; empty = the node syncs nothing (a receiver, or no sync at all);
  * ``hasync.syncitems`` is {id: {"value": label, "selected": 0|1}}; the id of "Unbound DNS" is ``dnsresolver``, of "Dnsmasq DNS/DHCP"
    ``dnsforwarder``, of "Kea DHCP" ``kea``, of "DHCP relay" ``dhcrelay``, of "Router advertisements" ``radvd``.
A node that syncs the item to a target is the SOURCE for it; the node of the same cluster that OWNS that target address is the RECEIVER
(P2-02/S-2: with three nodes, or a source that syncs to something else, an uninvolved node is not a receiver). A receiver has no sync
target of its own, so it is recognised by the source's answer, not by its own. The target address is compared with the interface
addresses of the nodes (read from the firewall, cached for 5 minutes, falling back to the address OPNexus reaches the node by) and is
never stored, logged or returned. A target that belongs to no node of the cluster makes the role "unknown" (reason ``sync_target_not_a_peer``),
but only when the interface list of EVERY node was actually read: a node whose interface list cannot be read (a restricted API user without
"Status: Interfaces", or a dedicated sync link that OPNexus does not reach it by) might own the target, and for it the behaviour is the one
from before P2-02 (it counts as a receiver, DNS changes stay blocked). A failed read never downgrades a real receiver to "unknown".

The answer also carries the sync password. It is never stored, logged or returned: only ``synchronizetoip`` and the selected ids are
read, and only host names leave this module (``SyncRole``). Partners that cannot be read (403: the API user lacks the right, no
answer) are reported as ``unreadable``; without a hit that makes the role "unknown", never "none".
"""
from __future__ import annotations

import ipaddress
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.services import network_service, opnsense_client
from app.services.network_kinds_core import memoized
from app.services.opnsense_client import OpnsenseAPIError

UNBOUND = "dnsresolver"      # Unbound DNS (OPNsense.unboundplus)
DNSMASQ = "dnsforwarder"     # Dnsmasq DNS/DHCP
KEA = "kea"                  # Kea DHCP
# 1.46 V0: the two sync items of the other DHCP-adjacent services (opnsense/core 26.7.10: `dhcrelay_xmlrpc_sync` section `dhcrelay,dhcrelay6,OPNsense.DHCRelay`,
# `radvd_xmlrpc_sync` section `OPNsense.radvd`; both have no per-object `nosync`, the whole section is copied). DHCRELAY is used by the relay kinds (1.46 V3a),
# RADVD is only known here for now: OPNexus does not write radvd.
DHCRELAY = "dhcrelay"        # DHCP relay
RADVD = "radvd"              # Router advertisements
# 1.47 B-6: the item "NAT" (id `nat`: sections nat, Filter.snatrules, Filter.npt, Filter.onetoone, opnsense/core pf.inc; NPTv6 is part of it from 24.7 on).
NAT = "nat"
# 1.47 B-1a: the item "Firewall Categories" (id `categories`, section OPNsense.Firewall.Category) is SEPARATE from "Firewall Rules" (`rules`) and "Aliases" (`aliases`):
# a pair can sync rules and aliases without the categories they point at (live on the lab firewalls, P2 3.1).
CATEGORIES = "categories"
RULES = "rules"
ALIASES = "aliases"
# 1.47 B-3: the item "Intrusion Detection" (id `suricata`, section OPNsense.IDS: settings, rule set switches, policies, user rules; the downloaded rule files are NOT synced).
SURICATA = "suricata"
# 1.47 B-5: the items "System Tunables" (id `sysctl`) and "System logging" (id `syslog-ng`; NOT `syslog`, that is "Netflow / Insight"), live on the lab firewalls (P2 3.5/5).
# The sync copies the whole section: after it the receiver holds the rows (and their ids) of the source.
SYSCTL = "sysctl"
SYSLOG = "syslog-ng"
# 1.47 B-2a: the item "Users and Groups" (id `users`, sections system.user and system.group): it copies the accounts WITH their password hashes, API keys and SSH keys.
USERS = "users"


@dataclass(frozen=True)
class SyncRole:
    role: Literal["source", "receiver", "none", "unknown"]
    source_host: str | None = None           # name of the sync source when role == "receiver"
    unreadable: tuple[str, ...] = ()         # nodes whose HA settings could not be read
    reason: str | None = None                # "sync_target_not_a_peer": a node syncs the item to an address that is none of the cluster's


def _node(hasync) -> dict:
    """The ``hasync`` object of the answer (``{"hasync": {...}}``); the bare object is accepted too."""
    if not isinstance(hasync, dict):
        return {}
    inner = hasync.get("hasync")
    return inner if isinstance(inner, dict) else hasync


def sync_items(hasync: dict) -> frozenset[str]:
    """The ids ticked under ``syncitems`` (option form {id: {"selected": 0|1}})."""
    items = _node(hasync).get("syncitems")
    if not isinstance(items, dict):
        return frozenset()
    return frozenset(str(k) for k, o in items.items() if isinstance(o, dict) and str(o.get("selected")) in ("1", "True", "true"))


def has_sync_target(hasync: dict) -> bool:
    """True when ``synchronizetoip`` is not empty."""
    return bool(str(_node(hasync).get("synchronizetoip") or "").strip())


def _syncs(hasync: dict, item: str) -> bool:
    return has_sync_target(hasync) and item in sync_items(hasync)


def sync_target(hasync: dict):
    """``synchronizetoip`` as an address object, None when it is empty or not an IP address. For comparing only."""
    try:
        return ipaddress.ip_address(str(_node(hasync).get("synchronizetoip") or "").strip().split("%")[0])
    except ValueError:
        return None


ADDRESS_TTL_SECONDS = 300
_addresses: dict = {}      # host id -> (time, interface addresses): process cache, never persisted


def clear_address_cache() -> None:
    _addresses.clear()


async def node_addresses(host: OpnsenseHost) -> tuple[frozenset, bool]:
    """The addresses a sync target can name for this node: its interface addresses (cached 300 s), plus the address OPNexus reaches it by,
    and whether the interface list was actually read (``complete``). An interface list that cannot be read is not cached; the management
    address alone is used then and ``complete`` is False: the node may own addresses that are not known."""
    cached = _addresses.get(host.id)
    if cached is not None and time.monotonic() - cached[0] < ADDRESS_TTL_SECONDS:
        return cached[1], True
    found: set = set()
    complete = True
    try:
        found |= await network_service.interface_addresses(host)
    except OpnsenseAPIError:
        complete = False
    found |= await network_service.management_addresses(host)
    result = frozenset(found)
    if complete:
        _addresses[host.id] = (time.monotonic(), result)
    return result, complete


@memoized
async def sync_role(db: AsyncSession, host: OpnsenseHost, item: str) -> SyncRole:
    """The role of ``host`` for the sync item ``item`` (see the constants above)."""
    if not host.cluster_name:
        return SyncRole("none")
    unreadable: list[str] = []
    try:
        if _syncs(await opnsense_client.get_hasync(host), item):
            return SyncRole("source")
    except OpnsenseAPIError:
        unreadable.append(host.name)
    peers = (await db.scalars(select(OpnsenseHost).where(
        OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.id != host.id, OpnsenseHost.enabled.is_(True),
    ).order_by(OpnsenseHost.name))).all()
    foreign: str | None = None       # a peer that syncs the item to an address of none of the cluster's nodes (all interface lists read)
    own: tuple[frozenset, bool] | None = None
    for peer in peers:
        try:
            answer = await opnsense_client.get_hasync(peer)
        except OpnsenseAPIError:
            unreadable.append(peer.name)
            continue
        if not _syncs(answer, item):
            continue
        target = sync_target(answer)
        if own is None:
            own = await node_addresses(host)
        if target is not None and target in own[0]:
            return SyncRole("receiver", source_host=peer.name)
        # Not to this node (as far as known): to another node of the cluster (then this one is uninvolved), or to something else.
        owned_elsewhere = False
        others_complete = True
        for other in peers:
            if other.id == peer.id:
                continue
            addresses, complete = await node_addresses(other)
            others_complete = others_complete and complete
            if target is not None and target in addresses:
                owned_elsewhere = True
        if owned_elsewhere:
            continue
        if target is not None and not own[1]:
            # This node's interface list could not be read: the target may be one of its addresses. As before P2-02 it is the receiver.
            return SyncRole("receiver", source_host=peer.name)
        if not others_complete:
            continue    # the target may be an address of a node that could not be read: not provably foreign, and not this node's
        if foreign is None:
            foreign = peer.name
    if foreign is not None:
        return SyncRole("unknown", source_host=foreign, unreadable=tuple(unreadable), reason="sync_target_not_a_peer")
    return SyncRole("unknown" if unreadable else "none", unreadable=tuple(unreadable))


async def receiver_items(hosts: Sequence[OpnsenseHost]) -> dict[str, frozenset[str]]:
    """For the nodes of one cluster: host name -> the sync item ids this node RECEIVES from another node of ``hosts`` (WP-10).

    The same rule as ``sync_role`` (a node that syncs the item to a target is the source, the others receive it), but every node is asked
    once for all items instead of once per item. A node whose HA settings cannot be read is never a source (nothing is known about it),
    but it still receives what a readable node syncs: that is decided by the source's answer alone, as in ``sync_role``. The receiver is
    the node that owns the source's ``synchronizetoip`` address (S-2). Only host names and item ids leave this function; the sync
    password in the answers is not looked at and the target address is only compared."""
    sources: dict[str, frozenset[str]] = {}
    targets: dict[str, object] = {}
    for host in hosts:
        try:
            answer = await opnsense_client.get_hasync(host)
        except OpnsenseAPIError:
            continue
        sources[host.name] = sync_items(answer) if has_sync_target(answer) else frozenset()
        if sources[host.name]:
            targets[host.name] = sync_target(answer)
    known: dict[str, tuple[frozenset, bool]] = {}
    for source, items in sources.items():
        if items and targets.get(source) is not None:
            for host in hosts:
                if host.name not in known:
                    known[host.name] = await node_addresses(host)
    received: dict[str, frozenset[str]] = {host.name: frozenset() for host in hosts}
    for source, items in sources.items():
        target = targets.get(source)
        if not items or target is None:
            continue    # nothing synced, or a target that is no IP address: nobody is known to receive it
        candidates = [host for host in hosts if host.name != source]
        owners = [host for host in candidates if target in known[host.name][0]]
        # Only the node that owns the target address receives (P2-02/S-2). A node whose interface list could not be read may own it:
        # when no readable node does, those nodes count as receivers (as before P2-02). A target of none of the nodes leaves everyone out.
        for host in owners or [h for h in candidates if not known[h.name][1]]:
            received[host.name] |= items
    # What the node syncs itself, it is the source of, not the receiver.
    return {name: got - sources.get(name, frozenset()) for name, got in received.items()}
