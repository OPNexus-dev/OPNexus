"""Compares the network configuration of the nodes of an HA cluster.

Interfaces, VLANs, virtual IPs, gateways, routes, DNS and DHCP objects should
be the same on both nodes of a pair; a VLAN or gateway that exists on one node
only is exactly the kind of difference that breaks a failover months later.

Per-node values are deliberately NOT compared: interface addresses, CARP
advskew/password and the active default gateway legitimately differ between
the nodes. What is compared is the identity of each object (its key) and the
settings that must agree (its signature). A category is skipped when any
reachable node cannot deliver it (older OPNsense), instead of reporting that
as a difference.

A difference that only exists on a node which RECEIVES that section by OPNsense's HA config sync (ha_sync_service) is not an error: the
next sync evens it out. Such a row gets the status "sync_pending" instead of "missing"/"different" and raises no alarm (1.44, WP-10).

1.44 Phase 2 (P2-02) adds a small state per row (``network_drift_seen``, kept by the periodic check, read by the page):
  * Q7-04/S-1: a "sync_pending" row that has been pending for longer than the grace period (setting ``network_sync_grace_hours``) becomes
    "sync_overdue" and alarms: a sync that never runs must not keep the difference silent for ever;
  * H-1: an entry that was once the same on every node and now exists only on a receiver was deleted on the sync source: it is
    "sync_pending" with ``reason = "deleted_on_source"`` instead of "missing". An entry that only ever existed on the receiver stays "missing".
Only keys, statuses and timestamps are stored, never values.
"""
import hashlib
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.models.host import OpnsenseHost
from app.models.network_drift_seen import NetworkDriftSeen
from app.schemas.dhcp import DhcpServices, KeaHa
from app.schemas.network import HostNetwork
from app.services import dhcp_service, ha_sync_service, kea_ha_service, network_drift_cache, network_service
from app.services.bounded import map_bounded
from app.services.opnsense_client import OpnsenseAPIError

logger = logging.getLogger(__name__)

CATEGORIES = ["interfaces", "vlans", "vips", "gateways", "routes", "dns_hosts", "dhcp_hosts", "kea_subnets", "kea_reservations", "dhcp_ranges", "dns_forwards", "dhcp_service", "kea_ha"]

# Which HA sync item carries a category (ids as in ha_sync_service). `dhcp_service` is not in it: whether a service is installed or
# switched on is not part of any synced section.
SYNC_ITEM = {
    "dns_hosts": ha_sync_service.UNBOUND, "dns_forwards": ha_sync_service.UNBOUND,
    "dhcp_hosts": ha_sync_service.DNSMASQ, "dhcp_ranges": ha_sync_service.DNSMASQ,
    "kea_subnets": ha_sync_service.KEA, "kea_reservations": ha_sync_service.KEA,
    "kea_ha": ha_sync_service.KEA,           # P2-09: the HA section of Kea (peers) is part of the synced Kea section
}


def signatures(net: HostNetwork) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {c: {} for c in CATEGORIES}
    for i in net.interfaces:
        if i.assigned and i.identifier:
            out["interfaces"][i.identifier] = f"{i.description}|{i.vlan_tag or ''}|{i.ipv4_type or ''}"
    for v in net.vlans:
        out["vlans"][f"{v.tag}@{v.parent}"] = v.description
    for v in net.vips:
        if v.mode == "carp":
            out["vips"][f"carp:{v.vhid}"] = f"{v.address}|{v.advbase or ''}|{v.description}"
        else:
            out["vips"][f"{v.mode}:{v.address}"] = v.description
    for g in net.gateways:
        out["gateways"][g.name] = f"{g.interface}|{g.ip_protocol}|{g.address}|{g.disabled}"
    for r in net.routes:
        out["routes"][r.network] = f"{r.gateway}|{r.disabled}"
    for d in net.dns_hosts:
        out["dns_hosts"][f"{d.hostname}.{d.domain}|{d.record_type}"] = f"{d.server}|{d.enabled}"
    for h in net.dhcp_hosts:
        out["dhcp_hosts"][f"{h.host}.{h.domain}"] = f"{h.ip}|{h.hwaddr}"
    for s in net.kea_subnets:
        out["kea_subnets"][s.subnet] = f"{s.pools}|{s.routers}|{s.dns_servers}"
    for k in net.kea_reservations:
        out["kea_reservations"][f"{k.ip_address}|{k.hw_address}"] = k.hostname
    for r in net.dhcp_ranges:
        # `nosync` (A3): the entry is meant to be node-specific, so it is never compared, whatever the other node has.
        if not r.nosync:
            out["dhcp_ranges"][f"{r.interface}|{r.start_addr}|{r.end_addr}"] = f"{r.lease_time}|{r.domain}"
    for f in net.dns_forwards:
        # Forwards and DNS over TLS are different objects with the same fields; the domain may be empty (all domains), so the key
        # carries the kind. Port and verify host name (DoT) are written as the firewall returns them. forward_tcp_upstream and
        # forward_first are not part of the signature (they are read by the inventory, not compared).
        out["dns_forwards"][f"{f.kind}:{f.domain}|{f.server}@{f.port}"] = f"{f.enabled}|{f.verify}"
    return out


def service_signatures(services: DhcpServices) -> dict[str, str]:
    """DHCP service -> "installed|enabled" ("1|1", "1|0", "0|0"). A service whose state could not be read is left out: no verdict on it.
    The Prod finding behind this category: the same ISC configuration on both nodes, the service itself missing on one."""
    out: dict[str, str] = {}
    for name in ("dnsmasq", "kea", "isc"):
        state = getattr(services, name)
        if state.installed is None or state.enabled is None:
            continue
        out[name] = f"{int(state.installed)}|{int(state.enabled)}"
    return out


def kea_ha_signature(ha: KeaHa) -> dict[str, str]:
    """P2-09: the Kea HA peers of a node as one row, key `peers`: the sorted `name:role:host:port` of the peers, and whether HA is on. The name
    of the node itself (`this_server_name`) is NOT part of it: it differs on purpose (`kea_ha.same_name` checks that). Never a URL path."""
    peers = ",".join(sorted(f"{p.name.casefold()}:{p.role}:{p.url_host.casefold()}:{p.url_port or ''}" for p in ha.peers))
    return {"peers": f"{peers}|{int(ha.enabled)}"}


# Which HostNetwork.unavailable entry makes a category incomparable.
_UNAVAILABLE_KEY = {"interfaces": "assignments"}


STATE_EQUAL = "equal"
# At most this many rows are kept per cluster, however large the configuration is. Priority when the limit is reached: differences first,
# then the state of categories that could not be compared this time, then equal rows tracked before, then newly seen equal rows. An
# object beyond the limit is simply not tracked: it is still reported as a difference as before (never silenced), it only has no history.
MAX_SEEN_ROWS = 5000
MAX_KEY_LENGTH = 512      # the key column; longer keys (they carry firewall data) are stored as a hash
DEFAULT_GRACE = timedelta(hours=24)


@dataclass(frozen=True)
class Seen:
    """What the last runs knew about one row: its status, since when it has had that status, and when it was FIRST seen the same on every
    node (kept from then on: the row existed everywhere once, so a later disappearance on one node can be a delete on the sync source)."""
    status: str                               # equal | missing | different | sync_pending
    since: datetime
    all_equal_seen_at: datetime | None = None


def state_key(key: str) -> str:
    """The key under which a row is remembered: itself, or "h:" + the SHA-256 of it when it does not fit the column."""
    if len(key) <= MAX_KEY_LENGTH:
        return key
    return "h:" + hashlib.sha256(key.encode("utf-8")).hexdigest()


SeenMap = dict[tuple[str, str], Seen]         # (category, key) -> Seen


def _sync_pending(status: str, present: dict[str, str], names: list[str], receivers: set[str]) -> bool:
    """True when the row shows nothing but what the next HA sync will even out: the object is missing only on receivers, or the nodes
    that are not receivers agree and the receivers differ from them. An object that exists only on a receiver is NOT pending here (a
    receiver should have nothing of its own: that is an entry somebody made there, and it stays a reported difference) unless the state
    says it was the same everywhere before (``_deleted_on_source``)."""
    if status == "missing":
        return all(n in receivers for n in names if n not in present)
    return len({sig for n, sig in present.items() if n not in receivers}) == 1


def _deleted_on_source(present: dict[str, str], receivers: set[str], prev: Seen | None) -> bool:
    """H-1: the object is still there only on receivers AND it was once the same on every node: it was deleted on the sync source and the
    next sync removes the rest. Without the state (never seen equal) it is something somebody made on the receiver by hand."""
    return prev is not None and prev.all_equal_seen_at is not None and set(present) <= receivers   # (present is never empty: no receiver, no match)


def evaluate(per_host: dict[str, HostNetwork], services: dict[str, DhcpServices] | None = None,
             sync: dict[str, frozenset[str]] | None = None, seen: SeenMap | None = None, *,
             now: datetime | None = None, grace: timedelta = DEFAULT_GRACE,
             kea_ha: dict[str, KeaHa | None] | None = None) -> tuple[list[dict], SeenMap]:
    """``compare`` plus the state to keep: (rows, the new state of every row worth remembering).

    seen: what the previous run stored (``load_seen``); without it nothing is known and no row can be "deleted_on_source" or overdue.
    A category that could not be compared this time keeps its old state untouched (the next run that can compare continues it)."""
    seen = seen or {}
    now = now or datetime.now(timezone.utc)
    names = sorted(per_host)
    sigs = {n: signatures(per_host[n]) for n in names}
    service_sigs = {n: service_signatures(services[n]) for n in names if services and n in services}
    # A service one node could not be read for is not compared on any node.
    unreadable = {k for n in service_sigs for k in ("dnsmasq", "kea", "isc") if k not in service_sigs[n]}
    for n in service_sigs:
        sigs[n]["dhcp_service"] = {k: v for k, v in service_sigs[n].items() if k not in unreadable}
    # P2-09: the Kea HA peers are compared only when EVERY node delivered its settings (a node without Kea or with an unreadable answer is None:
    # no verdict; the category dhcp_service shows a missing Kea).
    kea_ha_known = bool(kea_ha) and all(kea_ha.get(n) is not None for n in names)
    for n in names:
        if kea_ha_known:
            sigs[n]["kea_ha"] = kea_ha_signature(kea_ha[n])
    rows: list[dict] = []
    differing: SeenMap = {}
    equal_known: SeenMap = {}                 # equal rows tracked before: kept first when the limit is reached
    equal_new: SeenMap = {}
    carried: SeenMap = {}
    for category in CATEGORIES:
        skip_key = _UNAVAILABLE_KEY.get(category, category)
        if any(skip_key in per_host[n].unavailable for n in names) or (category == "dhcp_service" and len(service_sigs) < len(names)) \
                or (category == "kea_ha" and not kea_ha_known):
            carried.update({k: v for k, v in seen.items() if k[0] == category})
            continue
        receivers = {n for n in names if category in SYNC_ITEM and category in (sync or {}).get(n, frozenset())}
        keys = sorted({k for n in names for k in sigs[n][category]})
        for key in keys:
            present = {n: sigs[n][category][key] for n in names if key in sigs[n][category]}
            skey = state_key(key)
            prev = seen.get((category, skey))
            if len(present) == len(names) and len(set(present.values())) == 1:
                if category in SYNC_ITEM:     # only what a sync can delete is worth remembering as "was the same everywhere"
                    keep = prev is not None and prev.status == STATE_EQUAL
                    entry = prev if keep else Seen(STATE_EQUAL, now, now)
                    (equal_known if prev is not None else equal_new)[(category, skey)] = entry
                continue
            if len(present) < len(names):
                row = {"category": category, "key": key, "status": "missing",
                       "present_on": sorted(present), "missing_from": sorted(set(names) - set(present)),
                       "signatures": present}
            else:
                row = {"category": category, "key": key, "status": "different",
                       "present_on": names, "missing_from": [], "signatures": present}
            if _sync_pending(row["status"], present, names, receivers):
                row["status"] = "sync_pending"
            elif row["status"] == "missing" and _deleted_on_source(present, receivers, prev):
                row["status"] = "sync_pending"
                row["reason"] = "deleted_on_source"
            if row["status"] == "sync_pending":
                row["sync_receivers"] = sorted(receivers)
            stored = row["status"]
            since = prev.since if prev is not None and prev.status == stored else None
            if since is not None:
                row["since"] = since.isoformat()
            if stored == "sync_pending" and since is not None and now - since > grace:
                row["status"] = "sync_overdue"            # Q7-04: pending for longer than the grace period
            differing[(category, skey)] = Seen(stored, since or now, prev.all_equal_seen_at if prev is not None else None)
            rows.append(row)
    new_state: SeenMap = {}
    for group in (differing, carried, equal_known, equal_new):
        for key, entry in group.items():
            if len(new_state) >= MAX_SEEN_ROWS:
                break
            new_state[key] = entry
    return rows, new_state


def compare(per_host: dict[str, HostNetwork], services: dict[str, DhcpServices] | None = None,
            sync: dict[str, frozenset[str]] | None = None, seen: SeenMap | None = None, *,
            now: datetime | None = None, grace: timedelta = DEFAULT_GRACE, kea_ha: dict[str, KeaHa | None] | None = None) -> list[dict]:
    """per_host: host name -> its network. Returns one row per object that is missing on a node or differs.
    services: host name -> its detected DHCP services; without them (or without those of one node) the category dhcp_service is skipped.
    sync: host name -> the categories this node RECEIVES by HA sync (see ``receiving_categories``); a row whose difference lies only on
    such nodes gets the status "sync_pending". Without it (no sync, or not readable) every difference is reported as it is.
    seen: the state of the previous runs (see ``evaluate``): lets a delete on the sync source show as "sync_pending" (``reason``
    "deleted_on_source") and a pending row older than ``grace`` as "sync_overdue".
    kea_ha: host name -> its Kea HA settings (P2-09; None = no Kea or unreadable); without them from every node the category kea_ha is skipped."""
    return evaluate(per_host, services, sync, seen, now=now, grace=grace, kea_ha=kea_ha)[0]


# ── the state in the database ───────────────────────────────────────────────────────────────────────────────────────

async def load_seen(db: AsyncSession, cluster: str) -> SeenMap:
    rows = (await db.scalars(select(NetworkDriftSeen).where(NetworkDriftSeen.cluster_name == cluster).limit(MAX_SEEN_ROWS * 2))).all()
    return {(r.category, r.key): Seen(r.status, r.since, r.all_equal_seen_at) for r in rows}


async def store_seen(db: AsyncSession, cluster: str, old: SeenMap, new: SeenMap) -> bool:
    """Writes the difference between ``old`` (what ``load_seen`` returned) and ``new``: rows the last run did not see again are
    deleted, changed and new ones written. In the steady state (nothing changed) nothing is written.

    The session is shared with the other notification checks: a database error here is caught (inside a savepoint, so the session stays
    usable) and only costs the update of the state for this cycle. Returns False then. Nothing but the exception class is logged."""
    try:
        async with db.begin_nested():
            for chunk in _chunks([k for k in old if k not in new]):
                await db.execute(delete(NetworkDriftSeen).where(
                    NetworkDriftSeen.cluster_name == cluster, tuple_(NetworkDriftSeen.category, NetworkDriftSeen.key).in_(chunk)))
            changed = [(k, v) for k, v in new.items() if old.get(k) != v]
            for chunk in _chunks(changed):
                stmt = pg_insert(NetworkDriftSeen).values([
                    {"cluster_name": cluster, "category": c, "key": k, "status": v.status, "since": v.since, "all_equal_seen_at": v.all_equal_seen_at}
                    for (c, k), v in chunk])
                await db.execute(stmt.on_conflict_do_update(
                    index_elements=["cluster_name", "category", "key"],
                    set_={"status": stmt.excluded.status, "since": stmt.excluded.since, "all_equal_seen_at": stmt.excluded.all_equal_seen_at}))
    except SQLAlchemyError as exc:      # the savepoint is rolled back already: the rest of the session is untouched
        logger.warning("The network comparison state could not be saved (%s); it is updated again next cycle", type(exc).__name__)
        return False
    if old != new:
        network_drift_cache.bump()      # the statuses the pages show (pending, overdue) come from this state: a page read after the periodic check sees the new ones (review 1.46 K9)
    return await _commit(db)


async def purge_clusters(db: AsyncSession, keep: set[str]) -> bool:
    """Removes the state of clusters that no longer exist (or have fewer than two active nodes); ``keep`` empty removes all of it.
    A database error is caught like in ``store_seen`` (False)."""
    try:
        stmt = delete(NetworkDriftSeen)
        if keep:
            stmt = stmt.where(NetworkDriftSeen.cluster_name.not_in(keep))
        async with db.begin_nested():
            await db.execute(stmt)
    except SQLAlchemyError as exc:
        logger.warning("The network comparison state could not be cleaned up (%s)", type(exc).__name__)
        return False
    return await _commit(db)


async def _commit(db: AsyncSession) -> bool:
    try:
        await db.commit()
        return True
    except SQLAlchemyError as exc:
        logger.warning("The network comparison state could not be committed (%s)", type(exc).__name__)
        await db.rollback()
        return False


def _chunks(items: list, size: int = 1000):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def grace_period() -> timedelta:
    """The setting ``network_sync_grace_hours`` (Settings > Notifications)."""
    return timedelta(hours=int(runtime_settings.value("network_sync_grace_hours")))


def receiving_categories(items: dict[str, frozenset[str]]) -> dict[str, frozenset[str]]:
    """host name -> sync item ids it receives (ha_sync_service.receiver_items)  =>  host name -> the compared categories those carry."""
    return {name: frozenset(c for c, item in SYNC_ITEM.items() if item in ids) for name, ids in items.items()}


# The synced areas whose LAST entries OPNsense does not take away from the partner: the XML-RPC copy merges the section (`restore_config_section_xmlrpc`), so a source
# that has no `<hosts>` / `<dhcp_ranges>` node left deletes nothing there (live test I, F-I1; the same happens to the last DHCP relay, see ha_sync_restart_service).
# Measured to work for the last entry of Unbound hosts and Kea reservations: not listed.
LAST_ENTRIES_STAY = ("dhcp_hosts", "dhcp_ranges")


def source_empty(per_host: dict[str, HostNetwork], sync: dict[str, frozenset[str]]) -> list[str]:
    """The categories of ``LAST_ENTRIES_STAY`` in which every sending node has no entry any more while a receiving node still has some (counts only, no values).
    A category one node could not read says nothing."""
    out = []
    for category in LAST_ENTRIES_STAY:
        if any(_UNAVAILABLE_KEY.get(category, category) in net.unavailable for net in per_host.values()):
            continue
        receivers = [n for n in per_host if category in sync.get(n, frozenset())]
        senders = [n for n in per_host if n not in receivers]
        if receivers and senders and all(not signatures(per_host[n])[category] for n in senders) and any(signatures(per_host[n])[category] for n in receivers):
            out.append(category)
    return out


async def compute_cluster(hosts: list[OpnsenseHost], db: AsyncSession | None = None, *, persist: bool = False,
                          notes: dict | None = None, old: SeenMap | None = None) -> tuple[list[dict], list[str], list[str]]:
    """Returns (differences, compared host names, unreachable host names).

    db: with it the state of the previous runs is read (deleted on the sync source, overdue). persist: also keep the new state; only the
    periodic check does that, a page view only reads. notes: an out-parameter for the callers that need more than the rows (the sync preview): ``notes["source_empty"]``
    = ``source_empty(...)``. old: the state of the earlier runs, already read by the caller (``load_seen``): a caller that puts a time limit on this call reads it
    before, so that the limit never cancels a query on its session."""
    per_host: dict[str, HostNetwork] = {}
    services: dict[str, DhcpServices] = {}
    kea_ha: dict[str, KeaHa | None] = {}
    unreachable: list[str] = []
    async def read(host: OpnsenseHost):   # firewall calls only: the two nodes are read at the same time
        network = await network_service.get_host_network(host)
        found = await dhcp_service.detect(host)   # never raises: an unreadable part is None
        # P2-09: only a firewall with Kea is asked; "none" and "unavailable" are both no verdict (None)
        return network, found, (await kea_ha_service.read(host, runtime=False)).ha if found.kea.installed is True else None

    for host, answer in zip(hosts, await map_bounded(read, hosts)):
        if isinstance(answer, OpnsenseAPIError):
            unreachable.append(host.name)
            continue
        if isinstance(answer, BaseException):
            raise answer
        per_host[host.name], services[host.name], kea_ha[host.name] = answer
    if len(per_host) < 2:
        return [], sorted(per_host), sorted(unreachable)
    reachable = [h for h in hosts if h.name in per_host]
    sync = receiving_categories(await ha_sync_service.receiver_items(reachable))   # never raises: an unreadable node is no source
    cluster = hosts[0].cluster_name
    if old is None:
        old = await load_seen(db, cluster) if db is not None and cluster else {}
    rows, new = evaluate(per_host, services, sync, old, grace=grace_period(), kea_ha=kea_ha)
    if notes is not None:
        notes["source_empty"] = source_empty(per_host, sync)
    if persist and db is not None and cluster:
        await store_seen(db, cluster, old, new)
    return rows, sorted(per_host), sorted(unreachable)
