"""Trigger OPNsense's own configuration sync now (1.45 K3): "copy the configuration to the partner now" for Kea.

What OPNsense does (source: opnsense/core 26.7.10 `Core/Api/HasyncStatusController::restartAction` / `remoteServiceAction`, and measured live, LIVE-K0.md
2026-12-14): `POST core/hasync_status/restart/{service}` on the SOURCE node runs the config sync first (`exec_sync`: it copies EVERY ticked sync item, here
the whole Kea and Unbound section whatever the service is), reloads the templates and then restarts exactly the named service on the PARTNER over its
XML-RPC. The call takes 9.5 to 10 s. The service is named by the partner's service list (`GET core/hasync_status/services`, the partner's services), not
by the sync item id: Kea is `kea-dhcp` (id `kea` is the sync item). The list shows `kea-dhcp` only once Kea is switched on on the partner, which the
first sync does: a partner that does not list it yet gets a harmless carrier call first (`restart/ntpd`, which only syncs and restarts the time service
there), then the list is read again, then `restart/kea-dhcp` starts Kea. Both names are fixed in ``ITEMS`` / ``CARRIER`` and never come from the client.
Rights (LIVE-K0): on the source `page-status-habackup` (it can restart ANY service of the partner and `restartAll`: broad, so the route needs
`hosts.operate` and the approval duty of the register), on the partner `page-xmlrpclibrary`. Both answers say "ok" even when Kea does not run
afterwards: the state of the partner's Kea is read after the trigger.

Flow (like every network change): ``preview`` reads and returns a token; ``execute`` re-reads, refuses a changed state, needs the acknowledgement
(the partner's service is restarted: always a risk), takes a config backup of every receiver (the sync overwrites it), writes an audit entry,
triggers, and reads the state of the partner's Kea service afterwards. Nothing secret is read, stored or returned.

1.46 V3a: the second item is the DHCP relay (`dhcrelay`). The partner's service list names each relay by the uuid of its row (`dhcrelay_services`: name `dhcrelay`,
id = the relay's uuid), and `restart/dhcrelay/{uuid}` restarts that one relay (`HasyncStatusController::restartAction($service, $service_id)`). So the trigger restarts one call
per ENABLED relay of the source, and the uuids come from the source's own relay list (the config sync copies the uuids unchanged), narrowed to what the partner lists
(a partner that does not list a new relay yet gets the carrier call first, exactly as for Kea). A relay that was deleted or switched off on the source keeps running on the
partner until its service is restarted there (`dhcrelay_configure_id` only touches the relays of the model): the preview counts them (`hasync_relay_stale`). When the source has
no relay row left at all, the empty section is not copied (measured live, 1.46 H): the old relay then also stays in the partner's configuration, and the result says so
(`dhcrelay_stale_on_partner`, never a green "running"). Whether
`restart/dhcrelay` WITHOUT an id would do the same in one call is not known (UNCHECKED live), so it is not used.

1.46: two more items, Unbound (`dnsresolver`, service `unbound`) and Dnsmasq (`dnsforwarder`, service `dnsmasq`). Saving a DNS entry on the source does not start any
sync, so the partner never gets it until somebody syncs (a real finding: an A record that stayed on one node for days). The preview lists, per ticked area, what is
pending according to the drift check (keys and counts only, never values), because the sync copies EVERY ticked area. After the trigger the drift is computed again
and, for host overrides, the partner's own resolver is asked for the new names: the answer says "arrived" or "not arrived" with the reason (``effect``).

Only the source of the item may trigger (a receiver would push nothing, or the wrong direction); a firewall that is not in a sync pair is refused.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
from dataclasses import dataclass

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import audit_service, backup_store, dhcrelay_guard, diagnostics_service, ha_sync_service, kea_ha_guard, network_drift_service, opnsense_client
from app.services.deploy_lease import resource_lease
from app.services.host_maintenance_service import ensure_no_maintenance
from app.services.network_kinds_core import memoized, risk
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError

logger = logging.getLogger(__name__)

AUDIT_KIND = "network"
AUDIT_ACTION = "ha_sync.restart"
AUTO_SETTING = "ha_auto_sync_clusters"      # 1.46: the clusters whose changes OPNexus carries to the partner itself (default: none)
AUTO_NOTE = "Automatisch nach einer Änderung (Einstellung „Nach Änderungen automatisch zum Partner abgleichen“)"
AUTO_SKIPPED_NOTE = "Automatischer Abgleich nach einer Änderung nicht gestartet"      # the reason is in ``details.reason``
# What the automatic sync leaves to a person ("skipped", reason = the error code or a word): a trigger that is refused is a normal answer here, not an error.
AUTO_AUDITED_ALREADY = frozenset({ErrorCode.NETWORK_BACKUP_FAILED.value, ErrorCode.NETWORK_APPLY_UNCERTAIN.value, ErrorCode.UPSTREAM_REJECTED.value})


@dataclass(frozen=True)
class SyncItem:
    sync_id: str          # the id under "System > High Availability > Settings > Synchronize config to backup" (``ha_sync_service``)
    service: str          # the service name `core/hasync_status/restart/{service}` takes (LIVE-K0: kea-dhcp)


# The only items that can be triggered: Kea (1.45 K3), the DHCP relay (1.46 V3a), Unbound and Dnsmasq (1.46). radvd, dhcpd and dhcpdv6 are sync items of the same list
# (see ha_sync_service); they are not triggered by OPNexus and only appear, as ticked ids, in the answer.
ITEMS: dict[str, SyncItem] = {"kea": SyncItem(ha_sync_service.KEA, "kea-dhcp"), "dhcrelay": SyncItem(ha_sync_service.DHCRELAY, "dhcrelay"),
                              "unbound": SyncItem(ha_sync_service.UNBOUND, "unbound"), "dnsmasq": SyncItem(ha_sync_service.DNSMASQ, "dnsmasq")}
DNS_ITEMS = frozenset({"unbound", "dnsmasq"})      # the items whose texts talk about name resolution, not DHCP
RELAY = "dhcrelay"
CARRIER = "ntpd"        # restarted by the sync call that starts it when the partner does not list Kea yet (LIVE-K0: it only syncs and restarts ntpd there)

# The states of the partner's Kea service that count as "came back": running, or switched off by its own configuration.
FINE_STATES = frozenset({"running", "disabled"})      # (an unreadable state, "unknown", is judged as it was for Kea: a mismatch)


def sync_lease(host: OpnsenseHost):
    """One trigger at a time per firewall, never waiting (the same lease as every network change of this firewall)."""
    return resource_lease("network", host.id, ErrorCode.NETWORK_CHANGE_RUNNING)


@memoized
async def _partners(db: AsyncSession, host: OpnsenseHost) -> list[OpnsenseHost]:
    if not host.cluster_name:
        return []
    return list((await db.scalars(select(OpnsenseHost).where(
        OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.id != host.id, OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all())


async def partner_lists(host: OpnsenseHost, service: str) -> bool | None:
    """Whether the partner's service list (read on the source) names ``service``; None when the list cannot be read (a user without the right, no answer)."""
    try:
        answer = await opnsense_client.hasync_services(host)
    except OpnsenseAPIError:
        return None
    rows = answer.get("rows") if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        return None
    return any(isinstance(r, dict) and r.get("name") == service for r in rows)


async def partner_ids(host: OpnsenseHost, service: str) -> list[str] | None:
    """The ids of the rows of the partner's service list that are named ``service`` (the uuids of the relays for `dhcrelay`); None when the list cannot be read."""
    try:
        answer = await opnsense_client.hasync_services(host)
    except OpnsenseAPIError:
        return None
    rows = answer.get("rows") if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        return None
    return [str(r["id"]) for r in rows if isinstance(r, dict) and r.get("name") == service and r.get("id")]


async def source_relays(host: OpnsenseHost) -> list[str]:
    """The uuids of the relays that are switched on, from the source's own list (raises OpnsenseAPIError when it cannot be read: the preview is then a 502, like an
    unreadable HA setting)."""
    rows = await opnsense_client.search_network_objects(host, "dhcrelay_relay")
    return [str(r["uuid"]) for r in rows if r.get("uuid") and str(r.get("enabled")) == "1"]


def _token(host: OpnsenseHost, item: str, service: str, ticked: list[str], receivers: list[str], role: str, listed: bool | None = None, relays: dict | None = None) -> str:
    state = {"host": str(host.id), "url": host.base_url, "item": item, "service": service, "ticked": ticked, "receivers": receivers, "role": role,
             "listed": listed}
    if relays is not None:
        state["relays"] = relays      # only the relay item: the uuids it restarts and how many stale ones the partner keeps
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


async def plan(db: AsyncSession, host: OpnsenseHost, item: str, *, with_pending: bool = True) -> dict:
    """The preview: who would receive, what is copied, what is refused. Raises OpnsenseAPIError when the HA settings of ``host`` cannot be read.
    ``with_pending``: also read what is pending according to the drift check (extra reads of both nodes; only information, never part of the token)."""
    spec = ITEMS[item]
    role = await ha_sync_service.sync_role(db, host, spec.sync_id)
    ticked = sorted(ha_sync_service.sync_items(await opnsense_client.get_hasync(host))) if role.role == "source" else []
    partners = await _partners(db, host)
    receivers: list[OpnsenseHost] = []
    if role.role == "source":
        received = await ha_sync_service.receiver_items([host, *partners])
        receivers = [p for p in partners if spec.sync_id in received.get(p.name, frozenset())]
    risks: list[dict] = []
    warnings: list[dict] = []
    blocks: list[dict] = []
    extra = {"item": item} if item != "kea" else {}      # the Kea texts stay as they are; every other item names itself (the dialog picks its own wording)
    names = [r.name for r in receivers]
    relays: dict | None = None
    if item == RELAY:
        listed, relays = await _relay_facts(host, spec.service) if receivers else (None, {"enabled": [], "stale": 0, "empty": False})
    else:
        listed = await partner_lists(host, spec.service) if receivers else None
    if role.role != "source":
        blocks.append(risk("hasync_not_source", role=role.role, source=role.source_host or "", **extra))
    elif not receivers:
        blocks.append(risk("hasync_no_receiver", **extra))
    elif relays and relays["empty"]:
        blocks.append(risk("hasync_no_relay"))
    if receivers and ha_sync_service.SURICATA in ticked:
        open_ids = await _open_ids_nodes(db, [host, *partners])
        if open_ids:
            # 1.47 B-3b (design 3.7 rule 3): the sync copies EVERY ticked item, so it would carry an IDS/IPS state nobody confirmed yet (maybe IPS) to the partner, and the
            # way back of the source does not fetch it there. Neither the button nor the automatic sync goes on while an IDS roll-out of the pair is open.
            blocks.append(risk("hasync_ids_pending", hosts=", ".join(open_ids)))
    if receivers:
        risks.append(risk("hasync_partner_restarts_dns" if item in DNS_ITEMS else "hasync_partner_restarts", service=spec.service, receivers=", ".join(names)))
        # "not only Kea": said only when the sync really copies more than the item that is triggered, and then naming the others (ids; the interface shows
        # their names). With only this item ticked the sentence would announce something that is not there.
        others = [i for i in ticked if i != spec.sync_id]
        if others:
            if item == RELAY:
                warnings.append(risk("hasync_copies_all_relay", items=", ".join(others)))
            elif item in DNS_ITEMS:
                warnings.append(risk("hasync_copies_all_dns", items=", ".join(others)))
            else:
                warnings.append(risk("hasync_copies_all", items=", ".join(others)))
        if ha_sync_service.USERS in ticked:
            # 1.47 B-2a: the sync copies the firewall accounts too, with their password hashes; a person has to say they know it (the account pages never write to a receiver)
            risks.append(risk("hasync_copies_accounts", receivers=", ".join(names)))
        if relays and relays["stale"]:
            warnings.append(risk("hasync_relay_stale", count=relays["stale"]))
        if listed is False:
            warnings.append(risk("hasync_carrier", service=spec.service, carrier=CARRIER))
        if item == "kea":
            try:
                if await kea_ha_guard.ha_enabled(host):
                    risks.append(risk("hasync_kea_ha_on", receivers=", ".join(names)))
            except OpnsenseAPIError:
                pass      # a restricted API user may not read the Kea settings: no verdict, the restart risk above is shown anyway
    pending = await pending_areas(db, host, partners, ticked, spec.sync_id) if receivers and with_pending else None
    for category in sorted(set((pending or {}).get("_left") or [])):
        # this firewall has no entry left in the category and the partner has some: the sync does not remove the last ones (live test I, F-I1)
        warnings.append(risk("hasync_last_entries_stay", what=category, count=(pending["_left"]).count(category)))
    return {
        "token": _token(host, item, spec.service, ticked, names, role.role, listed, relays), "item": item, "service": spec.service,
        "host_id": str(host.id), "host_name": host.name, "receivers": names, "ticked": ticked, "pending": pending,
        "risks": risks, "warnings": warnings, "blocks": blocks, "requires_acknowledgement": bool(risks), "can_execute": not blocks,
        "_receivers": receivers, "_listed": listed, "_relays": relays, "_rows": (pending or {}).get("_rows") or [],
    }


async def _open_ids_nodes(db: AsyncSession, nodes: list[OpnsenseHost]) -> list[str]:
    """The names of the nodes that have an IDS/IPS roll-out that is not settled (waiting for its confirmation, a way back that failed, a lost answer)."""
    from app.models.ids_profile import IdsProfileDeployment
    from app.services.ids_profile_deploy_service import is_open
    rows = (await db.scalars(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id.in_([n.id for n in nodes])))).all()
    by_id = {n.id: n.name for n in nodes}
    return sorted(by_id[d.host_id] for d in rows if is_open(d))


async def _relay_facts(host: OpnsenseHost, service: str) -> tuple[bool | None, dict]:
    """(listed, facts) of the relay item. ``enabled``: the uuids of the relays that are switched on on the source (what the trigger restarts, narrowed at execute to what
    the partner lists then). ``stale``: how many relays the partner runs that this source has switched off or deleted (its list before the sync minus ``enabled``).
    ``listed``: every enabled relay is on the partner's list now (None: the list is not readable). ``empty``: nothing to restart and nothing running on the partner."""
    enabled = await source_relays(host)
    there = await partner_ids(host, service)
    stale = len([i for i in (there or []) if i not in enabled])
    return (None if there is None else all(i in there for i in enabled)), {"enabled": enabled, "stale": stale, "empty": not enabled and there == []}


# ── what the sync carries along, and whether it arrived (1.46) ──────────────────────────────────────────────────────────

DRIFT_SECONDS = 25            # the drift check reads both nodes; a slow firewall must not hold the preview or the answer for longer
MAX_AREA_ROWS = 10            # rows named per area (keys only)
LOOKUP_ATTEMPTS = 3           # the partner's resolver has just been restarted: it may need a moment before it answers
LOOKUP_PAUSE = 2.0
LOOKUP_SECONDS = 6.0
LOOKUP_NAMES = 2              # names asked at most per receiver (each asks the partner's diagnostics, which is throttled)
LOOKUP_BUDGET = 20.0          # seconds for ALL lookups of one sync together (the policy lock is held meanwhile): what is not answered by then is "could not be asked"
STATES_PENDING = ("sync_pending", "sync_overdue")


def categories_of(sync_id: str) -> list[str]:
    """The categories of the drift check that a sync item carries (none: the drift check does not compare that item)."""
    return [c for c, i in network_drift_service.SYNC_ITEM.items() if i == sync_id]


def _shown_key(category: str, key: str) -> str:
    """The key of a drift row as it may be shown: a Kea reservation is identified by address and hardware address, only the address is named."""
    return key.split("|", 1)[0] if category == "kea_reservations" else key


class DriftRows(list):
    """The rows of the drift check plus ``source_empty``: the categories whose last entries OPNsense does not remove from the partner (see
    ``network_drift_service.source_empty``). A plain list (a test double) means: none."""
    source_empty: frozenset = frozenset()


def _left_behind(rows, categories) -> list[dict]:
    """The rows of ``categories`` that sit only on the partner although this firewall has nothing left in that category: OPNsense will not remove them."""
    empty = getattr(rows, "source_empty", frozenset())
    return [r for r in rows or [] if r["category"] in categories and r["category"] in empty]


async def _drift_rows(db: AsyncSession, hosts: list[OpnsenseHost]) -> list[dict] | None:
    """The rows of the drift check of these nodes (read now, nothing stored); None when it cannot be read (fewer than two nodes answer, a timeout, any failure:
    this is information about the sync, never a reason to refuse or to fail it)."""
    notes: dict = {}
    try:
        # The state of the earlier runs is read from the database FIRST and outside the time limit (review 1.46 K5): a timeout that cancels a query on the session of the
        # request would break the transaction that holds the policy lock. Only the reads of the firewalls run under ``wait_for``.
        cluster = hosts[0].cluster_name if hosts else None
        old = await network_drift_service.load_seen(db, cluster) if cluster else {}
        rows, compared, _unreachable = await asyncio.wait_for(network_drift_service.compute_cluster(hosts, db, notes=notes, old=old), DRIFT_SECONDS)
    except Exception as exc:      # noqa: BLE001
        logger.info("The drift check for the sync preview could not be read (%s)", type(exc).__name__)
        return None
    if len(compared) < 2:
        return None
    out = DriftRows(rows)
    out.source_empty = frozenset(notes.get("source_empty") or ())
    return out


async def pending_areas(db: AsyncSession, host: OpnsenseHost, partners: list[OpnsenseHost], ticked: list[str], own: str) -> dict:
    """What the sync would carry to the partner, per ticked area the drift check knows (Unbound, Dnsmasq, Kea): how many rows are pending (the sync will even
    them out), overdue (pending for longer than the grace period) or other (a row that exists only on the partner or differs there: the sync overwrites or
    removes it), and the first keys. Keys and counts only, never a value. ``unlisted``: ticked areas the drift check does not compare (their differences are
    copied too, but not listed). ``readable`` is False when the drift check could not be read."""
    comparable = {i for i in network_drift_service.SYNC_ITEM.values()}
    unlisted = [i for i in ticked if i not in comparable and i != own]
    rows = await _drift_rows(db, [host, *partners])
    if rows is None:
        return {"readable": False, "areas": [], "unlisted": unlisted, "_rows": []}
    areas = []
    for sync_id in [i for i in ticked if i in comparable]:
        cats = categories_of(sync_id)
        mine = sorted((r for r in rows if r["category"] in cats), key=lambda r: (r["category"], r["key"]))
        if not mine:
            continue
        areas.append({
            "item": sync_id, "pending": sum(1 for r in mine if r["status"] == "sync_pending"), "overdue": sum(1 for r in mine if r["status"] == "sync_overdue"),
            "other": sum(1 for r in mine if r["status"] not in STATES_PENDING),
            "rows": [{"category": r["category"], "key": _shown_key(r["category"], r["key"]), "status": r["status"], "removed": r.get("reason") == "deleted_on_source"}
                     for r in mine[:MAX_AREA_ROWS]],
            "more": max(0, len(mine) - MAX_AREA_ROWS)})
    own_rows = [r for r in rows if r["category"] in categories_of(own)]
    return {"readable": True, "areas": areas, "unlisted": unlisted, "_rows": own_rows, "_left": [r["category"] for r in _left_behind(rows, categories_of(own))]}


def _last_address(answer) -> str | None:
    """The address in one answer line of the lookup (`name. 300 IN A 192.0.2.10`: the last field), or None."""
    fields = str(answer).split()
    try:
        return str(ipaddress.ip_address(fields[-1])) if fields else None
    except ValueError:
        return None


def lookup_targets(rows: list[dict], source: str, item: str = "unbound") -> list[tuple[str, str, str]]:
    """(name, record type, address) of the names the partner's resolver must answer after the sync. Unbound: the A and AAAA host overrides of the drift check that exist
    and are switched on on the source (a wildcard, a switched-off row and a row that is only on the partner are left out). Dnsmasq: the DHCP hosts of the source that
    have a name with a domain and an address (the row's signature is `address|hardware address`, only the address is used)."""
    out: list[tuple[str, str, str]] = []
    for row in rows:
        signature = (row.get("signatures") or {}).get(source)
        if signature is None:
            continue
        if item == "dnsmasq":
            name = str(row["key"])
            if row.get("category") != "dhcp_hosts" or not name or name.endswith(".") or "*" in name:
                continue
            try:
                ip = ipaddress.ip_address(str(signature).partition("|")[0].strip())
            except ValueError:
                continue
            out.append((name, "A" if ip.version == 4 else "AAAA", str(ip)))
            continue
        if row.get("category") != "dns_hosts":
            continue
        name, _, rr = str(row["key"]).rpartition("|")
        server, _, enabled = str(signature).rpartition("|")
        if rr not in ("A", "AAAA") or "*" in name or not name or enabled not in ("1", "True", "true"):
            continue
        try:
            version = ipaddress.ip_address(server).version
        except ValueError:
            continue
        if (rr == "A") == (version == 4):
            out.append((name, rr, str(ipaddress.ip_address(server))))
    return out[:LOOKUP_NAMES]


async def dnsmasq_asking(receiver: OpnsenseHost) -> str | None:
    """Can the names be asked of dnsmasq on ``receiver``? None: yes. Otherwise why not: ``unreadable`` (its settings cannot be read), ``service_off`` (dnsmasq is switched
    off), ``dns_off`` (DNS port 0: dnsmasq only gives DHCP) or ``port`` (dnsmasq answers DNS on a port other than 53). The lookup tool of the firewall (`drill <name>
    @<server>`, see ``dns_core_probe``) asks port 53 only, so a dnsmasq next to Unbound (OPNsense's default is port 53053 then) cannot be asked, and nothing is claimed about it."""
    try:
        answer = await opnsense_client.dnsmasq_settings(receiver)
    except Exception:      # noqa: BLE001 - information about a sync that is done: whatever goes wrong is "cannot be read"
        return "unreadable"
    model = answer.get("dnsmasq") if isinstance(answer, dict) else None
    if not isinstance(model, dict):
        return "unreadable"
    if str(model.get("enable")).strip() != "1":
        return "service_off"
    text = str(model.get("port") or "").strip()
    if text and not text.isdigit():
        return "unreadable"
    port = int(text) if text else 53
    return None if port == 53 else "dns_off" if port == 0 else "port"


async def answered(partner: OpnsenseHost, name: str, rr: str, address: str) -> bool | None:
    """Does the partner's own resolver (asked on the partner itself, 127.0.0.1) answer ``name`` with ``address``? True/False, or None when it could not be asked
    (the diagnostics are throttled or the call failed). The resolver was restarted a moment ago: a wrong or missing answer is tried again a few times. No diagnostics
    audit entry is written per attempt (review 1.46 K4): the entry of the sync carries the totals (``effect.asked`` / ``effect.answered``)."""
    got = False
    for attempt in range(LOOKUP_ATTEMPTS):
        try:
            result = await asyncio.wait_for(diagnostics_service.dns_lookup(partner, name, "127.0.0.1", audit=False), LOOKUP_SECONDS)
        except Exception:      # noqa: BLE001 - information about a sync that is done: whatever goes wrong is "not asked"
            result = None
        if isinstance(result, dict) and not result.get("error"):
            got = True
            record = (result.get("records") or {}).get(rr) or {}
            if address in [a for a in (_last_address(x) for x in record.get("answers", [])) if a]:
                return True
        if attempt < LOOKUP_ATTEMPTS - 1:
            await _pause(LOOKUP_PAUSE)
    return False if got else None


async def _ask_all(asks: list[tuple[OpnsenseHost, str, str, str]]) -> list[bool | None]:
    """The answers for all (receiver, name, type, address) at once and within ``LOOKUP_BUDGET`` seconds together: a slow partner must not hold the
    policy lock (every management change of the fleet waits for it) for minutes. A lookup that is not finished in time counts as "could not be asked"."""
    tasks = [asyncio.ensure_future(answered(receiver, name, rr, address)) for receiver, name, rr, address in asks]
    try:
        if tasks:
            await asyncio.wait(tasks, timeout=LOOKUP_BUDGET)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
    out: list[bool | None] = []
    for task in tasks:
        out.append(task.result() if task.done() and not task.cancelled() and task.exception() is None else None)
    return out


async def effect_of(db: AsyncSession, host: OpnsenseHost, item: str, receivers: list[OpnsenseHost], before: list[dict]) -> dict | None:
    """Did the sync bring it over? The drift check is read again: a row of the item's categories that is still there says "not arrived"; for Unbound the partner's
    resolver is asked for the host overrides that were pending (``before`` are the rows read before the trigger). ``arrived``: True, False, or None when nothing
    could be read. ``reasons``: ``still_different``, ``not_answered``, ``drift_unreadable``. None for an item the comparison does not know (the relay: the state
    of its relays is the verdict), so that no "could not be compared" is said of something that was never compared."""
    spec = ITEMS[item]
    cats = categories_of(spec.sync_id)
    if not cats:
        return None
    effect: dict = {"arrived": None, "remaining": [], "remaining_count": 0, "left_on_partner": 0, "answers": [], "reasons": [], "not_asked": []}
    rows = await _drift_rows(db, [host, *await _partners(db, host)])
    if rows is None:
        effect["reasons"].append("drift_unreadable")
    else:
        mine = sorted((r for r in rows if r["category"] in cats), key=lambda r: (r["category"], r["key"]))
        effect["remaining_count"] = len(mine)
        effect["remaining"] = [{"category": r["category"], "key": _shown_key(r["category"], r["key"]), "status": r["status"]} for r in mine[:MAX_AREA_ROWS]]
        if mine:
            effect["reasons"].append("still_different")
        effect["left_on_partner"] = len(_left_behind(rows, cats))      # of those: entries OPNsense will not remove from the partner (this firewall has none left)
    if item in ("unbound", "dnsmasq"):
        targets = lookup_targets(before, host.name, item)
        asks = []
        for receiver in receivers:
            # Dnsmasq may answer DNS on another port than the lookup tool asks (F-I2): said in the answer instead of an empty list that looks like "nothing to ask"
            why = await dnsmasq_asking(receiver) if item == "dnsmasq" and targets else None
            if why:
                effect["not_asked"].append({"host": receiver.name, "reason": why})
            else:
                asks += [(receiver, name, rr, address) for name, rr, address in targets]
        asks.sort(key=lambda a: [t[0] for t in targets].index(a[1]))      # name by name, the receivers of a name together (the order the answers have always had)
        for (receiver, name, rr, _address), got in zip(asks, await _ask_all(asks)):
            effect["answers"].append({"host": receiver.name, "name": name, "type": rr, "answered": got})
        if any(a["answered"] is False for a in effect["answers"]):
            effect["reasons"].append("not_answered")
    if "still_different" in effect["reasons"] or "not_answered" in effect["reasons"]:
        effect["arrived"] = False
    elif rows is not None:
        effect["arrived"] = True
    return effect


def item_for_kind(kind: str) -> str | None:
    """The sync item a change of this kind of object travels with (None: no item OPNexus can trigger)."""
    from app.services import network_kinds_dhcp, network_kinds_dns      # here, not on top: those modules read this one's neighbours
    if kind in network_kinds_dns.UNBOUND_KINDS:
        return "unbound"
    if kind in network_kinds_dns.DNSMASQ_DNS_KINDS:
        return "dnsmasq"
    item = network_kinds_dhcp.DHCP_KINDS.get(kind)
    return item if item in ITEMS else None


async def after_change(db: AsyncSession, host: OpnsenseHost, kinds: list[str]) -> list[dict] | None:
    """Called after a change of ``kinds`` was applied on ``host``: names the sync items whose partner does not have the change yet (this firewall is their source
    and somebody receives them), so the dialog can say so and offer the trigger (1.46: saving on the source starts no sync, a DNS record stayed on one node for
    days). None: nothing to say. Never raises: a hint about the partner never breaks the answer of the change that was applied."""
    items = sorted({i for i in (item_for_kind(k) for k in kinds) if i})
    if not items or not host.cluster_name:
        return None
    out: list[dict] = []
    for item in items:
        spec = ITEMS[item]
        try:
            role = await ha_sync_service.sync_role(db, host, spec.sync_id)
            if role.role != "source":
                continue
            partners = await _partners(db, host)
            received = await ha_sync_service.receiver_items([host, *partners])
            receivers = [p for p in partners if spec.sync_id in received.get(p.name, frozenset())]
        except Exception as exc:      # noqa: BLE001
            logger.info("The sync hint after a change could not be read (%s)", type(exc).__name__)
            continue
        if receivers:
            out.append({"item": item, "receivers": [r.name for r in receivers]})
    return out or None


def auto_enabled(host: OpnsenseHost) -> bool:
    """Is "sync with the partner after every change" switched on for the cluster of this firewall (Settings > Operation; default: off for every cluster)?"""
    return bool(host.cluster_name) and host.cluster_name in (runtime_settings.value(AUTO_SETTING) or [])


async def _auto_skipped(host: OpnsenseHost, item: str, reason: str, *, audit: bool = True, extra: dict | None = None) -> dict:
    if audit:
        await audit_service.persist(kind=AUDIT_KIND, action=AUDIT_ACTION, entity_id=None, entity_name=ITEMS[item].service, host_id=str(host.id), host_name=host.name,
                                    status="skipped", message=AUTO_SKIPPED_NOTE, details={"item": item, "auto": True, "reason": reason, **(extra or {})})
    return {"status": "skipped", "reason": reason}


NEEDS_REVIEW = "needs_review"


def review_of(current: dict) -> dict | None:
    """Why a person has to look at this sync before it runs (W1 of the review of 1.46): the sync copies EVERY ticked area, and two things in the preview are not
    something to confirm for a person who never saw them. ``relays_stale``: relays that run on the partner but are off or gone here (OPNsense does not stop
    their service when the configuration is copied). ``other``: rows that exist only on the partner or differ there (the sync removes or overwrites them).
    None: nothing like that, the automatic sync may start."""
    stale = int((current.get("_relays") or {}).get("stale") or 0)
    other = sum(int(a.get("other") or 0) for a in ((current.get("pending") or {}).get("areas") or []))
    why = {**({"relays_stale": stale} if stale else {}), **({"other": other} if other else {})}
    return why or None


def _shown(current: dict) -> dict:
    """What the dialog of the click shows besides the verdict, for the automatic sync too: the warnings of the preview and the pending list (counts and keys, no
    values, no rows of the drift check)."""
    return {"warnings": current["warnings"], "pending": public(current)["pending"]}


async def _auto_one(db: AsyncSession, host: OpnsenseHost, item: str) -> dict:
    """The automatic sync of one item after a change: the same road as the person's click (plan, receiver's backup, trigger, effect check, audit) with the risks
    taken as acknowledged, because the setting is the consent. What stops it is told as ``skipped`` with its reason, never raised: the change that was applied
    stays applied and the dialog (and the standing line) keep offering the button. Reasons: ``approval`` (the duty asks for an approval of this trigger),
    ``blocked`` (the preview has a block), ``needs_review`` (the sync would remove or overwrite something nobody has seen: a relay that keeps running on the
    partner, rows that exist only there; see ``review_of``), ``running`` (another change or sync of this firewall is running), ``maintenance`` (an open
    maintenance, restore, cleanup or order change of the pair), or the error code. ``failed``: the trigger was started and went wrong (the audit entry says how).
    The preview is read ONCE (with the pending list: it is what ``needs_review`` and the effect check need) and handed to ``_execute``: nothing changes between
    the two inside the lease of this firewall, and every read of the drift check costs up to ``DRIFT_SECONDS`` while the policy lock is held."""
    from app.services import approval_gate      # here, not on top: the approval registry reads this module's ``preview``
    try:
        if not await approval_gate.ensure_free_to_deploy("ha_sync.restart", db, host):
            return await _auto_skipped(host, item, "approval")
        async with sync_lease(host):
            await ensure_no_maintenance(db, [host])
            try:
                current = await plan(db, host, item)
            except OpnsenseAPIError as exc:
                raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc
            if current["blocks"]:
                return await _auto_skipped(host, item, "blocked")
            why = review_of(current)
            if why:
                return {**await _auto_skipped(host, item, NEEDS_REVIEW, extra=why), **_shown(current)}
            result = await _execute(db, host, item, current["token"], True, [r["code"] for r in current["risks"]], auto=True, current=current)
        return {"status": result["status"], "reason": None, "effect": result["effect"], "partner_state": result["partner_state"], "mismatches": result["mismatches"],
                "backup_ids": result["backup_ids"], **_shown(current)}
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else {}
        code = str(detail.get("code") or exc.status_code)
        if code in AUTO_AUDITED_ALREADY:
            out = {"status": "failed", "reason": code}      # _execute wrote the entry (aborted / apply_uncertain / rejected)
            if code == ErrorCode.NETWORK_APPLY_UNCERTAIN.value and (detail.get("params") or {}).get("backup_id"):
                out["backup_id"] = str(detail["params"]["backup_id"])      # the way back of the partner, as the person's click names it
            return out
        word = "running" if code == ErrorCode.NETWORK_CHANGE_RUNNING.value else "maintenance" if code.startswith("OPEN_") else code
        return await _auto_skipped(host, item, word)
    except Exception as exc:      # noqa: BLE001 - the change was applied; whatever goes wrong here is told, not raised
        logger.warning("The automatic sync after a change failed (%s)", type(exc).__name__)
        return await _auto_skipped(host, item, "error")


async def auto_after_change(db: AsyncSession, host: OpnsenseHost, hints: list[dict] | None) -> list[dict] | None:
    """1.46: with the setting on for this cluster, the hints of ``after_change`` are worked off here (``hints`` carry ``auto`` with the outcome, one per item,
    one after the other: each item is a sync of its own); with it off they are returned as they are. Never raises. Called by the change routes only when the
    change is applied and verified: an unverified change, a saved-only batch and a taken-back change are not carried over."""
    if not hints or not auto_enabled(host):
        return hints
    return [{**hint, "auto": await _auto_one(db, host, hint["item"])} for hint in hints]


async def hints_after(db: AsyncSession, host: OpnsenseHost, kinds: list[str], *, carry: bool) -> list[dict] | None:
    """The hints of ``after_change`` and, with ``carry`` (the change is applied and verified), the automatic sync on top: ONE coroutine for the change routes, which run
    it in the same shielded task as the change itself (``run_to_the_end``): a closed browser must neither end the request while OPNsense still syncs (the lease and the
    policy lock would be given back too early) nor leave the audit entry at "started"."""
    hints = await after_change(db, host, kinds)
    return await auto_after_change(db, host, hints) if carry else hints


def public(plan_: dict) -> dict:
    out = {k: v for k, v in plan_.items() if not k.startswith("_")}
    if isinstance(out.get("pending"), dict):
        out["pending"] = {k: v for k, v in out["pending"].items() if not k.startswith("_")}
    return out


async def preview(db: AsyncSession, host: OpnsenseHost, item: str, *, with_pending: bool = True) -> dict:
    return public(await plan(db, host, item, with_pending=with_pending))


async def execute(db: AsyncSession, host: OpnsenseHost, item: str, token: str, acknowledged: bool, *, acknowledged_risks: list[str] | None = None) -> dict:
    async with sync_lease(host):
        return await _execute(db, host, item, token, acknowledged, acknowledged_risks)


async def _pause(seconds: float) -> None:
    await asyncio.sleep(seconds)


async def dns_service_state(receiver: OpnsenseHost, item: str) -> str:
    """The state of the partner's resolver after the trigger (`<service>/service/status`: running, stopped, disabled): it was restarted a moment ago, so a service
    that is not running yet is looked at again a few times. "unknown" when the answer cannot be read (nothing is claimed then, see ``FINE_STATES``)."""
    state = "unknown"
    for look in range(LOOKUP_ATTEMPTS):
        if look:
            await _pause(LOOKUP_PAUSE)
        try:
            data = await opnsense_client.service_status(receiver, item)
        except OpnsenseAPIError:
            return "unknown"
        state = str(data.get("status") or "").strip().lower() if isinstance(data, dict) else ""
        state = state or "unknown"
        if state in FINE_STATES:
            return state
    return state


async def _partner_state(receiver: OpnsenseHost, item: str) -> str:
    """The state of the synced service on the partner: Kea's service state, or for the relay item the state of its relays (`dhcrelay_guard.state`)."""
    if item == RELAY:
        return await dhcrelay_guard.state(receiver)
    if item in DNS_ITEMS:
        return await dns_service_state(receiver, item)
    return await kea_ha_guard.kea_state(receiver)


STALE_RELAY = "dhcrelay_stale_on_partner"
PROCESS_MAY_RUN = "dhcrelay_process_may_run"      # live test J, F-J3: a relay that is only switched off (or gone) here: the partner's configuration says "off" but its process was not stopped
LAST_ENTRIES = "last_entries_on_partner"      # the same family for the areas of the drift check (dnsmasq hosts and ranges): the source has none left, the partner keeps them


async def _stale_relay_left(host: OpnsenseHost, service: str, enabled: list[str], states: dict[str, str]) -> bool:
    """H-fixes F-H1 (live test H): after the sync the partner still has a relay that this firewall does not run. Measured: when the source has NO relay row left,
    OPNsense does not copy the empty section at all, so the old relay stays in the partner's configuration and keeps running (it returns after every restart); a relay
    that is simply missing from a non-empty section is replaced by the sync but its process runs on. Two ways to see it, either one is enough: the partner's service
    list (read on the source, after the sync) names a relay that is not one of the source's enabled ones, or no relay is switched on here and the partner's own relays
    are not "disabled". A list or a state that cannot be read says nothing (it is not a verdict, and ``unknown`` is a mismatch of its own)."""
    if any(state not in ("disabled", "unknown") for state in states.values()) and not enabled:
        return True
    left = await partner_ids(host, service)
    return bool(left) and any(i not in enabled for i in left)


async def _execute(db: AsyncSession, host: OpnsenseHost, item: str, token: str, acknowledged: bool, acknowledged_risks: list[str] | None, *, auto: bool = False,
                   current: dict | None = None) -> dict:
    """``current``: the plan the automatic sync has just read and checked itself (inside the same lease, with the risks it takes as acknowledged): it is not read and
    compared a second time."""
    await ensure_no_maintenance(db, [host])
    if current is None:
        try:
            current = await plan(db, host, item)
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc
        if current["token"] != token:
            raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
        if current["blocks"]:
            raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons=", ".join(b["code"] for b in current["blocks"]))
        if acknowledged_risks is not None:
            seen, now = sorted(set(acknowledged_risks)), sorted({r["code"] for r in current["risks"]})
            if seen != now:
                raise api_error(409, ErrorCode.NETWORK_ACK_STALE, seen=", ".join(seen), now=", ".join(now) or "none")
        if current["requires_acknowledgement"] and not acknowledged:
            raise api_error(409, ErrorCode.NETWORK_ACK_REQUIRED, reasons=", ".join(r["code"] for r in current["risks"]))

    spec = ITEMS[item]
    receivers: list[OpnsenseHost] = current["_receivers"]
    audit = {"kind": AUDIT_KIND, "action": AUDIT_ACTION, "entity_id": None, "entity_name": spec.service, "host_id": str(host.id), "host_name": host.name}
    details: dict = {"item": item, "service": spec.service, "receivers": current["receivers"], "ticked": current["ticked"],
                     "risks": [r["code"] for r in current["risks"]], "warnings": [w["code"] for w in current["warnings"]], "acknowledged": acknowledged}
    if acknowledged_risks is not None:
        details["acknowledged_risks"] = sorted(set(acknowledged_risks))
    if auto:
        details["auto"] = True      # started by OPNexus itself after a change (setting ``ha_auto_sync_clusters``), not by a person's click
    note = AUTO_NOTE if auto else None
    relays = current["_relays"]
    if item == RELAY:
        details["relay_ids"] = list(relays["enabled"])      # what is planned; the entry at the end holds the ones that were restarted
    # The carrier runs first when the partner does not list the service yet (Kea) or a relay of the source (new ones are not on its list before the first sync), and for
    # the relay item also when no relay is switched on any more (a section with only switched-off relays replaces the partner's; an EMPTY section is not copied, see
    # ``_stale_relay_left``).
    carrier = current["_listed"] is False or (item == RELAY and not relays["enabled"])
    if carrier:
        details["carrier"] = CARRIER

    # Way back: the sync overwrites the configuration of every receiver, so each one gets a config backup first. No backup, no trigger.
    backups: dict[str, str] = {}
    for receiver in receivers:
        try:
            backups[receiver.name] = backup_store.save_snapshot(receiver.id, await opnsense_client.download_backup(receiver))
        except OpnsenseAPIError as exc:
            details["backup_ids"] = backups
            await audit_service.persist(**audit, status="aborted", message="Backup vor der Änderung fehlgeschlagen", details=details)
            raise api_error(502, ErrorCode.NETWORK_BACKUP_FAILED, host=receiver.name) from exc
    details["backup_ids"] = backups
    await audit_service.persist(**audit, status="started", message=note, details=details)

    restarted: list[str] = []
    try:
        if carrier:
            # The partner has no Kea service yet: the carrier syncs the configuration, which switches Kea on there, and the list shows it afterwards.
            await opnsense_client.hasync_restart_service(host, CARRIER)
        if item == RELAY:
            # One call per relay of the source that the partner lists now (a name that is not on its list is never sent: the uuids come from the source's own list).
            there = await partner_ids(host, spec.service) if relays["enabled"] else []
            restarted = relays["enabled"] if there is None else [i for i in relays["enabled"] if i in there]
            for relay_id in restarted:
                await opnsense_client.hasync_restart_service(host, spec.service, relay_id)
            details["relay_ids"] = restarted
        else:
            await opnsense_client.hasync_restart_service(host, spec.service)
    except OpnsenseAmbiguousError as exc:
        # A timeout or a 5xx after the request was sent: the sync may or may not have run (LIVE-K0: a call that timed out had synced). Never repeated
        # blindly: the state the partner is in now is written down, and the person decides.
        details["partner_state"] = {r.name: await _partner_state(r, item) for r in receivers}
        await audit_service.persist(**audit, status="apply_uncertain", message=str(exc)[:500], details=details)
        raise api_error(502, ErrorCode.NETWORK_APPLY_UNCERTAIN, host=host.name, backup_id=", ".join(backups.values())) from exc
    except OpnsenseAPIError as exc:
        await audit_service.persist(**audit, status="rejected", message=str(exc)[:500], details=details)
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)[:300]) from exc

    states: dict[str, str] = {}
    mismatches: list[str] = []
    for receiver in receivers:
        states[receiver.name] = await _partner_state(receiver, item)
        if states[receiver.name] not in FINE_STATES:
            mismatches.append(f"{RELAY if item == RELAY else 'kea' if item == 'kea' else ITEMS[item].service}_{states[receiver.name]}:{receiver.name}")
    if item == RELAY and len(restarted) < len(relays["enabled"]):
        mismatches.append("dhcrelay_not_listed")      # a relay of the source that the partner does not list even after the sync: it was not restarted
    if item == RELAY and await _stale_relay_left(host, spec.service, relays["enabled"], states):
        mismatches.append(STALE_RELAY)
    elif item == RELAY and relays["stale"]:
        # F-J3 (live test J): the partner ran a relay (its service list named it before the sync) that this firewall has switched off or deleted. The sync copies the
        # configuration, so the partner's row says "off" (or is gone) and every sign above is quiet, but OPNsense does not stop the process while it copies (measured: it
        # ran on until the relay settings were applied on the partner by hand). OPNexus cannot stop it: the partner is the sync target (a write there is blocked on purpose,
        # `dhcrelay_ha_sync_target`), a relay that is off is not on the service list, so `restart/dhcrelay/{uuid}` has no name to send, and a stop through the partner's own
        # service API would be a second, unmeasured write path outside this trigger. So the result says it instead of staying green.
        mismatches.append(PROCESS_MAY_RUN)
    # Did it arrive? (1.46) The drift is read again; for Unbound the partner's resolver is asked for the names that were pending. Only information that can turn
    # a "verified" into "unverified" (a row that is still different, a name that is not answered): it never fails the trigger.
    effect = await effect_of(db, host, item, receivers, current["_rows"])
    if effect is not None:      # None: the relay (not compared)
        if effect["arrived"] is False:
            mismatches.append("sync_not_arrived")
        if effect["left_on_partner"]:
            mismatches.append(LAST_ENTRIES)
        details["effect"] = {"arrived": effect["arrived"], "reasons": effect["reasons"], "remaining": effect["remaining_count"],
                             "asked": len(effect["answers"]), "answered": sum(1 for a in effect["answers"] if a["answered"] is True),
                             "not_asked": [f"{n['host']}:{n['reason']}" for n in effect["not_asked"]]}      # the totals of the name lookups (no entry per lookup, review 1.46 K4)
    verified = not mismatches
    await audit_service.persist(**audit, status="applied" if verified else "unverified", message=note if verified else ", ".join(mismatches)[:500], details=details)
    return {"status": "applied" if verified else "unverified", "item": item, "service": spec.service, "receivers": current["receivers"],
            "partner_state": states, "backup_ids": backups, "verified": verified, "mismatches": mismatches, "effect": effect}

