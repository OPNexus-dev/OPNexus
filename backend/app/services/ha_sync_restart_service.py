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

Only the source of the item may trigger (a receiver would push nothing, or the wrong direction); a firewall that is not in a sync pair is refused.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import audit_service, backup_store, ha_sync_service, kea_ha_guard, opnsense_client
from app.services.deploy_lease import resource_lease
from app.services.host_maintenance_service import ensure_no_maintenance
from app.services.network_kinds_core import memoized, risk
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError

AUDIT_KIND = "network"
AUDIT_ACTION = "ha_sync.restart"


@dataclass(frozen=True)
class SyncItem:
    sync_id: str          # the id under "System > High Availability > Settings > Synchronize config to backup" (``ha_sync_service``)
    service: str          # the service name `core/hasync_status/restart/{service}` takes (LIVE-K0: kea-dhcp)


# The only items that can be triggered. dhcrelay, radvd, dhcpd and dhcpdv6 are sync items of the same list (see ha_sync_service); they are not
# triggered by OPNexus (nothing in the plan needs it) and only appear, as ticked ids, in the answer.
ITEMS: dict[str, SyncItem] = {"kea": SyncItem(ha_sync_service.KEA, "kea-dhcp")}
CARRIER = "ntpd"        # restarted by the sync call that starts it when the partner does not list Kea yet (LIVE-K0: it only syncs and restarts ntpd there)

# The states of the partner's Kea service that count as "came back": running, or switched off by its own configuration.
FINE_STATES = frozenset({"running", "disabled"})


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


def _token(host: OpnsenseHost, item: str, service: str, ticked: list[str], receivers: list[str], role: str, listed: bool | None = None) -> str:
    state = {"host": str(host.id), "url": host.base_url, "item": item, "service": service, "ticked": ticked, "receivers": receivers, "role": role,
             "listed": listed}
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


async def plan(db: AsyncSession, host: OpnsenseHost, item: str) -> dict:
    """The preview: who would receive, what is copied, what is refused. Raises OpnsenseAPIError when the HA settings of ``host`` cannot be read."""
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
    if role.role != "source":
        blocks.append(risk("hasync_not_source", role=role.role, source=role.source_host or ""))
    elif not receivers:
        blocks.append(risk("hasync_no_receiver"))
    names = [r.name for r in receivers]
    listed = await partner_lists(host, spec.service) if receivers else None
    if receivers:
        risks.append(risk("hasync_partner_restarts", service=spec.service, receivers=", ".join(names)))
        warnings.append(risk("hasync_copies_all", items=", ".join(ticked)))
        if listed is False:
            warnings.append(risk("hasync_carrier", service=spec.service, carrier=CARRIER))
        try:
            if await kea_ha_guard.ha_enabled(host):
                risks.append(risk("hasync_kea_ha_on", receivers=", ".join(names)))
        except OpnsenseAPIError:
            pass      # a restricted API user may not read the Kea settings: no verdict, the restart risk above is shown anyway
    return {
        "token": _token(host, item, spec.service, ticked, names, role.role, listed), "item": item, "service": spec.service,
        "host_id": str(host.id), "host_name": host.name, "receivers": names, "ticked": ticked,
        "risks": risks, "warnings": warnings, "blocks": blocks, "requires_acknowledgement": bool(risks), "can_execute": not blocks,
        "_receivers": receivers, "_listed": listed,
    }


def public(plan_: dict) -> dict:
    return {k: v for k, v in plan_.items() if not k.startswith("_")}


async def preview(db: AsyncSession, host: OpnsenseHost, item: str) -> dict:
    return public(await plan(db, host, item))


async def execute(db: AsyncSession, host: OpnsenseHost, item: str, token: str, acknowledged: bool, *, acknowledged_risks: list[str] | None = None) -> dict:
    async with sync_lease(host):
        return await _execute(db, host, item, token, acknowledged, acknowledged_risks)


async def _execute(db: AsyncSession, host: OpnsenseHost, item: str, token: str, acknowledged: bool, acknowledged_risks: list[str] | None) -> dict:
    await ensure_no_maintenance(db, [host])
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
    if current["_listed"] is False:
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
    await audit_service.persist(**audit, status="started", message=None, details=details)

    try:
        if current["_listed"] is False:
            # The partner has no Kea service yet: the carrier syncs the configuration, which switches Kea on there, and the list shows it afterwards.
            await opnsense_client.hasync_restart_service(host, CARRIER)
        await opnsense_client.hasync_restart_service(host, spec.service)
    except OpnsenseAmbiguousError as exc:
        # A timeout or a 5xx after the request was sent: the sync may or may not have run (LIVE-K0: a call that timed out had synced). Never repeated
        # blindly: the state the partner is in now is written down, and the person decides.
        details["partner_state"] = {r.name: await kea_ha_guard.kea_state(r) for r in receivers}
        await audit_service.persist(**audit, status="apply_uncertain", message=str(exc)[:500], details=details)
        raise api_error(502, ErrorCode.NETWORK_APPLY_UNCERTAIN, host=host.name, backup_id=", ".join(backups.values())) from exc
    except OpnsenseAPIError as exc:
        await audit_service.persist(**audit, status="rejected", message=str(exc)[:500], details=details)
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)[:300]) from exc

    states: dict[str, str] = {}
    mismatches: list[str] = []
    for receiver in receivers:
        states[receiver.name] = await kea_ha_guard.kea_state(receiver)
        if states[receiver.name] not in FINE_STATES:
            mismatches.append(f"kea_{states[receiver.name]}:{receiver.name}")
    verified = not mismatches
    await audit_service.persist(**audit, status="applied" if verified else "unverified", message=None if verified else ", ".join(mismatches)[:500], details=details)
    return {"status": "applied" if verified else "unverified", "item": item, "service": spec.service, "receivers": current["receivers"],
            "partner_state": states, "backup_ids": backups, "verified": verified, "mismatches": mismatches}

