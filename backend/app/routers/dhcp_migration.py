"""Move ISC -> Kea routes (1.44 Phase 2, P2-13 and P2-20). P2-13: the report of stage 1, read only. P2-20: the rows of the batch change of stage 2, read only too.

Paths live under /api/hosts/{host_id}/dhcp/migration/... (plan 1.44 phase 2, section 4.1). Every route needs a row in route_permissions.py, section `# ── dhcp-migration`
(test_every_route_has_a_row fails without it). Writes of DNS/DHCP data go through POST /api/hosts/{host_id}/network/changes (or the batch execute of
P2-06), never through a route of the read-only parts.

The report (`GET .../dhcp/migration?target=kea|dnsmasq`, `hosts.read`) is computed in memory from the ISC configuration of the firewall (the same parsed copy
the DHCP page uses, at most one backup download per 15 s) and what the firewall already holds. Nothing is stored and nothing is written. The items of
static assignments carry MAC addresses and names: they are in the answer only for a caller with `hosts.leases` (and that view is audited, no content); everyone
else gets the numbers (P2-04, the same rule as the lease table and the ISC overview). The proposed target objects hold option VALUES (a boot file, a TFTP
server, an LDAP URL can carry credentials): only a caller with `hosts.prepare` gets them (S1).

Stage 2 (`POST .../dhcp/migration/batch?target=kea`, `hosts.prepare` and, in the handler, `hosts.read`) turns the report of ONE interface into the rows of a batch change
(`isc_migration.to_batch`): own options, the subnet, the reservations. It READS the ISC configuration, the objects of Kea and the Kea settings and WRITES NOTHING: the
batch routes of P2-06 check and execute the rows (source "migration": approval duty, one backup, taking back on a failure, one Kea reconfigure). There is no write route
here. The prerequisites are checked first and any one that is open stops the plan (a block): Kea serves the interface (or its state cannot be read), the firewall is a
receiver of the Kea config sync, Kea runs in manual configuration, the objects of Kea cannot be read. The assignments (MAC addresses, names) are in the rows only for a
caller with `hosts.leases` (audited, counts only), like the report.
"""
import asyncio
import logging
import time
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.routers.dhcp import _isc_parsed, _live_host
from app.schemas.dhcp_migration import MigrationAnswer, MigrationBatchAnswer, MigrationBatchRequest, MigrationBlock, MigrationIscState
from app.services import dhcp_leases, dhcp_service, ha_sync_service, isc_migration, kea_settings_guard, network_service, opnsense_client
from app.services.network_kinds_core import flatten
from app.services.opnsense_client import OpnsenseAPIError

router = APIRouter(tags=["dhcp-migration"])
log = logging.getLogger(__name__)


@router.get("/hosts/{host_id}/dhcp/migration", response_model=MigrationAnswer)
async def migration_report(host_id: uuid.UUID, request: Request, target: Literal["kea", "dnsmasq"] = "kea", db: AsyncSession = Depends(get_db)):
    """What becomes of the ISC configuration of this firewall when it moves to Kea (or dnsmasq): one verdict per element (direct, adapted, manual, conflict,
    not needed), reasons as codes, proposed target objects. Read only. `isc_status` tells when there is nothing to report ("none": no ISC plugin, "throttled",
    "unavailable"). Assignments with MAC addresses and names only with `hosts.leases`."""
    host = await _live_host(db, host_id)
    services = await dhcp_service.detect(host)
    if services.isc.installed is not True:
        return MigrationAnswer(host_id=str(host.id), target=target, isc_status="none")
    isc, status = await _isc_parsed(host, request)
    if isc is None:
        return MigrationAnswer(host_id=str(host.id), target=target, isc_status=status)  # type: ignore[arg-type]
    try:
        existing = await network_service.get_host_network(host)
    except OpnsenseAPIError:
        existing = None        # conflicts cannot be checked: the report says so (note `conflicts_not_checked`) instead of failing
    try:
        report = await asyncio.to_thread(isc_migration.plan, isc, target, existing)
    except Exception as exc:        # a strange value in the file must not become a 500: say "unavailable" (the type only, never a text of the file)
        log.warning("migration report failed: %s", type(exc).__name__)
        return MigrationAnswer(host_id=str(host.id), target=target, isc_status="unavailable")
    if permissions.has(request, "hosts.leases"):
        # the audit counts what was shown: the assignments that are items of the report (a switched-off interface lists none, the plan cap leaves the rest out)
        rows = sum(1 for iface in report.interfaces for i in iface.items if i.category == "staticmap")
        await dhcp_leases.audit_personal_view("migration.view", host, rows=rows, services=["isc"])
    else:
        report = isc_migration.redact(report)
    report.fingerprint = isc_migration.fingerprint(report)        # of what this caller sees: the plan route asks for it (P2-20)
    if not permissions.has(request, "hosts.prepare"):
        report = isc_migration.strip_values(report)
    return MigrationAnswer(host_id=str(host.id), target=target, isc_status="ok", report=report)


# ── H5 (e): "ISC is off, go on" ──────────────────────────────────────────────────────────────────────────────────────────────────
ISC_STATE_INTERVAL = 3        # seconds between two checks of one firewall per account: every check reads the services of the firewall again (fresh)


@router.get("/hosts/{host_id}/dhcp/migration/isc-state", response_model=MigrationIscState)
async def migration_isc_state(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    """The check behind the button "ISC is off, go on" of the assistant: reads the services of the firewall FRESH (not the 5-minute cache: a service switched off a
    moment ago must show as off, LE-2) and, where it matters, the ISC configuration, and says whether ISC still runs and on which interfaces it is switched on.
    Reads only; nothing is stored (the step of the assistant has no state), and there is no approval entry: it changes nothing."""
    host = await _live_host(db, host_id)
    wait = dhcp_leases.claim(host.id, "migration_isc_state", ISC_STATE_INTERVAL, account=dhcp_leases.account_key(request))
    if wait:
        raise api_error(429, ErrorCode.MIGRATION_THROTTLED, wait=wait)
    isc = (await dhcp_service.detect(host, fresh=True)).isc
    answer = {"host_id": str(host.id), "installed": isc.installed, "running": isc.enabled}
    if isc.installed is False:
        return MigrationIscState(**answer, state="clear", interfaces_known=True)
    if isc.installed is None or isc.enabled is None:
        return MigrationIscState(**answer, state="unknown")
    config, _status = await _isc_parsed(host, request)
    interfaces = kea_settings_guard._idle_of(config) if config is not None else []
    if isc.enabled is True:
        return MigrationIscState(**answer, state="running", interfaces=interfaces, interfaces_known=config is not None)
    if config is None:
        return MigrationIscState(**answer, state="unknown")       # stopped, but whether it is set up somewhere cannot be told
    return MigrationIscState(**answer, state="configured" if interfaces else "clear", interfaces=interfaces, interfaces_known=True)


# ── P2-20: stage 2, the rows of the batch change ──────────────────────────────────────────────────────────────────────────────────
BATCH_INTERVAL = 5            # seconds between two plans of one firewall per account: every plan reads the firewall five times
BATCH_DEADLINE = 60           # seconds for all the reads of one plan (nothing is written: a slow firewall ends the plan, the page asks again)


async def _prerequisites(db: AsyncSession, host, interface: str, net) -> list[MigrationBlock]:
    """The prerequisites of moving an interface to Kea. Every one that is open, or that cannot be told, is a block (a state that cannot be read counts as the risk)."""
    blocks: list[MigrationBlock] = []
    if {"kea_subnets", "kea_reservations"} & set(net.unavailable):
        blocks.append(MigrationBlock(code="kea_inventory_unreadable"))      # collisions with what Kea holds cannot be checked: nothing is planned
    services = await dhcp_service.detect(host)
    if services.kea.installed is False:
        blocks.append(MigrationBlock(code="kea_not_installed"))
    elif services.kea.installed is None:
        blocks.append(MigrationBlock(code="kea_state_unreadable"))
    try:
        node = flatten("kea_settings", await opnsense_client.get_settings_item(
            host, "kea_settings", [kea_settings_guard.ENABLED, kea_settings_guard.INTERFACES, kea_settings_guard.MANUAL]))
    except OpnsenseAPIError:
        node = None
    if node is None or kea_settings_guard.ENABLED not in node or kea_settings_guard.INTERFACES not in node:
        if not any(b.code == "kea_state_unreadable" for b in blocks):
            blocks.append(MigrationBlock(code="kea_state_unreadable"))
    else:
        if node[kea_settings_guard.ENABLED] == "1" and interface in kea_settings_guard._ids(node[kea_settings_guard.INTERFACES]):
            blocks.append(MigrationBlock(code="kea_serves_interface", params={"interface": interface}))
        if node.get(kea_settings_guard.MANUAL, "") == "1":
            blocks.append(MigrationBlock(code="kea_manual_config"))
    role = await ha_sync_service.sync_role(db, host, ha_sync_service.KEA)
    if role.role == "receiver":
        blocks.append(MigrationBlock(code="kea_sync_receiver", params={"source": role.source_host or ""}))
    elif role.role == "unknown":
        blocks.append(MigrationBlock(code="kea_sync_unknown", params={"hosts": ", ".join(role.unreadable)}))     # a partner that cannot be read is an unreadable state
    return blocks


async def _plan_batch(db: AsyncSession, request: Request, host, payload: MigrationBatchRequest) -> MigrationBatchAnswer:
    answer = {"host_id": str(host.id), "target": "kea", "interface": payload.interface, "planned_at": int(time.time()), "valid_for_s": isc_migration.ISC_MAX_AGE_S}
    services = await dhcp_service.detect(host)
    if services.isc.installed is not True:
        return MigrationBatchAnswer(**answer, isc_status="none")
    isc, status = await _isc_parsed(host, request)
    if isc is None:
        return MigrationBatchAnswer(**answer, isc_status=status)       # type: ignore[arg-type]
    try:
        net = await network_service.get_host_network(host)
    except OpnsenseAPIError:
        return MigrationBatchAnswer(**answer, isc_status="ok", blocks=[MigrationBlock(code="kea_inventory_unreadable")])
    blocks = await _prerequisites(db, host, payload.interface, net)
    if blocks:
        return MigrationBatchAnswer(**answer, isc_status="ok", blocks=blocks)
    try:
        report = await asyncio.to_thread(isc_migration.plan, isc, "kea", net)
    except Exception as exc:        # a strange value in the file must not become a 500 (the type only, never a text of the file)
        log.warning("migration batch report failed: %s", type(exc).__name__)
        return MigrationBatchAnswer(**answer, isc_status="unavailable")
    leases = permissions.has(request, "hosts.leases")
    if not leases:
        report = isc_migration.redact(report)
    if payload.selected is not None and payload.report_fingerprint != isc_migration.fingerprint(report):
        # the ids of the items count the assignments of the file: they are valid for the report they were taken from only
        return MigrationBatchAnswer(**answer, isc_status="ok", blocks=[MigrationBlock(code="report_changed")])
    serving: list[str] | None = None
    if payload.enable_kea:
        try:       # the interfaces Kea serves now: the switch row names them all (the field is a list that is replaced, not added to)
            node = flatten("kea_settings", await opnsense_client.get_settings_item(host, "kea_settings", [kea_settings_guard.ENABLED, kea_settings_guard.INTERFACES]))
            serving = sorted(kea_settings_guard._ids(node.get(kea_settings_guard.INTERFACES, ""))) if node.get(kea_settings_guard.ENABLED) == "1" else []
        except OpnsenseAPIError:
            return MigrationBatchAnswer(**answer, isc_status="ok", blocks=[MigrationBlock(code="kea_state_unreadable")])
    try:
        plan = await asyncio.to_thread(isc_migration.to_batch, report, payload.interface, payload.selected,
                                       dns_override=payload.dns_override, gateway_override=payload.gateway_override, enable_kea=serving)
    except isc_migration.OverrideError as exc:
        raise api_error(422, ErrorCode.MIGRATION_OVERRIDE_INVALID, interface=exc.interface, which=exc.which, reason=exc.reason) from None
    except KeyError:
        return MigrationBatchAnswer(**answer, isc_status="ok", blocks=[MigrationBlock(code="interface_unknown", params={"interface": payload.interface})])
    except Exception as exc:        # the same: a plan that cannot be built says "unavailable", nothing about the content
        log.warning("migration batch plan failed: %s", type(exc).__name__)
        return MigrationBatchAnswer(**answer, isc_status="unavailable")
    if leases and plan.counts.get("kea_reservation"):
        await dhcp_leases.audit_personal_view("migration.batch", host, rows=plan.counts["kea_reservation"], services=["isc"])
    return MigrationBatchAnswer(**answer, isc_status="ok", plan=plan)


@router.post("/hosts/{host_id}/dhcp/migration/batch", response_model=MigrationBatchAnswer)
async def migration_batch(host_id: uuid.UUID, payload: MigrationBatchRequest, request: Request, target: Literal["kea"] = "kea", db: AsyncSession = Depends(get_db)):
    """The Kea objects of ONE ISC interface as the rows of a batch change (own options, subnet, reservations), after the prerequisites were checked. Reads only: the
    rows go to `POST .../network/batches/preview` and `.../network/batches` with `source: "migration"`. At most 100 rows; `plan.remaining` says how many reservations
    are left for the next call (made after this batch is applied). The rows hold option values: `hosts.prepare` (route table) and `hosts.read` here; the
    assignments only with `hosts.leases`."""
    if not permissions.has(request, "hosts.read"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="hosts.read")
    host = await _live_host(db, host_id)
    wait = dhcp_leases.claim(host.id, "migration_batch", BATCH_INTERVAL, account=dhcp_leases.account_key(request))
    if wait:
        raise api_error(429, ErrorCode.NETWORK_BATCH_THROTTLED, wait=wait)
    try:
        return await asyncio.wait_for(_plan_batch(db, request, host, payload), BATCH_DEADLINE)
    except (asyncio.TimeoutError, OpnsenseAPIError) as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc
