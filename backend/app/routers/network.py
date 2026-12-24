import asyncio
import re
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.services import approval_gate, ha_sync_restart_service
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.routers.hosts import _upstream_error
from app.routers.network_batch import run_to_the_end
from app.schemas.network import (
    HostNetwork, NetworkChangeExecute, NetworkChangePreview, NetworkChangeRequest, NetworkChangeResult, NetworkExists, NetworkExistsRequest,
)
from app.services import dhcp_inventory, dhcp_service, dns_inventory, network_change_service, network_exists_service, network_service
from app.services.network_kinds_dhcp import DHCP_KINDS
from app.services.network_kinds_dns import DNS_KINDS, SENSITIVE_FIELDS
from app.services.policy_service import policy_lock
from app.services.opnsense_client import OpnsenseAPIError

router = APIRouter(prefix="/hosts/{host_id}/network", tags=["network"])


@router.get("", response_model=HostNetwork)
async def host_network(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    try:
        return await network_service.get_host_network(host)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


async def _host_or_404(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


@router.post("/changes/preview", response_model=NetworkChangePreview)
async def preview_change(host_id: uuid.UUID, payload: NetworkChangeRequest, db: AsyncSession = Depends(get_db)):
    host = await _host_or_404(db, host_id)
    try:
        plan = await network_change_service.preview(db, host, payload.kind, payload.action, payload.uuid, payload.fields)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
    return {k: v for k, v in plan.items() if not k.startswith("_")}


@router.post("/exists", response_model=NetworkExists)
async def object_exists(host_id: uuid.UUID, payload: NetworkExistsRequest, db: AsyncSession = Depends(get_db)):
    """RV29: does the object these fields describe exist on this firewall already (same key and values, same key with other values, absent, unknown)?
    A live read of the one list; nothing is written. Used by the result of an add for the "Transfer to the partner" button."""
    host = await _host_or_404(db, host_id)
    found = await network_exists_service.find(host, payload.kind, {k: v for k, v in payload.fields.items() if isinstance(v, (str, int, float))})
    return {"state": found.state, "uuid": found.uuid, "differs": list(found.differs)}


async def _and_sync(db: AsyncSession, host: OpnsenseHost, change, kinds: list[str]) -> dict:
    """The change (``change``: the awaitable of ``network_change_service.execute``, named in the route so that the static scan of the approval register still sees it)
    AND what follows it, in one task: 1.46 saving on the sync source starts no sync, so the answer says that the partner does not have the change yet (the dialog
    offers the trigger). With the cluster's setting on, OPNexus carries a change that is applied and verified over itself, and that sync is as shielded as the change:
    it takes OPNsense about ten seconds, and a closed browser must neither leave its audit entry at "started" nor give the lease back while the firewall syncs."""
    result = await change
    carry = result.get("status") == "applied" and bool(result.get("verified"))
    return {**result, "ha_sync": await ha_sync_restart_service.hints_after(db, host, kinds, carry=carry)}


@router.post("/changes", response_model=NetworkChangeResult)
async def execute_change(host_id: uuid.UUID, payload: NetworkChangeExecute, background: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    host = await _host_or_404(db, host_id)
    await approval_gate.enforce("network.execute", db, host, payload=payload)
    # Shielded like the batch: a blocklist apply takes up to 300 s, and a closed browser must neither give the lease of the firewall back while the
    # firewall still downloads nor leave the audit row at "started" (P2-18 review M-B).
    task = asyncio.ensure_future(_and_sync(db, host, network_change_service.execute(
        db, host, payload.kind, payload.action, payload.uuid, payload.fields, payload.preview_token, payload.acknowledge,
        acknowledged_risks=payload.acknowledged_risks, undo_of=payload.undo_of), [payload.kind]))
    result = await run_to_the_end(task)
    if payload.kind in DNS_KINDS:
        background.add_task(dns_inventory.refresh_after_change, host.id)     # S-7: the DNS pages, the search and the consistency report show the change now, not in 15 minutes
    if payload.kind in DHCP_KINDS:
        dhcp_service.forget(host.id)                                          # LE-2: the next preview reads the services again (now, before the answer goes out)
        background.add_task(dhcp_inventory.refresh_after_change, host.id)    # LE-5: the DHCP copy (pools, sampler) follows the change now, not in 15 minutes
    return result


@router.get("/template/{kind}")
async def change_template(host_id: uuid.UUID, kind: str, db: AsyncSession = Depends(get_db)):
    """Blank form for one kind, with the choices this firewall accepts for its select fields."""
    if kind not in network_change_service.FIELDS:
        raise api_error(404, ErrorCode.NETWORK_ITEM_NOT_FOUND)
    host = await _host_or_404(db, host_id)
    try:
        return await network_change_service.template(host, kind)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.get("/item/{kind}/{item_uuid}")
async def current_item(host_id: uuid.UUID, kind: str, item_uuid: str, request: Request, db: AsyncSession = Depends(get_db)):
    """The object's current values on the firewall, for pre-filling an edit form."""
    if kind not in network_change_service.FIELDS or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", item_uuid):
        raise api_error(404, ErrorCode.NETWORK_ITEM_NOT_FOUND)
    if kind in SENSITIVE_FIELDS and not permissions.has(request, "hosts.prepare"):
        # the values of this kind hold what must not reach a role that may only look (list URLs of a blocklist can carry a token, P2-18): editing needs the right to prepare
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="hosts.prepare")
    host = await _host_or_404(db, host_id)
    try:
        return await network_change_service.item(host, kind, item_uuid)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.get("/objects/{kind}")
async def list_objects(host_id: uuid.UUID, kind: str, db: AsyncSession = Depends(get_db)):
    """Rows of a generic object kind (tunables, cron jobs, LAGG, ...), reduced to their display columns."""
    if kind not in network_change_service.OBJECT_COLUMNS:
        raise api_error(404, ErrorCode.NETWORK_ITEM_NOT_FOUND)
    host = await _host_or_404(db, host_id)
    try:
        return await network_change_service.list_objects(host, kind)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
