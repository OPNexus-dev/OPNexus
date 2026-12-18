"""Batch change routes (1.44 Phase 2, P2-06): preview and execute of up to 100 DNS/DHCP changes of one firewall.

Paths live under /api/hosts/{host_id}/network/batches. Every route needs a row in route_permissions.py, section `# ── network-batch`.
The execute is the only new write route of Phase 2 (register entry ``network.batch_execute``, approval duty like ``network.execute``).
"""
import asyncio
import uuid

import anyio
from fastapi import APIRouter, BackgroundTasks, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.routers.hosts import _upstream_error
from app.schemas.network_batch import NetworkBatchApplied, NetworkBatchExecute, NetworkBatchPreview, NetworkBatchRequest, NetworkBatchResult
from app.services import approval_gate, dhcp_inventory, dhcp_service, ha_sync_restart_service, network_batch_service
from app.services.network_kinds_dhcp import DHCP_KINDS
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/hosts/{host_id}/network/batches", tags=["network-batch"])

# The throttle of the previews (PREVIEW_INTERVAL, PREVIEW_PARALLEL) lives in network_batch_service: the approval workflow reads through the same gate.


async def _host_or_404(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


async def run_to_the_end(task: "asyncio.Future"):
    """Waits for ``task`` however often the caller is cancelled (a closed browser): a batch that stops between two writes would leave the firewall
    half-changed, and ending the request ends the transaction that holds the lock. The cancellation is passed on once the task is done."""
    cancelled: asyncio.CancelledError | None = None
    # Under Starlette's BaseHTTPMiddleware the request runs in an anyio task group: a cancellation of its scope is delivered again at EVERY await
    # of this task (level-triggered), so asyncio.shield alone only turns the wait into a spin. The shielded scope keeps the scope's cancellation
    # away from this wait; a plain task.cancel() (uvicorn, a test) is still caught below, and the task itself is protected by asyncio.shield.
    with anyio.CancelScope(shield=True):
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError as exc:
                cancelled = exc
            except Exception:  # noqa: BLE001 - the task failed: its own exception is raised below
                break
    if cancelled is not None:
        if task.done() and not task.cancelled():
            task.exception()      # consumed: it ends in the log of the request that was cancelled, not as "never retrieved"
        raise cancelled
    return task.result()


@router.post("/preview", response_model=NetworkBatchPreview)
async def preview_batch(host_id: uuid.UUID, payload: NetworkBatchRequest, request: Request, db: AsyncSession = Depends(get_db)):
    # The rows carry the current values of the objects (as ``GET .../item`` does, which needs hosts.read): a role may hold `hosts.prepare` without it.
    if not permissions.has(request, "hosts.read"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="hosts.read")
    network_batch_service.validate_request(payload)         # a request that is wrong costs no read and no throttle slot
    host = await _host_or_404(db, host_id)
    try:
        plan = await network_batch_service.guarded_preview(db, host, payload)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
    network_batch_service.remember_preview(host, payload, plan)       # the approval request made right after the screen shows the same read
    return plan


async def _and_sync(db: AsyncSession, host: OpnsenseHost, batch, kinds: list[str]) -> dict:
    """The batch (``batch``: the awaitable of ``network_batch_service.execute_leased``, named in the route for the static scan of the approval register) AND what
    follows it, in one task (see ``routers/network.py``: the automatic sync is as shielded as the writing)."""
    result = await batch
    if result.get("status") in ("applied", "unverified"):      # "saved" (defer_apply) is not live yet
        # 1.46: the partner does not have it yet; with the cluster's setting on OPNexus carries it over itself (not an unverified or a saved-only batch)
        result = {**result, "ha_sync": await ha_sync_restart_service.hints_after(db, host, kinds, carry=result.get("status") == "applied")}
    return result


@router.post("", response_model=NetworkBatchResult)
async def execute_batch(host_id: uuid.UUID, payload: NetworkBatchExecute, background: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    network_batch_service.validate_request(payload)
    await policy_lock(db)                       # the whole batch: restore, service restart and the auto-revert sweeper wait for it
    host = await _host_or_404(db, host_id)
    await approval_gate.enforce("network.batch_execute", db, host, payload=payload)
    task = asyncio.ensure_future(_and_sync(db, host, network_batch_service.execute_leased(db, host, payload), sorted({item.kind for item in payload.items})))
    try:
        return await run_to_the_end(task)
    finally:
        if any(item.kind in DHCP_KINDS for item in payload.items):         # also after a refused or taken-back batch: part of it may have been written
            dhcp_service.forget(host.id)
            background.add_task(dhcp_inventory.refresh_after_change, host.id)


@router.post("/{batch_id}/apply", response_model=NetworkBatchApplied)
async def apply_saved_batch(host_id: uuid.UUID, batch_id: uuid.UUID, background: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    """1.45 K2: puts a batch live that was saved with ``defer_apply`` (the rows were approved and written at the save; this call only applies them, so it is no
    register route: an operation like the restart of a service, `hosts.operate`, audited). The HA assistant calls it after the copy of the configuration to the partner."""
    await policy_lock(db)
    host = await _host_or_404(db, host_id)
    task = asyncio.ensure_future(network_batch_service.apply_saved_leased(db, host, str(batch_id)))
    try:
        return await run_to_the_end(task)
    finally:
        dhcp_service.forget(host.id)
        background.add_task(dhcp_inventory.refresh_after_change, host.id)
