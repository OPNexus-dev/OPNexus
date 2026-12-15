"""Trigger OPNsense's own configuration sync now (1.45 K3). Paths live under /api/hosts/{host_id}/ha-sync.

Two routes, each with a row in route_permissions.py (section `# ── ha-sync`): the preview (`hosts.prepare`, reads only) and the execute
(`hosts.operate`, register entry ``ha_sync.restart``: approval duty like the other gated routes). What the sync copies and which service it
restarts: ha_sync_restart_service."""
import asyncio
import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.routers.hosts import _upstream_error
from app.routers.network_batch import run_to_the_end
from app.schemas.ha_sync import HaSyncRestartExecute, HaSyncRestartPreview, HaSyncRestartRequest, HaSyncRestartResult
from app.services import approval_gate, ha_sync_restart_service
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/hosts/{host_id}/ha-sync", tags=["ha-sync"])


async def _host_or_404(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


@router.post("/restart/preview", response_model=HaSyncRestartPreview)
async def preview_restart(host_id: uuid.UUID, payload: HaSyncRestartRequest, db: AsyncSession = Depends(get_db)):
    host = await _host_or_404(db, host_id)
    try:
        return await ha_sync_restart_service.preview(db, host, payload.item)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.post("/restart", response_model=HaSyncRestartResult)
async def execute_restart(host_id: uuid.UUID, payload: HaSyncRestartExecute, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    host = await _host_or_404(db, host_id)
    await approval_gate.enforce("ha_sync.restart", db, host, payload=payload)
    # Shielded like the batch: a closed browser must neither give the lease back while the firewall syncs nor leave the audit row at "started".
    task = asyncio.ensure_future(ha_sync_restart_service.execute(
        db, host, payload.item, payload.preview_token, payload.acknowledge, acknowledged_risks=payload.acknowledged_risks))
    return await run_to_the_end(task)
