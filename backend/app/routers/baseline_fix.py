"""Fixing a deviation from the baseline (1.47 A-12). Paths live under /api/hosts/{host_id}/baseline.

Four routes, each with a row in route_permissions.py (section `# ── configuration baselines`):

* ``GET  fix-plan``               (`backups.read`)   what of the deviation can be fixed and why the rest cannot; reads no firewall, no value in the answer
* ``POST fix/preview``            (`hosts.prepare`)  reads the firewall once per chosen object: the fields that would change, risks, blocks, a token
* ``POST fix/network-batch``      (`hosts.prepare`)  the DNS deviations as the body of the existing batch change (S15); nothing is written
* ``POST fix``                    (`policy.deploy`, and `backups.baseline` checked here): the register entry ``baseline.fix`` (approval duty, area policy)
* ``POST fix/{fix_id}/confirm``   (`policy.write`)   keeps what a fix wrote; a way back (never blocked)

Nothing here moves the baseline: after a fix the next comparison shows the object equal to the baseline again. What the service does and refuses: baseline_fix_service.
"""
import asyncio
import uuid

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.routers.hosts import _upstream_error
from app.routers.network_batch import run_to_the_end
from app.services import approval_gate, baseline_fix_service as fix
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/hosts/{host_id}/baseline", tags=["baselines"])


class FixPreviewRequest(BaseModel):
    action_ids: list[str] = Field(min_length=1, max_length=fix.MAX_ACTIONS * 4, description="the ids of the actions of the fix plan")


class FixExecute(BaseModel):
    action_ids: list[str] = Field(min_length=1, max_length=fix.MAX_ACTIONS * 4)
    preview_token: str = Field(min_length=64, max_length=64)
    acknowledge_management_risk: bool = False
    comment: str | None = Field(default=None, max_length=500)


async def _host(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


async def _live_host(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await _host(db, host_id)
    if not host.enabled:
        raise api_error(409, ErrorCode.HOST_IST_DEAKTIVIERT)
    return host


@router.get("/fix-plan")
async def fix_plan(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await _host(db, host_id)
    out = fix.public_plan(await fix.plan(db, host))
    out["pending"] = await fix.pending(db, host)           # what waits for a confirmation on this firewall (a fix or a roll-out), so the page can say so
    return out


@router.post("/fix/preview")
async def fix_preview(host_id: uuid.UUID, payload: FixPreviewRequest, db: AsyncSession = Depends(get_db)):
    host = await _live_host(db, host_id)
    try:
        return await fix.preview(db, host, payload.action_ids)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.post("/fix/network-batch")
async def fix_network_batch(host_id: uuid.UUID, payload: FixPreviewRequest, db: AsyncSession = Depends(get_db)):
    """The rows of the chosen DNS deviations as the body of a batch change (the review of the existing batch change takes it from here; nothing is written)."""
    host = await _host(db, host_id)
    return await fix.network_batch(db, host, payload.action_ids)


@router.post("/fix")
async def fix_execute(host_id: uuid.UUID, payload: FixExecute, request: Request, db: AsyncSession = Depends(get_db)):
    if not permissions.has(request, "backups.baseline"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="backups.baseline")
    await policy_lock(db)
    host = await _live_host(db, host_id)
    await approval_gate.enforce("baseline.fix", db, host, payload=payload)
    # Shielded: a closed browser must not stop the series between two objects (what was written then would be left without its audit entry).
    task = asyncio.ensure_future(fix.execute(db, host, payload.action_ids, payload.preview_token, payload.acknowledge_management_risk))
    try:
        return await run_to_the_end(task)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.post("/fix/{fix_id}/confirm")
async def fix_confirm(host_id: uuid.UUID, fix_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    host = await _host(db, host_id)
    return await fix.confirm(db, host, str(fix_id))
