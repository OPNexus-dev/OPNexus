"""Setting up a new firewall from a blueprint (R20, docs/DESIGN-BLUEPRINT.md sections 9, 10, 13 and 14).

    GET  /api/blueprint-runs                  policy.read     the runs, newest first (without their items)
    POST /api/blueprint-runs                  policy.write    {host_id, blueprint_id}: a run in the state ``draft``
    GET  /api/blueprint-runs/{id}             policy.read     the run with its items (looks at what became of objects waiting for a confirmation)
    POST /api/blueprint-runs/{id}/preview     policy.read     read tokens too: it only reads
    POST /api/blueprint-runs/{id}/start       policy.deploy   session only; also hosts.manage (the membership is set here)
    POST /api/blueprint-runs/{id}/advance     policy.deploy   session only; also hosts.manage
    POST /api/blueprint-runs/{id}/confirm     policy.write    session only (like every confirm)
    POST /api/blueprint-runs/{id}/verify      policy.deploy   session only
    POST /api/blueprint-runs/{id}/abort       policy.deploy   session only; ``remove`` also needs hosts.manage

A person is in the browser for every step that writes (DESIGN 1, rule 3): there is no background engine and no token may call them.
The whole run is ONE operation in the audit view: every request of it carries the id of the run as its correlation id (set by
the middleware, and only for a run that exists).
"""
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.blueprint import Blueprint, BlueprintRun
from app.models.host import OpnsenseHost
from app.schemas.blueprint_run import RunAbort, RunCreate, RunStart
from app.services import audit_service, blueprint_preview, blueprint_run_service

router = APIRouter(prefix="/blueprint-runs", tags=["blueprint-runs"])

PREVIEWABLE = ("draft", "ready")


def _require_manage(request: Request) -> None:
    """Starting or continuing a run sets the firewall's group membership, which is ``hosts.manage`` everywhere else (DESIGN 13)."""
    if not permissions.has(request, "hosts.manage"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="hosts.manage")


def _actor(request: Request) -> tuple[str, uuid.UUID | None]:
    user = request.state.user
    token = getattr(request.state, "api_token", None)
    return (user.username if token is None else f"{user.username} (API: {token.name})")[:150], user.id


@router.get("")
async def list_runs(db: AsyncSession = Depends(get_db)):
    return await blueprint_run_service.list_runs(db)


@router.post("", status_code=201)
async def create_run(payload: RunCreate, request: Request, db: AsyncSession = Depends(get_db)):
    """A run for ONE new firewall and one blueprint. Nothing is written to the firewall and the firewall is not put in any group yet."""
    run = await blueprint_run_service.create_run(db, payload.host_id, payload.blueprint_id, _actor(request)[0])
    return await blueprint_run_service.run_view(db, run)


@router.get("/{run_id}")
async def get_run(run_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return await blueprint_run_service.read_run(db, run_id)


@router.post("/{run_id}/preview")
async def preview_run(run_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The overall preview of a set-up run: a verdict per object, the order, the preconditions, the blockers and the management check of
    the finished set-up. Only for a run that has not started (draft, ready)."""
    run = await db.get(BlueprintRun, run_id)
    if run is None:
        raise api_error(404, ErrorCode.BLUEPRINT_RUN_NOT_FOUND)
    if run.status not in PREVIEWABLE:
        raise api_error(409, ErrorCode.BLUEPRINT_RUN_STATE, status=run.status)
    blueprint = await db.get(Blueprint, run.blueprint_id, populate_existing=True) if run.blueprint_id else None
    if blueprint is None:
        raise api_error(404, ErrorCode.BLUEPRINT_NOT_FOUND)
    host = await db.get(OpnsenseHost, run.host_id, populate_existing=True) if run.host_id else None
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    preview = await blueprint_preview.build_preview(db, run, blueprint, host)
    if not preview["can_start"]:
        await audit_service.persist(kind="blueprint_run", action="preview_blocked", status="success", entity_id=str(run.id), entity_name=run.host_name,
                                    details={"blueprint": blueprint.name, "blockers": [b["code"] for b in preview["blockers"]],
                                             "items": sorted({i["verdict"] for i in preview["items"] if i["verdict"] in blueprint_preview.BLOCKING})})
    return preview


@router.post("/{run_id}/start")
async def start_run(run_id: uuid.UUID, payload: RunStart, request: Request, db: AsyncSession = Depends(get_db)):
    """S0: the preview again (fresh), the checks, the approval step, a backup, then the membership. A sure finding of the management check
    needs ``acknowledge_management_risk`` AND ``confirm_name`` (the firewall's name as typed). Nothing else is written before all that holds."""
    _require_manage(request)
    name, user_id = _actor(request)
    return await blueprint_run_service.start_run(db, run_id, preview_token=payload.preview_token, acknowledge=payload.acknowledge_management_risk,
                                                 confirm_name=payload.confirm_name, comment=payload.comment, started_by=name, started_by_id=user_id)


@router.post("/{run_id}/advance")
async def advance_run(run_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    """The next few objects (at most five) of the run, in the order of the preview. The answer says where the run stands."""
    _require_manage(request)
    return await blueprint_run_service.advance_run(db, run_id)


@router.post("/{run_id}/confirm")
async def confirm_run(run_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Confirms the section that waits for it (the confirm of each of its objects)."""
    return await blueprint_run_service.confirm_run(db, run_id)


@router.post("/{run_id}/verify")
async def verify_run(run_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return await blueprint_run_service.verify_run(db, run_id)


@router.post("/{run_id}/abort")
async def abort_run(run_id: uuid.UUID, request: Request, payload: RunAbort | None = None, db: AsyncSession = Depends(get_db)):
    """Ends the run. What waits for its confirmation is taken back at once; ``mode`` says what happens to the rest (see ``RunAbort``)."""
    payload = payload or RunAbort()
    if payload.mode == "remove":
        _require_manage(request)
    return await blueprint_run_service.abort_run(db, run_id, mode=payload.mode, acknowledge=payload.acknowledge_management_risk)
