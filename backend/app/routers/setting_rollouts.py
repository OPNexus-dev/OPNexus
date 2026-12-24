"""Roll out a setting (a tunable or a log target) from the fleet matrix to many firewalls, in waves (1.47, A-13).

A roll-out is made as a draft (``POST /api/setting-rollouts``: nothing is written to a firewall), looked at (``preview``) and started (``start``: register entry
``setting_rollouts.start``, approval duty by area "system"). The leader loop then writes firewall after firewall (services/fleet_job_runner.py,
services/setting_rollout_service.py); after each wave the job waits for ``confirm`` or ``revert``, and a wave nobody decides is taken back when its deadline passes.
Every route has a row in route_permissions.py (section `# ── setting roll-outs`).

Rights: reading `hosts.read`; draft, preview, undo, confirm, revert and cancel `hosts.prepare`; start and resume `hosts.operate`. The right on the firewall behind
it is "System: Advanced: Tunables" or "System: Settings: Logging"; every write is the single network change path (backup before, protection rules, audit)."""
import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.fleet_job import FleetJob
from app.models.host import OpnsenseHost
from app.models.user import AdminUser
from app.schemas.setting_rollout import RolloutSpec, RolloutStart
from app.services import approval_gate, fleet_job_runner as runner, setting_rollout_service as svc
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/setting-rollouts", tags=["setting-rollouts"])
LIST_LIMIT = 50


def _who(request: Request) -> tuple[str, uuid.UUID | None]:
    user: AdminUser | None = getattr(request.state, "user", None)
    token = getattr(request.state, "api_token", None)
    if user is None:
        return "system", None
    return (user.username if token is None else f"{user.username} (API: {token.name})")[:150], user.id


async def _view(db: AsyncSession, job: FleetJob) -> dict:
    return svc.job_view(job, await runner.items_of(db, job.id))


def _options(spec: RolloutSpec) -> dict | None:
    return spec.options.model_dump(mode="json") if spec.options else None


@router.get("/rows")
async def rows(kind: str = Query(..., max_length=32), key: str = Query(..., max_length=200), host_ids: str = Query("", max_length=4000), db: AsyncSession = Depends(get_db)):
    """The live cells of one matrix row (own row, built-in value, type, HA role) for the given firewalls, or all enabled firewalls. Reads only."""
    try:
        ids = [uuid.UUID(part) for part in host_ids.split(",") if part.strip()]
    except ValueError:
        raise api_error(422, ErrorCode.SETTING_ROLLOUT_INVALID, field="host_ids") from None
    if ids:
        hosts = await svc.load_hosts(db, ids)
    else:
        hosts = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name).limit(svc.MAX_HOSTS))).all())
    return await svc.rows_view(db, kind, key, hosts)


@router.post("/preview")
async def preview_spec(spec: RolloutSpec, db: AsyncSession = Depends(get_db)):
    """What the roll-out would do, per firewall, without saving it (reads the firewalls, writes nothing)."""
    hosts = await svc.load_hosts(db, spec.host_ids)
    return await svc.preview_spec(db, kind=spec.kind, key=spec.key, mode=spec.mode, desired=spec.desired, reference_id=spec.reference_host_id, hosts=hosts, options=_options(spec))


@router.post("", status_code=201)
async def create_job(spec: RolloutSpec, request: Request, db: AsyncSession = Depends(get_db)):
    actor, actor_id = _who(request)
    job = await svc.create_draft(db, kind=spec.kind, key=spec.key, mode=spec.mode, desired=spec.desired, reference_id=spec.reference_host_id, host_ids=spec.host_ids,
                                 options=_options(spec), actor=actor, actor_id=actor_id)
    return await _view(db, job)


@router.get("")
async def list_jobs(db: AsyncSession = Depends(get_db)):
    jobs = list((await db.scalars(select(FleetJob).where(FleetJob.kind == svc.KIND).order_by(FleetJob.created_at.desc()).limit(LIST_LIMIT))).all())
    return {"jobs": svc.mark_undo_pending([await _view(db, j) for j in jobs])}


@router.get("/{job_id}")
async def get_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return await _view(db, await svc.load_job(db, job_id))


@router.get("/{job_id}/preview")
async def preview_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The preview of a saved roll-out against the firewalls now (what the approver is asked to decide)."""
    return await svc.preview_job(db, await svc.load_job(db, job_id))


@router.delete("/{job_id}", status_code=204)
async def delete_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await svc.delete_draft(db, await svc.load_job(db, job_id))


@router.post("/{job_id}/start")
async def start_job(job_id: uuid.UUID, payload: RolloutStart, request: Request, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    job = await svc.load_job(db, job_id)
    await approval_gate.enforce("setting_rollouts.start", db, job, payload=payload)
    actor, actor_id = _who(request)
    await svc.start_job(db, job, actor=actor, actor_id=actor_id, preview_token=payload.preview_token, acknowledged_risks=payload.acknowledged_risks)
    return await _view(db, job)


@router.post("/{job_id}/resume")
async def resume_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    return await _view(db, await svc.resume(db, await svc.load_job(db, job_id)))


@router.post("/{job_id}/confirm")
async def confirm_wave(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Keep what the wave wrote; the next wave starts."""
    return await _view(db, await svc.confirm(db, await svc.load_job(db, job_id)))


@router.post("/{job_id}/revert")
async def revert_wave(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Take the wave back (the counter-change of every firewall that still holds what the job wrote) and end the job."""
    return await _view(db, await svc.revert_wave(db, await svc.load_job(db, job_id), reason="manual"))


@router.post("/{job_id}/cancel")
async def cancel_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Stop the job; never writes. What was written and not decided stays as it is."""
    return await _view(db, await svc.cancel_job(db, await svc.load_job(db, job_id)))


@router.post("/{job_id}/undo", status_code=201)
async def undo_job(job_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    """A NEW draft that puts every firewall this job wrote back; it is started (and approved) like any other."""
    actor, actor_id = _who(request)
    return await _view(db, await svc.undo_draft(db, await svc.load_job(db, job_id), actor=actor, actor_id=actor_id))
