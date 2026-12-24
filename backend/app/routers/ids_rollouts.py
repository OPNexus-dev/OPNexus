"""Roll out an IDS/IPS profile to several firewalls, in waves, canary first (1.47 B-3b).

A roll-out is made as a draft (``POST /api/ids/rollouts``: the waves are frozen, nothing is written to a firewall), looked at (``preview``) and started (``start``: register
entry ``ids_rollouts.start``, approval duty by area "ids"; ONE approval covers the whole run). The leader loop then writes firewall after firewall (services/fleet_job_runner.py,
services/ids_rollout_service.py); after each wave the job waits for ``confirm`` (only once every firewall of it passed its observation) and then for ``advance`` (soak time and a
fresh health check); ``abort`` takes everything not confirmed back. Every route has a row in route_permissions.py (section `# ── ids roll-outs`).

Rights: reading `hosts.read`; draft, delete, confirm `ids.write`; start, advance, resume, abort `ids.deploy`."""
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.fleet_job import FleetJob
from app.models.ids_profile import IdsProfileDeployment
from app.models.user import AdminUser
from app.schemas.ids_rollout import IdsRolloutCreate, IdsRolloutStart
from app.services import approval_gate, fleet_job_runner as runner, ids_rollout_service as svc
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/ids/rollouts", tags=["ids"])
LIST_LIMIT = 50


def _who(request: Request) -> tuple[str, uuid.UUID | None]:
    user: AdminUser | None = getattr(request.state, "user", None)
    token = getattr(request.state, "api_token", None)
    if user is None:
        return "system", None
    return (user.username if token is None else f"{user.username} (API: {token.name})")[:150], user.id


async def _view(db: AsyncSession, job: FleetJob) -> dict:
    items = await runner.items_of(db, job.id)
    ids = [i.host_id for i in items if i.host_id]
    deployments = {d.host_id: d for d in (await db.scalars(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id.in_(ids)))).all()} if ids else {}
    return svc.job_view(job, items, deployments)


@router.post("", status_code=201)
async def create_job(payload: IdsRolloutCreate, request: Request, db: AsyncSession = Depends(get_db)):
    actor, actor_id = _who(request)
    return await _view(db, await svc.create_draft(db, payload.profile_id, actor=actor, actor_id=actor_id))


@router.get("")
async def list_jobs(db: AsyncSession = Depends(get_db)):
    jobs = list((await db.scalars(select(FleetJob).where(FleetJob.kind == svc.KIND).order_by(FleetJob.created_at.desc()).limit(LIST_LIMIT))).all())
    return {"jobs": [await _view(db, j) for j in jobs]}


@router.get("/{job_id}")
async def get_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return await _view(db, await svc.load_job(db, job_id))


@router.get("/{job_id}/preview")
async def preview_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The preview of a saved roll-out against the firewalls now (what the approver is asked to decide). Reads only."""
    return await svc.preview_job(db, await svc.load_job(db, job_id))


@router.delete("/{job_id}", status_code=204)
async def delete_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await svc.delete_draft(db, await svc.load_job(db, job_id))


@router.post("/{job_id}/start")
async def start_job(job_id: uuid.UUID, payload: IdsRolloutStart, request: Request, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    job = await svc.load_job(db, job_id)
    await approval_gate.enforce("ids_rollouts.start", db, job, payload=payload)
    actor, actor_id = _who(request)
    await svc.start_job(db, job, actor=actor, actor_id=actor_id, preview_token=payload.preview_token, acknowledged_risks=payload.acknowledged_risks, confirm_name=payload.confirm_name)
    return await _view(db, job)


@router.post("/{job_id}/confirm")
async def confirm_wave(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Keep what the wave wrote (every firewall of it passed its observation); the job then waits for ``advance``."""
    return await _view(db, await svc.confirm(db, await svc.load_job(db, job_id)))


@router.post("/{job_id}/advance")
async def advance_wave(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Write the next wave: the profile unchanged, the soak time over and a fresh health check of the earlier waves green (409 IDS_WAVE_NOT_READY with the reason otherwise)."""
    await policy_lock(db)
    return await _view(db, await svc.advance(db, await svc.load_job(db, job_id)))


@router.post("/{job_id}/resume")
async def resume_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    return await _view(db, await svc.resume(db, await svc.load_job(db, job_id)))


@router.post("/{job_id}/abort")
async def abort_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Stop the roll-out and take back every firewall that is not confirmed; confirmed ones stay (``undo`` per firewall)."""
    return await _view(db, await svc.abort(db, await svc.load_job(db, job_id)))
