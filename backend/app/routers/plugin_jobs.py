"""Install, remove, lock and unlock plugins on one or many firewalls (1.47, B-4 and A-14).

A job is made as a draft (``POST /api/plugin-jobs``: nothing is written to a firewall), looked at (``preview``), and started (``start``: register entry
``plugin_jobs.start``, approval duty by area "plugins"). The leader loop then carries it out firewall after firewall (services/fleet_job_runner.py,
plugin_job_steps.py); this router only starts, stops and shows it. Every route has a row in route_permissions.py (section `# ── plugin jobs`).

Rights: draft, preview, undo, cancel need `maintenance.plan`; start and resume `maintenance.execute`; reading `maintenance.read`; the catalogue `hosts.read`.
The right on the firewall behind it is "System: Firmware", which also covers update, reboot and power off: this code calls only the four plugin actions
(opnsense_client.plugin_action) and the read calls `running`, `upgradestatus`, `info`, `status`, `vip status`."""
import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.fleet_job import FleetJob
from app.models.user import AdminUser
from app.schemas.plugin_job import PluginJobSpec, PluginJobStart
from app.services import approval_gate, fleet_job_runner as runner, plugin_inventory_service as inventory, plugin_job_service as svc
from app.services import plugin_job_steps  # noqa: F401 - registers the steps of the plugin kinds with the runner
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/plugin-jobs", tags=["plugin-jobs"])
catalogue_router = APIRouter(tags=["plugins"])
LIST_LIMIT = 50


def _who(request: Request) -> tuple[str, uuid.UUID | None]:
    user: AdminUser | None = getattr(request.state, "user", None)
    token = getattr(request.state, "api_token", None)
    if user is None:
        return "system", None
    return (user.username if token is None else f"{user.username} (API: {token.name})")[:150], user.id


async def _view(db: AsyncSession, job: FleetJob) -> dict:
    return svc.job_view(job, await runner.items_of(db, job.id))


@router.post("/preview")
async def preview_spec(spec: PluginJobSpec, db: AsyncSession = Depends(get_db)):
    """What the job would do, per firewall, without saving it. Reads the plugin cache and two cheap firmware GETs per firewall."""
    hosts = await svc.load_hosts(db, spec.host_ids)
    options = svc.clean_options(spec.options.model_dump(mode="json") if spec.options else None, spec.host_ids)
    return await svc.preview_spec(db, kind=spec.kind, plugin=spec.plugin, hosts=hosts, options=options)


@router.post("", status_code=201)
async def create_job(spec: PluginJobSpec, request: Request, db: AsyncSession = Depends(get_db)):
    actor, actor_id = _who(request)
    job = await svc.create_draft(db, kind=spec.kind, plugin=spec.plugin, host_ids=spec.host_ids,
                                 options=spec.options.model_dump(mode="json") if spec.options else None, actor=actor, actor_id=actor_id)
    return await _view(db, job)


@router.get("")
async def list_jobs(db: AsyncSession = Depends(get_db)):
    jobs = list((await db.scalars(select(FleetJob).where(FleetJob.kind.in_(tuple(svc.KIND_ACTION))).order_by(FleetJob.created_at.desc()).limit(LIST_LIMIT))).all())
    return {"jobs": [await _view(db, j) for j in jobs]}


@router.get("/{job_id}")
async def get_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return await _view(db, await svc.load_job(db, job_id))


@router.get("/{job_id}/preview")
async def preview_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The preview of a saved job (the draft: what the approver is asked to decide)."""
    return await svc.preview_job(db, await svc.load_job(db, job_id))


@router.delete("/{job_id}", status_code=204)
async def delete_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await svc.delete_draft(db, await svc.load_job(db, job_id))


@router.post("/{job_id}/start")
async def start_job(job_id: uuid.UUID, payload: PluginJobStart, request: Request, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    job = await svc.load_job(db, job_id)
    await approval_gate.enforce("plugin_jobs.start", db, job, payload=payload)
    actor, actor_id = _who(request)
    await svc.start_job(db, job, actor=actor, actor_id=actor_id, preview_token=payload.preview_token, acknowledged_risks=payload.acknowledged_risks)
    return await _view(db, job)


@router.post("/{job_id}/resume")
async def resume_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    return await _view(db, await svc.resume(db, await svc.load_job(db, job_id)))


@router.post("/{job_id}/cancel")
async def cancel_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return await _view(db, await svc.cancel_job(db, await svc.load_job(db, job_id)))


@router.post("/{job_id}/undo", status_code=201)
async def undo_job(job_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    actor, actor_id = _who(request)
    return await _view(db, await svc.undo_draft(db, await svc.load_job(db, job_id), actor=actor, actor_id=actor_id))


@catalogue_router.get("/plugins/catalogue")
async def catalogue(host_ids: str = Query("", max_length=4000), db: AsyncSession = Depends(get_db)):
    """The plugins the chosen firewalls offer (installed or not), merged by name: where each is installed and which version each would get. From the cache
    of the plugin inventory (one `info` read per firewall at most, never one per click)."""
    try:
        ids = [uuid.UUID(part) for part in host_ids.split(",") if part.strip()]
    except ValueError:
        raise api_error(422, ErrorCode.PLUGIN_JOB_INVALID, field="host_ids") from None
    hosts = await svc.load_hosts(db, ids)
    reads = await inventory.gather_limited(hosts, lambda h: inventory.read_host(h))
    names: dict[str, dict] = {}
    for read in reads:
        for name, entry in read.catalogue.items():
            row = names.setdefault(name, {"name": name, "comment": entry.comment, "tier": entry.tier, "flatsize": entry.flatsize, "hosts": {}})
            installed = read.entries.get(name)
            row["hosts"][read.host_id] = {"version": entry.version, "installed": bool(installed and installed.installed)}
    return {"hosts": [{"host_id": r.host_id, "host_name": r.host_name, "status": r.status} for r in reads],
            "plugins": sorted(names.values(), key=lambda p: p["name"].casefold())}
