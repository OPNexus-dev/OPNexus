"""IDS/IPS profiles as a central object (1.47 B-3): profile CRUD, preview, target check, rollout to one firewall, confirm and the ways back.

Rights (route table): reading ``hosts.read``, drafts and confirm ``ids.write``, rollout and removal ``ids.deploy``. The rollout and the removal go through the approval gate
(register keys ``ids_profile.deploy`` and ``ids_profile.remove``); the ways back (confirm, revert-now, undo, retry-rollback) never do."""
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment, IdsProfileRevision
from app.models.policy import DeviceGroup
from app.schemas.ids_profile import (IdsAdoptRequest, IdsLinkRequest, IdsConfirmRequest, IdsDeployRequest, IdsDeploymentResult, IdsProfileCreate, IdsProfileEdit, IdsProfileRead, IdsRemoveRequest,
                                     IdsTokenRequest)
from app.services import approval_gate, ids_client, ids_download_plan, ids_management_guard, ids_rules_update_service, ids_profile_checked, ids_profile_deploy_service as deploy, ids_profile_policy_service as policy, ids_profile_service
from app.services import ids_profile_adopt_service as adopt_service
from app.services import ids_profile_validate as validate
from app.services import variables_service
from app.services.deploy_lease import resource_lease
from app.services.opnsense_client import OpnsenseAPIError
from app.schemas.ids_profile import IdsTokenSet
from app.services.policy_service import effective_hosts, policy_lock

router = APIRouter(prefix="/ids", tags=["ids"])

_load_profile = ids_profile_checked.load_profile
_load_options = ids_profile_checked.load_options


def _rolled_back(observe: dict) -> dict:
    """Why and when a deployment was taken back (``observe.rolled_back``, set by ``revert_deployment``): the web interface writes its own sentence from these."""
    info = observe.get("rolled_back") or {}
    return {"rolled_back_reason": info.get("reason"), "rolled_back_at": info.get("at"), "rolled_back_detail": info.get("detail") or None}


def _deployment_result(d: IdsProfileDeployment, hosts_by_id: dict) -> IdsDeploymentResult:
    observe = d.observe or {}
    return IdsDeploymentResult(
        host_id=d.host_id, host_name=hosts_by_id[d.host_id].name if d.host_id in hosts_by_id else "?", status=d.status, message=d.message,
        revert_deadline=d.revert_deadline, confirmed_at=d.confirmed_at, undone=bool(observe.get("undo")) and d.status == "success", observe_state=observe.get("state"), observe_reason=observe.get("reason"),
        observe_elapsed=observe.get("elapsed"), observe_seconds=observe.get("seconds"), **_rolled_back(observe), job_id=observe.get("job_id"), wave=observe.get("wave"))


def _to_read(profile: IdsProfile) -> IdsProfileRead:
    deployments = list(profile.deployments)
    hosts_by_id = {host.id: host for host in effective_hosts(profile)}
    hosts_by_id.update({d.host_id: d.host for d in deployments if d.host is not None})
    state, counts = policy.workflow(profile, deployments)
    return IdsProfileRead(
        id=profile.id, config_key=profile.config_key, name=profile.name, description=profile.description, enabled=profile.enabled, mode=profile.mode,
        ips_engine=profile.ips_engine, interfaces=profile.interfaces or [], promisc=profile.promisc, homenet=profile.homenet or [], mpm_algo=profile.mpm_algo or "",
        detect_profile=profile.detect_profile or "", logging=profile.logging or {}, rulesets=profile.rulesets or [], policies=profile.policies or [],
        user_rules=profile.user_rules or [], overrides=profile.overrides or [], probes=profile.probes or [], observe_seconds=profile.observe_seconds,
        schedule=profile.schedule or {}, waves=profile.waves or [], token_set=profile.token_set, created_at=profile.created_at, updated_at=profile.updated_at,
        target_host_ids=[h.id for h in profile.targets], target_group_ids=[g.id for g in profile.groups], effective_host_ids=[h.id for h in effective_hosts(profile)],
        workflow_state=state, workflow_counts=counts, deployments=[_deployment_result(d, hosts_by_id) for d in deployments])


async def _resolve_targets(db: AsyncSession, payload, own_id: uuid.UUID | None) -> tuple[list, list]:
    hosts = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_(payload.target_host_ids)))).all())
    groups = list((await db.scalars(select(DeviceGroup).where(DeviceGroup.id.in_(payload.target_group_ids)).options(selectinload(DeviceGroup.hosts)))).all())
    if len(hosts) != len(set(payload.target_host_ids)) or len(groups) != len(set(payload.target_group_ids)):
        raise api_error(400, ErrorCode.EIN_ODER_MEHRERE_ZIELE_WURDEN_NICHT_GEFUNDEN)
    wanted = {h.id: h for h in hosts}
    for group in groups:
        wanted.update({h.id: h for h in group.hosts})
    others = await db.scalars(select(IdsProfile).options(*_load_options()).where(IdsProfile.id != own_id) if own_id else select(IdsProfile).options(*_load_options()))
    for other in others.unique().all():
        for host in effective_hosts(other):
            if host.id in wanted:
                raise api_error(422, ErrorCode.IDS_HOST_HAS_OTHER_PROFILE, host=host.name, profile=other.name)
    return hosts, groups


async def _name_taken(db: AsyncSession, name: str, own_id: uuid.UUID | None) -> bool:
    query = select(IdsProfile.id).where(func.lower(IdsProfile.name) == name.lower())
    if own_id is not None:
        query = query.where(IdsProfile.id != own_id)
    return await db.scalar(query.limit(1)) is not None


@router.get("/profiles", response_model=list[IdsProfileRead])
async def list_profiles(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(IdsProfile).options(*_load_options()).order_by(IdsProfile.name))
    return [_to_read(p) for p in result.scalars().unique().all()]


@router.post("/profiles", response_model=IdsProfileRead, status_code=201)
async def create_profile(payload: IdsProfileCreate, db: AsyncSession = Depends(get_db)):
    fields = validate.normalize(payload.model_dump())
    await policy_lock(db)
    if await _name_taken(db, fields["name"], None):
        raise api_error(409, ErrorCode.IDS_PROFILE_NAME_EXISTS)
    hosts, groups = await _resolve_targets(db, payload, None)
    profile = IdsProfile(**fields, targets=hosts, groups=groups)
    db.add(profile)
    await db.flush()
    policy.revision(db, profile, "Profil angelegt")
    await db.commit()
    profile = await _load_profile(db, profile.id)
    return _to_read(profile)


@router.put("/profiles/{profile_id}", response_model=IdsProfileRead)
async def edit_profile(profile_id: uuid.UUID, payload: IdsProfileEdit, db: AsyncSession = Depends(get_db)):
    fields = validate.normalize(payload.model_dump())
    profile = await _load_profile(db, profile_id)
    if any(deploy.is_open(d) for d in profile.deployments):
        raise api_error(409, ErrorCode.IDS_OPEN_DEPLOYMENT)
    if profile.updated_at != payload.expected_updated_at:
        raise api_error(409, ErrorCode.IDS_PROFILE_CHANGED)
    if await _name_taken(db, fields["name"], profile.id):
        raise api_error(409, ErrorCode.IDS_PROFILE_NAME_EXISTS)
    hosts, groups = await _resolve_targets(db, payload, profile.id)
    if not await db.scalar(select(IdsProfileRevision.id).where(IdsProfileRevision.profile_id == profile.id).limit(1)):
        policy.revision(db, profile, "Vor erster Bearbeitung")
    for name, value in fields.items():
        setattr(profile, name, value)
    profile.targets, profile.groups = hosts, groups
    profile.updated_at = datetime.now(timezone.utc)
    policy.revision(db, profile, "Entwurf gespeichert")
    await db.commit()
    return _to_read(await _load_profile(db, profile.id))


@router.delete("/profiles/{profile_id}", status_code=204)
async def delete_profile(profile_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    profile = await _load_profile(db, profile_id)
    if profile.deployments:
        raise api_error(409, ErrorCode.IDS_PROFILE_STILL_DEPLOYED, hosts=", ".join(sorted(d.host.name for d in profile.deployments if d.host is not None)))
    await db.delete(profile)
    await db.commit()


@router.get("/profiles/{profile_id}/preview")
async def preview_profile(profile_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return policy.preview(await _load_profile(db, profile_id, lock=False))


@router.get("/profiles/{profile_id}/revisions")
async def list_revisions(profile_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await _load_profile(db, profile_id, lock=False)
    rows = (await db.scalars(select(IdsProfileRevision).where(IdsProfileRevision.profile_id == profile_id)
                             .order_by(IdsProfileRevision.created_at.desc(), IdsProfileRevision.id))).all()
    return [{"id": r.id, "created_at": r.created_at, "note": r.note, "snapshot": r.snapshot} for r in rows]


@router.get("/profiles/{profile_id}/target-check")
async def profile_target_check(profile_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Read-only, before the click: per target firewall the blocks, the risks to acknowledge and the warnings, read live. Writes nothing."""
    profile = await _load_profile(db, profile_id, lock=False)          # no policy lock: this reads the firewalls for seconds and the preview of the same dialog must not wait for it
    hosts = variables_service.applicable_hosts(deploy._build_payload, profile, [h for h in effective_hosts(profile) if h.enabled])
    return await ids_profile_service.target_check(db, profile, hosts)


@router.post("/profiles/{profile_id}/deploy", response_model=IdsProfileRead)
async def deploy_profile(profile_id: uuid.UUID, approval: IdsDeployRequest | None = Body(default=None), db: AsyncSession = Depends(get_db)):
    body = approval or IdsDeployRequest()

    async def gate(profile) -> None:
        payload = body.model_dump(mode="json")
        await approval_gate.enforce("ids_profile.deploy", db, profile, payload=payload)
    profile, _ = await ids_profile_checked.deploy_checked(
        db, profile_id, host_id=body.host_id, preview_token=body.preview_token, acknowledged_risks=body.acknowledged_risks, confirm_name=body.confirm_name,
        comment=body.comment, gate=gate)
    return _to_read(profile)


def _deployment_of(profile: IdsProfile, host_id: uuid.UUID) -> IdsProfileDeployment:
    deployment = next((d for d in profile.deployments if d.host_id == host_id), None)
    if deployment is None:
        raise api_error(404, ErrorCode.IDS_DEPLOYMENT_NOT_FOUND)
    return deployment


@router.post("/profiles/{profile_id}/confirm", response_model=IdsProfileRead)
async def confirm(profile_id: uuid.UUID, body: IdsConfirmRequest | None = Body(default=None), db: AsyncSession = Depends(get_db)):
    """Make the rollout permanent: only deployments whose check after the rollout has passed. One firewall (``host_id``) or all that wait."""
    profile = await _load_profile(db, profile_id)
    host_id = body.host_id if body else None
    waiting = [d for d in profile.deployments if d.status == "pending" and (host_id is None or d.host_id == host_id)]
    if not waiting:
        raise api_error(409, ErrorCode.IDS_NOT_PENDING)
    ready = [d for d in waiting if (d.observe or {}).get("state") == "passed" and d.revert_deadline is not None and d.revert_deadline > datetime.now(timezone.utc)]
    if not ready:
        raise api_error(409, ErrorCode.IDS_OBSERVATION_NOT_PASSED)
    for d in ready:
        await deploy.confirm_deployment(db, d)
    return _to_read(await _load_profile(db, profile_id))


@router.post("/profiles/{profile_id}/deployments/{host_id}/revert-now", response_model=IdsProfileRead)
async def revert_now(profile_id: uuid.UUID, host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Back to the previous state at once, without waiting for the deadline."""
    profile = await _load_profile(db, profile_id)
    deployment = _deployment_of(profile, host_id)
    if deployment.status not in ("pending", "error"):
        raise api_error(409, ErrorCode.IDS_NOT_PENDING)
    return await _revert(db, profile, deployment)


@router.post("/profiles/{profile_id}/deployments/{host_id}/undo", response_model=IdsProfileRead)
async def undo(profile_id: uuid.UUID, host_id: uuid.UUID, approval: IdsTokenRequest, db: AsyncSession = Depends(get_db)):
    """Take a confirmed rollout back to the state before it (what the firewall had when it was written). This is NOT an instant way back: it writes an OLD state to the
    firewall, which may be an IPS that was switched on long ago, so it goes through the approval gate, the management-path guard (when the old state has IPS on) and then
    runs like a roll-out: backup, write, watching, a window to confirm (``revert-now`` and ``retry-rollback`` stay the ungated ways back). The undo of a change that was
    meanwhile edited elsewhere on the firewall writes the old values back; ``ids_undo_limits`` says what it cannot undo."""
    profile = await _load_profile(db, profile_id)
    deployment = _deployment_of(profile, host_id)
    payload = approval.model_dump(mode="json")
    if (deployment.observe or {}).get("undo"):
        raise api_error(409, ErrorCode.IDS_UNDO_USED)           # before the gate: no request is filed that would be refused whenever it is approved
    await approval_gate.enforce("ids_profile.undo", db, profile, host=deployment.host, payload=payload)
    if approval.preview_token != policy.preview(profile)["token"]:
        raise api_error(409, ErrorCode.IDS_PREVIEW_STALE)
    if deployment.status != "success" or deployment.previous_payload is None or deployment.host is None or not deployment.host.enabled:
        raise api_error(409, ErrorCode.IDS_ROLLBACK_NOT_POSSIBLE)
    from app.services.host_maintenance_service import ensure_no_maintenance
    await ensure_no_maintenance(db, [deployment.host])
    async with resource_lease("ids", host_id, ErrorCode.IDS_OPEN_DEPLOYMENT):
        target = deployment.previous_payload
        if target.get("mode") == "ips" and target.get("enabled"):
            await ids_management_guard.checked(db, deployment.host, target, list(target.get("interfaces") or []), acknowledge_unknown="ids_management_unclear" in approval.acknowledged_risks)
        try:
            await deploy.undo_deployment(db, profile, deployment.host, deployment)
        except OpnsenseAPIError as exc:
            await db.rollback()
            raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)[:300]) from exc
    return _to_read(await _load_profile(db, profile.id))


async def _revert(db: AsyncSession, profile: IdsProfile, deployment: IdsProfileDeployment) -> IdsProfileRead:
    host_id = deployment.host_id
    async with resource_lease("ids", host_id, ErrorCode.IDS_OPEN_DEPLOYMENT):
        reverted = await deploy.revert_deployment(db, deployment)
        await db.commit()
    if not reverted:
        raise api_error(502, ErrorCode.IDS_ROLLBACK_FAILED)
    return _to_read(await _load_profile(db, profile.id))


@router.post("/profiles/{profile_id}/deployments/{host_id}/retry-rollback", response_model=IdsProfileRead)
async def retry_rollback(profile_id: uuid.UUID, host_id: uuid.UUID, approval: IdsTokenRequest, db: AsyncSession = Depends(get_db)):
    profile = await _load_profile(db, profile_id)
    plan = policy.preview(profile)
    if approval.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.IDS_PREVIEW_STALE)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host_id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.IDS_DEPLOYMENT_NOT_FOUND)
    if not entry["can_retry_rollback"]:
        raise api_error(409, ErrorCode.IDS_ROLLBACK_NOT_POSSIBLE)
    return await _revert(db, profile, _deployment_of(profile, host_id))


@router.post("/profiles/{profile_id}/deployments/{host_id}/remove", response_model=IdsProfileRead)
async def remove_deployment(profile_id: uuid.UUID, host_id: uuid.UUID, approval: IdsRemoveRequest, db: AsyncSession = Depends(get_db)):
    """Stop managing a firewall with this profile. ``restore="keep"`` forgets the link only (the firewall keeps what it has); ``"original"`` writes back what
    the firewall had before OPNexus first wrote to it."""
    profile = await _load_profile(db, profile_id)            # takes the policy lock: the gate's fingerprint and the checks below are made under it
    deployment = _deployment_of(profile, host_id)
    payload = approval.model_dump(mode="json")
    await approval_gate.enforce("ids_profile.remove", db, profile, host=deployment.host, payload=payload)     # before the token check: a stale approval says APPROVAL_STALE
    plan = policy.preview(profile)
    if approval.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.IDS_PREVIEW_STALE)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host_id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.IDS_DEPLOYMENT_NOT_FOUND)
    if not entry["can_remove"]:
        raise api_error(409, ErrorCode.IDS_OPEN_DEPLOYMENT)
    from app.services.host_maintenance_service import ensure_no_maintenance
    await ensure_no_maintenance(db, [deployment.host])
    async with resource_lease("ids", host_id, ErrorCode.IDS_OPEN_DEPLOYMENT):
        try:
            await deploy.undeploy_profile(db, deployment, restore=approval.restore, acknowledged=approval.acknowledged_risks)
        except OpnsenseAPIError as exc:
            deployment.message = str(exc)[:500]
            await db.commit()
            raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)[:300]) from exc
    return _to_read(await _load_profile(db, profile.id))


# ── adopt, link, live view (S11): the database and reads only, no firewall is written ──────────────────────────────────────────────

async def _host(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


@router.post("/profiles/adopt", response_model=IdsProfileRead, status_code=201)
async def adopt_profile(payload: IdsAdoptRequest, db: AsyncSession = Depends(get_db)):
    """A new profile out of what the firewall has now; the firewall is linked to it as it is (nothing is written to it)."""
    name = validate._text("name", payload.name, limit=120, required=True)
    await policy_lock(db)
    if await _name_taken(db, name, None):
        raise api_error(409, ErrorCode.IDS_PROFILE_NAME_EXISTS)
    host = await _host(db, payload.host_id)
    profile = await adopt_service.adopt(db, host, name, validate._text("description", payload.description, limit=2000))
    policy.revision(db, profile, "Von einer Firewall übernommen")
    await db.commit()
    return _to_read(await _load_profile(db, profile.id))


@router.post("/profiles/{profile_id}/link", response_model=IdsProfileRead)
async def link_profile(profile_id: uuid.UUID, payload: IdsLinkRequest, db: AsyncSession = Depends(get_db)):
    """Tie a firewall that already has its own IDS setup to this profile: the matching items become the profile's, the rest stays local. Nothing is written to the firewall."""
    profile = await _load_profile(db, profile_id)
    host = await _host(db, payload.host_id)
    if host.id not in {h.id for h in effective_hosts(profile)}:
        raise api_error(422, ErrorCode.IDS_HOST_REQUIRED)
    await adopt_service.link(db, profile, host)
    await db.commit()
    return _to_read(await _load_profile(db, profile.id))


@router.get("/hosts/{host_id}/live")
async def live_state(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The firewall's IDS/IPS setup as it is now, next to its profile: which items OPNexus owns, which are local, what a rollout would still change."""
    host = await _host(db, host_id)
    deployment = await db.scalar(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == host_id))
    profile = await _load_profile(db, deployment.profile_id) if deployment is not None else None
    try:
        live = await deploy.read_live(host)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)[:300]) from exc
    return adopt_service.live_view(host, live, deployment, profile)


# ── the download plan and its token (1.47 B-3b) ───────────────────────────────────────────────────────────────────────────────────────

@router.get("/profiles/{profile_id}/download-plan")
async def download_plan(profile_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """When each firewall fetches its rule updates (stagger, canary earlier) and the order of magnitude of what the site downloads per run. Database only."""
    profile = await _load_profile(db, profile_id)
    hosts = [h for h in effective_hosts(profile) if h.enabled]
    rows = ids_download_plan.plan_rows(profile, hosts)
    return {"managed": bool(rows), "schedule": profile.schedule or {}, "rows": rows, "bytes_per_run": ids_download_plan.estimate_bytes(rows, len(profile.rulesets or [])),
            "token_set": bool(profile.token_set), "token_property": (profile.schedule or {}).get("token_property") or None}


@router.put("/profiles/{profile_id}/token", response_model=IdsProfileRead)
async def set_token(profile_id: uuid.UUID, payload: IdsTokenSet, db: AsyncSession = Depends(get_db)):
    """Set the download token of the rule sources (write-only: it is kept in a file, never in the database, and never shown again; the firewall gets it with the next roll-out)."""
    profile = await _load_profile(db, profile_id)
    ids_download_plan.save_token(profile.id, payload.token)
    profile.token_set = True
    await db.commit()
    return _to_read(await _load_profile(db, profile_id))


@router.delete("/profiles/{profile_id}/token", response_model=IdsProfileRead)
async def clear_token(profile_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Forget the stored token (the firewalls keep the one they have)."""
    profile = await _load_profile(db, profile_id)
    ids_download_plan.delete_token(profile.id)
    profile.token_set = False
    await db.commit()
    return _to_read(await _load_profile(db, profile_id))


@router.get("/hosts/{host_id}/properties")
async def ruleset_properties(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """The NAMES of the rule set properties the installed sources define on this firewall (where the token goes), and whether each holds a value; never a value."""
    host = await _host(db, host_id)
    try:
        values = await ids_client.read_ruleset_properties(host)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)[:300]) from exc
    return {"host_id": str(host.id), "properties": [{"name": name, "set": bool(digest)} for name, digest in sorted(values.items())]}


hosts_router = APIRouter(prefix="/hosts", tags=["ids"])


@hosts_router.post("/{host_id}/ids/rules-update")
async def rules_update(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Load the rules of this firewall now (also: of the partner of a pair, whose Suricata sync copies settings but no rule files). Observed once afterwards; never reverted."""
    return await ids_rules_update_service.rules_update(db, await _host(db, host_id))
