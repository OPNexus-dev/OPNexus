"""Firewall groups as central objects (1.47, B-2a): the groups ON the firewalls (``auth/group``), not the groups of OPNexus (``/api/groups``).

Everything that writes to a firewall (deploy, remove, confirm, take back) goes through ``fw_account_deploy_service``: the guard checks every target before the first
write, the change has a confirmation window and a way back. Reading the list needs ``hosts.accounts`` (personal data), changing a draft ``accounts.write``, rolling
out ``accounts.deploy`` (administrators). Nothing here ever carries a secret."""
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.fw_account import FwAccount, FwGroup, FwGroupRevision, fw_account_groups
from app.routers import fw_account_routes as shared
from app.schemas.fw_account import FwDeploy, FwGroupCreate, FwGroupEdit, FwGroupRead, FwRemove
from app.services import approval_gate, fw_account_deploy_service as engine, fw_account_service as svc, fw_account_store as store
from app.services.policy_service import ensure_editable, policy_lock

router = APIRouter(prefix="/fw-groups", tags=["fw-groups"])


async def _member_counts(db: AsyncSession) -> dict[uuid.UUID, int]:
    rows = (await db.execute(select(fw_account_groups.c.group_id, func.count()).group_by(fw_account_groups.c.group_id))).all()
    return {group_id: count for group_id, count in rows}


@router.get("", response_model=list[FwGroupRead])
async def list_groups(db: AsyncSession = Depends(get_db)):
    groups = (await db.execute(select(FwGroup).options(*store.group_options()).order_by(func.lower(FwGroup.name)))).scalars().unique().all()
    counts = await _member_counts(db)
    return [store.group_to_read(g, counts.get(g.id, 0)) for g in groups]


@router.post("", response_model=FwGroupRead, status_code=201)
async def create_group(payload: FwGroupCreate, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    fields = svc.check_group_input(payload)
    if await store.name_taken(db, FwGroup, FwGroup.name, payload.name):
        raise api_error(409, ErrorCode.ACCOUNTS_GROUP_NAME_EXISTS)
    hosts, groups = await store.resolve_targets(db, payload)
    group = FwGroup(**fields, targets=hosts, groups=groups)
    db.add(group)
    await db.flush()
    svc.group_revision(db, group, "created")
    await db.commit()
    return store.group_to_read(await store.load_group(db, group.id))


@router.put("/{group_id}", response_model=FwGroupRead)
async def edit_group(group_id: uuid.UUID, payload: FwGroupEdit, db: AsyncSession = Depends(get_db)):
    group = await store.load_group(db, group_id)
    ensure_editable(group)
    if group.updated_at != payload.expected_updated_at:
        raise api_error(409, ErrorCode.EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87)
    fields = svc.check_group_input(payload)
    if fields["name"] != group.name and group.deployments:
        raise api_error(422, ErrorCode.ACCOUNTS_INPUT_INVALID, field="name")            # the name is the identity on the firewalls: a rename would orphan them
    if await store.name_taken(db, FwGroup, FwGroup.name, payload.name, group.id):
        raise api_error(409, ErrorCode.ACCOUNTS_GROUP_NAME_EXISTS)
    hosts, groups = await store.resolve_targets(db, payload)
    if not await db.scalar(select(FwGroupRevision.id).where(FwGroupRevision.group_id == group.id).limit(1)):
        svc.group_revision(db, group, "before first edit")
    for name in ("name", "description", "privileges", "source_networks"):
        setattr(group, name, fields[name])
    group.targets, group.groups = hosts, groups
    group.updated_at = datetime.now(timezone.utc)
    svc.group_revision(db, group, "draft saved")
    await db.commit()
    return store.group_to_read(await store.load_group(db, group.id))


@router.delete("/{group_id}", status_code=204)
async def delete_group(group_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Deletes the DRAFT. A group that is still on a firewall is taken off first (``ensure`` absent and a rollout): the record never disappears while a firewall has it."""
    group = await store.load_group(db, group_id)
    if group.deployments:
        raise api_error(409, ErrorCode.ACCOUNTS_STILL_DEPLOYED, count=len(group.deployments))
    count = await db.scalar(select(func.count()).select_from(fw_account_groups).where(fw_account_groups.c.group_id == group.id))
    if count:
        raise api_error(409, ErrorCode.ACCOUNTS_GROUP_IN_USE, count=count)
    await db.delete(group)
    await db.commit()


@router.post("/{group_id}/ensure", response_model=FwGroupRead)
async def set_ensure(group_id: uuid.UUID, wanted: str = Body(embed=True), db: AsyncSession = Depends(get_db)):
    """``present`` or ``absent``: the next rollout puts the group on the targets or takes it off them."""
    group = await store.load_group(db, group_id)
    ensure_editable(group)
    if wanted not in ("present", "absent"):
        raise api_error(422, ErrorCode.ACCOUNTS_INPUT_INVALID, field="ensure")
    if wanted == "absent":
        in_use = await db.scalar(select(func.count()).select_from(FwAccount).join(fw_account_groups, fw_account_groups.c.account_id == FwAccount.id)
                                 .where(fw_account_groups.c.group_id == group.id, FwAccount.ensure == "present"))
        if in_use:
            raise api_error(409, ErrorCode.ACCOUNTS_GROUP_IN_USE, count=in_use)
    group.ensure = wanted
    group.updated_at = datetime.now(timezone.utc)
    svc.group_revision(db, group, f"ensure {wanted}")
    await db.commit()
    return store.group_to_read(await store.load_group(db, group.id))


@router.get("/{group_id}/preview")
async def preview_group(group_id: uuid.UUID, host_ids: list[uuid.UUID] | None = Query(default=None), db: AsyncSession = Depends(get_db)):
    return svc.preview(await store.load_group(db, group_id), host_ids)


@router.get("/{group_id}/revisions")
async def list_revisions(group_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await store.load_group(db, group_id)
    rows = (await db.scalars(select(FwGroupRevision).where(FwGroupRevision.group_id == group_id).order_by(FwGroupRevision.created_at.desc(), FwGroupRevision.id))).all()
    return [{"id": r.id, "created_at": r.created_at, "note": r.note, "snapshot": r.snapshot} for r in rows]


@router.get("/{group_id}/target-check")
async def target_check(group_id: uuid.UUID, host_ids: list[uuid.UUID] | None = Query(default=None), db: AsyncSession = Depends(get_db)):
    """Read only, before the click: per firewall what the guard says (blocks, risks, warnings) and what would change. Writes nothing."""
    group = await store.load_group(db, group_id)
    return await shared.target_check(db, group, host_ids)


@router.post("/{group_id}/deploy", response_model=FwGroupRead)
async def deploy(group_id: uuid.UUID, body: FwDeploy = Body(default_factory=FwDeploy), db: AsyncSession = Depends(get_db)):
    group = await store.load_group(db, group_id)
    await approval_gate.enforce("fw_groups.deploy", db, group, payload=body)
    await shared.deploy_accounts(db, group, body)
    return store.group_to_read(await store.load_group(db, group_id))


@router.post("/{group_id}/confirm", response_model=FwGroupRead)
async def confirm(group_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    group = await store.load_group(db, group_id)
    await engine.confirm(db, group)
    return store.group_to_read(await store.load_group(db, group_id))


@router.post("/{group_id}/deployments/{host_id}/remove", status_code=204)
async def remove_previous_target(group_id: uuid.UUID, host_id: uuid.UUID, body: FwRemove, db: AsyncSession = Depends(get_db)):
    group = await store.load_group(db, group_id)
    host = next((d.host for d in group.deployments if d.host_id == host_id), None)
    if host is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    await approval_gate.enforce("fw_groups.remove", db, group, host=host)
    await shared.undeploy_from_host(db, group, host, body)


@router.post("/{group_id}/deployments/{host_id}/retry-rollback", status_code=204)
async def retry_rollback(group_id: uuid.UUID, host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    group = await store.load_group(db, group_id)
    await shared.retry_rollback(db, group, host_id)


@router.post("/{group_id}/deployments/{host_id}/release", status_code=204)
async def release(group_id: uuid.UUID, host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Let go of a firewall: the group stays there as it is, OPNexus stops tracking it on that firewall. Only without an open change."""
    group = await store.load_group(db, group_id)
    if not await engine.release_host(db, group, host_id):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_KLAEREN)
