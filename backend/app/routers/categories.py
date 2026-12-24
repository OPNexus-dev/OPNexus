import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.category import CategoryDeployment, CategoryRevision, FirewallCategory
from app.models.host import OpnsenseHost
from app.models.policy import DeviceGroup
from app.routers.adopt_routes import add_adopt_routes
from app.schemas.category import CategoryCreate, CategoryEdit, CategoryRead, DeployApproval, DeploymentResult
from app.services import approval_gate, category_service, category_usage_service, checked_deploy
from app.services.category_deploy_service import confirm_category, revert_deployment, undeploy_category, undeploy_from_host
from app.services.category_policy_service import CATEGORY_FIELDS, preview, revision, workflow
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import effective_hosts, ensure_editable, policy_lock

router = APIRouter(prefix="/categories", tags=["categories"])


_load_options = checked_deploy.category_load_options     # the loading lives with the checked deploy (services/checked_deploy.py)
_load_category = checked_deploy.load_category


def _to_read(category: FirewallCategory, hosts: list[OpnsenseHost], deployments: list[CategoryDeployment]) -> CategoryRead:
    hosts_by_id = {host.id: host for host in effective_hosts(category)}
    hosts_by_id.update({d.host_id: d.host for d in deployments if d.host is not None})
    state, counts = workflow(category, deployments)
    return CategoryRead(
        workflow_state=state,
        workflow_counts=counts,
        id=category.id,
        name=category.name,
        color=category.color,
        created_at=category.created_at,
        updated_at=category.updated_at,
        target_host_ids=[host.id for host in category.targets],
        target_group_ids=[g.id for g in category.groups],
        effective_host_ids=[h.id for h in effective_hosts(category)],
        deployments=[
            DeploymentResult(
                host_id=d.host_id,
                host_name=hosts_by_id[d.host_id].name if d.host_id in hosts_by_id else "?",
                status=d.status,
                message=d.message,
                revert_deadline=d.revert_deadline,
            )
            for d in deployments
        ],
    )


add_adopt_routes(router, kind="category", model=FirewallCategory, load_options=_load_options, to_read=_to_read, read_model=CategoryRead)


async def resolve_targets(db, payload):
    hosts = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_(payload.target_host_ids)))).all())
    groups = list((await db.scalars(select(DeviceGroup).where(DeviceGroup.id.in_(payload.target_group_ids)).options(selectinload(DeviceGroup.hosts)))).all())
    if len(hosts) != len(set(payload.target_host_ids)) or len(groups) != len(set(payload.target_group_ids)):
        raise api_error(400, ErrorCode.EIN_ODER_MEHRERE_ZIELE_WURDEN_NICHT_GEFUNDEN)
    return hosts, groups


async def _name_taken(db: AsyncSession, name: str, own_id: uuid.UUID | None = None) -> bool:
    """Names are compared without regard to case (two categories that differ only in case would confuse on the firewall)."""
    query = select(FirewallCategory.id).where(func.lower(FirewallCategory.name) == name.lower())
    if own_id is not None:
        query = query.where(FirewallCategory.id != own_id)
    return await db.scalar(query.limit(1)) is not None


@router.get("", response_model=list[CategoryRead])
async def list_categories(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FirewallCategory).options(*_load_options()).order_by(func.lower(FirewallCategory.name)))
    categories = result.scalars().unique().all()
    return [_to_read(category, category.targets, category.deployments) for category in categories]


@router.post("", response_model=CategoryRead, status_code=201)
async def create_category(payload: CategoryCreate, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    if await _name_taken(db, payload.name):
        raise api_error(409, ErrorCode.CATEGORY_NAME_EXISTS)
    hosts, groups = await resolve_targets(db, payload)
    category = FirewallCategory(name=payload.name, color=payload.color, targets=hosts, groups=groups)
    db.add(category)
    await db.flush()
    revision(db, category, "Kategorie angelegt")
    await db.commit()
    return _to_read(category, hosts, [])


@router.put("/{category_id}", response_model=CategoryRead)
async def edit_category(category_id: uuid.UUID, payload: CategoryEdit, db: AsyncSession = Depends(get_db)):
    category = await _load_category(db, category_id)
    ensure_editable(category)
    if category.updated_at != payload.expected_updated_at:
        raise api_error(409, ErrorCode.EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87)
    if await _name_taken(db, payload.name, category.id):
        raise api_error(409, ErrorCode.CATEGORY_NAME_EXISTS)
    hosts, groups = await resolve_targets(db, payload)
    if not await db.scalar(select(CategoryRevision.id).where(CategoryRevision.category_id == category.id).limit(1)):
        revision(db, category, "Vor erster Bearbeitung")
    for field in CATEGORY_FIELDS:
        setattr(category, field, getattr(payload, field))
    category.targets, category.groups = hosts, groups
    category.updated_at = datetime.now(timezone.utc)
    revision(db, category, "Entwurf gespeichert")
    await db.commit()
    return _to_read(category, hosts, category.deployments)


@router.delete("/{category_id}", status_code=204)
async def delete_category(category_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    category = await _load_category(db, category_id)
    await approval_gate.enforce("categories.delete", db, category)
    if any(d.status in ("pending", "revert_failed") for d in category.deployments):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_KLAEREN)
    used = await category_usage_service.usage(db, category)
    if used["total"]:
        names = ", ".join(i["name"] for i in used["items"][:5]) + (" …" if used["total"] > 5 else "")
        raise api_error(409, ErrorCode.CATEGORY_STILL_USED, count=used["total"], names=names)
    pending = await category_usage_service.open_references(db, category)     # an open deployment of a rule/alias that still names it (its rollback needs it)
    if pending:
        raise api_error(409, ErrorCode.CATEGORY_STILL_USED, count=len(pending), names=", ".join(pending[:5]) + (" …" if len(pending) > 5 else ""))
    try:
        await undeploy_category(db, category)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)) from exc
    await db.refresh(category, attribute_names=["deployments"])
    await db.delete(category)
    await db.commit()


@router.get("/{category_id}/preview")
async def preview_category(category_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return preview(await _load_category(db, category_id))


@router.get("/{category_id}/revisions")
async def list_revisions(category_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await _load_category(db, category_id)
    rows = (await db.scalars(select(CategoryRevision).where(CategoryRevision.category_id == category_id).order_by(CategoryRevision.created_at.desc(), CategoryRevision.id))).all()
    return [{"id": r.id, "created_at": r.created_at, "note": r.note, "snapshot": r.snapshot} for r in rows]


@router.get("/{category_id}/usage")
async def category_usage(category_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Which centrally managed rules and aliases carry this category (database only, writes nothing)."""
    return await category_usage_service.usage(db, await _load_category(db, category_id))


@router.get("/{category_id}/target-check")
async def category_target_check(category_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Read-only, before the click: may the API user use categories, does a category of this name exist already (it is taken over), does a target only
    receive the HA sync item "Firewall Categories". Reads the firewalls, writes nothing; codes with parameters."""
    category = await _load_category(db, category_id)
    hosts = [h for h in effective_hosts(category) if h.enabled]
    return await category_service.target_check(db, category, hosts)


@router.post("/{category_id}/deploy", response_model=CategoryRead)
async def deploy(category_id: uuid.UUID, approval: DeployApproval | None = Body(default=None), db: AsyncSession = Depends(get_db)):
    async def gate(category) -> None:
        await approval_gate.enforce("categories.deploy", db, category)
    done = await checked_deploy.deploy_checked(db, checked_deploy.CATEGORY, category_id, preview_token=approval.preview_token if approval else None,
                                               gate=gate)
    return _to_read(done.entity, done.hosts, done.entity.deployments)


@router.post("/{category_id}/confirm", response_model=CategoryRead)
async def confirm(category_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    category = await _load_category(db, category_id)
    await confirm_category(db, category)
    return _to_read(category, category.targets, category.deployments)


@router.post("/{category_id}/deployments/{host_id}/remove", status_code=204)
async def remove_previous_target(category_id: uuid.UUID, host_id: uuid.UUID, approval: DeployApproval, db: AsyncSession = Depends(get_db)):
    category = await _load_category(db, category_id)
    plan = preview(category)
    if approval.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.ZIELE_ODER_DEPLOYMENT_WURDEN_GEAENDERT_VORSCHAU_AKTUALISIEREN)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host_id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    if not entry["can_remove"]:
        raise api_error(409, ErrorCode.NUR_FRUEHERE_AKTIVE_ZIELE_OHNE_OFFENEN_ROLLBACK_KOENNEN_06DE0ADB)
    deployment = next(d for d in category.deployments if d.host_id == host_id)
    await approval_gate.enforce("categories.remove", db, category, host=deployment.host)
    from app.services.host_maintenance_service import ensure_no_open_cleanup
    await ensure_no_open_cleanup(db, [deployment.host])  # a rule cleanup (1.31) owns the firewall: no other writes
    try:
        await undeploy_from_host(db, deployment, deployment.host)
    except OpnsenseAPIError as exc:
        deployment.status = "error"
        deployment.message = str(exc)
        await db.commit()
        raise api_error(502, ErrorCode.ENTFERNEN_FEHLGESCHLAGEN_DIE_ZUORDNUNG_BLEIBT_FUER_EINEN_NEUEN_4CF90E4C) from exc
    await db.delete(deployment)
    await db.commit()


@router.post("/{category_id}/deployments/{host_id}/retry-rollback", status_code=204)
async def retry_rollback(category_id: uuid.UUID, host_id: uuid.UUID, approval: DeployApproval, db: AsyncSession = Depends(get_db)):
    category = await _load_category(db, category_id)
    plan = preview(category)
    if approval.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.DEPLOYMENT_WURDE_GEAENDERT_VORSCHAU_AKTUALISIEREN)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host_id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    if not entry["can_retry_rollback"]:
        raise api_error(409, ErrorCode.FUER_DIESES_ZIEL_LIEGT_KEIN_WIEDERHOLBARER_ROLLBACK_VOR)
    deployment = next(d for d in category.deployments if d.host_id == host_id)
    reverted = await revert_deployment(db, deployment)
    await db.commit()
    if not reverted:
        raise api_error(502, ErrorCode.ROLLBACK_ERNEUT_FEHLGESCHLAGEN_PRUEFE_DIE_ERREICHBARKEIT_DER_FIREWALL)


@router.get("/hosts/{host_id}/live")
async def live_categories(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    try:
        return {"categories": await category_service.list_live(host)}
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)) from exc
