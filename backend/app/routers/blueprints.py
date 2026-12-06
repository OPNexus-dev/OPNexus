"""Blueprints (R20, docs/DESIGN-BLUEPRINT.md sections 5, 6, 13 and 14): the definition of a blueprint, nothing that touches a firewall.

    GET    /api/blueprints                  policy.read    every blueprint
    POST   /api/blueprints                  policy.write   a blueprint from a name, device groups, one hierarchy group, annotations and options
    GET    /api/blueprints/{id}             policy.read
    PUT    /api/blueprints/{id}             policy.write   with ``expected_version`` (R23)
    DELETE /api/blueprints/{id}             policy.write   not while a run for it is open
    GET    /api/blueprints/{id}/schema      policy.read    the variables and roles derived from the objects, with the annotations

The switch ``blueprints_enabled`` (Settings > Governance, default off) only decides whether the web interface shows blueprints; these
endpoints answer either way (section 15). Every change is audited (kind ``blueprint``).
"""
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.blueprint import Blueprint
from app.models.host import OpnsenseHost
from app.models.policy import DeviceGroup
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.schemas.blueprint import BlueprintRead, BlueprintUpdate, BlueprintWrite
from app.services import audit_service, blueprint_service, edit_version
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/blueprints", tags=["blueprints"])


def _version(row: Blueprint) -> str:
    return blueprint_service.version_of(row)


def _read(row: Blueprint) -> BlueprintRead:
    return BlueprintRead(
        id=row.id, name=row.name, description=row.description, group_ids=[g.id for g in row.groups],
        groups=[{"id": g.id, "name": g.name} for g in row.groups], hierarchy_group_id=row.hierarchy_group_id,
        hierarchy_group_name=row.hierarchy_group.name if row.hierarchy_group else None,
        annotations=row.annotations or {}, options=row.options or {}, created_by=row.created_by,
        created_at=row.created_at, updated_at=row.updated_at, version=_version(row))


async def _get_or_404(db: AsyncSession, blueprint_id: uuid.UUID) -> Blueprint:
    row = await db.get(Blueprint, blueprint_id, populate_existing=True)
    if row is None:
        raise api_error(404, ErrorCode.BLUEPRINT_NOT_FOUND)
    return row


def _facts(row: Blueprint) -> dict:
    """What the audit entry of a change shows."""
    return {"name": row.name, "description": row.description, "groups": sorted(g.name for g in row.groups),
            "hierarchy_group": row.hierarchy_group.name if row.hierarchy_group else None,
            "annotations": sorted((row.annotations or {}).keys()), "options": row.options or {}}


async def _apply(db: AsyncSession, row: Blueprint, payload: BlueprintWrite) -> None:
    other = await db.scalar(select(Blueprint.id).where(Blueprint.name == payload.name))
    if other is not None and other != row.id:
        raise api_error(409, ErrorCode.BLUEPRINT_NAME_TAKEN)
    wanted = list(dict.fromkeys(payload.group_ids))
    groups = list((await db.scalars(select(DeviceGroup).where(DeviceGroup.id.in_(wanted)))).all()) if wanted else []
    if len(groups) != len(wanted):
        raise api_error(422, ErrorCode.BLUEPRINT_INVALID, field="group_ids")
    if payload.hierarchy_group_id is not None and await db.get(PolicyHierarchyGroup, payload.hierarchy_group_id) is None:
        raise api_error(422, ErrorCode.BLUEPRINT_INVALID, field="hierarchy_group_id")
    reference = payload.options.reference_host_id
    if reference is not None and await db.get(OpnsenseHost, reference) is None:
        raise api_error(422, ErrorCode.BLUEPRINT_INVALID, field="options.reference_host_id")
    probes: list[dict] = []
    for probe in payload.options.probes:
        value = {"type": probe.type, "target": probe.target, "port": probe.port}
        if value not in probes:
            probes.append(value)
    row.name, row.description = payload.name, payload.description.strip()
    row.groups = sorted(groups, key=lambda g: g.name)
    row.hierarchy_group_id = payload.hierarchy_group_id
    row.hierarchy_group = await db.get(PolicyHierarchyGroup, payload.hierarchy_group_id) if payload.hierarchy_group_id else None
    row.annotations = blueprint_service.clean_annotations(payload.annotations)
    row.options = {"probes": probes, "reference_host_id": str(reference) if reference else None}
    # A change of the group list alone leaves the row as it is: stamp it, so the edit mark moves with every save (R23).
    row.updated_at = datetime.now(timezone.utc)


@router.get("", response_model=list[BlueprintRead])
async def list_blueprints(db: AsyncSession = Depends(get_db)):
    return [_read(r) for r in (await db.scalars(select(Blueprint).order_by(Blueprint.name))).all()]


@router.post("", response_model=BlueprintRead, status_code=201)
async def create_blueprint(payload: BlueprintWrite, request: Request, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    row = Blueprint(created_by=request.state.user.username, created_at=datetime.now(timezone.utc), groups=[])
    await _apply(db, row, payload)
    db.add(row)
    await db.commit()
    row = await _get_or_404(db, row.id)
    await audit_service.persist(kind="blueprint", action="create", status="success", entity_id=str(row.id), entity_name=row.name,
                                details={"after": _facts(row)})
    return _read(row)


@router.get("/{blueprint_id}", response_model=BlueprintRead)
async def get_blueprint(blueprint_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return _read(await _get_or_404(db, blueprint_id))


@router.put("/{blueprint_id}", response_model=BlueprintRead)
async def update_blueprint(blueprint_id: uuid.UUID, payload: BlueprintUpdate, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    row = await _get_or_404(db, blueprint_id)
    await edit_version.check(db, payload.expected_version, _version(row), "blueprint", str(row.id))
    before = _facts(row)
    await _apply(db, row, payload)
    await db.commit()
    row = await _get_or_404(db, blueprint_id)
    await audit_service.persist(kind="blueprint", action="edit", status="success", entity_id=str(row.id), entity_name=row.name,
                                details={"before": before, "after": _facts(row)})
    return _read(row)


@router.delete("/{blueprint_id}", status_code=204)
async def delete_blueprint(blueprint_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    row = await _get_or_404(db, blueprint_id)
    await blueprint_service.ensure_blueprint_has_no_open_run(db, row.id)
    facts, name = _facts(row), row.name
    await db.delete(row)
    await db.commit()
    await audit_service.persist(kind="blueprint", action="delete", status="success", entity_id=str(blueprint_id), entity_name=name,
                                details={"before": facts})


@router.get("/{blueprint_id}/schema")
async def blueprint_schema(blueprint_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """What a new host of this type needs: the variables and roles that the blueprint's objects use (derived, never stored), with the
    notes of the blueprint and the objects that use each name. No value and no default anywhere."""
    row = await _get_or_404(db, blueprint_id)
    return {**await blueprint_service.derived_schema(db, row), "version": _version(row)}
