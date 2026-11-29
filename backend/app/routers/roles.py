"""Roles and permissions (R29): the catalogue of permissions, the built-in roles and the custom roles an administrator makes.

    GET    /api/permissions       everybody signed in    every permission with its area and tier
    GET    /api/roles             everybody signed in    every role with what it holds and how many accounts use it
    POST   /api/roles             roles.manage           a custom role from a name and a choice of permissions
    PUT    /api/roles/{key}       roles.manage           change its name, description and permissions (built-in roles cannot be changed)
    DELETE /api/roles/{key}       roles.manage           only while no account and no SSO group uses it

Nobody makes or changes a role to hold a permission they do not hold themselves (permission_service). Every change is audited with
the permissions before and after.
"""
import re

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.schemas.role import PermissionRead, RoleCreate, RoleRead, RoleUpdate
from app.services import audit_service, permission_service

router = APIRouter(tags=["roles"])


def _slug(name: str) -> str:
    return re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9]+", "-", name.lower())).strip("-")[:40].strip("-")


def _held(request: Request) -> frozenset[str]:
    return getattr(request.state, "permissions", frozenset())


@router.get("/permissions", response_model=list[PermissionRead])
async def list_permissions():
    return [PermissionRead(name=p.name, area=p.area, tier=p.tier, secret=p.secret, admin_only=p.admin_only) for p in permissions.CATALOGUE]


@router.get("/roles", response_model=list[RoleRead])
async def list_roles(db: AsyncSession = Depends(get_db)):
    return await permission_service.list_roles(db)


async def _read(db: AsyncSession, key: str) -> dict:
    return next(role for role in await permission_service.list_roles(db) if role["key"] == key)


@router.post("/roles", response_model=RoleRead, status_code=201)
async def create_role(payload: RoleCreate, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    key = payload.key if payload.key is not None else _slug(payload.name)
    row = await permission_service.create_role(db, key=key, name=payload.name, description=payload.description,
                                               requested=payload.permissions, held=_held(request), actor=user.username)
    await db.commit()
    await audit_service.persist(kind="role", action="create", status="success", entity_id=row.key, entity_name=row.name,
                                details={"permissions": row.permissions})
    return await _read(db, row.key)


@router.put("/roles/{role_key}", response_model=RoleRead)
async def update_role(role_key: str, payload: RoleUpdate, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row, before = await permission_service.update_role(db, role_key, name=payload.name, description=payload.description,
                                                       requested=payload.permissions, held=_held(request), actor=user.username)
    await db.commit()
    await audit_service.persist(kind="role", action="edit", status="success", entity_id=row.key, entity_name=row.name,
                                details={"permissions_before": before, "permissions": row.permissions})
    return await _read(db, row.key)


@router.delete("/roles/{role_key}", status_code=204)
async def delete_role(role_key: str, request: Request, db: AsyncSession = Depends(get_db)):
    row = await permission_service.delete_role(db, role_key, _held(request))
    name, held = row.name, list(row.permissions or ())
    await db.commit()
    await audit_service.persist(kind="role", action="delete", status="success", entity_id=role_key, entity_name=name, details={"permissions": held})
