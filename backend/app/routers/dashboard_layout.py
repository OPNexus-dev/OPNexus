"""The layout of the dashboard (1.47, A-15): the own layout of an account and the defaults of the administrators.

    GET    /settings/dashboard                  SELF          the layout that applies to the account: ``{layout, source, role}``
    PUT    /settings/dashboard                  SELF (a)      ``{layout}`` stores the own layout, ``{layout: null}`` restores the default (like the own display settings)
    GET    /settings/dashboard-defaults         settings.view the defaults per scope (``global``, ``role:<key>``), the factory layout and a version
    PUT    /settings/dashboard-defaults/{scope} settings.write  ``{layout, expected_version}``: the default for everybody or for one role (built-in or custom)
    DELETE /settings/dashboard-defaults/{scope} settings.write  removes it (the next step of the precedence applies)

A layout holds no data and no rights, only the keys of what is shown (see ``dashboard_layout_service``). No firewall is touched, so no approval is
needed and the own layout is not audited (a display setting like the theme); a default for others is.
"""
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.preferences import DashboardLayoutDefault
from app.models.role import Role
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.services import audit_service, dashboard_layout_service as service, edit_version

router = APIRouter(prefix="/settings", tags=["settings"])


class OwnLayout(BaseModel):
    layout: Any = Field(...)      # required: ``null`` is "restore default", a missing field is a mistake; what it holds is checked by the service (field and reason)


class DefaultLayout(BaseModel):
    layout: Any = Field(...)
    expected_version: str | None = Field(default=None, max_length=32)   # R23: the ``version`` the editor was filled from


@router.get("/dashboard")
async def read_own(user: AdminUser = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await service.effective(db, user)


@router.put("/dashboard")
async def write_own(payload: OwnLayout, user: AdminUser = Depends(current_user), db: AsyncSession = Depends(get_db)):
    layout = None if payload.layout is None else service.validate_for_write(payload.layout)
    await service.save_own(db, user.id, layout)
    await db.commit()
    return await service.effective(db, user)


async def _defaults(db: AsyncSession) -> dict:
    rows = (await db.scalars(select(DashboardLayoutDefault).order_by(DashboardLayoutDefault.scope))).all()
    return {
        "defaults": [{"scope": r.scope, "layout": service.read_stored(r.layout) or service.factory(), "updated_by": r.updated_by,
                      "updated_at": r.updated_at.isoformat() if r.updated_at else None} for r in rows],
        "factory": service.factory(),
        "version": service.defaults_version(rows),
    }


@router.get("/dashboard-defaults")
async def read_defaults(db: AsyncSession = Depends(get_db)):
    return await _defaults(db)


async def _check_role(db: AsyncSession, scope: str) -> None:
    if scope == "global":
        return
    key = scope.split(":", 1)[1]
    if key not in permissions.BUILTIN_ROLES and await db.get(Role, key) is None:
        raise api_error(422, ErrorCode.DASHBOARD_LAYOUT_INVALID, field="scope", reason="unknown_role")


@router.put("/dashboard-defaults/{scope}")
async def write_default(scope: str, payload: DefaultLayout, user: AdminUser = Depends(current_user), db: AsyncSession = Depends(get_db)):
    service.check_scope(scope)
    await _check_role(db, scope)
    layout = service.validate_for_write(payload.layout)
    rows = (await db.scalars(select(DashboardLayoutDefault))).all()
    await edit_version.check(db, payload.expected_version, service.defaults_version(rows), "settings", scope, actions=("dashboard_default", "dashboard_default_removed"))
    row = next((r for r in rows if r.scope == scope), None)
    if row is None:
        db.add(DashboardLayoutDefault(scope=scope, layout=layout, updated_by=user.username, updated_at=datetime.now(timezone.utc)))
    else:
        row.layout, row.updated_by, row.updated_at = layout, user.username, datetime.now(timezone.utc)
    db.add(audit_service.make_event(kind="settings", action="dashboard_default", status="accepted", entity_id=scope,
                                    details={"scope": scope, "tiles": layout["tiles"], "cards": layout["cards"]}))
    await db.commit()
    return await _defaults(db)


@router.delete("/dashboard-defaults/{scope}")
async def delete_default(scope: str, user: AdminUser = Depends(current_user), db: AsyncSession = Depends(get_db)):
    service.check_scope(scope)
    row = await db.get(DashboardLayoutDefault, scope)
    if row is not None:
        await db.delete(row)
        db.add(audit_service.make_event(kind="settings", action="dashboard_default_removed", status="accepted", entity_id=scope, details={"scope": scope}))
        await db.commit()
    return await _defaults(db)
