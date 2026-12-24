"""What an account may do (R29): the permissions of a role, custom roles, and the rules that keep them from being abused.

Built-in roles live in code (permissions.builtin_permissions); custom roles are rows (models/role.py). Everything that makes a
role or hands one out checks it against what the person doing it holds themselves: nobody can give more than they have.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.errors import ErrorCode, api_error
from app.models.preferences import DashboardLayoutDefault
from app.models.role import OidcRoleMapping, Role
from app.models.user import AdminUser
from app.schemas.role import role_version
from app.services import edit_version

KEY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]\Z")
MAX_NAME = 80
MAX_DESCRIPTION = 300


async def operators_may_deploy(db: AsyncSession) -> bool:
    from app.routers import governance
    return bool((await governance.get_settings(db)).operators_may_deploy)


async def role_permissions(db: AsyncSession, role_key: str, *, may_deploy: bool | None = None) -> frozenset[str]:
    """The permissions of a role. An unknown key (a role that was removed behind the account's back) holds nothing."""
    if role_key in permissions.BUILTIN_ROLES:
        if role_key == "operator" and may_deploy is None:
            may_deploy = await operators_may_deploy(db)
        return permissions.builtin_permissions(role_key, operators_may_deploy=True if may_deploy is None else may_deploy)
    row = await db.get(Role, role_key)
    if row is None:
        return frozenset()
    return frozenset(row.permissions or ()) & permissions.ALL


def role_label(role_key: str, row: Role | None = None) -> str:
    return row.name if row is not None else role_key


async def list_roles(db: AsyncSession) -> list[dict]:
    """Every role with what it holds and how many accounts and SSO rows use it (built-in first)."""
    may_deploy = await operators_may_deploy(db)
    counts = dict((await db.execute(select(AdminUser.role, func.count()).group_by(AdminUser.role))).all())
    mapped = dict((await db.execute(select(OidcRoleMapping.role_key, func.count()).group_by(OidcRoleMapping.role_key))).all())
    out = [{"key": key, "name": key, "description": "", "builtin": True,
            "permissions": sorted(permissions.builtin_permissions(key, operators_may_deploy=may_deploy if key == "operator" else True)),
            "accounts": counts.get(key, 0), "sso_groups": mapped.get(key, 0), "updated_at": None, "updated_by": ""}
           for key in permissions.BUILTIN_ROLES]
    for row in (await db.scalars(select(Role).order_by(Role.name))).all():
        out.append({"key": row.key, "name": row.name, "description": row.description, "builtin": False,
                    "permissions": sorted(set(row.permissions or ()) & permissions.ALL), "accounts": counts.get(row.key, 0),
                    "sso_groups": mapped.get(row.key, 0), "updated_at": row.updated_at, "updated_by": row.updated_by})
    return out


def _check_permissions(requested: list[str], held: frozenset[str] | None) -> list[str]:
    """``held`` None: only the names are checked (the caller checks what is new)."""
    names = sorted(set(requested))
    unknown = [n for n in names if n not in permissions.BY_NAME]
    if unknown:
        raise api_error(422, ErrorCode.ROLE_PERMISSION_UNKNOWN, permissions=", ".join(unknown))
    beyond = [n for n in names if held is not None and n not in held]
    if beyond:
        # Nobody makes a role (or changes one) that does more than they may do themselves.
        raise api_error(403, ErrorCode.ROLE_PERMISSION_NOT_YOURS, permissions=", ".join(beyond))
    return names


def _check_text(name: str, description: str) -> tuple[str, str]:
    name, description = name.strip(), description.strip()
    if not name or len(name) > MAX_NAME or len(description) > MAX_DESCRIPTION:
        raise api_error(422, ErrorCode.ROLE_INVALID, field="name" if not name or len(name) > MAX_NAME else "description")
    return name, description


async def create_role(db: AsyncSession, *, key: str, name: str, description: str, requested: list[str], held: frozenset[str], actor: str) -> Role:
    name, description = _check_text(name, description)
    if name.lower() in permissions.BUILTIN_ROLES:
        raise api_error(409, ErrorCode.ROLE_EXISTS)          # a name the built-in roles use (also when the key is made from it)
    if not KEY_RE.match(key) or key in permissions.BUILTIN_ROLES or "--" in key:
        raise api_error(422, ErrorCode.ROLE_INVALID, field="key")
    names = _check_permissions(requested, held)
    if await db.get(Role, key) is not None or await db.scalar(select(Role.key).where(func.lower(Role.name) == name.lower())) is not None \
            or name.lower() in permissions.BUILTIN_ROLES:
        raise api_error(409, ErrorCode.ROLE_EXISTS)
    row = Role(key=key, name=name, description=description, permissions=names, updated_by=actor[:150])
    db.add(row)
    return row


async def update_role(db: AsyncSession, key: str, *, name: str, description: str, requested: list[str], held: frozenset[str], actor: str,
                      expected_version: str | None = None) -> tuple[Role, list[str]]:
    """Returns the role and the permissions it held before (for the audit entry)."""
    if key in permissions.BUILTIN_ROLES:
        raise api_error(409, ErrorCode.ROLE_BUILTIN)
    row = await db.get(Role, key)
    if row is None:
        raise api_error(404, ErrorCode.ROLE_NOT_FOUND)
    await edit_version.check(db, expected_version, role_version(row.name, row.description, sorted(set(row.permissions or ()) & permissions.ALL)),
                             "role", row.key, by=row.updated_by, at=row.updated_at)
    name, description = _check_text(name, description)
    before = sorted(set(row.permissions or ()) & permissions.ALL)
    _check_permissions(before, held)    # a role that holds more than the editor is not theirs to change (or to strip down)
    names = _check_permissions(requested, None)
    kept = [n for n in names if n in before]
    added = [n for n in names if n not in before]
    _check_permissions(added, held)
    if await db.scalar(select(Role.key).where(func.lower(Role.name) == name.lower(), Role.key != key)) is not None or name.lower() in permissions.BUILTIN_ROLES:
        raise api_error(409, ErrorCode.ROLE_EXISTS)
    row.name, row.description, row.permissions, row.updated_by = name, description, sorted(set(kept) | set(added)), actor[:150]
    row.updated_at = datetime.now(timezone.utc)
    return row, before


async def delete_role(db: AsyncSession, key: str, held: frozenset[str]) -> Role:
    if key in permissions.BUILTIN_ROLES:
        raise api_error(409, ErrorCode.ROLE_BUILTIN)
    row = await db.get(Role, key)
    if row is None:
        raise api_error(404, ErrorCode.ROLE_NOT_FOUND)
    _check_permissions(sorted(set(row.permissions or ()) & permissions.ALL), held)
    accounts = await db.scalar(select(func.count()).select_from(AdminUser).where(AdminUser.role == key)) or 0
    sso = await db.scalar(select(func.count()).select_from(OidcRoleMapping).where(OidcRoleMapping.role_key == key)) or 0
    if accounts or sso:
        raise api_error(409, ErrorCode.ROLE_IN_USE, accounts=accounts, sso_groups=sso)
    await db.delete(row)
    await db.execute(delete(DashboardLayoutDefault).where(DashboardLayoutDefault.scope == f"role:{key}"))     # the dashboard default of the role goes with it (A-15)
    return row


async def ensure_role_assignable(db: AsyncSession, role_key: str, held: frozenset[str]) -> None:
    """A role may be given to an account only if it exists and does not hold more than the giver does."""
    if role_key in permissions.BUILTIN_ROLES:
        target = permissions.builtin_permissions(role_key, operators_may_deploy=True)
    else:
        row = await db.get(Role, role_key)
        if row is None:
            raise api_error(422, ErrorCode.ROLE_NOT_FOUND)
        target = frozenset(row.permissions or ()) & permissions.ALL
    beyond = sorted(target - held)
    if beyond:
        raise api_error(403, ErrorCode.ROLE_PERMISSION_NOT_YOURS, permissions=", ".join(beyond))


async def ensure_account_manageable(db: AsyncSession, target: AdminUser, held: frozenset[str]) -> None:
    """Resetting, re-roling or deleting an account hands its owner's sign-in to the caller: only for accounts that hold no more
    than the caller does (a helpdesk role with ``users.manage`` must not take over an administrator)."""
    beyond = sorted(await role_permissions(db, target.role) - held)
    if beyond:
        raise api_error(403, ErrorCode.ROLE_PERMISSION_NOT_YOURS, permissions=", ".join(beyond))

