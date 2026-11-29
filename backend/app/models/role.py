"""Custom roles (R29) and the OIDC group -> role mapping.

The three built-in roles (admin, operator, read_only) are not stored: their permissions are defined in code
(permissions.builtin_permissions), so an update that adds a permission puts it in the right built-in roles. Only roles an
administrator made are rows here. ``admin_users.role`` holds the key of either kind.
"""
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Role(Base):
    __tablename__ = "roles"

    key: Mapped[str] = mapped_column(String(40), primary_key=True)              # lowercase letters, digits and dashes; never changes
    name: Mapped[str] = mapped_column(String(80), unique=True)
    description: Mapped[str] = mapped_column(String(300), default="")
    permissions: Mapped[list] = mapped_column(JSON, default=list)               # names from permissions.CATALOGUE
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)
    updated_by: Mapped[str] = mapped_column(String(150), default="")


class OidcRoleMapping(Base):
    """One row of "this identity-provider group gets this role". The first row (by position) whose group the person is in wins."""
    __tablename__ = "oidc_role_mappings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    position: Mapped[int] = mapped_column(Integer, index=True)
    group: Mapped[str] = mapped_column(String(255))
    role_key: Mapped[str] = mapped_column(String(40))
