import uuid
from datetime import datetime, timezone
from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base

class UserPreferences(Base):
    __tablename__ = "user_preferences"
    user_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey('admin_users.id',ondelete='CASCADE'), primary_key=True)
    theme: Mapped[str] = mapped_column(String(10), default='system')
    # NULL = never chosen: the UI then follows the browser language (German browser -> de, otherwise en).
    language: Mapped[str | None] = mapped_column(String(5), nullable=True)
    # Set once the user finished or dismissed the first-run setup assistant
    # (frontend /setup); it is then no longer offered automatically.
    setup_done: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default='false')
    # 1.47 (A-15): the account's own dashboard layout, a small JSON {"v": 1, "tiles": [...], "cards": [...]} of the keys that are shown (what is missing is off).
    # NULL = never customized (or "restore default"): the account then follows the default of its role, the default for everybody, or the factory layout.
    dashboard_layout: Mapped[dict | None] = mapped_column(JSON(none_as_null=True), nullable=True)


class DashboardLayoutDefault(Base):
    """A default layout an administrator set for a role (``role:<key>``) or for everybody (``global``); no foreign key, built-in roles have no row in ``roles``."""
    __tablename__ = "dashboard_layout_defaults"
    scope: Mapped[str] = mapped_column(String(48), primary_key=True)
    layout: Mapped[dict] = mapped_column(JSON, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_by: Mapped[str] = mapped_column(String(150), nullable=False, default="")
