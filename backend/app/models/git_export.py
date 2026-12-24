"""Git export of the backups (1.47, A-11, migration 0063): the one settings row and the state per firewall.

Credentials (access token, SSH key) and the salt of the secret marks are NOT here: they live on disk like the other secrets of OPNexus
(``notification_secret_store``, names ``git_export_token`` / ``git_export_ssh_key`` / ``git_export_salt``). The columns only say whether one is set.
Errors are stored as short codes (``secret_found``, ``push_auth`` ...), never as the text git printed: that text can carry an address or a credential.
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class GitExportSettings(Base):
    __tablename__ = "git_export_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    remote_url: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    remote_branch: Mapped[str] = mapped_column(String(100), nullable=False, default="main", server_default="main")
    auth_kind: Mapped[str] = mapped_column(String(12), nullable=False, default="none", server_default="none")   # none | token | ssh_key
    auth_user: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    token_set: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    ssh_key_set: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_ok_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_commits: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    last_error: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)           # whole run: git_missing, repo_unavailable
    push_pending: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    last_push_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_push_error: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)      # push_auth, push_rejected, push_network, push_failed, push_unconfigured


class GitExportState(Base):
    """What was last exported of a firewall. The rows go with their firewall."""

    __tablename__ = "git_export_state"

    host_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), primary_key=True)
    last_snapshot_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    last_commit: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    last_commit_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)           # unreadable, secret_found, commit_failed
    commits: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
