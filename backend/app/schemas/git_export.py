"""Git export of the backups (1.47, A-11): what the settings page reads and writes. The token and the SSH key are write-only."""
import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

AuthKind = Literal["none", "token", "ssh_key"]


class GitExportHostRead(BaseModel):
    host_id: str
    host_name: str
    last_commit: str | None = None
    last_commit_at: datetime | None = None
    last_run_at: datetime | None = None
    last_error: str | None = None
    commits: int = 0


class GitExportRead(BaseModel):
    enabled: bool
    remote_url: str | None
    remote_branch: str
    auth_kind: AuthKind
    auth_user: str | None
    token_set: bool
    ssh_key_set: bool
    last_run_at: datetime | None
    last_ok_at: datetime | None
    last_commits: int
    last_error: str | None
    push_pending: bool
    last_push_at: datetime | None
    last_push_error: str | None
    git_available: bool
    hosts: list[GitExportHostRead]
    version: str = ""      # R23: send it back as ``expected_version``
    credentials_cleared: bool = False      # this save moved the export to another server: the stored token / SSH key were removed and must be entered again (1.47 review M6)


class GitExportUpdate(BaseModel):
    """Partial update. ``remote_url`` empty = no remote. The token and the SSH key can only be set or cleared, never read."""

    enabled: bool | None = None
    remote_url: str | None = Field(default=None, max_length=300)
    remote_branch: str | None = Field(default=None, max_length=100)
    auth_kind: AuthKind | None = None
    auth_user: str | None = Field(default=None, max_length=100)
    token: str | None = Field(default=None, min_length=1, max_length=512)
    clear_token: bool = False
    ssh_key: str | None = Field(default=None, min_length=1, max_length=8000)
    clear_ssh_key: bool = False
    expected_version: str | None = Field(default=None, max_length=32)

    @field_validator("token")
    @classmethod
    def _token_has_no_space(cls, value):
        if value is not None and not re.fullmatch(r"\S+", value):
            raise ValueError("no whitespace")
        return value

    @field_validator("auth_user")
    @classmethod
    def _user_shape(cls, value):
        if value and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._@+-]{0,99}", value):
            raise ValueError("user name")
        return value

    @field_validator("ssh_key")
    @classmethod
    def _key_shape(cls, value):
        text = (value or "").strip()
        if value is not None and not (text.startswith("-----BEGIN ") and "PRIVATE KEY-----" in text.splitlines()[0] and text.endswith("-----")):
            raise ValueError("not a private key in PEM form")
        return value
