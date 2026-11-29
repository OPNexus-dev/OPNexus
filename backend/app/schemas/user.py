import uuid
from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class UserRole(str, Enum):
    admin = "admin"
    # Rolls out and operates (rules, NAT, VPN, maintenance, tokens of its own) but cannot
    # change who may access OPNexus or where it sends data (users, settings, hosts).
    operator = "operator"
    read_only = "read_only"


ROLE_KEY = Field(min_length=2, max_length=40, pattern=r"^[a-z0-9_-]+$")   # a built-in role or the key of a custom one (checked against the roles in the router)


class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=10, max_length=1024)
    # Defaults to the least-privileged role — an admin has to explicitly
    # opt a new account into write access rather than it happening by
    # omission.
    role: str = Field(default=UserRole.read_only.value, min_length=2, max_length=40, pattern=r"^[a-z0-9_-]+$")


class UserRoleUpdate(BaseModel):
    role: str = Field(min_length=2, max_length=40, pattern=r"^[a-z0-9_-]+$")


class UserPasswordReset(BaseModel):
    new_password: str = Field(min_length=10, max_length=1024)


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str
    role: str
    created_at: datetime
    last_login_at: datetime | None
    totp_enabled: bool = False
    auth_source: str = "local"
