from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class PermissionRead(BaseModel):
    name: str
    area: str
    tier: str
    secret: bool
    admin_only: bool


class RoleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    key: str
    name: str
    description: str
    builtin: bool
    permissions: list[str]
    accounts: int = 0
    sso_groups: int = 0
    updated_at: datetime | None = None
    updated_by: str = ""


class RoleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=300)
    permissions: list[str] = Field(default_factory=list, max_length=100)
    # The stable key (lowercase letters, digits, dashes). Left out, it is made from the name.
    key: str | None = Field(default=None, max_length=40)


class RoleUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=300)
    permissions: list[str] = Field(default_factory=list, max_length=100)
