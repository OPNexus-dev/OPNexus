from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, computed_field

from app.services import edit_version


class PermissionRead(BaseModel):
    name: str
    area: str
    tier: str
    secret: bool
    admin_only: bool


def role_version(name: str, description: str, permissions: list[str]) -> str:
    """What can be edited on a role: its name, description and permissions (as a set)."""
    return edit_version.version_of(name=name, description=description, permissions=sorted(set(permissions)))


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

    @computed_field
    @property
    def version(self) -> str:
        return role_version(self.name, self.description, self.permissions)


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
    expected_version: str | None = Field(default=None, max_length=32)   # R23: the ``version`` of the role this editor was filled from
