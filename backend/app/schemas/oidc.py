from pydantic import BaseModel, ConfigDict, Field, field_validator


class RoleMapping(BaseModel):
    """"People in this identity-provider group get this role." The rows are tried top down; the first match wins."""
    group: str = Field(min_length=1, max_length=255)
    role: str = Field(min_length=2, max_length=40, pattern=r"^[a-z0-9_-]+$")


class OidcSettingsRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    role_mappings: list[RoleMapping] = Field(default_factory=list)

    @field_validator("role_mappings", mode="before")
    @classmethod
    def _from_pairs(cls, value):
        return [{"group": g, "role": r} if isinstance(g, str) and isinstance(r, str) else g for g, r in value] if value and isinstance(value[0], tuple) else value

    enabled: bool
    display_name: str
    issuer: str | None
    client_id: str | None
    client_secret_set: bool
    scopes: str
    groups_claim: str
    admin_group: str | None
    operator_group: str | None
    read_only_group: str | None
    version: str = ""      # R23: send it back as ``expected_version``; filled by the router


class OidcSettingsUpdate(BaseModel):
    """Partial update; the client secret is write-only (set it or clear it)."""

    enabled: bool | None = None
    display_name: str | None = Field(default=None, min_length=1, max_length=60)
    issuer: str | None = Field(default=None, max_length=500)
    client_id: str | None = Field(default=None, max_length=255)
    client_secret: str | None = Field(default=None, min_length=1, max_length=512)
    clear_client_secret: bool = False
    scopes: str | None = Field(default=None, min_length=1, max_length=255)
    groups_claim: str | None = Field(default=None, min_length=1, max_length=64)
    admin_group: str | None = Field(default=None, max_length=255)       # the old three fields still work when no list is sent
    operator_group: str | None = Field(default=None, max_length=255)
    read_only_group: str | None = Field(default=None, max_length=255)
    role_mappings: list[RoleMapping] | None = Field(default=None, max_length=50)
    expected_version: str | None = Field(default=None, max_length=32)   # R23: the ``version`` of the settings this editor was filled from

    @field_validator("issuer")
    @classmethod
    def https_only(cls, value):
        if value and not value.startswith("https://"):
            raise ValueError("issuer must be an https:// URL")
        return value.strip().rstrip("/") if value else value
