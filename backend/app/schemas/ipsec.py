import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas import _checks
from app.schemas._secrets import blank_secret_is_empty, blank_secret_is_none

IkeVersion = Literal["ike", "ikev1", "ikev2"]


class IpsecTunnelBase(BaseModel):
    description: str = Field(min_length=1, max_length=255)
    local_address: str = Field(min_length=1, max_length=255)
    remote_address: str = Field(min_length=1, max_length=255)
    ike_version: IkeVersion = "ikev2"
    proposal: str = Field(default="default", min_length=1, max_length=128)
    local_identity: str = Field(min_length=1, max_length=255)
    remote_identity: str = Field(default="", max_length=255)
    local_networks: str = Field(min_length=1, max_length=255)
    remote_networks: str = Field(min_length=1, max_length=255)
    esp_proposal: str = Field(default="default", min_length=1, max_length=128)
    enabled: bool = True
    target_host_ids: list[uuid.UUID] = Field(default_factory=list)
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)

    @field_validator("description", "local_address", "remote_address", "local_identity", "local_networks", "remote_networks", "proposal", "esp_proposal")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("Feld darf nicht nur Leerzeichen enthalten")
        return value.strip()


class _IpsecFormChecks(BaseModel):
    """Format checks of the forms (RV9 B1), on the Create/Edit bodies only: the Read side still loads a draft stored before them."""

    @field_validator("local_address", check_fields=False)
    @classmethod
    def valid_local_address(cls, value):
        if not _checks.address_or_host_ok(value.strip()):
            raise ValueError("Lokale Adresse: Bitte eine IP-Adresse oder einen Hostnamen eintragen")
        return value

    @field_validator("remote_address", check_fields=False)
    @classmethod
    def valid_remote_address(cls, value):
        if not _checks.address_or_host_ok(value.strip()):
            raise ValueError("Remote-Adresse: Bitte eine IP-Adresse oder einen Hostnamen eintragen")
        return value

    @field_validator("local_networks", check_fields=False)
    @classmethod
    def valid_local_networks(cls, value):
        if not _checks.ip_or_cidr_list_ok(value.strip()):
            raise ValueError("Lokales Netz: Bitte eine IP-Adresse oder ein Netz eintragen, z. B. 192.0.2.0/24 (mehrere mit Komma getrennt)")
        return value

    @field_validator("remote_networks", check_fields=False)
    @classmethod
    def valid_remote_networks(cls, value):
        if not _checks.ip_or_cidr_list_ok(value.strip()):
            raise ValueError("Remote-Netz: Bitte eine IP-Adresse oder ein Netz eintragen, z. B. 192.0.2.0/24 (mehrere mit Komma getrennt)")
        return value


class IpsecTunnelCreate(_IpsecFormChecks, IpsecTunnelBase):
    # Required on create — a PSK tunnel with no key is pointless, even
    # though OPNsense's own model doesn't mark preSharedKey.Key required.
    pre_shared_key: str = Field(min_length=1, max_length=512)

    _blank_psk = field_validator("pre_shared_key", mode="before")(blank_secret_is_empty)      # RV7 B2: only blanks = no key


class IpsecTunnelEdit(_IpsecFormChecks, IpsecTunnelBase):
    expected_updated_at: datetime
    # Optional on edit: omitted (None) keeps the previously stored secret
    # unchanged, mirroring NotificationSettingsUpdate's smtp_password/
    # webhook_signing_secret pattern — the secret is write-only and never
    # sent back to the client, so the edit form can't "already have it".
    pre_shared_key: str | None = Field(default=None, min_length=1, max_length=512)

    _blank_psk = field_validator("pre_shared_key", mode="before")(blank_secret_is_none)


class IpsecDeploymentResult(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    host_id: uuid.UUID
    host_name: str
    status: Literal["success", "error"]
    message: str | None = None


class IpsecTunnelRead(IpsecTunnelBase):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    pre_shared_key_set: bool
    created_at: datetime
    updated_at: datetime
    effective_host_ids: list[uuid.UUID] = Field(default_factory=list)
    workflow_state: Literal["attention", "cleanup", "unassigned", "disabled", "draft", "synced"]
    workflow_counts: dict[str, int]
    deployments: list[IpsecDeploymentResult]


class IpsecDeployApproval(BaseModel):
    preview_token: str = Field(min_length=64, max_length=64)
    # "I know this may cut the way OPNexus reaches the firewall" (R12, services/vpn_management_guard.py): a VPN has no way back
    acknowledge_management_risk: bool = False
