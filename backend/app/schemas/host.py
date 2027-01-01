import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.services.firewall_url import validate_base_url


class HostCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    base_url: str = Field(min_length=1, max_length=255)
    api_key: str = Field(min_length=1, max_length=255)
    api_secret: str = Field(min_length=1)
    verify_tls: bool = True
    # Pinned certificate of the firewall (PEM), obtained via POST /hosts/tls-probe.
    tls_ca_pem: str | None = Field(default=None, max_length=32768)
    enabled: bool = True
    cluster_name: str | None = Field(default=None, max_length=120)
    policy_hierarchy_group_id: uuid.UUID | None = None
    # Ask the firewall once with these credentials before saving (the UI and the setup assistant do). Off by default so
    # scripts can still register a firewall that is not reachable yet (behind NAT, tunnel not up).
    verify_connection: bool = False

    @field_validator("base_url")
    @classmethod
    def _base_url_is_safe(cls, value: str) -> str:
        return validate_base_url(value)


class HostCredentials(BaseModel):
    """New API key and secret of an existing host. Both are tried against the firewall before anything is stored."""

    api_key: str = Field(min_length=1, max_length=255)
    api_secret: str = Field(min_length=1, max_length=1024)

    @field_validator("api_key", "api_secret")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value.strip()


class HostConnectionTest(HostCredentials):
    """Address, key and certificate settings of a firewall that is not added yet: tried, never stored."""

    base_url: str = Field(min_length=1, max_length=255)
    verify_tls: bool = True
    tls_ca_pem: str | None = Field(default=None, max_length=32768)

    @field_validator("base_url")
    @classmethod
    def _base_url_is_safe(cls, value: str) -> str:
        return validate_base_url(value)


class ConnectionRight(BaseModel):
    name: str  # name of the privilege in OPNsense
    state: Literal["ok", "missing", "unknown"]


class HostConnectionTestResult(BaseModel):
    reachable: Literal["ok", "failed"]
    certificate: Literal["ok", "unchecked", "failed", "skipped"]
    credentials: Literal["ok", "failed", "unknown", "skipped"]
    rights: list[ConnectionRight]
    reason: Literal["unreachable", "tls", "credentials", "forbidden", "other"] | None
    can_connect: bool


class TlsProbeRequest(BaseModel):
    base_url: str = Field(min_length=1, max_length=255)


class TlsProbeResult(BaseModel):
    pem: str
    sha256: str
    subject: str
    issuer: str
    self_signed: bool
    not_before: datetime
    not_after: datetime
    expired: bool
    san: list[str]


class HostUpdate(BaseModel):
    """Partial update — everything optional, only provided fields change.
    A new API key and secret at the same address go through PUT /hosts/{id}/api-credentials (HostCredentials); here they
    belong to a change of the address."""

    name: str | None = Field(default=None, min_length=1, max_length=120)
    # New address of the firewall, e.g. after its management IP was changed. Another scheme, host, port or path needs
    # api_key and api_secret.
    base_url: str | None = Field(default=None, min_length=1, max_length=255)
    api_key: str | None = Field(default=None, min_length=1, max_length=255)
    api_secret: str | None = Field(default=None, min_length=1, max_length=1024)
    verify_tls: bool | None = None
    tls_ca_pem: str | None = Field(default=None, max_length=32768)
    clear_tls_pin: bool = False
    enabled: bool | None = None
    cluster_name: str | None = Field(default=None, max_length=120)
    clear_cluster_name: bool = False  # explicit flag, since cluster_name=None is ambiguous with "don't touch it"
    policy_hierarchy_group_id: uuid.UUID | None = None
    clear_policy_hierarchy_group_id: bool = False  # same ambiguity as clear_cluster_name above
    expected_version: str | None = Field(default=None, max_length=32)

    @field_validator("base_url")
    @classmethod
    def _base_url_is_safe(cls, value: str | None) -> str | None:
        return validate_base_url(value) if value is not None else None

    @field_validator("api_key", "api_secret")
    @classmethod
    def _not_blank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("must not be blank")
        return value.strip() if value is not None else None

    @model_validator(mode="after")
    def _key_and_secret_together(self):
        if (self.api_key is None) != (self.api_secret is None):
            raise ValueError("api_key and api_secret belong together")
        return self


class HostRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    base_url: str
    verify_tls: bool
    tls_pinned: bool = False
    tls_fingerprint: str | None = None
    enabled: bool
    cluster_name: str | None
    policy_hierarchy_group_id: uuid.UUID | None = None
    created_at: datetime
    status: Literal["online", "offline", "disabled", "unknown"]    # "unknown": the list did not wait for this firewall (no answer yet, no earlier one)
    carp_status: str | None = None
    status_detail: str | None = None
    # CARP maintenance mode of the firewall (the planned handover keeps it on); the host list says "handed over on purpose" with it. From the status snapshot, no extra call.
    carp_maintenance_mode: bool = False
    # Fingerprint of what can be edited (R23): send it back as ``expected_version`` so a save over someone else's change is refused.
    version: str = ""


class LiveRule(BaseModel):
    uuid: str
    description: str
    action: str
    action_label: str
    direction: str
    direction_label: str
    ipprotocol: str | None = None      # inet, inet6 or inet46 ("IPv4+IPv6")
    interface: str | None
    interface_label: str | None
    protocol: str | None
    protocol_label: str | None
    source_net: str
    source_port: str | None
    destination_net: str
    destination_port: str | None
    enabled: bool
    is_automatic: bool


class FirmwareInfo(BaseModel):
    product_id: str
    product_version: str


class InterfaceOption(BaseModel):
    name: str
    label: str


class AliasOption(BaseModel):
    name: str
    type: str
    description: str
    content: str
    enabled: bool
    managed: bool = False      # OPNexus deploys this alias to the firewall: it is changed on the alias page


class HostBackup(BaseModel):
    id: str
    created_at: datetime
    size: int


CertStatus = Literal["valid", "expiring_soon", "expired", "unknown"]


class HostCertificate(BaseModel):
    uuid: str
    # OPNsense's own cross-references (OpenVPN cert/ca, Trust-Store caref) use
    # this id, not the row UUID.
    refid: str = ""
    descr: str
    common_name: str | None
    issuer: str
    valid_from: datetime | None
    valid_to: datetime | None
    days_until_expiry: int | None
    status: CertStatus
    in_use: bool


class HostCa(BaseModel):
    uuid: str
    refid: str = ""
    descr: str
    common_name: str | None
    valid_from: datetime | None
    valid_to: datetime | None
    days_until_expiry: int | None
    status: CertStatus
