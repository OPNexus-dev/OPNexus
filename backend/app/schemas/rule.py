import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas import _checks
from app.schemas.adopt import LinkTarget
from app.schemas.rule_lifecycle import RuleLifecycleRead
from app.services.rule_family import refuse_icmp6, refuse_literal


class RuleCreate(BaseModel):
    description: str = Field(min_length=1, max_length=255)
    interface: str = Field(min_length=1, max_length=64)
    direction: Literal["in", "out"] = "in"
    ipprotocol: Literal["inet", "inet6", "inet46"] = "inet"
    protocol: str = Field(default="any", min_length=1, max_length=16)
    action: Literal["pass", "block", "reject"] = "pass"
    source_net: str = Field(default="any", min_length=1, max_length=128)
    source_port: str | None = Field(default=None, max_length=32)
    destination_net: str = Field(default="any", min_length=1, max_length=128)
    destination_port: str | None = Field(default=None, max_length=32)
    enabled: bool = True
    log: bool = False
    placement: Literal["end", "top"] = "end"
    target_host_ids: list[uuid.UUID] = Field(default_factory=list)
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    # Categories (1.47, B-1b). None = OPNexus does not manage the categories of this rule (the field is never sent, categories set by hand on the firewall
    # stay); a list - also an empty one, meaning "none" - = OPNexus owns the field.
    category_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)

    @field_validator("description", "interface", "protocol", "source_net", "destination_net")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("Feld darf nicht nur Leerzeichen enthalten")
        return value.strip()

    @field_validator("description", "protocol", "source_net", "source_port", "destination_net", "destination_port")
    @classmethod
    def whole_placeholders(cls, value):
        from app.services.variables_service import refuse_malformed_placeholder
        return refuse_malformed_placeholder(cls, value)

    @field_validator("interface")
    @classmethod
    def interface_or_role(cls, value):
        from app.services.variables_service import validate_interface_field
        return validate_interface_field(value)

    # Format checks of the form (RV9 B1); the Read side (RuleRead) does not carry them, a draft stored before still loads.
    @field_validator("source_net")
    @classmethod
    def valid_source(cls, value):
        if not _checks.net_field_ok(value):
            raise ValueError("Quelle: Erlaubt sind any, ein Alias- oder Schnittstellenname, eine IP-Adresse oder ein Netz wie 192.0.2.0/24")
        return value

    @field_validator("destination_net")
    @classmethod
    def valid_destination(cls, value):
        if not _checks.net_field_ok(value):
            raise ValueError("Ziel: Erlaubt sind any, ein Alias- oder Schnittstellenname, eine IP-Adresse oder ein Netz wie 192.0.2.0/24")
        return value

    _no_literal_for_both_families = field_validator("source_net", "destination_net")(refuse_literal)
    _icmp6_for_ipv6_only = field_validator("protocol")(refuse_icmp6)

    @field_validator("source_port")
    @classmethod
    def valid_source_port(cls, value):
        if not _checks.port_field_ok(value):
            raise ValueError("Quellport: Bitte eine Portnummer (1-65535), einen Bereich wie 8000-8100 oder einen Alias-Namen eintragen")
        return value

    @field_validator("destination_port")
    @classmethod
    def valid_destination_port(cls, value):
        if not _checks.port_field_ok(value):
            raise ValueError("Zielport: Bitte eine Portnummer (1-65535), einen Bereich wie 8000-8100 oder einen Alias-Namen eintragen")
        return value


class DeploymentResult(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    host_id: uuid.UUID
    host_name: str
    status: Literal["success", "error", "pending", "reverted", "revert_failed"]
    message: str | None = None
    # Only set while status == "pending" — the client counts down to this
    # and shows the Confirm button until it passes.
    revert_deadline: datetime | None = None


class RuleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    config_key: str
    description: str
    interface: str
    direction: str
    ipprotocol: str
    protocol: str
    action: str
    source_net: str
    source_port: str | None
    destination_net: str
    destination_port: str | None
    enabled: bool
    log: bool = False
    placement: str = "end"
    created_at: datetime
    updated_at: datetime
    target_host_ids: list[uuid.UUID]
    target_group_ids: list[uuid.UUID] = Field(default_factory=list)
    effective_host_ids: list[uuid.UUID] = Field(default_factory=list)
    categories_managed: bool = False
    category_ids: list[uuid.UUID] = Field(default_factory=list)
    workflow_state: Literal["attention", "pending", "cleanup", "unassigned", "disabled", "draft", "synced"]
    workflow_counts: dict[str, int]
    deployments: list[DeploymentResult]
    # Owner, ticket, review date, expiry (R22): only filled while the rule lifecycle is switched on and the rule has data, else null.
    lifecycle: RuleLifecycleRead | None = None


class RuleAdopted(RuleRead):
    """The answer of "take over a hand-made rule": the rule, and what stays as it is on the firewall (``kept``, e.g. ``["categories"]``)."""

    kept: list[str] = Field(default_factory=list)


class RuleEdit(RuleCreate):
    expected_updated_at: datetime


class DeployApproval(BaseModel):
    preview_token: str = Field(min_length=64, max_length=64)
    # "I know this rule blocks the way OPNexus (or a management source) reaches the firewall" (R11, services/rule_management_guard_service.py)
    acknowledge_management_risk: bool = False
    # Why this goes out now (R4): kept in the audit entries; required when the admin switched "comment required" on.
    comment: str | None = Field(default=None, max_length=500)


# Upper bound of one bulk request: every rule is a full deploy with its own firewall round trips.
BULK_LIMIT = 50


class BulkDeployItem(BaseModel):
    rule_id: uuid.UUID
    preview_token: str = Field(min_length=64, max_length=64)
    acknowledge_management_risk: bool = False


class BulkDeployRequest(BaseModel):
    items: list[BulkDeployItem] = Field(min_length=1, max_length=BULK_LIMIT)
    comment: str | None = Field(default=None, max_length=500)   # one comment for the whole bulk deploy


class BulkDeleteItem(BaseModel):
    rule_id: uuid.UUID
    acknowledge_management_risk: bool = False


class BulkDeleteRequest(BaseModel):
    items: list[BulkDeleteItem] = Field(min_length=1, max_length=BULK_LIMIT)
    keep_on_firewalls: bool = False      # let go of the rules: the central ones go, nothing is sent to a firewall


class BulkDeleteRuleResult(BaseModel):
    rule_id: uuid.UUID
    status: Literal["deleted", "failed"]
    error: dict | None = None


class BulkDeleteResult(BaseModel):
    results: list[BulkDeleteRuleResult]
    deleted: int
    failed: int


class BulkConfirmRequest(BaseModel):
    rule_ids: list[uuid.UUID] = Field(min_length=1, max_length=BULK_LIMIT)


class AdoptRequest(BaseModel):
    host_id: uuid.UUID
    # Link to this existing central rule instead of creating a new one (services/adopt_link_service.py).
    link_to: uuid.UUID | None = None
    rule_uuid: str = Field(min_length=1, max_length=64)
    # Linking a rule whose categories differ: which side counts.
    categories_from: Literal["central", "firewall"] | None = None
    # Store the new central rule with this interface role instead of the identifier (the host must have assigned it to that interface).
    interface_role: str | None = Field(default=None, max_length=40, pattern=r"^IF_[A-Z0-9][A-Z0-9_]{0,36}$")


class UnmanagedRule(BaseModel):
    uuid: str
    description: str
    interface: str
    interface_label: str
    interface_roles: list[str] = Field(default_factory=list)  # roles this host has assigned to that interface
    direction: str
    action: str
    ipprotocol: str = ""
    protocol: str
    source_net: str
    source_port: str
    destination_net: str
    destination_port: str
    enabled: bool
    log: bool
    adoptable: bool
    # The categories the rule carries on the firewall (names), and "categories" in ``kept`` when they cannot be matched to central ones (they then stay as they are).
    categories: list[str] = Field(default_factory=list)
    kept: list[str] = Field(default_factory=list)
    # Codes such as "negated_source" or "not_quick"; the UI turns them into text.
    reasons: list[str]
    # Central rules equal to this one (resolved for the host), same-description rules that differ, link possible.
    matches: list[LinkTarget] = Field(default_factory=list)
    similar: list[LinkTarget] = Field(default_factory=list)
    linkable: bool = False
    # Settings of the live rule that OPNexus does not manage and that stay as they are on the firewall (the categories).
    kept: list[str] = Field(default_factory=list)


class BulkRuleResult(BaseModel):
    rule_id: uuid.UUID
    # deployed:  every target took the change (pending confirmation, or already in sync)
    # attention: written, but at least one target reported an error / unknown outcome - see ``rule.deployments``
    # failed:    refused before anything was written - see ``error``
    # skipped:   deploy: not attempted because an unexpected error stopped the run; confirm: nothing was open to confirm
    status: Literal["deployed", "attention", "failed", "skipped"]
    error: dict | None = None
    rule: RuleRead | None = None


class BulkDeployResult(BaseModel):
    results: list[BulkRuleResult]
    deployed: int
    attention: int
    failed: int
    skipped: int


class BulkConfirmResult(BaseModel):
    confirmed: int
    results: list[BulkRuleResult]
