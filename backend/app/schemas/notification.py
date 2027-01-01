import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.config import settings
from app.models.notification import DEFAULT_SERVICE_WATCHLIST

SmtpSecurity = Literal["none", "starttls", "ssl"]
ProblemType = Literal[
    "host_offline", "cert_expiry", "rule_drift", "revert_failed", "blocklist_expiry", "maintenance_unknown",
    "fleet_job_attention",
    "carp_split_brain", "nat_drift", "carp_auto_revert_failed", "network_drift",
    "scheduled_maintenance_failed",
    "backup_stale",
    "backup_offsite_failed",
    "compliance_finding",
    "gateway_down", "resource_threshold", "service_down", "api_rights_missing", "server_disk",
    "rollout_paused", "rollout_start_failed",
    "ha_standby_down", "ha_replication_lag", "ha_slot_retention", "ha_sync_stale", "ha_split_brain", "ha_agent_down",
    "proxy_change_reverted", "proxy_change_failed",
    "approval_pending", "approvals_disabled", "alarm_muted",
    "rule_review_due", "rule_expiring", "rule_expiry_problem",
    "network_batch_partial",
    "dhcp_pool_exhausted",
    "kea_ha_partner",
    "baseline_drift",
    "git_export_failed",
    "report_not_sent",
    "setting_api_damaged",
    "guarded_change_attention",
]
ChannelType = Literal["ntfy", "gotify", "telegram", "teams", "matrix", "slack", "pushover"]


class NotificationSettingsRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    webhook_enabled: bool
    webhook_url: str | None
    webhook_signing_secret_set: bool

    email_enabled: bool
    smtp_host: str | None
    smtp_port: int
    smtp_security: SmtpSecurity
    smtp_username: str | None
    smtp_password_set: bool
    smtp_from_address: str | None
    smtp_to_addresses: list[str]

    host_offline_enabled: bool
    cert_expiring_enabled: bool
    rule_drift_enabled: bool
    revert_failed_enabled: bool
    maintenance_unknown_enabled: bool
    carp_health_enabled: bool
    nat_drift_enabled: bool
    network_drift_enabled: bool = True
    carp_auto_revert_failed_enabled: bool
    scheduled_maintenance_failed_enabled: bool = True
    backup_failed_enabled: bool = True
    compliance_alerts_enabled: bool = False
    gateway_down_enabled: bool = True
    resource_threshold_enabled: bool = False
    service_down_enabled: bool = False
    rollout_problems_enabled: bool = True
    ha_alerts_enabled: bool = True
    api_rights_enabled: bool = True
    server_disk_enabled: bool = True
    server_disk_threshold_pct: int = 90
    rule_lifecycle_enabled: bool = True     # R22: review due / expiry alerts; only acts while the rule lifecycle itself is on
    approval_requests_enabled: bool = True  # R18: new / finished approval requests and "approval duty switched off"; only acts while the duty is on
    report_problems_enabled: bool = True    # 1.47 A-8: a scheduled report was not sent (skipped because the planning account lost a right, or failed)
    baseline_drift_enabled: bool = True     # 1.47 A-4: a firewall deviates from its configuration baseline (one alarm per firewall and deviation state)
    gateway_alert_muted: list[str] = Field(default_factory=list)
    gateway_loss_threshold_pct: int = 20
    gateway_delay_threshold_ms: int = 500
    disk_threshold_pct: int = 90
    memory_threshold_pct: int = 95
    swap_threshold_pct: int = 50
    load_per_cpu_threshold: float = 2.0
    alert_confirm_samples: int = 3
    resource_confirm_samples: int = 5
    service_watchlist: list[str] = Field(default_factory=lambda: list(DEFAULT_SERVICE_WATCHLIST))

    # "auto" = follow the oldest admin account's language (English if none was chosen); see services/notification_i18n.py
    language: Literal["auto", "de", "en"] = "auto"

    poll_interval_seconds: int
    updated_at: datetime
    version: str = ""      # R23: send it back as ``expected_version``; filled by the router (it includes hashes of the two secrets)

    @field_validator("language", mode="before")
    @classmethod
    def _auto_language(cls, value):
        return "auto" if value is None else value

    @field_validator("service_watchlist", mode="before")
    @classmethod
    def _default_watchlist(cls, value):
        return list(DEFAULT_SERVICE_WATCHLIST) if value is None else value


class NotificationSettingsUpdate(BaseModel):
    """Partial update — everything optional, only provided fields change.
    Secret values (smtp_password/webhook_signing_secret) are write-only:
    provide a new value to set it, or the matching clear_* flag to remove
    it — omitting both leaves the currently stored secret untouched, same
    disambiguation pattern as HostUpdate.clear_cluster_name."""

    webhook_enabled: bool | None = None
    webhook_url: str | None = Field(default=None, max_length=500)
    webhook_signing_secret: str | None = Field(default=None, min_length=1)
    clear_webhook_signing_secret: bool = False

    email_enabled: bool | None = None
    smtp_host: str | None = Field(default=None, max_length=255)
    smtp_port: int | None = Field(default=None, ge=1, le=65535)
    smtp_security: SmtpSecurity | None = None
    smtp_username: str | None = Field(default=None, max_length=255)
    smtp_password: str | None = Field(default=None, min_length=1)
    clear_smtp_password: bool = False
    smtp_from_address: str | None = Field(default=None, max_length=255)
    smtp_to_addresses: list[str] | None = None

    host_offline_enabled: bool | None = None
    cert_expiring_enabled: bool | None = None
    rule_drift_enabled: bool | None = None
    revert_failed_enabled: bool | None = None
    maintenance_unknown_enabled: bool | None = None
    carp_health_enabled: bool | None = None
    nat_drift_enabled: bool | None = None
    network_drift_enabled: bool | None = None
    carp_auto_revert_failed_enabled: bool | None = None
    scheduled_maintenance_failed_enabled: bool | None = None
    backup_failed_enabled: bool | None = None
    compliance_alerts_enabled: bool | None = None
    gateway_down_enabled: bool | None = None
    resource_threshold_enabled: bool | None = None
    service_down_enabled: bool | None = None
    rollout_problems_enabled: bool | None = None
    ha_alerts_enabled: bool | None = None
    api_rights_enabled: bool | None = None
    server_disk_enabled: bool | None = None
    rule_lifecycle_enabled: bool | None = None
    approval_requests_enabled: bool | None = None
    baseline_drift_enabled: bool | None = None
    report_problems_enabled: bool | None = None
    server_disk_threshold_pct: int | None = Field(default=None, ge=50, le=99)
    # 0 switches that single threshold off.
    gateway_loss_threshold_pct: int | None = Field(default=None, ge=0, le=100)
    gateway_delay_threshold_ms: int | None = Field(default=None, ge=0, le=60000)
    disk_threshold_pct: int | None = Field(default=None, ge=0, le=100)
    memory_threshold_pct: int | None = Field(default=None, ge=0, le=100)
    swap_threshold_pct: int | None = Field(default=None, ge=0, le=100)
    load_per_cpu_threshold: float | None = Field(default=None, ge=0, le=1000)
    alert_confirm_samples: int | None = Field(default=None, ge=1, le=60)
    resource_confirm_samples: int | None = Field(default=None, ge=1, le=60)
    service_watchlist: list[str] | None = Field(default=None, max_length=100)
    language: Literal["auto", "de", "en"] | None = None
    expected_version: str | None = Field(default=None, max_length=32)   # R23: the ``version`` of the settings this editor was filled from

    @field_validator("service_watchlist")
    @classmethod
    def _clean_watchlist(cls, value):
        if value is None:
            return None
        names = []
        for raw in value:
            name = str(raw).strip()
            if not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", name):
                raise ValueError("Dienstnamen bestehen aus Buchstaben, Ziffern und . _ + -")
            if name not in names:
                names.append(name)
        return names

    poll_interval_seconds: int | None = Field(
        default=None, ge=settings.notification_poll_min_interval_seconds
    )


class NotificationProblemRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    problem_type: ProblemType
    status: Literal["open", "resolved"]
    context: dict
    first_detected_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    last_notified_at: datetime | None
    resolved_notified_at: datetime | None
    # 1.46: acknowledged by a person; muted = a running mute of its firewall covers it (set by the router, not stored on the row).
    acknowledged_by: str | None = None
    acknowledged_at: datetime | None = None
    ack_note: str | None = None
    muted_until: datetime | None = None
    # False for the alarm types no mute and no acknowledgement holds back (notification_mute_service.NEVER_MUTED).
    mutable: bool = True
    # The firewall the problem is about (context host_id), if it names one: the page offers "mute this firewall" only then.
    host_id: uuid.UUID | None = None


class AckRequest(BaseModel):
    note: str | None = Field(default=None, max_length=500)


class MuteCreate(BaseModel):
    host_id: uuid.UUID
    # Required and limited: a mute always ends (at most 7 days).
    hours: int = Field(ge=1, le=7 * 24)
    # Empty = every alarm type that may be muted.
    problem_types: list[ProblemType] = Field(default_factory=list, max_length=len(ProblemType.__args__))
    reason: str | None = Field(default=None, max_length=300)


class MuteRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    host_id: uuid.UUID
    host_name: str | None = None
    problem_types: list[str]
    until: datetime
    reason: str | None
    created_by: str
    created_at: datetime


class TestNotificationRequest(BaseModel):
    """What to test. Without the optional fields the SAVED settings are tested; with them the values of the form (U3b B4: unsaved input is tested as typed).
    Nothing here is stored. The two secrets are write-only like everywhere (used for this one test, never echoed); a secret left out falls back to the stored one."""

    channel: Literal["webhook", "email"]
    webhook_url: str | None = Field(default=None, max_length=500)
    webhook_signing_secret: str | None = Field(default=None, max_length=500)
    smtp_host: str | None = Field(default=None, max_length=255)
    smtp_port: int | None = Field(default=None, ge=1, le=65535)
    smtp_security: SmtpSecurity | None = None
    smtp_username: str | None = Field(default=None, max_length=255)
    smtp_password: str | None = Field(default=None, max_length=1024)
    smtp_from_address: str | None = Field(default=None, max_length=255)
    smtp_to_addresses: list[str] | None = Field(default=None, max_length=50)


class NotificationChannelRead(BaseModel):
    """Never carries the credential; ``config`` is withheld from non-admins (an ntfy topic is a password)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    channel_type: ChannelType
    enabled: bool
    config: dict
    secret_set: bool
    created_at: datetime
    updated_at: datetime
    # The last failed delivery since the server started, until a later one succeeds (admins only; memory, see delivery_failures). The reason names the
    # HTTP status or the kind of error, never the address or the token.
    last_error: str | None = None
    last_error_at: datetime | None = None


def _channel_name(value: str | None) -> str | None:
    if value is None:
        return None
    if not value.strip():
        raise ValueError("Name darf nicht leer sein")
    return value.strip()


class NotificationChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    channel_type: ChannelType
    enabled: bool = True
    config: dict = Field(default_factory=dict)
    # Token, or for Teams the webhook address. Write-only.
    secret: str | None = Field(default=None, max_length=2100)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value):
        return _channel_name(value)


class NotificationChannelUpdate(BaseModel):
    """Partial: omitted fields stay. ``secret`` replaces the credential, ``clear_secret`` removes it."""

    name: str | None = Field(default=None, min_length=1, max_length=100)
    enabled: bool | None = None
    config: dict | None = None
    secret: str | None = Field(default=None, max_length=2100)
    clear_secret: bool = False
    # R23: the ``updated_at`` this editor was filled from; a save over a newer state is refused.
    expected_updated_at: datetime | None = None

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value):
        return _channel_name(value)
