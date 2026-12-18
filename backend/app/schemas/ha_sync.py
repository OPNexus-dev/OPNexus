"""Trigger OPNsense's own config sync now (1.45 K3): request and answer of ``/api/hosts/{host_id}/ha-sync/restart``.

Only the sync items OPNexus knows are accepted (Kea 1.45 K3, the DHCP relay 1.46 V3a, Unbound and Dnsmasq 1.46) (``Literal``), so a service name of the firewall never comes from the client."""
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class HaSyncRestartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item: Literal["kea", "dhcrelay", "unbound", "dnsmasq"] = "kea"


class HaSyncRestartExecute(HaSyncRestartRequest):
    preview_token: str = Field(min_length=64, max_length=64)
    acknowledge: bool = False
    acknowledged_risks: list[str] | None = Field(default=None, max_length=20)


class HaSyncRestartPreview(BaseModel):
    token: str
    item: str
    service: str
    host_id: str
    host_name: str
    receivers: list[str]
    ticked: list[str]                      # the sync items that are ticked on the source: ALL of them are copied by the trigger
    pending: dict[str, Any] | None = None  # 1.46: what is pending per ticked area (keys and counts, no values), see ha_sync_restart_service.pending_areas
    risks: list[dict[str, Any]]
    warnings: list[dict[str, Any]]
    blocks: list[dict[str, Any]]
    requires_acknowledgement: bool
    can_execute: bool


class HaSyncRestartResult(BaseModel):
    status: Literal["applied", "unverified"]
    item: str
    service: str
    receivers: list[str]
    partner_state: dict[str, str]           # receiver name -> state of its Kea service after the trigger (running, stopped, disabled, ...)
    backup_ids: dict[str, str]              # receiver name -> id of the backup taken before
    verified: bool
    mismatches: list[str]
    effect: dict[str, Any] | None = None    # 1.46: did it arrive (drift read again, the partner's resolver asked), see ha_sync_restart_service.effect_of
