"""Schema of the Kea HA state (1.45 K4): what `GET /api/hosts/{id}/dhcp/ha/state` answers. Normalised fields only: a state word out of a fixed
list, a time, a yes/no. Never a log line, a client address, a MAC address or a client id (the source, the Kea log, carries them)."""
from typing import Literal

from pydantic import BaseModel

from app.schemas.dhcp import DhcpFinding

KeaHaStateWord = Literal["waiting", "syncing", "ready", "hot-standby", "partner-down", "unknown"]


class KeaHaStateEvent(BaseModel):
    """One change of the state. `at` is the clock of the firewall as the log writes it (no time zone)."""
    at: str
    kind: Literal["transition", "restart"]       # "restart": the HA service of Kea started (the state is then "waiting")
    from_state: str | None = None
    to_state: str
    partner_state: str | None = None             # the six words of KeaHaStateWord plus "undefined" (Kea does not know the partner)


class KeaHaState(BaseModel):
    host_id: str = ""
    # "none" = no Kea; "ok" = the log was read (the state can still be "unknown": no line, or HA off); "unavailable" = it could not be read;
    # "forbidden" = the API user lacks the right to read the Kea log (`page-diagnostics-logs-kea`).
    status: Literal["none", "ok", "unavailable", "forbidden"] = "ok"
    ha_enabled: bool | None = None
    state: KeaHaStateWord = "unknown"
    partner_state: str = "unknown"               # the partner as THIS node saw it at its last change (Kea logs it only then; the partner can have changed since)
    changed_at: str | None = None
    # Whether Kea answers DHCP on this node right now, by the last "local DHCP service is enabled/disabled" line of the HA hook.
    local_dhcp: Literal["on", "off", "unknown"] = "unknown"
    partner_interrupted: bool = False
    interrupted_since: str | None = None
    interrupted_seconds: int | None = None       # how long the unbroken run of failed contacts is, by the log's own lines (no clock of this server)
    service: str = ""                            # "running" | "stopped" | "disabled" | "" (the Kea service as the firewall reports it)
    recent: list[KeaHaStateEvent] = []
    config_failed: bool = False                  # the HA hook did not come up ("failed to configure"): the state stays "unknown" until a line says it did
    truncated: bool = False                      # the log answer filled the whole window: older lines may exist
    findings: list[DhcpFinding] = []
