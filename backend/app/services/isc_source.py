"""The one place that reads the ISC DHCP section of a firewall (1.44 Phase 2, P2-07; Q7-14/S-6 completed).

ISC dhcpd has no API for its settings (DESIGN-DHCP 1.1): ranges and static assignments exist only in the `<dhcpd>` section of the config.xml. Two
ways to get at it, for two different needs:

* `live(host)`: download the config.xml now and parse it (the DHCP page and its checks). The parsed model is kept in this process for the read
  interval (`CONFIG_THROTTLE_SECONDS`, 15 s) so that the overview and the checks of one page load share one download (S-6); a read that is
  refused or failed is not repeated inside that interval either (status "throttled"). Only the parsed model is kept, never the file, never in the
  database or the log. Every caller gets a copy, so one that removes the static assignments (no `hosts.leases`) cannot change what the next one sees.
* `from_backup(host_id)`: the newest config.xml backup that OPNexus already holds (`backup_store`), at most `MAX_BACKUP_AGE` old (the sampler, the
  inventory cache and the address overview, which run all the time and must never download a backup on their own: the firewall's load). The file
  is read into memory, parsed and dropped.

Both return the same `IscConfig`. Secrets of the section (`ddnsdomainkey`, `omapikey`) are never in it: `isc_dhcp_config.parse` takes named fields
only. The static assignments carry MAC addresses and names (personal data): who may see them is decided by the caller (`hosts.leases`).

UNCHECKED: live behaviour against a firewall with the ISC plugin (the plan's live step L-A, test-fw-3); until then the behaviour is tested against
the fixture `config_isc_dhcp.xml`, which was rebuilt from the plugin source.
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timedelta, timezone

from app.models.host import OpnsenseHost
from app.schemas.dhcp import IscConfig
from app.services import backup_store, dhcp_leases, isc_dhcp_config, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError

MAX_BACKUP_AGE = timedelta(days=7)      # an older backup says too little about today's ranges: it is not used (the cache then says "no usable backup")

# host id -> (when read, parsed section). In this process only; nothing of the file.
_isc_shared: dict[str, tuple[float, IscConfig]] = {}


async def live(host: OpnsenseHost, *, account: str | None = None) -> tuple[IscConfig | None, str]:
    """The ISC section of the config.xml with a status ("ok", "throttled", "unavailable"). One backup download per firewall and account every 15 s
    (never more often than every 5 s for everybody together); within that time the parsed copy answers."""
    key, now = str(host.id), dhcp_leases._now()
    for old in [k for k, (at, _) in _isc_shared.items() if now - at >= dhcp_leases.CONFIG_THROTTLE_SECONDS]:
        del _isc_shared[old]
    if key in _isc_shared:
        return _isc_shared[key][1].model_copy(deep=True), "ok"
    if dhcp_leases.claim(host.id, "isc_config", dhcp_leases.CONFIG_THROTTLE_SECONDS, account=account):
        return None, "throttled"
    try:
        xml = await opnsense_client.download_backup(host)
        config = await asyncio.to_thread(isc_dhcp_config.parse, xml)
    except (OpnsenseAPIError, isc_dhcp_config.IscConfigError):
        return None, "unavailable"
    _isc_shared[key] = (now, config)
    return config.model_copy(deep=True), "ok"


def from_backup_state(host_id: uuid.UUID, *, now: datetime | None = None) -> tuple[IscConfig | None, datetime | None, str]:
    """(config, time of the backup, state) of the newest local backup. State: "ok", "none" (no backup of this firewall), "too_old" (the newest is
    older than MAX_BACKUP_AGE; its time is returned, the config is not), "unreadable" (the newest is no usable config.xml). Blocking: the caller
    runs it in a thread."""
    now = now or datetime.now(timezone.utc)
    snapshots = backup_store.list_snapshots(host_id)
    if not snapshots:
        return None, None, "none"
    newest = snapshots[0]
    if now - newest["created_at"] > MAX_BACKUP_AGE:
        return None, newest["created_at"], "too_old"
    content = backup_store.read_snapshot(host_id, newest["id"])
    if content is None:
        return None, newest["created_at"], "unreadable"
    try:
        return isc_dhcp_config.parse(content), newest["created_at"], "ok"
    except isc_dhcp_config.IscConfigError:
        return None, newest["created_at"], "unreadable"


def from_backup(host_id: uuid.UUID) -> tuple[IscConfig | None, datetime | None]:
    """The ISC section of the newest local backup and its time; (None, None) when there is no backup, it is older than 7 days or it cannot be read."""
    config, at, state = from_backup_state(host_id)
    return (config, at) if state == "ok" else (None, None)
