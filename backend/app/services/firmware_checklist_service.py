"""The check before a firmware update, per firewall (1.47, B-8). Read only: nothing is written, on the firewall or in OPNexus.

Built from what already exists, no new read path:

* from the state of the Update Center (`host_maintenance_service.inspect_host`, the same call the card makes): firmware job idle, fresh backup,
  HA role and partner, restart pending;
* the free space of the system disk (`diagnostics/system/system_disk`, the reading the resource sampler uses, `resource_monitor_service._disk_used_pct`);
* the gateways (`gateway_health_service.get_gateway_health`, the reading of the gateway alarms);
* the plugin difference to the HA partner (`plugin_inventory_service`, the cached inventory of the Plugins page; `core/firmware/info` can be slow, so
  the cache answers and a partner that cannot be read is "unknown", never "equal").

Every item is ``{"key", "status", "params"}``; the words come from the web interface. ``status``: ok | warn | fail | unknown | info. Nothing here
blocks a update: the blockers stay in `inspect_host` (``actions``); an item with ``fail`` only repeats one of them, a ``warn`` is advice.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from app.models.host import OpnsenseHost
from app.services import gateway_health_service, plugin_inventory_service
from app.services import opnsense_client as client
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError
from app.services.resource_monitor_service import _disk_used_pct

DISK_WARN_USED_PCT = 85.0
DISK_FAIL_USED_PCT = 95.0
MAX_NAMES = 6                    # names listed in the parameters of one item


def item(key: str, status: str, **params) -> dict:
    return {"key": key, "status": status, "params": params}


def _unreadable(exc: Exception) -> str:
    return "forbidden" if isinstance(exc, OpnsenseForbiddenError) else "unreadable"


async def disk_item(host: OpnsenseHost) -> dict:
    try:
        used = _disk_used_pct(await client.get_system_disk(host))
    except OpnsenseAPIError as exc:
        return item("disk", "unknown", reason=_unreadable(exc))
    if used is None:
        return item("disk", "unknown", reason="unreadable")
    status = "fail" if used >= DISK_FAIL_USED_PCT else "warn" if used >= DISK_WARN_USED_PCT else "ok"
    return item("disk", status, used_pct=round(used, 1), free_pct=round(100 - used, 1))


async def gateways_item(host: OpnsenseHost) -> dict:
    try:
        gateways = await gateway_health_service.get_gateway_health(host)
    except OpnsenseAPIError as exc:
        return item("gateways", "unknown", reason=_unreadable(exc))
    if not gateways:
        return item("gateways", "info", count=0)
    bad = [g.name for g in gateways if g.state in ("offline", "degraded")]
    if bad:
        return item("gateways", "warn", count=len(gateways), bad=len(bad), names=", ".join(bad[:MAX_NAMES]))
    return item("gateways", "ok", count=len(gateways))


def partner_item(state: dict, host: OpnsenseHost) -> dict:
    """HA: the node to update is the BACKUP and an online partner is MASTER (the same rule as the blocker of `inspect_host`)."""
    if not host.cluster_name:
        return item("partner", "info", standalone=True)
    others = [p for p in state.get("peers", []) if p.get("id") != str(host.id)]
    online_master = [p for p in others if p.get("status") == "online" and p.get("carp_status") == "MASTER"]
    mine = state.get("carp_status")
    if mine != "BACKUP":
        return item("partner", "fail", problem="not_backup", cluster=host.cluster_name, role=mine or "unknown")
    if not others or not online_master:
        return item("partner", "fail", problem="no_master", cluster=host.cluster_name)
    return item("partner", "ok", cluster=host.cluster_name, partner=online_master[0].get("name", ""))


async def plugins_item(host: OpnsenseHost, partners: list[OpnsenseHost]) -> dict | None:
    """None for a firewall without HA partner: there is nothing to compare."""
    if not host.cluster_name or not partners:
        return None
    reads = await asyncio.gather(*(plugin_inventory_service.read_host(h) for h in [host, *partners]))
    if any(r.status != "ok" for r in reads):
        who = [r.host_name for r in reads if r.status != "ok"]
        return item("plugins", "unknown", names=", ".join(who[:MAX_NAMES]))
    _, findings = plugin_inventory_service.compare(list(reads))
    mine = [f for f in findings if f.cluster_name == host.cluster_name and f.plugin]
    if not mine:
        return item("plugins", "ok", cluster=host.cluster_name)
    return item("plugins", "warn", cluster=host.cluster_name, count=len(mine), names=", ".join(sorted({f.plugin for f in mine})[:MAX_NAMES]))


def state_items(state: dict) -> list[dict]:
    """The items that only repeat what the state of the Update Center already says."""
    out = [item("firmware_job", "ok" if state.get("running") == "ready" else "fail", running=state.get("running"))]
    backup = state.get("backup")
    if state.get("backup_fresh"):
        out.append(item("backup", "ok", created_at=backup["created_at"]))
    else:
        out.append(item("backup", "fail", created_at=backup["created_at"] if backup else None))
    out.append(item("reboot_pending", "warn" if state.get("reboot_required") else "ok"))
    return out


def management_item(host: OpnsenseHost) -> dict:
    """Always advice: a restart cuts the way OPNexus (and an admin) reaches the firewall for a while; whether it runs over something the
    firewall itself provides cannot be read from the API."""
    return item("management_path", "info", cluster=bool(host.cluster_name))


async def build(db, host: OpnsenseHost, state: dict | None = None) -> dict:
    """The check list of one firewall. ``state`` is the answer of `inspect_host` (read here when not given)."""
    from app.services.host_maintenance_service import inspect_host, peers
    unreadable = None
    if state is None:
        try:
            state = await inspect_host(db, host)
        except OpnsenseAPIError as exc:
            state, unreadable = None, _unreadable(exc)
    fleet = await peers(db, host)
    partners = [h for h in fleet if h.id != host.id and h.enabled]
    disk, gateways, plugins = await asyncio.gather(disk_item(host), gateways_item(host), plugins_item(host, partners))
    items: list[dict] = []
    if state is None:
        # The Update Center state could not be read: every item that comes from it is reported as "unknown" (with the reason), none is left out; a missing
        # item would look like "nothing to check". Whether the firewall has an HA partner is known from OPNexus itself.
        items += [item(key, "unknown", reason=unreadable) for key in ("firmware_job", "backup", "reboot_pending")]
        items.append(item("partner", "unknown", reason=unreadable, cluster=host.cluster_name) if host.cluster_name else partner_item({}, host))
    else:
        items += state_items(state)
        items.append(partner_item(state, host))
    items += [disk, gateways]
    if plugins is not None:
        items.append(plugins)
    items.append(management_item(host))
    worst = "fail" if any(i["status"] == "fail" for i in items) else "warn" if any(i["status"] in ("warn", "unknown") for i in items) else "ok"
    return {"host_id": str(host.id), "host_name": host.name, "checked_at": datetime.now(timezone.utc), "overall": worst, "items": items}
