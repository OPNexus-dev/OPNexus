"""Live host status (online/offline + CARP master/backup) via getVipStatus.

Each host is queried independently and failures are caught per-host, so one
unreachable firewall never blocks the others from reporting — this backs
the hosts list endpoint's mixed online/offline behaviour.
"""
import asyncio
import re

from app.models.host import OpnsenseHost
from app.services.opnsense_client import OpnsenseAPIError, get_vip_status


def _truthy(value, default: bool) -> bool:
    """OPNsense's getVipStatus returns carp.maintenancemode as a native JSON
    bool but other carp.* flags as "1"/"0" strings — normalize both."""
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value) == "1"


# OPNsense says this on a firewall that has no CARP VIP at all (in the API ``carp.status_msg``).
_NO_CARP_MESSAGE = re.compile(r"could not locate any defined carp interfaces\.?", re.I)


def _extract_carp_status(data: dict | None) -> str | None:
    rows = data.get("rows") if isinstance(data, dict) else None
    if not rows:
        return None
    statuses = {row.get("status", "").upper() for row in rows if isinstance(row, dict)}
    if "MASTER" in statuses:
        return "MASTER"
    if "BACKUP" in statuses:
        return "BACKUP"
    return None


def _vip_states(data: dict | None) -> dict[str, str]:
    """Per-VHID CARP state ("MASTER", "BACKUP", "DISABLED", "INIT", ...). The host-level carp_status above
    collapses these, so one VHID that is down on a node is invisible there."""
    rows = data.get("rows") if isinstance(data, dict) else None
    return {str(row.get("vhid")): str(row.get("status", "")).upper()
            for row in rows or [] if isinstance(row, dict) and row.get("vhid") not in (None, "")}


def _demotion(value) -> int:
    try:
        return max(0, int(str(value).strip()))
    except (TypeError, ValueError):
        return 0


def _status_detail(carp: dict, carp_status: str | None) -> str | None:
    """What the firewall says about CARP, in words that are true. OPNsense fills ``status_msg`` with "...this unit has been demoted to BACKUP status" whenever the
    demotion counter is above 0, also while the unit is still MASTER (the counter only raises the advertising skew; a partner that is missing, or without
    preemption, leaves the unit MASTER). So the text is built here from the counter and the real state; the firewall's own text (it carries HTML) is only
    used for what this does not cover."""
    demotion = _demotion(carp.get("demotion"))
    if demotion and not _truthy(carp.get("maintenancemode"), default=False):
        if carp_status == "MASTER":
            return f"CARP-Demotion-Zähler {demotion} (normal 0): Die Firewall ist weiterhin MASTER. Link-Status aller Schnittstellen mit CARP-VIPs und den Partner prüfen."
        if carp_status == "BACKUP":
            return f"CARP-Demotion-Zähler {demotion} (normal 0): Die Firewall wurde auf BACKUP zurückgestuft. Link-Status aller Schnittstellen mit CARP-VIPs prüfen."
        return f"CARP-Demotion-Zähler {demotion} (normal 0). Link-Status aller Schnittstellen mit CARP-VIPs prüfen."
    message = re.sub(r"<[^>]+>", " ", str(carp.get("status_msg") or ""))
    message = re.sub(r"\s+", " ", message).strip()
    # A firewall without any CARP VIP (a standalone one) answers "Could not locate any defined CARP interfaces.": that is its normal state, not a fault, and it
    # is English text on a German page. Nothing to say about it here (a pair that lacks its VIPs is found by the cluster checks).
    if _NO_CARP_MESSAGE.fullmatch(message):
        return None
    return message or None


async def _status_for(host: OpnsenseHost) -> dict:
    if not host.enabled:
        return {"status": "disabled", "carp_status": None, "status_detail": None}
    try:
        data = await get_vip_status(host)
    except OpnsenseAPIError as exc:
        return {"status": "offline", "carp_status": None, "status_detail": str(exc)}
    carp = data.get("carp", {}) if isinstance(data, dict) else {}
    carp_status = _extract_carp_status(data)
    return {
        "status": "online",
        "carp_status": carp_status,
        "carp_vips": _vip_states(data),
        "carp_maintenance_mode": _truthy(carp.get("maintenancemode"), default=False),
        "carp_allowed": _truthy(carp.get("allow"), default=True),
        "carp_demotion": carp.get("demotion"),
        "status_detail": _status_detail(carp, carp_status),
    }


async def get_statuses(hosts: list[OpnsenseHost]) -> dict:
    results = await asyncio.gather(*(_status_for(h) for h in hosts))
    for host, result in zip(hosts, results):
        _last[host.id] = result
    return {host.id: result for host, result in zip(hosts, results)}


# ── the host LIST must not wait for a dead firewall (RV19 F-A3) ──────────────────────────────────────────────────────────────

LIST_PROBE_BUDGET = 1.0      # seconds the list of firewalls waits for the live reads; the slower ones are answered from the last known state
_last: dict = {}             # host id -> the last status that a probe really returned (memory of this process)
_pending: dict = {}          # host id -> the probe that is still running (one per firewall, however often the list is read)


def forget_status(host_id) -> None:
    """After a change of the credentials: a probe that is still running with the old ones must not be remembered."""
    _last.pop(host_id, None)
    _pending.pop(host_id, None)


def _probe_done(host_id, task: "asyncio.Task") -> None:
    if _pending.get(host_id) is not task:
        return      # forgotten (forget_status) or replaced meanwhile
    _pending.pop(host_id, None)
    if not task.cancelled() and task.exception() is None:
        _last[host_id] = task.result()


async def get_statuses_bounded(hosts: list[OpnsenseHost], budget: float | None = None) -> dict:
    """Like ``get_statuses``, but waits at most ``budget`` seconds for the whole list. A firewall that has not answered by then is answered from the state of its
    last completed probe, or as ``unknown`` when there is none (never a guess of "online"); its probe goes on in the background and fills the memory for the next
    read, so one dead address (a probe takes its full timeout, 10 s) never slows the list down."""
    wait = LIST_PROBE_BUDGET if budget is None else budget
    tasks = {}
    for host in hosts:
        task = _pending.get(host.id)
        if task is None or task.done():
            task = asyncio.ensure_future(_status_for(host))
            _pending[host.id] = task
            task.add_done_callback(lambda finished, host_id=host.id: _probe_done(host_id, finished))
        tasks[host.id] = task
    if tasks:
        await asyncio.wait(list(tasks.values()), timeout=wait)
    out = {}
    for host in hosts:
        task = tasks[host.id]
        if task.done() and not task.cancelled() and task.exception() is None:
            out[host.id] = task.result()
        elif host.id in _last and _last[host.id].get("status") != "disabled" and host.enabled:
            out[host.id] = _last[host.id]
        elif not host.enabled:
            out[host.id] = {"status": "disabled", "carp_status": None, "status_detail": None}
        else:
            out[host.id] = {"status": "unknown", "carp_status": None, "status_detail": None}
    return out
