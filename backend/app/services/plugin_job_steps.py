"""The steps of a plugin job on ONE firewall (1.47, B-4): the way around the silent failure of the OPNsense firmware API.

`POST core/firmware/{install|remove|lock|unlock}/{os-...}` answers "ok" whatever happens: the script runs in the background under a non-blocking lock, so a
firewall that is busy with another firmware job (an update check, someone else's install) answers "ok" and does nothing, and a failure shows only in the log.
So a step is NEVER finished by the answer of the call. It is finished by what the firewall shows afterwards:

  P0  cheap checks: enabled, reachable, nobody else's work in the firewall or its cluster, protected plugin, the risks the person acknowledged, HA order
  P1  `firmware/running` must be "ready", else the step waits (at most BUSY_PATIENCE, then it is blocked; nothing was sent)
  P2  a FRESH `info`: forbidden, unreadable, not in the catalogue, core outdated; the wanted state already there -> "unchanged" (no call, no operation)
  P3  consume BEFORE the call: a HostOperation "starting" and the audit entry, committed. From here on the firewall may change.
  P4  `running` once more, then the one call. A transport error after sending is never repeated: the step goes on to watch.
  P5  watch: `running` and `upgradestatus` each round until the firewall is ready and reports an end AND there is a sign it was OUR job (it was seen busy, the
      log names the package, or START_GRACE is over); no end within JOB_TIMEOUT -> unclear
  P6  proof: a FRESH `info`. Only the wanted state counts as success (installed / not installed / locked / not locked), whatever the log says; then the
      HostOperation is closed as "acknowledged". Not there: the log's code says why (core_outdated, not_found, other) -> "failed"; the firewall never took the job
      (never busy, the log is not ours, nothing changed) -> "not_started". No readable answer within VERIFY_TIMEOUT -> unclear.

"unclear" leaves the HostOperation "unknown": it locks the firewall's cluster for every roll-out and update and raises the alarm until a person closes it
(Update Center), exactly like an unclear update. Nothing here ever updates, upgrades or restarts a firewall; a restart that the firewall asks for is reported
(`reboot_required`) and left to the person.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.fleet_job import FleetJob, FleetJobItem
from app.models.host import OpnsenseHost
from app.models.host_operation import HostOperation
from app.services import firmware_log_service, plugin_inventory_service as inventory, plugin_job_log as joblog
from app.services import fleet_job_runner as runner
from app.services import opnsense_client as client
from app.services import plugin_job_service as svc
from app.services.host_status_service import get_statuses
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError, OpnsenseForbiddenError

logger = logging.getLogger(__name__)

BUSY_PATIENCE = svc.BUSY_PATIENCE
START_GRACE = timedelta(seconds=60)
JOB_TIMEOUT = {"install": timedelta(minutes=20), "remove": timedelta(minutes=10), "lock": timedelta(minutes=3), "unlock": timedelta(minutes=3)}
VERIFY_TIMEOUT = timedelta(minutes=15)
FINAL = ("done", "reboot", "error")

# The stored text of an operation is the German source text (the web interface translates it with serverMessages.ts, like every operation message).
OP_DONE = "Plugin-Aktion automatisch geprüft: das Ergebnis ist auf der Firewall bestätigt."
OP_UNCHANGED = "Plugin-Aktion hat nichts geändert (auf der Firewall belegt)."
OP_UNCLEAR = "Ausgang unklar: Das Ergebnis der Plugin-Aktion ist nicht belegt. Nicht automatisch wiederholen; Zustand der Firewall prüfen."
OP_REFUSED = "Plugin-Aktion von der Firewall nicht angenommen."
OP_NOT_SENT = "Plugin-Aktion nicht gesendet: auf der Firewall lief ein Firmware-Auftrag."
OP_NOT_STARTED = "Plugin-Aktion von der Firewall nicht gestartet (belegt: nichts hat sich geändert)."
OP_FAILED = "Plugin-Aktion fehlgeschlagen (belegt: der gewünschte Zustand ist nicht erreicht)."
OP_INTERRUPTED = "Ausgang unklar: der Ablauf wurde unterbrochen. Nicht automatisch wiederholen."


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _state(facts: svc.Facts) -> dict:
    return {"installed": facts.installed, "locked": facts.locked, "version": facts.version}


async def _operation(db: AsyncSession, item: FleetJobItem) -> HostOperation | None:
    return await db.get(HostOperation, item.host_operation_id) if item.host_operation_id else None


def _close_operation(op: HostOperation | None, status: str, message: str) -> None:
    if op is not None:
        op.status, op.message = status, message


def _secrets(host: OpnsenseHost) -> tuple[str, ...]:
    return firmware_log_service._secrets_of(host)


def _wait(item: FleetJobItem, code: str, patience: timedelta = BUSY_PATIENCE, **params) -> None:
    """Nothing was sent: wait for the next round; after ``patience`` the item is blocked (a person decides)."""
    now = _now()
    since = (item.result or {}).get("wait_since")
    started = datetime.fromisoformat(since) if since else now
    if now - started > patience:
        runner.finish_item(item, "blocked", code, **params)
        return
    item.status, item.phase = "waiting", None
    item.result = {**(item.result or {}), "wait_since": started.isoformat(), "waiting_for": code}


async def step(db: AsyncSession, job: FleetJob, item: FleetJobItem) -> None:
    host = await db.get(OpnsenseHost, item.host_id) if item.host_id else None
    if host is None:
        runner.finish_item(item, "failed", "host_gone")
        return
    if item.phase == "sent":
        await _observe(db, job, item, host)
    elif item.phase == "verify":
        await _verify(db, job, item, host)
    else:
        await _begin(db, job, item, host)


async def on_interrupted(db: AsyncSession, job: FleetJob, item: FleetJobItem) -> None:
    """The step was cut off after it was marked: whether the call went out is unknown. The operation stays locked (unknown), nothing is repeated."""
    op = await _operation(db, item)
    if op is not None and op.status in ("starting", "submitted"):
        _close_operation(op, "unknown", OP_INTERRUPTED)


# ── P0 .. P4 ───────────────────────────────────────────────────────────────────────────────────────────────────

async def _partner_wait(db: AsyncSession, job: FleetJob, item: FleetJobItem, host: OpnsenseHost, facts: svc.Facts) -> str | None:
    """HA order: the CARP MASTER of a pair is written only after the BACKUP is done. A code to wait for, or None."""
    if not host.cluster_name:
        return None
    pending = (await db.scalars(select(FleetJobItem).join(OpnsenseHost, OpnsenseHost.id == FleetJobItem.host_id).where(
        FleetJobItem.job_id == job.id, FleetJobItem.id != item.id, OpnsenseHost.cluster_name == host.cluster_name,
        FleetJobItem.status.not_in(runner.FINISHED_OK)))).all()
    if not pending:
        return None
    if facts.role is None:
        return "role_unknown"
    return "ha_order" if facts.role == "MASTER" else None


async def _begin(db: AsyncSession, job: FleetJob, item: FleetJobItem, host: OpnsenseHost) -> None:
    action, plugin, now = item.action, job.subject["plugin"], _now()
    item.started_at = item.started_at or now
    # P0
    try:
        state = (await get_statuses([host])).get(host.id, {})
    except Exception:  # noqa: BLE001
        state = {}
    facts = svc.Facts(host=host, online=state.get("status", "unknown"), role=state.get("carp_status"))
    blocks = await svc.host_blocks(db, action, plugin, facts, exclude_job=job.id, with_read=False)
    if blocks:
        runner.finish_item(item, "blocked", blocks[0]["code"], **blocks[0]["params"])
        await runner.audit(job, "item", "blocked", item=item, code=blocks[0]["code"])
        return
    risks = {r["code"] for r in svc.host_risks(action, plugin, facts, host.cluster_name)}
    if not risks <= set(job.acknowledged_risks or []):
        runner.pause(job, "ack_stale", {"host": host.name, "risks": sorted(risks - set(job.acknowledged_risks or []))})
        await runner.audit(job, "pause", "paused", item=item, reason="ack_stale")
        return
    waiting_for = await _partner_wait(db, job, item, host, facts)
    if waiting_for:
        _wait(item, waiting_for, host=host.name)
        return
    # P1
    try:
        ready = (await client.get_firmware_running(host)).get("status") == "ready"
    except OpnsenseAPIError:
        ready = False
    if not ready:
        _wait(item, "firmware_busy", host=host.name)
        return
    # P2
    try:
        info = await client.get_firmware_info(host, read_timeout=client.INFO_READ_TIMEOUT)
    except OpnsenseForbiddenError:
        runner.finish_item(item, "blocked", "plugin_forbidden", host=host.name)
        return
    except OpnsenseAPIError:
        _wait(item, "info_unreadable", host=host.name)
        return
    read = svc.facts_from_info(host, plugin, info)
    read.online, read.role = facts.online, facts.role
    try:
        read.firmware = await client.get_firmware_status(host)
    except OpnsenseAPIError:
        read.firmware = None
    blocks = await svc.host_blocks(db, action, plugin, read, exclude_job=job.id)
    if blocks:
        runner.finish_item(item, "blocked", blocks[0]["code"], **blocks[0]["params"])
        await runner.audit(job, "item", "blocked", item=item, code=blocks[0]["code"])
        return
    item.before = _state(read)
    if action in ("lock", "unlock") and not read.installed:
        runner.finish_item(item, "failed", "not_installed", host=host.name)
        return
    if svc.goal_reached(action, read):
        item.after = _state(read)
        runner.finish_item(item, "unchanged", "unchanged")
        await runner.audit(job, "item", "unchanged", item=item)
        return
    # P3: consume before the call
    op = HostOperation(host_id=host.id, host_name=host.name, actor=(job.started_by or job.created_by)[:150], action=svc.HOST_OPERATION[action], status="starting",
                       started_at=now, expires_at=now, fingerprint="", snapshot={"plugin": plugin, "action": action, "job_id": str(job.id), "version_before": read.version,
                                                                                    "installed_before": read.installed, "locked_before": read.locked})
    db.add(op)
    await db.flush()
    item.host_operation_id, item.status, item.phase, item.phase_since = op.id, "running", "consume", now
    item.result = {k: v for k, v in (item.result or {}).items() if k in ("attempts", "previous")}
    await db.commit()
    await runner.audit(job, "item", "requested", item=item, plugin=plugin, step=action, operation_id=str(op.id))
    # P4: once more, right before the call
    try:
        ready = (await client.get_firmware_running(host)).get("status") == "ready"
    except OpnsenseAPIError:
        ready = False
    if not ready:
        _close_operation(op, "cancelled", OP_NOT_SENT)
        item.host_operation_id, item.status, item.phase = None, "waiting", None
        item.result = {**item.result, "wait_since": item.result.get("wait_since") or now.isoformat(), "waiting_for": "firmware_busy"}
        await db.commit()
        return
    ambiguous = False
    try:
        await client.plugin_action(host, action, plugin)
    except OpnsenseAmbiguousError:
        ambiguous = True                      # the call may have gone out: never repeat it, go on watching
    except OpnsenseAPIError as exc:
        _close_operation(op, "cancelled", OP_REFUSED)
        runner.finish_item(item, "failed", "forbidden" if isinstance(exc, OpnsenseForbiddenError) else "rejected", host=host.name)
        await db.commit()
        await runner.audit(job, "item", "failed", item=item, code=item.result.get("code"))
        return
    op.status = "submitted"
    item.phase, item.phase_since = "sent", _now()
    item.result = {**item.result, "seen_busy": False, "ambiguous": ambiguous}


# ── P5 ─────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _unclear(db: AsyncSession, job: FleetJob, item: FleetJobItem, op: HostOperation | None, code: str) -> None:
    _close_operation(op, "unknown", OP_UNCLEAR)
    runner.finish_item(item, "unclear", code)
    await db.commit()
    await runner.audit(job, "item", "unclear", item=item, code=code)


async def _observe(db: AsyncSession, job: FleetJob, item: FleetJobItem, host: OpnsenseHost) -> None:
    op, now, plugin = await _operation(db, item), _now(), job.subject["plugin"]
    since = item.phase_since or now
    try:
        running = (await client.get_firmware_running(host)).get("status")
        progress = await client.get_firmware_update_progress(host)
    except OpnsenseAPIError:
        # not reachable (the web interface may restart after the install): keep waiting until the time is up
        if now - since > JOB_TIMEOUT[item.action]:
            await _unclear(db, job, item, op, "unreadable")
        return
    seen = bool((item.result or {}).get("seen_busy")) or running == "busy"
    log = progress.get("log") if isinstance(progress, dict) and isinstance(progress.get("log"), str) else ""
    status = progress.get("status") if isinstance(progress, dict) else None
    mine = seen or joblog.mentions(log, plugin)
    if running == "ready" and status in FINAL and (mine or now - since >= START_GRACE):
        item.result = {**item.result, "seen_busy": seen, "log_mine": joblog.mentions(log, plugin), "log_code": joblog.classify(log),
                       "reboot": joblog.reboot_marker(log) or status == "reboot", "firmware_status": status, "log_excerpt": joblog.excerpt(log, _secrets(host))}
        item.status, item.phase, item.phase_since = "verifying", "verify", now
        return
    item.result = {**item.result, "seen_busy": seen}
    if now - since > JOB_TIMEOUT[item.action]:
        await _unclear(db, job, item, op, "timeout")


# ── P6 ─────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _verify(db: AsyncSession, job: FleetJob, item: FleetJobItem, host: OpnsenseHost) -> None:
    op, now, plugin, action = await _operation(db, item), _now(), job.subject["plugin"], item.action
    try:
        info = await client.get_firmware_info(host, read_timeout=client.INFO_READ_TIMEOUT)
        facts = svc.facts_from_info(host, plugin, info)
        if facts.read_status != "ok":
            raise OpnsenseAPIError("unusable")
    except OpnsenseAPIError:
        if now - (item.phase_since or now) > VERIFY_TIMEOUT:
            await _unclear(db, job, item, op, "unverified")
        return
    inventory.forget(host.id)
    result = item.result or {}
    item.after = _state(facts)
    if svc.goal_reached(action, facts):
        _close_operation(op, "acknowledged", OP_DONE)
        runner.finish_item(item, "done", "reboot_required" if result.get("reboot") else "ok", host=host.name)
        await db.commit()
        await runner.audit(job, "item", "success", item=item, code=item.result["code"], before=item.before, after=item.after)
        return
    if not result.get("seen_busy") and not result.get("log_mine") and item.before == item.after:
        _close_operation(op, "cancelled", OP_NOT_STARTED)
        runner.finish_item(item, "not_started", "not_started", host=host.name)
    else:
        code = result.get("log_code") or "other"
        _close_operation(op, "cancelled", OP_FAILED)
        runner.finish_item(item, "failed", code, host=host.name)
    await db.commit()
    await runner.audit(job, "item", item.status, item=item, code=item.result["code"])


runner.register("plugin_", step, on_interrupted)
