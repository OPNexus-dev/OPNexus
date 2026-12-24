"""1.47 A-4: the nightly comparison of every firewall's configuration baseline with its newest backup, and the state it leaves for the alarm, the page and
the metrics.

Where it runs: in the leader loop that takes the scheduled backups (``main._backup_poll_loop``), right after ``backup_schedule_service.run_due``, in a session and
a ``try`` of its own: a failing comparison never holds a backup back, and the loop only runs on the active node of an OPNexus HA pair. It looks at a firewall
again only when something changed (a newer backup, another baseline, other rules of this module): nothing is recomputed every quarter of an hour.

What it keeps, per firewall (``baseline_drift_state``, no value, no name, no path with a key): the state, the level, counts and fingerprints per area and
a ``generation`` that grows only when a deviation shows up that the previous state did not have. The alarm (``notification_checks.check_baseline_drift``)
is one problem per firewall and generation, so the same deviation is reported once, a new one is reported again, and nothing repeats every night.

States: ``clean`` · ``drift`` · ``no_baseline`` (no alarm) · ``no_backup`` · ``stale`` (the newest backup is older than three intervals: the alarm for that
exists already) · ``baseline_integrity`` (the baseline file is gone, changed or unreadable; level high) · ``error`` (the newest backup is unreadable, ...) ·
``disabled`` (the firewall is off in OPNexus). An open alarm stays open while a firewall is in ``error`` / ``stale`` / ``no_backup`` / ``disabled``: nothing
could be judged, so nothing is "resolved".

HA pairs: baseline and comparison are per node. When both nodes show the same deviation in an area (same fingerprint, which does not depend on the node)
and exactly one of them is the source of the HA sync (``hasync/synchronizetoip``), the other one only received it: its area is marked ``via_sync`` and does
not count (the alarm of the source says "also on <partner>"). Without a recognisable source both alarm, each with "same on <partner>".

Secrets: the fingerprints and the marks of secrets are salted with a key of the installation (a file, 0600, never in the database or a log); see
``baseline_compare``. Nothing here talks to a firewall.
"""
import asyncio
import hashlib
import logging
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.models.backup_settings import BackupSettings
from app.models.baseline_drift import BaselineDriftState
from app.models.config_baseline import ConfigBaseline
from app.models.host import OpnsenseHost
from app.services import backup_store, baseline_compare, baseline_map, baseline_severity as sev, notification_secret_store
from app.services.backup_diff_service import InvalidConfig, parse_redacted

logger = logging.getLogger(__name__)

KEY_NAME = "baseline_fp_key"
BASELINE_RUN_BUDGET = 120.0            # seconds of wall time per run; the rest is done in the next run (checked before each firewall, a running comparison is not stopped)
LARGE_FILE_BYTES = 8 * 1024 * 1024     # compared all the same, but the duration is logged
PARTNER_FRESH_MIN_HOURS = 12

CLEAN, DRIFT, NO_BASELINE, NO_BACKUP, STALE, INTEGRITY, ERROR, DISABLED = (
    "clean", "drift", "no_baseline", "no_backup", "stale", "baseline_integrity", "error", "disabled")
KEEPS_ALARM = frozenset({NO_BACKUP, STALE, ERROR, DISABLED})      # nothing can be judged in these states: an open alarm stays as it is
_RETRY_STATES = frozenset({NO_BACKUP, STALE, DISABLED, INTEGRITY})  # looked at again in every run (cheap)
_RETRY_ERROR_CODES = frozenset({"internal", "timeout"})


def _now() -> datetime:
    return datetime.now(timezone.utc)


def fingerprint_key() -> bytes:
    """The key of this installation for the fingerprints and the marks of secrets. Created on first use, a file in the secret store (0600)."""
    value = notification_secret_store.read_secret(KEY_NAME)
    if not value or len(value) < 32:
        value = secrets.token_hex(32)
        notification_secret_store.save_secret(KEY_NAME, value)
    return value.encode("ascii")


def alarm_threshold() -> int:
    try:
        return max(1, min(3, int(runtime_settings.value("baseline_alarm_min_level"))))
    except (TypeError, ValueError):
        return sev.DEFAULT_THRESHOLD


async def get_state(db: AsyncSession, host_id: uuid.UUID) -> BaselineDriftState | None:
    return await db.get(BaselineDriftState, host_id)


async def list_states(db: AsyncSession) -> dict[uuid.UUID, BaselineDriftState]:
    return {row.host_id: row for row in (await db.scalars(select(BaselineDriftState))).all()}


def counting(row: BaselineDriftState, threshold: int | None = None) -> list[dict]:
    """The areas that count toward an alarm: a fingerprint (not only expected entries), not received by sync from the partner, at or above the level."""
    level = alarm_threshold() if threshold is None else threshold
    return [s for s in (row.sections or []) if s.get("fp") and not s.get("via_sync") and sev.rank(s.get("severity")) >= level]


def _interval_hours(cfg: BackupSettings | None) -> int:
    return max(1, int(cfg.interval_hours)) if cfg is not None else 24


async def _backup_settings(db: AsyncSession) -> BackupSettings | None:
    return await db.get(BackupSettings, 1)


# ── one firewall ────────────────────────────────────────────────────────────────────────────────────────────────

def _reset(row: BaselineDriftState, baseline: ConfigBaseline | None) -> None:
    row.baseline_id = baseline.id if baseline is not None else None
    row.sections, row.section_fps, row.alerted, row.severity, row.fingerprint = [], {}, {}, None, None
    row.compared_snapshot_id, row.compared_at, row.duration_ms, row.unknown_count = None, None, None, 0


def _new_row(host_id: uuid.UUID) -> BaselineDriftState:
    return BaselineDriftState(host_id=host_id, state=NO_BASELINE, generation=0, sections=[], unknown_count=0, ruleset_version=sev.RULESET_VERSION, updated_at=_now())


def _set_state(row: BaselineDriftState, state: str, code: str | None = None) -> None:
    row.state, row.code = state, code
    row.ruleset_version = sev.RULESET_VERSION
    row.updated_at = _now()


def _set_integrity(row: BaselineDriftState, code: str) -> None:
    """The baseline file cannot be trusted: a deviation of its own, level high, one alarm per cause."""
    previous = (row.alerted or {}).get("integrity")
    row.sections, row.section_fps = [], {}
    row.severity, row.fingerprint = "high", None
    row.alerted = {"integrity": code}
    if previous != code:
        row.generation = (row.generation or 0) + 1
    _set_state(row, INTEGRITY, code)


def _pair_hours(cfg: BackupSettings | None) -> int:
    return max(PARTNER_FRESH_MIN_HOURS, 2 * _interval_hours(cfg))


def apply_pair(row: BaselineDriftState, partner: BaselineDriftState | None, now: datetime, max_age_hours: int, partner_name: str | None) -> None:
    """The HA step and the generation, from what is stored: marks the areas the partner has with the same fingerprint (``partner_equal``) and, on the
    receiving node of the sync, ``via_sync``; then the level of the firewall and the generation. Idempotent: runs again whenever the partner was compared."""
    row.ha = {"partner": partner_name} if partner_name else None
    if row.state != DRIFT:
        return
    sections = [dict(s, via_sync=False, partner_equal=False) for s in (row.sections or [])]
    fresh = (partner is not None and partner.state == DRIFT and partner.compared_at is not None
             and now - partner.compared_at <= timedelta(hours=max_age_hours))
    if fresh:
        theirs = {s["area"]: s.get("fp") for s in (partner.sections or []) if s.get("fp")}
        receiver = bool(partner.sync_source) and not bool(row.sync_source)
        for s in sections:
            if s.get("fp") and theirs.get(s["area"]) == s["fp"]:
                s["partner_equal"] = True
                s["via_sync"] = receiver
    row.sections = sections
    row.section_fps = {s["area"]: s["fp"] for s in sections if s.get("fp")}
    counted = [s for s in sections if s.get("fp") and not s["via_sync"]]
    row.severity = max((s["severity"] for s in counted), key=sev.rank, default=None)
    row.fingerprint = baseline_compare.total_fingerprint(fingerprint_key(), counted, str(row.baseline_id))
    threshold = alarm_threshold()
    now_alerted = {s["area"]: s["fp"] for s in counted if sev.rank(s["severity"]) >= threshold}
    before = row.alerted or {}
    if any(before.get(area) != fp for area, fp in now_alerted.items()):
        row.generation = (row.generation or 0) + 1
    row.alerted = now_alerted


async def expectation_for(db: AsyncSession, host_id: uuid.UUID, baseline: ConfigBaseline, newest_xml) -> baseline_map.Expectation | None:
    """The "rolled out by OPNexus itself" hook for the comparison of this firewall, or None when there is nothing it could apply to. Loads the successful
    deployments of THIS firewall (the six kinds of ``baseline_map``) that were rolled out after the baseline was approved: identifier on the firewall, what was
    sent and when. Whether an entry really is such a deployment is decided by ``baseline_map.Expectation`` (the object in the file must equal what was sent)."""
    deployments: dict[tuple[str, str], tuple[dict | None, datetime]] = {}
    for spec in baseline_map.SPECS.values():
        if not spec.enabled:
            continue
        model, remote = spec.deployment, getattr(spec.deployment, spec.uuid_attr)
        query = select(remote, model.last_payload, model.deployed_at).where(
            model.host_id == host_id, model.status == "success", remote.is_not(None), model.deployed_at > baseline.approved_at)
        for ident, payload, at in (await db.execute(query)).all():
            deployments[(spec.key, ident)] = (payload, at)
    return baseline_map.Expectation(newest_xml, deployments) if deployments else None


async def _snapshots(host_id: uuid.UUID) -> list[dict]:
    return await asyncio.to_thread(backup_store.list_snapshots, host_id)


def _stale_limit(cfg: BackupSettings | None) -> timedelta:
    return timedelta(hours=max(3 * _interval_hours(cfg), 6))


def _is_stale(cfg: BackupSettings | None, newest: dict | None) -> bool:
    """Scheduled backups are on and the newest one is older than three intervals (the same limit as the alarm "No current backup")."""
    return newest is not None and (cfg is None or cfg.scheduled_enabled) and _now() - newest["created_at"] > _stale_limit(cfg)


def _needs_compare(row: BaselineDriftState | None, baseline: ConfigBaseline, newest: dict | None, file_present: bool, cfg: BackupSettings | None) -> bool:
    if row is None or row.baseline_id != baseline.id or row.ruleset_version != sev.RULESET_VERSION:
        return True
    if row.state in _RETRY_STATES or (row.state == ERROR and row.code in _RETRY_ERROR_CODES):
        return True
    if not file_present or _is_stale(cfg, newest):          # the baseline file vanished, or the newest backup got too old since the last run
        return True
    return newest is not None and row.compared_snapshot_id != newest["id"]


def _unreadable_side(baseline_content: bytes) -> str:
    """Which of the two files failed to parse: the baseline (``invalid``) or the newest backup (``newest_invalid``)."""
    try:
        parse_redacted(baseline_content, b"0" * 16)
    except InvalidConfig:
        return "invalid"
    return "newest_invalid"


async def compare_one(db: AsyncSession, host: OpnsenseHost, baseline: ConfigBaseline, row: BaselineDriftState, newest: dict | None,
                      cfg: BackupSettings | None, key: bytes) -> BaselineDriftState:
    """Compares one firewall and fills its state row (not committed). Never raises for a file problem: the problem is the state."""
    started = time.monotonic()
    if row.baseline_id != baseline.id:
        _reset(row, baseline)
    row.baseline_id = baseline.id
    base = await asyncio.to_thread(backup_store.read_snapshot, host.id, baseline.snapshot_id)
    if base is None:
        _set_integrity(row, "missing")
        return row
    if hashlib.sha256(base).hexdigest() != baseline.sha256:
        _set_integrity(row, "hash_mismatch")
        return row
    if newest is None:
        _set_state(row, NO_BACKUP)
        return row
    if _is_stale(cfg, newest):
        _set_state(row, STALE)
        return row
    content = await asyncio.to_thread(backup_store.read_snapshot, host.id, newest["id"])
    if content is None:
        _set_state(row, NO_BACKUP)
        return row
    try:
        expected = await expectation_for(db, host.id, baseline, content)
        result = await asyncio.to_thread(baseline_compare.compare, base, content, key, expected)
    except InvalidConfig:
        side = _unreadable_side(base)
        if side == "invalid":
            _set_integrity(row, "invalid")
        else:
            _set_state(row, ERROR, "newest_invalid")
        return row
    rows = baseline_compare.summarize(result)
    unknown = [g for g in (baseline_compare.generalise(p) for p in result["unknown"]) if g]
    if len(result["unknown"]) > (row.unknown_count or 0):
        logger.info("Baseline comparison of %s: %d configuration nodes the section table does not know (%s)", host.name, len(result["unknown"]),
                    ", ".join(unknown[:5]))
    elapsed = int((time.monotonic() - started) * 1000)
    if len(content) > LARGE_FILE_BYTES:
        logger.info("Baseline comparison of %s: %d bytes compared in %d ms", host.name, len(content), elapsed)
    row.compared_snapshot_id, row.compared_at = newest["id"], _now()
    row.duration_ms, row.unknown_count = elapsed, len(result["unknown"])
    row.sync_source = await asyncio.to_thread(baseline_compare.sync_source, content)
    row.sections = rows
    _set_state(row, CLEAN if result["clean"] else DRIFT)
    if result["clean"]:
        row.severity, row.fingerprint, row.section_fps, row.alerted = None, None, {}, {}
    return row


def _partner_of(host: OpnsenseHost, hosts: list[OpnsenseHost]) -> OpnsenseHost | None:
    if not host.cluster_name:
        return None
    return next((h for h in hosts if h.id != host.id and h.enabled and h.cluster_name == host.cluster_name), None)


async def run_due(db: AsyncSession, *, only: set[uuid.UUID] | None = None, force: bool = False) -> dict:
    """One run over every firewall: compares what changed, keeps the state of the others up to date, then settles the HA pairs. ``only`` limits it to
    some firewalls (the page asks for one), ``force`` compares them even when nothing changed. Returns counts for the log."""
    started = time.monotonic()
    result = {"compared": 0, "skipped": 0, "errors": 0, "hosts": 0}
    cfg = await _backup_settings(db)
    hosts = list((await db.scalars(select(OpnsenseHost).order_by(OpnsenseHost.name))).all())
    result["hosts"] = len(hosts)
    baselines = {b.host_id: b for b in (await db.scalars(select(ConfigBaseline).where(ConfigBaseline.active.is_(True)))).all()}
    states = await list_states(db)
    key = fingerprint_key()
    todo: list[tuple[OpnsenseHost, ConfigBaseline, dict | None]] = []
    for host in hosts:
        if only is not None and host.id not in only:
            continue
        row = states.get(host.id)
        baseline = baselines.get(host.id)
        if not host.enabled:
            if row is not None and row.state != DISABLED:
                _set_state(row, DISABLED)
            continue
        if baseline is None:
            if row is None or row.state != NO_BASELINE or row.baseline_id is not None:
                row = row or _new_row(host.id)
                if row.host_id not in states:
                    db.add(row)
                    states[host.id] = row
                _reset(row, None)
                row.generation = row.generation or 0
                _set_state(row, NO_BASELINE)
            continue
        snapshots = await _snapshots(host.id)
        newest = snapshots[0] if snapshots else None
        if force or _needs_compare(row, baseline, newest, any(snap["id"] == baseline.snapshot_id for snap in snapshots), cfg):
            todo.append((host, baseline, newest))
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    todo.sort(key=lambda item: (getattr(states.get(item[0].id), "compared_at", None) or oldest))      # the one compared longest ago first
    await db.commit()
    plan = [(host.id, host.name, host, baseline, newest) for host, baseline, newest in todo]       # plain values first: a rollback expires the objects
    for host_id, host_name, host, baseline, newest in plan:
        if time.monotonic() - started > BASELINE_RUN_BUDGET:
            result["skipped"] += 1
            continue
        try:
            row = states.get(host_id)
            if row is None:
                row = _new_row(host_id)
                db.add(row)
                states[host_id] = row
            try:
                await compare_one(db, host, baseline, row, newest, cfg, key)
            except Exception:
                logger.exception("Baseline comparison of %s failed", host_name)
                result["errors"] += 1
                row.baseline_id = baseline.id
                _set_state(row, ERROR, "internal")
            else:
                result["compared"] += 1
            await db.commit()
        except Exception:                                  # the database itself: start from what is stored
            await db.rollback()
            logger.exception("Baseline state of %s could not be written", host_name)
            states = await list_states(db)
    # The HA step and the generation over everything that has a state: cheap (database only) and repeatable, so a partner that was compared later is taken into account.
    try:
        for host in hosts:
            row = states.get(host.id)
            if row is None or not host.enabled:
                continue
            if row.state in (DRIFT, CLEAN) or row.ha is not None:
                partner = _partner_of(host, hosts)
                apply_pair(row, states.get(partner.id) if partner else None, _now(), _pair_hours(cfg), partner.name if partner else None)
        await db.commit()
    except Exception:
        await db.rollback()
        logger.exception("Baseline HA step failed")
    return result


async def check_alarm_now() -> None:
    """The alarm follows the state right after a comparison wrote it (1.47 fix): runs the ``baseline_drift`` check alone, in a session of its own, instead of
    leaving the state and the alarm apart until the next round of the notification loop (up to a minute). Never raises: a failing check is logged and the
    loop catches up on its next round. Runs never overlap (``notification_service.run_notification_checks``)."""
    from app.database import SessionLocal
    from app.services import notification_service
    try:
        async with SessionLocal() as db:
            await notification_service.run_notification_checks(db, only=frozenset({"baseline_drift"}))
    except Exception:
        logger.exception("Baseline alarm check after a comparison failed")


async def compare_host(db: AsyncSession, host: OpnsenseHost) -> BaselineDriftState | None:
    """One firewall now, whatever changed (the page asks for it; also after a baseline was set or ended)."""
    await run_due(db, only={host.id}, force=True)
    state = await get_state(db, host.id)
    if state is not None:
        await db.refresh(state)
    return state


# ── why a baseline alarm closed ─────────────────────────────────────────────────────────────────────────────────

async def resolution_of(db: AsyncSession, host_id: uuid.UUID | None, baseline_id: str | None) -> str:
    """The reason a baseline alarm ended, from the state now: ``host_removed``, ``baseline_ended`` (no baseline any more), ``rebaselined`` (a new baseline
    was approved) or ``fixed`` (the next comparison is clean, or only below the alarm level)."""
    host = await db.get(OpnsenseHost, host_id) if host_id else None
    if host is None:
        return "host_removed"
    active = await db.scalar(select(ConfigBaseline).where(ConfigBaseline.host_id == host.id, ConfigBaseline.active.is_(True)))
    if active is None:
        return "baseline_ended"
    if baseline_id and str(active.id) != str(baseline_id):
        return "rebaselined"
    return "fixed"
