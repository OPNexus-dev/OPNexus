"""Guarded Change r6: firewall alarms that arrive after an operation ended (or never belonged to one).

Reliability
* The firewall numbers every alarm in its stream (plugin 0.1.7). OPNexus reads "after sequence N" - never by time, so a
  clock difference between OPNexus and the firewall cannot hide an alarm.
* Inserts and the cursor advance in ONE transaction; the alarm id `<stream>:<seq>` is unique. A repeated or
  overlapping poll, a backend restart or a lost connection therefore neither loses nor duplicates an alarm: the next
  successful poll continues from the stored cursor and delivers what was missed.
* A firewall whose stream id changed (history gone: reinstall, file deleted) or whose oldest kept alarm lies beyond
  the cursor (rotated away while unreachable) produces an own alarm (reset / gap) instead of silently missing alarms.
* Notifications are keyed by the alarm id (notification_dedup): one notification per alarm, however often polled.

Separation from the operation's result
* The operation row is never changed by an alarm. The alarm records the phase it arrived in (see GuardedChangeAlert).
* "late" is decided on the FIREWALL's clock only (alarm time vs. the journal's finished_at) - both come from the
  same clock.

Which late alarms block new changes (write lock + no new operation) and which only notify:
  BLOCK  the alarm means the protection state is NOT proven: a rollback or its verification failed, an unconfirmed
         value may still be active, the journal is unreadable or could not be written, the boot verification failed,
         or alarms themselves may be lost (stream reset / gap after the first sync). Unknown alarm types block too
         (fail-closed).
  NOTIFY the alarm describes something that is already safe or that changed nothing: nothing was applied (apply
         failed / window over / arm failed), a rollback that was verified, an informational foreign edit that was
         kept, a package update that rolled back first, the effect proof failed AND the firewall rolled back and
         verified (the operation records that).
  An alarm raised while the operation was still running is part of that operation's history: the operation itself
  carries the lock and the result, so it adds no second lock.
A blocking alarm is cleared only when the firewall verifies the protection state again (read-only `verify`), never
by a note.
"""
import asyncio
import hashlib
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.database import SessionLocal
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.guarded_change import GuardedChangeAlert, GuardedChangeAlertCursor, GuardedChangeOperation, GuardedChangeProfile
from app.services import opnsense_client as client
from app.services.guarded_change import fwapi

logger = logging.getLogger(__name__)

POLL_SECONDS = 60
MAX_PAGES = 20
POLL_TIMEOUT = 15            # r7 (review R6R-07): per firewall call; the poll runs in its own loop, never in tick()
POLL_CONCURRENCY = 4
CHANNEL_GRACE = timedelta(minutes=15)   # r7 (R6R-04): alarms unreadable this long -> an own (notify) alarm
BLOCKING = {
    "ROLLBACK_VERIFICATION_FAILED", "ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT", "ROLLBACK_EXCEPTION",
    "conflict_marker_ambiguous", "conflict_rule_deleted_by_someone_else", "conflict_field_changed_by_someone_else",
    "neutralized_foreign_edit_kept_disabled", "journal_unreadable", "journal_lock_timeout_not_written",
    "rollback_overdue", "rollback_blocked_by_config_lock", "applied_change_not_visible_in_pf", "late_apply_undone",
    "early_hook_error", "start_hook_error", "sweep_error", "alert_line_unreadable",
    "alert_stream_reset", "alerts_lost_gap", "alerts_sequence_regressed",
    "rollback_blocked_by_disk_full", "carp_password_lost_vip_not_restored", "disk_full_live",    # plugin 0.1.46
    "rollback_deferred_boot_budget",                                                             # plugin 0.1.48
}
NOTIFY = {
    "apply_failed", "apply_aborted_window_already_over", "arm_failed_guard_not_ready", "package_lifecycle_rollback",
    "info_rule_deleted_by_someone_else_during_window", "foreign_audit_field_change_kept",
    "foreign_change_on_guarded_change_object", "effect_not_proven", "alerts_history_incomplete_before_first_sync",
    "alert_channel_unavailable", "linked_rollout_split", "restore_saved_with_validation_errors",
    "states_unreadable_not_ended",                                                               # plugin 0.1.58
}
# notices that are sent also when they are raised while the operation runs: its result alone does not tell them
ALWAYS_NOTIFY = {"restore_saved_with_validation_errors", "states_unreadable_not_ended"}


# review M1: these block also when they are raised while the operation runs - the operation's own result can look clean
# (lock released) while the firewall is not: alarm -> why
ALWAYS_BLOCK = {
    "ha_sync_target_not_restored": "die HA-Synchronisation der Firewall ist nicht wiederhergestellt",
    "carp_password_lost_vip_not_restored": "die virtuelle IP wurde nicht wiederhergestellt (CARP-Passwort verloren)",
    "disk_full_live": "die Platte der Firewall ist voll, ein Rückbau kann warten",
}


def now() -> datetime:
    return datetime.now(timezone.utc)


def classify(name: str, op: GuardedChangeOperation | None, op_id_given: bool, fw_time: float | None) -> tuple[str, bool, str]:
    """(phase, blocks, reason)."""
    if not op_id_given:
        phase = "no_operation"
    elif op is None:
        phase = "unknown_operation"
    elif op.state != "done":
        phase = "during_operation"
    else:
        finished = (op.fw_status or {}).get("finished_at") or (op.fw_status or {}).get("confirmed_at")
        phase = "during_operation" if finished and fw_time is not None and fw_time <= float(finished) else "late"
    kind = "block" if name in BLOCKING or name not in NOTIFY else "notify"
    if name in ALWAYS_BLOCK:
        return phase, True, ALWAYS_BLOCK[name]
    if phase == "during_operation":
        return phase, False, "während des Vorgangs: Teil seines Ergebnisses (der Vorgang trägt Sperre und Ergebnis)"
    if kind == "block":
        why = "unbekannter Alarmtyp (sicherheitshalber sperrend)" if name not in BLOCKING else \
            "Schutzzustand nicht nachgewiesen"
        return phase, True, why
    return phase, False, "nur Benachrichtigung: nichts angewendet oder Rückbau nachgewiesen"


async def _store(db, host, a: dict, cursor_new: bool) -> bool:
    """Insert one alarm idempotently. True if it was new."""
    op_id = None
    raw = a.get("op_id")
    try:
        op_id = uuid.UUID(str(raw)) if raw else None
    except ValueError:
        op_id = None
    op = await db.get(GuardedChangeOperation, op_id) if op_id else None
    phase, blocks, reason = classify(a.get("alert", "?"), op, bool(raw), a.get("t"))
    detail = {k: v for k, v in a.items() if k not in ("seq", "stream", "id", "t", "op_id", "alert")}
    if raw and op_id is None:
        detail["op_ref"] = str(raw)[:80]
    fw_id = a.get("id")
    if not fw_id:      # r7 (R6R-02): never str(None) - every id-less alarm would collide on one key
        fw_id = "noid:" + hashlib.sha256(json.dumps(a, sort_keys=True, default=str).encode()).hexdigest()[:40]
    row = {"id": uuid.uuid4(), "host_id": host.id, "host_name": host.name, "fw_alert_id": str(fw_id)[:100],
           "stream": a.get("stream"), "seq": a.get("seq"), "op_id": op_id, "alert": str(a.get("alert", "?"))[:80],
           "detail": detail, "fw_time": a.get("t"), "received_at": now(), "phase": phase,
           "op_state_at_receipt": op.state if op else None, "op_outcome_at_receipt": op.outcome if op else None,
           "blocks": blocks, "reason": reason}
    res = await db.execute(pg_insert(GuardedChangeAlert).values(**row).on_conflict_do_nothing(index_elements=["host_id", "fw_alert_id"])
                           .returning(GuardedChangeAlert.id))
    return res.first() is not None


def _synthetic(host, name: str, stream: str | None, **detail) -> dict:
    return {"id": f"opnexus:{name}:{host.id}:{uuid.uuid4().hex[:12]}", "alert": name, "stream": stream, "seq": None,
            "t": None, "op_id": None, **detail}


def _channel_alarm(host, cur) -> dict:
    """One (notify) alarm per outage of the alarm channel: deterministic id from the last good poll."""
    since = int(cur.last_ok_at.timestamp()) if cur.last_ok_at else 0
    return {"id": f"opnexus:alert_channel_unavailable:{host.id}:{since}", "alert": "alert_channel_unavailable",
            "stream": cur.stream, "seq": None, "t": None, "op_id": None, "last_ok_at": cur.last_ok_at.isoformat()
            if cur.last_ok_at else None, "last_error": cur.last_error}


async def _channel_failed(db, host, cur, error: str, out: dict) -> dict:
    cur.last_error = error
    # r7 (review R6R-04): a channel that stays unreadable is not silent any more. It does not block by itself (a
    # firewall whose plugin was removed on purpose would be locked for good); an open operation holds the lock anyway.
    if cur.last_ok_at is not None and now() - cur.last_ok_at > CHANNEL_GRACE:
        out["new"] += await _store(db, host, _channel_alarm(host, cur), False)
    await db.commit()
    out["error"] = error
    return out


async def poll_host(host_id, timeout: float = POLL_TIMEOUT) -> dict:
    """One host: read pages after the cursor, store, advance the cursor - all in one transaction per page."""
    out = {"new": 0, "pages": 0}
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, host_id)
        if host is None:
            return out
        cur = await db.get(GuardedChangeAlertCursor, host_id, with_for_update=True, populate_existing=True)
        if cur is None:
            cur = GuardedChangeAlertCursor(host_id=host_id, stream=None, last_seq=0)
            db.add(cur)
        cur.last_attempt_at = now()
        for _ in range(MAX_PAGES):
            try:
                r = await fwapi.alerts(host, cur.last_seq, cur.stream, timeout=timeout)
            except client.OpnsenseAPIError as exc:
                return await _channel_failed(db, host, cur, f"nicht erreichbar: {str(exc)[:200]}", out)
            if r.get("status") not in (None, "ok") or "stream" not in r:
                return await _channel_failed(db, host, cur, f"Plugin ohne nummerierten Alarmstrom: {str(r)[:200]}", out)
            first_sync = cur.stream is None
            if cur.stream and r["stream"] != cur.stream:
                out["new"] += await _store(db, host, _synthetic(host, "alert_stream_reset", r["stream"],
                                                                 previous_stream=cur.stream, previous_last_seq=cur.last_seq), False)
                cur.stream, cur.last_seq = r["stream"], 0
                continue                                    # read the new stream from its start
            cur.stream = r["stream"]
            if isinstance(r.get("last_seq"), int) and r["last_seq"] < cur.last_seq:
                # r7 (review R6R-03): the firewall's numbering went backwards on the same stream (counter lost):
                # numbers OPNexus already has may be re-used for other alarms -> blocking, verified by a person
                out["new"] += await _store(db, host, {**_synthetic(host, "alerts_sequence_regressed", cur.stream,
                                                                    firewall_last_seq=r["last_seq"],
                                                                    cursor=cur.last_seq),
                                                      "id": f"opnexus:alerts_sequence_regressed:{host.id}:{cur.stream}:"
                                                            f"{r['last_seq']}:{cur.last_seq}"}, False)
                cur.last_ok_at, cur.last_error = now(), None
                await db.commit()
                out["pages"] += 1
                break
            oldest = r.get("oldest_seq")
            expected = cur.last_seq + 1
            if oldest and oldest > expected:
                name = "alerts_history_incomplete_before_first_sync" if first_sync and cur.last_seq == 0 else "alerts_lost_gap"
                out["new"] += await _store(db, host, _synthetic(host, name, cur.stream, missing_from=expected,
                                                                 missing_to=oldest - 1), False)
                expected = oldest
            for a in sorted((a for a in r.get("alerts") or [] if isinstance(a.get("seq"), int)), key=lambda a: a["seq"]):
                if a["seq"] <= cur.last_seq:
                    continue
                if a["seq"] > expected:
                    # r7 (review R6R-02): a hole INSIDE the stream (a lost or unreadable line) is a gap, too
                    out["new"] += await _store(db, host, {**_synthetic(host, "alerts_lost_gap", cur.stream,
                                                                        missing_from=expected, missing_to=a["seq"] - 1),
                                                          "id": f"opnexus:alerts_lost_gap:{host.id}:{cur.stream}:"
                                                                f"{expected}-{a['seq'] - 1}"}, False)
                out["new"] += await _store(db, host, a, first_sync)
                cur.last_seq = a["seq"]
                expected = a["seq"] + 1
            for a in r.get("unsequenced") or []:
                out["new"] += await _store(db, host, a, first_sync)
            cur.last_ok_at, cur.last_error = now(), None
            await db.commit()                               # inserts + cursor together
            out["pages"] += 1
            if not r.get("more"):
                break
            cur = await db.get(GuardedChangeAlertCursor, host_id, with_for_update=True, populate_existing=True)
        await _live_alarms(db, host, out)
    return out


async def _live_alarms(db, host, out: dict) -> None:
    """Plugin 0.1.46: on a full disk the firewall can write neither its journal nor an alarm; `info` computes what is
    wrong when asked. Asked only while an operation holds this firewall. One alarm per operation."""
    held = await db.scalar(select(GuardedChangeOperation.id).where(GuardedChangeOperation.host_id == host.id,
                                                                GuardedChangeOperation.holds_lock.is_(True)).limit(1))
    if held is None:
        return
    try:
        cap = await fwapi.info(host, timeout=POLL_TIMEOUT)
    except client.OpnsenseAPIError:
        return                                          # the alarm channel above reports an unreachable firewall
    for a in cap.get("live_alarms") or []:
        if isinstance(a, dict) and a.get("alert") == "disk_full":       # an overdue rollback OPNexus sees itself
            op_ref = str(a.get("op_id") or "")[:36]
            out["new"] += await _store(db, host, {**_synthetic(host, "disk_full_live", None, reason=str(a.get("reason"))[:200]),
                                                  "id": f"opnexus:disk_full:{op_ref}", "op_id": op_ref or None}, False)
    await db.commit()


async def hosts_to_poll() -> list:
    async with SessionLocal() as db:
        ids = set((await db.scalars(select(GuardedChangeOperation.host_id).where(GuardedChangeOperation.host_id.is_not(None))
                                    .distinct())).all())
        ids |= set((await db.scalars(select(GuardedChangeAlertCursor.host_id))).all())
        # r7 (R6R-01): a firewall with a Guarded Change profile is polled before its first operation (e.g. re-added)
        ids |= set((await db.scalars(select(GuardedChangeProfile.host_id).distinct())).all())
    return [i for i in ids if i is not None]


async def poll_all() -> dict:
    """r7 (review R6R-07): firewalls in parallel (bounded), each with a hard time limit - one unreachable firewall no
    longer delays the others or the engine."""
    sem = asyncio.Semaphore(POLL_CONCURRENCY)
    res: dict = {}

    async def one(hid):
        async with sem:
            try:
                res[str(hid)] = await asyncio.wait_for(poll_host(hid), timeout=POLL_TIMEOUT * 4)
            except Exception as exc:  # noqa: BLE001 - one firewall must not stop the others
                logger.warning("Guarded Change alarm poll of %s failed: %s", hid, exc)
                res[str(hid)] = {"error": f"{type(exc).__name__}: {exc}"[:200]}
    await asyncio.gather(*(one(h) for h in await hosts_to_poll()))
    return res


async def poll_loop():
    """r7 (review R6R-07): its own leader-gated loop, independent of the engine tick."""
    from app import leader
    while True:
        await leader.checkpoint()
        try:
            await poll_all()
        except Exception:  # noqa: BLE001
            logger.exception("Guarded Change alarm poll loop failed")
        await asyncio.sleep(POLL_SECONDS)


async def blocking_alert(db, host_id):
    """The first uncleared blocking alarm of the firewall (the write lock the gate also checks)."""
    return await db.scalar(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host_id, GuardedChangeAlert.blocks.is_(True),
                                                         GuardedChangeAlert.cleared_at.is_(None)).order_by(GuardedChangeAlert.received_at))


async def verify_and_clear(db, alert: GuardedChangeAlert, actor: str, note: str) -> dict:
    """A person asks the firewall to verify the protection state again. Verified -> every blocking alarm of the same
    scope (same operation; or the whole firewall for alarms without an operation) up to the verified sequence number
    is cleared. Not verified -> nothing changes."""
    from app.services.guarded_change.service import _audit_alert, _need_note
    note = _need_note(note)
    if not alert.blocks or alert.cleared_at is not None:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID, detail="Dieser Alarm sperrt nicht (mehr)")
    host = await db.get(OpnsenseHost, alert.host_id) if alert.host_id else None
    if host is None:
        raise api_error(409, ErrorCode.GUARDED_CHANGE_INVALID, detail="Firewall nicht mehr in OPNexus")
    op_scope = str(alert.op_id) if alert.op_id else None
    verify_started = now()
    try:
        r = await fwapi.verify(host, op_scope)
    except client.OpnsenseAPIError as exc:
        await _audit_alert(alert, "verify", "rejected", note, reason=f"nicht erreichbar: {str(exc)[:150]}")
        return {"verified": False, "reason": f"Firewall nicht erreichbar: {str(exc)[:200]}"}
    if op_scope and (r.get("known") is False or r.get("code") == "unknown_operation"):
        # R6-02: the firewall no longer knows the operation (journal gone): verify the whole firewall instead - nothing
        # open, nothing unreadable, and no active rule with a Guarded Change marker without a confirmed journal (plugin 0.1.8)
        try:
            r = {**(await fwapi.verify(host, None)), "fallback": "operation unknown to the firewall: firewall-wide check"}
        except client.OpnsenseAPIError as exc:
            await _audit_alert(alert, "verify", "rejected", note, reason=f"nicht erreichbar: {str(exc)[:150]}")
            return {"verified": False, "reason": f"Firewall nicht erreichbar: {str(exc)[:200]}"}
    if not r.get("verified"):
        await _audit_alert(alert, "verify", "rejected", note, problems=r.get("problems"))
        return {"verified": False, "reason": "; ".join(r.get("problems") or []) or str(r.get("detail") or r)[:300],
                "firewall": r}
    up_to = r.get("alerts_last_seq")
    synced = None
    if up_to is not None:
        # R6-04 (soak r6 smoke): an alarm raised BEFORE this verification (e.g. by the refused check while the journal was
        # still broken) may not have been polled yet; it would arrive afterwards as a fresh blocking alarm although the
        # firewall has just verified the state. Read the stream up to now first, then clear everything up to `up_to`.
        # Alarms raised after the verification (seq > up_to) still block; a failed poll only leaves the old behaviour.
        synced = await poll_host(alert.host_id)
    v_stream = r.get("alerts_stream") or alert.stream          # plugin >= 0.1.10 reports its CURRENT stream
    checked_at = r.get("checked_at")

    def covered(a: GuardedChangeAlert) -> bool:
        """r7 (review R6R-10/R6R-11): was this alarm raised before the verification it is cleared by?"""
        if a.seq is not None and up_to is not None and a.stream == v_stream:
            return a.seq <= up_to                           # same stream: by number
        if a.seq is not None:
            return a.received_at is not None and a.received_at <= verify_started   # an older stream: by receipt
        if a.fw_time is not None and checked_at is not None:
            return float(a.fw_time) <= float(checked_at)     # unsequenced: by the firewall's own clock
        return a.received_at is not None and a.received_at <= verify_started      # synthetic (OPNexus) alarms
    q = select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == alert.host_id, GuardedChangeAlert.blocks.is_(True),
                                      GuardedChangeAlert.cleared_at.is_(None))
    q = q.where(GuardedChangeAlert.op_id == alert.op_id) if alert.op_id else q.where(GuardedChangeAlert.op_id.is_(None))
    cleared = []
    for a in (await db.scalars(q)).all():
        if not covered(a):
            continue                                         # raised after the verification: stays
        a.cleared_at, a.cleared_by, a.clear_note = now(), actor, note
        a.clear_detail = {"firewall_verify": r}
        cleared.append(str(a.id))
    await db.commit()
    await _audit_alert(alert, "verify", "accepted", note, cleared=cleared)
    return {"verified": True, "cleared": cleared, "firewall": r, "synced": synced}


async def acknowledge(db, alert: GuardedChangeAlert, actor: str, note: str) -> GuardedChangeAlert:
    """Kenntnisnahme of a notify alarm: recorded, the alarm stays visible; never clears a blocking alarm."""
    from app.services.guarded_change.service import _audit_alert, _need_note
    note = _need_note(note)
    alert.acknowledged_at, alert.acknowledged_by, alert.ack_note = now(), actor, note
    await db.commit()
    await _audit_alert(alert, "acknowledge", "saved", note, blocks=alert.blocks)
    return alert
