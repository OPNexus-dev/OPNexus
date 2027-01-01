"""Orchestrates the notification feature: runs each enabled check, dedups
against previously open problems, and delivers on transitions. The single
testable entry point — called directly by main.py's background loop AND
directly by tests, same pattern as rule_deploy_service.sweep_expired_deployments.
"""
import asyncio
import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.notification import NotificationChannel, NotificationProblem, NotificationSettings
from app.services import ha_checks, monitor_checks, notification_channels, notification_checks, notification_dedup, notification_delivery, notification_i18n
from app.services import delivery_failures, network_drift_service, proxy_settings_service, notification_mute_service, notification_settings_service

logger = logging.getLogger(__name__)


def _now() -> datetime:
    return datetime.now(timezone.utc)


# (problem_type, settings-enabled-flag, check function)
ALWAYS = None      # "flag" of a check that no switch in the settings can mute


def _enabled(settings_row, flag) -> bool:
    return flag is ALWAYS or bool(getattr(settings_row, flag))


_CHECKS = [
    ("host_offline", "host_offline_enabled", notification_checks.check_host_offline),
    ("cert_expiry", "cert_expiring_enabled", notification_checks.check_certificates),
    ("rule_drift", "rule_drift_enabled", notification_checks.check_rule_drift),
    ("revert_failed", "revert_failed_enabled", notification_checks.check_revert_failed),
    ("blocklist_expiry", ALWAYS, notification_checks.check_blocklist_expiry),   # 1.48: an expired block that could not be lifted is always told
    ("maintenance_unknown", "maintenance_unknown_enabled", notification_checks.check_maintenance_unknown),
    ("fleet_job_attention", "maintenance_unknown_enabled", notification_checks.check_fleet_jobs),
    # Guarded Change alpha: rides on the "rollback failed" switch (an unproven rollback is that class of problem)
    ("guarded_change_attention", "revert_failed_enabled", notification_checks.check_guarded_change_attention),
    ("carp_split_brain", "carp_health_enabled", notification_checks.check_carp_health),
    ("nat_drift", "nat_drift_enabled", notification_checks.check_nat_drift),
    ("network_drift", "network_drift_enabled", notification_checks.check_network_drift),
    ("carp_auto_revert_failed", "carp_auto_revert_failed_enabled", notification_checks.check_carp_auto_revert_failed),
    ("scheduled_maintenance_failed", "scheduled_maintenance_failed_enabled", notification_checks.check_scheduled_maintenance_failed),
    ("backup_stale", "backup_failed_enabled", notification_checks.check_backup_stale),
    ("backup_offsite_failed", "backup_failed_enabled", notification_checks.check_backup_offsite),
    ("compliance_finding", "compliance_alerts_enabled", notification_checks.check_compliance),
    ("gateway_down", "gateway_down_enabled", monitor_checks.check_gateway_down),
    ("resource_threshold", "resource_threshold_enabled", monitor_checks.check_resource_threshold),
    ("service_down", "service_down_enabled", monitor_checks.check_service_down),
    ("api_rights_missing", "api_rights_enabled", monitor_checks.check_api_rights_missing),
    ("server_disk", "server_disk_enabled", notification_checks.check_server_disk),
    ("rollout_paused", "rollout_problems_enabled", notification_checks.check_rollout_paused),
    ("rollout_start_failed", "rollout_problems_enabled", notification_checks.check_rollout_start_failed),
    ("ha_standby_down", "ha_alerts_enabled", ha_checks.check_standby_down),
    ("ha_replication_lag", "ha_alerts_enabled", ha_checks.check_replication_lag),
    ("ha_slot_retention", "ha_alerts_enabled", ha_checks.check_slot_retention),
    ("ha_sync_stale", "ha_alerts_enabled", ha_checks.check_sync_stale),
    ("ha_split_brain", "ha_alerts_enabled", ha_checks.check_split_brain),
    ("ha_agent_down", "ha_alerts_enabled", ha_checks.check_agent_down),
    ("proxy_change_reverted", ALWAYS, proxy_settings_service.check_reverted),   # 1.48: addresses/ports taken back without a click
    ("proxy_change_failed", ALWAYS, proxy_settings_service.check_failed),   # 1.48: the revert failed, the web interface may be unreachable
    ("network_batch_partial", "revert_failed_enabled", notification_checks.check_network_batch_problems),   # P2-06: a batch that did not end cleanly
    ("dhcp_pool_exhausted", ALWAYS, notification_checks.check_dhcp_pool_exhausted),   # P2-08: a DHCP pool is full (the sampler setting is its switch)
    ("setting_api_damaged", ALWAYS, notification_checks.check_setting_api_damaged),   # 1.47 B-5: a tunable broke the API and could not be taken back (never held back)
    ("kea_ha_partner", ALWAYS, notification_checks.check_kea_ha_partner),   # 1.45 K4: a Kea HA node is cut off from its partner (its own switch is the setting kea_ha_alarm_enabled)
    ("approval_pending", "approval_requests_enabled", notification_checks.check_approval_pending),
    ("approvals_disabled", ALWAYS, notification_checks.check_approvals_disabled),   # a weakened duty is always announced (F2, 1.43)
    ("alarm_muted", ALWAYS, notification_checks.check_alarm_mutes),   # P12 M-2: a mute was set or lifted (never held back itself)
    ("rule_review_due", "rule_lifecycle_enabled", notification_checks.check_rule_review_due),
    ("rule_expiring", "rule_lifecycle_enabled", notification_checks.check_rule_expiring),
    ("rule_expiry_problem", "rule_lifecycle_enabled", notification_checks.check_rule_expiry_problem),
    ("baseline_drift", "baseline_drift_enabled", notification_checks.check_baseline_drift),   # 1.47 A-4: one alarm per firewall and deviation state
    ("git_export_failed", "backup_failed_enabled", notification_checks.check_git_export_failed),   # 1.47 A-11: a firewall was not exported (or the push failed)
    ("report_not_sent", "report_problems_enabled", notification_checks.check_report_not_sent),   # 1.47 A-8: a scheduled report was skipped or failed
]

# Event-like problems: when they drop out of the window nothing was "fixed", so no
# "behoben" message goes out for them.
_NO_RESOLVED_NOTICE = {"scheduled_maintenance_failed", "rollout_start_failed", "approvals_disabled", "network_batch_partial", "alarm_muted", "report_not_sent", "proxy_change_reverted"}


# Delivery limits (1.29): a hanging channel must neither delay the others nor hold up the check loop.
DELIVERY_TIMEOUT_SECONDS = 20.0    # one target (webhook, e-mail, one channel) for one message
DELIVERY_CYCLE_BUDGET_SECONDS = 90.0  # everything one check cycle sends, in total
DELIVERY_PARALLEL = 10             # targets served at the same time within a cycle


async def _attempt(label: str, make_call, gate: asyncio.Semaphore | None = None, started: list | None = None, channel_id=None) -> None:
    """One delivery target: its own timeout, its own failure — never an exception for the caller. Texts logged
    here come from NotificationDeliveryError (names the channel and the HTTP status, never the URL or token)."""
    try:
        if gate is not None:
            await gate.acquire()
        if started is not None:
            started.append(label)  # the target was really tried (a cancelled wait for the gate does not count)
        try:
            await asyncio.wait_for(make_call(), DELIVERY_TIMEOUT_SECONDS)
        finally:
            if gate is not None:
                gate.release()
        if channel_id is not None:
            delivery_failures.record_success(channel_id)
    except notification_delivery.NotificationDeliveryError as exc:
        logger.exception("%s delivery failed", label)
        if channel_id is not None:
            delivery_failures.record_failure(channel_id, str(exc))
    except asyncio.TimeoutError:
        logger.warning("%s delivery timed out after %.0f s", label, DELIVERY_TIMEOUT_SECONDS)
        if channel_id is not None:
            delivery_failures.record_failure(channel_id, "Zustellung fehlgeschlagen (Zeitüberschreitung)")
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # a broken target must not take the others down
        logger.warning("%s delivery failed unexpectedly (%s)", label, type(exc).__name__)
        if channel_id is not None:
            delivery_failures.record_failure(channel_id, f"Zustellung fehlgeschlagen ({type(exc).__name__})")


def _closed_by_switch(problem: NotificationProblem) -> bool:
    """A DHCP pool alarm closes when the sampler is switched off (nothing is measured any more), the Kea HA alarm when it is switched off: nothing was fixed, so no "resolved" message (G4 fix, L-8)."""
    from app import runtime_settings
    if problem.problem_type == "kea_ha_partner":
        return not runtime_settings.value("kea_ha_alarm_enabled")          # 1.45 K4: switched off in the settings: nothing was fixed
    return problem.problem_type == "dhcp_pool_exhausted" and not runtime_settings.value("naming_sampler_enabled")


async def _deliver(
    settings_row: NotificationSettings, problem: NotificationProblem, transition: str, channels: list[NotificationChannel] = (),
    gate: asyncio.Semaphore | None = None,
) -> None:
    """Best-effort, not an audit trail: attempted once per transition and
    never retried, even on failure — avoids retry-storming a broken webhook
    URL or SMTP relay every poll cycle. Webhook, e-mail and every channel are
    served in parallel, each with its own timeout (the order has no meaning)."""
    if transition == "resolved" and (problem.problem_type in _NO_RESOLVED_NOTICE or _closed_by_switch(problem)):
        problem.resolved_notified_at = _now()
        return
    where = f"{problem.problem_type}/{problem.dedup_key}"
    calls = []
    started: list = []
    if settings_row.webhook_enabled:
        calls.append(_attempt(f"Webhook for {where}", lambda: notification_delivery.send_webhook(settings_row, problem, transition), gate, started))
    if settings_row.email_enabled:
        async def email():
            subject, body = notification_delivery.render_message(problem, transition)
            await notification_delivery.send_email(settings_row, subject, body)
        calls.append(_attempt(f"Email for {where}", email, gate, started))
    for channel in channels:
        calls.append(_attempt(f"Channel {channel.name} ({channel.channel_type}) for {where}",
                              lambda channel=channel: notification_channels.send(channel, problem, transition), gate, started, getattr(channel, "id", None)))
    try:
        await asyncio.gather(*calls, return_exceptions=True)
    finally:
        # "Attempted" is what is recorded (also when a target failed or timed out). A message the cycle budget
        # cancelled before ANY target was tried stays unrecorded: an opened problem is sent again next cycle.
        if started or not calls:
            if transition == "resolved":
                problem.resolved_notified_at = _now()
            else:
                problem.last_notified_at = _now()


async def _deliver_all(settings_row: NotificationSettings, pending: list[tuple[NotificationProblem, str]],
                       channels: list[NotificationChannel]) -> None:
    """Everything this cycle found, in parallel, within DELIVERY_CYCLE_BUDGET_SECONDS in total."""
    if not pending:
        return
    gate = asyncio.Semaphore(DELIVERY_PARALLEL)
    tasks = [asyncio.ensure_future(_deliver(settings_row, problem, transition, channels, gate)) for problem, transition in pending]
    done, late = await asyncio.wait(tasks, timeout=DELIVERY_CYCLE_BUDGET_SECONDS)
    for task in late:
        task.cancel()
    if late:
        logger.warning("Notification delivery stopped after %.0f s: %d of %d messages were not completed",
                       DELIVERY_CYCLE_BUDGET_SECONDS, len(late), len(tasks))
        await asyncio.gather(*late, return_exceptions=True)  # let the cancelled ones record "attempted"
    for task in done:
        if not task.cancelled() and task.exception() is not None:
            logger.warning("Notification delivery failed unexpectedly (%s)", type(task.exception()).__name__)


_RUN_LOCKS: dict[int, asyncio.Lock] = {}


def _run_lock() -> asyncio.Lock:
    """One run at a time per event loop: the poll loop and a check started by something else (``only=``) would otherwise open the same problem twice
    (``uq_notification_problem_key``). Kept per loop because every test brings its own."""
    loop_id = id(asyncio.get_running_loop())
    if loop_id not in _RUN_LOCKS:
        _RUN_LOCKS.clear()
        _RUN_LOCKS[loop_id] = asyncio.Lock()
    return _RUN_LOCKS[loop_id]


async def run_notification_checks(db: AsyncSession, only: frozenset[str] | None = None) -> dict:
    """Runs the checks (all, or only the problem types in ``only``), opens/closes problems and delivers the transitions. Runs never overlap."""
    async with _run_lock():
        return await _run_notification_checks(db, only)


async def _run_notification_checks(db: AsyncSession, only: frozenset[str] | None) -> dict:
    settings_row = await notification_settings_service.get_settings(db)
    result = {"opened": 0, "resolved": 0}
    channels = await notification_channels.enabled_channels(db)
    pending: list[tuple[NotificationProblem, str]] = []

    for problem_type, enabled_flag, check_fn in _CHECKS:
        if only is not None and problem_type not in only:
            continue
        if not _enabled(settings_row, enabled_flag):
            # Deliberately leaves any already-open problems of this type
            # untouched rather than auto-resolving them — disabling a
            # check just stops new notifications, it isn't a claim that
            # the underlying problem went away.
            if problem_type == "network_drift":
                # The comparison state (P2-02) is only kept up to date by the check: while it is off the state would age (no false
                # "overdue" or "deleted on the source" after switching it on again), so it is dropped.
                await network_drift_service.purge_clusters(db, set())
            continue
        try:
            current = await check_fn(db)
        except Exception:
            logger.exception("Notification check %s failed", problem_type)
            continue

        opened, resolved = await notification_dedup.diff_and_update(db, problem_type, current)
        if problem_type == "approval_pending":
            await notification_checks.annotate_approval_outcomes(db, resolved)  # the "resolved" text names the outcome
        if problem_type == "baseline_drift":
            resolved = await notification_checks.annotate_baseline_outcomes(db, resolved, opened)  # names why it closed; a replaced state gets no "resolved"
        pending += [(problem, "opened") for problem in opened] + [(problem, "resolved") for problem in resolved]
        result["opened"] += len(opened)
        result["resolved"] += len(resolved)

    # Open problems that no target was ever tried for (an earlier cycle ran out of time) are sent now.
    enabled_types = [t for t, flag, _fn in _CHECKS if _enabled(settings_row, flag) and (only is None or t in only)]
    already = {id(problem) for problem, _transition in pending}
    undelivered = (await db.scalars(
        select(NotificationProblem).where(
            NotificationProblem.status == "open", NotificationProblem.last_notified_at.is_(None),
            NotificationProblem.problem_type.in_(enabled_types),
        )
    )).all() if enabled_types else []
    pending += [(problem, "opened") for problem in undelivered if id(problem) not in already]
    # Mutes (1.46): the ones that ran out are removed, and a problem that is still open under one of them is announced once more
    # (with the note that the mute ended); then whatever a running mute or an acknowledgement holds back is taken out of the list.
    # The problems stay in the list and in the database; only the messages are held back.
    now = _now()
    seen = {id(problem) for problem, _transition in pending}
    ended = [p for p in await notification_mute_service.end_expired(db, now) if p.problem_type in enabled_types and id(p) not in seen]
    pending += [(problem, "opened") for problem in ended]
    mutes = await notification_mute_service.active_mutes(db, now)
    pending = [(problem, transition) for problem, transition in pending if not notification_mute_service.hold_back(problem, transition, mutes, now)]
    # Delivered once all checks ran (and in parallel): a slow target no longer holds up the checks after it.
    # The language is a context variable: every delivery task is started inside _deliver_all and copies it.
    token = notification_i18n.set_current(await notification_i18n.effective_language(db, settings_row.language))
    try:
        await _deliver_all(settings_row, pending, channels)
    finally:
        notification_i18n.reset_current(token)
    await db.commit()
    return result
