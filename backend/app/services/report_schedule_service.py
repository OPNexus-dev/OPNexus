"""Scheduled reports by e-mail (1.47, A-8): the rhythm, the checks that are repeated at every send, and the send itself.

Called by ``main._report_schedule_loop`` (leader only; a high-availability pair sends from the active node only). The state that keeps a restart from sending
twice is in the row: a due slot is CLAIMED in one transaction (``next_run_at`` moves to the next slot, ``last_status`` becomes ``sending``, the row is locked with
``FOR UPDATE SKIP LOCKED``) and only then is the mail built and sent. A process that dies in between leaves ``sending`` behind; the next round closes it as
``failed`` (``interrupted``) and the report is reported as not sent. So a report is never sent twice for one slot, and never silently lost.

Rights are judged when the slot is due, not when the schedule was made (the same rule as for a scheduled maintenance): the account that planned it must still exist,
hold ``reports.plan`` and the read right of the kind; a recipient outside the notification recipients needs ``settings.write`` of that account as it is now. Otherwise
nothing is sent, the schedule is marked ``skipped`` with a reason code, the audit trail records it and the alarm ``report_not_sent`` goes out.

Nothing about the content is stored or audited: ``last_detail`` and the audit entry hold the reason code, the kind and the recipients, never a row of the report.
"""
import logging
import re
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, true
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.report_schedule import ReportSchedule
from app.models.user import AdminUser
from app.services import audit_service, notification_delivery, notification_settings_service, permission_service, report_content_service as content

logger = logging.getLogger(__name__)

KINDS = content.KINDS
CADENCES = ("daily", "weekly", "monthly")
LANGUAGES = ("en", "de")
MAX_RECIPIENTS = 10
MAX_SCHEDULES = 50
INTERRUPTED_AFTER = timedelta(minutes=15)
CLAIM_GRACE = timedelta(minutes=2)
# One mail address: no space, comma, semicolon, angle bracket or quote (these would end the address or add a second one in the header) and no control character.
_ADDRESS = re.compile(r"^[^@\s,;<>\"'()\[\]\\]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,}$")

# German source texts of the audit messages (the web interface translates them, frontend/lib/i18n/serverMessages.ts).
MESSAGES = {
    "sent": "Bericht gesendet",
    "creator_gone": "Bericht übersprungen: Das planende Konto gibt es nicht mehr, nichts gesendet",
    "creator_no_permission": "Bericht übersprungen: Das planende Konto darf den Bericht nicht mehr lesen oder planen (Recht entzogen), nichts gesendet",
    "recipient_not_allowed": "Bericht übersprungen: Ein Empfänger gehört nicht mehr zu den bekannten Empfängern, nichts gesendet",
    "group_gone": "Bericht übersprungen: Die Gerätegruppe gibt es nicht mehr, nichts gesendet",
    "feature_off": "Bericht übersprungen: Die Funktion hinter dem Bericht ist ausgeschaltet, nichts gesendet",
    "smtp_not_configured": "Bericht nicht gesendet: E-Mail-Versand nicht eingerichtet",
    "send_failed": "Bericht nicht gesendet: Versand fehlgeschlagen",
    "build_failed": "Bericht nicht gesendet: Der Bericht konnte nicht erstellt werden",
    "interrupted": "Bericht nicht gesendet: Ablauf unterbrochen",
}
SKIP_REASONS = frozenset({"creator_gone", "creator_no_permission", "recipient_not_allowed", "group_gone", "feature_off"})


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── Rhythm ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def slot_after(cadence: str, weekday: int | None, day_of_month: int | None, hour: int, after: datetime) -> datetime:
    """The first slot strictly after ``after`` (UTC): the given hour, on every day / on the given weekday (0 = Monday) / on the given day of the month (1..28)."""
    after = after.astimezone(timezone.utc)
    candidate = after.replace(hour=hour, minute=0, second=0, microsecond=0)
    if cadence == "daily":
        return candidate if candidate > after else candidate + timedelta(days=1)
    if cadence == "weekly":
        candidate += timedelta(days=((weekday or 0) - candidate.weekday()) % 7)
        return candidate if candidate > after else candidate + timedelta(days=7)
    candidate = candidate.replace(day=day_of_month or 1)
    if candidate > after:
        return candidate
    year, month = (candidate.year, candidate.month + 1) if candidate.month < 12 else (candidate.year + 1, 1)
    return candidate.replace(year=year, month=month)


def next_slot(sched: ReportSchedule, after: datetime) -> datetime:
    return slot_after(sched.cadence, sched.weekday, sched.day_of_month, sched.hour_utc, after)


# ── Recipients and rights ────────────────────────────────────────────────────────────────────────────────────────────────────

def normalize_recipients(values: list[str]) -> list[str] | None:
    """The addresses in lower case, without duplicates, in the given order; None when one is not a plain address or there are none or too many."""
    seen: list[str] = []
    for raw in values:
        value = (raw or "").strip().lower()
        if len(value) > 254 or not _ADDRESS.match(value) or ".." in value:
            return None
        if value not in seen:
            seen.append(value)
    return seen if 1 <= len(seen) <= MAX_RECIPIENTS else None


async def known_recipients(db: AsyncSession) -> set[str]:
    """The notification recipients of the settings (Settings › Notifications): the addresses that were already approved as targets of OPNexus mail."""
    row = await notification_settings_service.get_settings(db)
    return {str(a).strip().lower() for a in (row.smtp_to_addresses or [])}


def outside(recipients: list[str], known: set[str]) -> list[str]:
    return [r for r in recipients if r.lower() not in known]


async def creator_problem(db: AsyncSession, sched: ReportSchedule) -> str | None:
    """Why this schedule may not be sent now (a reason code), or None. Judged from the planning account's role as it is now; only the name is stored, so a deleted
    account that was created again under the same name counts as the same person (the rule of the scheduled maintenance)."""
    user = await db.scalar(select(AdminUser).where(AdminUser.username == sched.planned_by))
    if user is None:
        return "creator_gone"
    held = await permission_service.role_permissions(db, user.role)
    if "reports.plan" not in held or content.READ_RIGHT[sched.kind] not in held:
        return "creator_no_permission"
    if outside(list(sched.recipients or []), await known_recipients(db)) and "settings.write" not in held:
        return "recipient_not_allowed"
    return None


# ── Sending ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@contextmanager
def _as_actor(planned_by: str):
    """Audit events of an unattended send name the person who planned it (the same wording as a scheduled maintenance)."""
    token = audit_service.context.set({"actor": f"{planned_by} (geplant)"[:150], "id": str(uuid.uuid4())})
    try:
        yield
    finally:
        audit_service.context.reset(token)


async def _record(db: AsyncSession, sched_id: uuid.UUID, status: str, reason: str | None, recipients: int, *, audit_status: str, manual_by: str | None = None) -> None:
    """Writes the outcome into the row (code and counts only) and one audit entry per send. Never raises: the outcome must not be lost to an audit problem."""
    row = await db.get(ReportSchedule, sched_id, populate_existing=True)
    if row is None:
        return
    row.last_status, row.last_detail = status, {"reason": reason, "recipients": recipients, **({"by": manual_by} if manual_by else {})}
    if row.last_run_at is None:
        row.last_run_at = _now()
    kind, name, recips = row.kind, row.name, list(row.recipients or [])
    await db.commit()
    try:
        await audit_service.persist(
            kind="report_schedule", action="send", status=audit_status, entity_id=str(sched_id), entity_name=name,
            message=MESSAGES.get(reason or "sent"),
            details={"report": kind, "recipients": recips, "schedule_id": str(sched_id), **({"reason": reason} if reason else {}), **({"manual": True} if manual_by else {})})
    except Exception:
        logger.exception("Report schedule %s: the audit entry could not be written", sched_id)


async def deliver(db: AsyncSession, sched_id: uuid.UUID, slot: datetime, *, manual_by: str | None = None) -> str:
    """Builds and sends one report for ``slot`` (the schedule is already claimed). Returns the outcome: ``sent``, ``skipped`` or ``failed``."""
    sched = await db.get(ReportSchedule, sched_id, populate_existing=True)
    if sched is None:
        return "failed"
    recipients = list(sched.recipients or [])
    problem = await creator_problem(db, sched)
    if problem is not None:
        await _record(db, sched_id, "skipped", problem, len(recipients), audit_status="denied", manual_by=manual_by)
        logger.warning("Report schedule %s skipped: %s", sched_id, problem)
        return "skipped"
    settings_row = await notification_settings_service.get_settings(db)
    if not settings_row.smtp_host or not settings_row.smtp_from_address:
        await _record(db, sched_id, "failed", "smtp_not_configured", len(recipients), audit_status="error", manual_by=manual_by)
        return "failed"
    try:
        data = await content.build(db, sched.kind, sched.language, slot=slot, cadence=sched.cadence, group_id=sched.group_id)
    except content.GroupGone:
        await _record(db, sched_id, "skipped", "group_gone", len(recipients), audit_status="denied", manual_by=manual_by)
        return "skipped"
    except content.FeatureOff:
        await _record(db, sched_id, "skipped", "feature_off", len(recipients), audit_status="denied", manual_by=manual_by)
        return "skipped"
    except Exception:
        logger.exception("Report schedule %s: the report could not be built", sched_id)
        await db.rollback()
        await _record(db, sched_id, "failed", "build_failed", len(recipients), audit_status="error", manual_by=manual_by)
        return "failed"
    from app.services.report_texts import tr
    name, planned_by, language, kind = sched.name, sched.planned_by, sched.language, sched.kind
    subject = tr("subject", language, title=data.title)
    attachment = (f"opnexus-{kind}-{slot.astimezone(timezone.utc).strftime('%Y-%m-%d')}.csv", content.to_csv(data), "text/csv")
    try:
        await notification_delivery.send_email(
            settings_row, subject, content.to_text(data, language, name=name, planned_by=planned_by),
            to=recipients, html=content.to_html(data, language, name=name, planned_by=planned_by), attachments=[attachment])
    except Exception as exc:
        logger.warning("Report schedule %s: sending failed (%s)", sched_id, type(exc).__name__)
        await _record(db, sched_id, "failed", "send_failed", len(recipients), audit_status="error", manual_by=manual_by)
        return "failed"
    await _record(db, sched_id, "sent", None, len(recipients), audit_status="success", manual_by=manual_by)
    return "sent"


async def run_due(db: AsyncSession) -> dict:
    """Claims and sends every due schedule, one row per transaction. Returns the counts."""
    result = {"due": 0, "sent": 0, "skipped": 0, "failed": 0}
    seen: set = set()
    while True:
        sched = await db.scalar(
            select(ReportSchedule)
            .where(ReportSchedule.enabled.is_(True), ReportSchedule.next_run_at <= _now(), ReportSchedule.last_status.is_distinct_from("sending"),
                   ReportSchedule.id.not_in(seen) if seen else true())
            .order_by(ReportSchedule.next_run_at, ReportSchedule.id).limit(1)
            .with_for_update(skip_locked=True).execution_options(populate_existing=True))
        if sched is None:
            await db.commit()
            break
        seen.add(sched.id)
        now = _now()
        sched.next_run_at = next_slot(sched, max(now, sched.next_run_at))        # the claim: a restart finds the next slot, not this one again
        sched.last_status, sched.last_run_at, sched.last_detail = "sending", now, None
        # The period ends at the latest slot that has passed: one step before the next one (after a long stop that is not the missed slot, but the newest).
        slot = content.period_start(sched.cadence, sched.next_run_at)
        sched_id, planned_by = sched.id, sched.planned_by
        await db.commit()
        result["due"] += 1
        with _as_actor(planned_by):
            try:
                outcome = await deliver(db, sched_id, slot)
            except Exception:
                logger.exception("Report schedule %s failed", sched_id)
                await db.rollback()
                await _record(db, sched_id, "failed", "send_failed", 0, audit_status="error")
                outcome = "failed"
        result[outcome] += 1
    return result


async def recover_interrupted(db: AsyncSession) -> int:
    """A row that stays ``sending`` (the process died between the claim and the outcome) is closed as failed once it is old enough; it is reported as not sent."""
    rows = (await db.scalars(select(ReportSchedule).where(ReportSchedule.last_status == "sending", ReportSchedule.last_run_at < _now() - INTERRUPTED_AFTER)
                             .with_for_update(skip_locked=True))).all()
    for row in rows:
        row.last_status, row.last_detail = "failed", {"reason": "interrupted", "recipients": len(row.recipients or [])}
    await db.commit()
    return len(rows)


async def send_now(db: AsyncSession, sched: ReportSchedule, by: str) -> str:
    """A person asks for the report now (to try a schedule): the same checks and the same mail, for the period that ends now. Does not move the next slot.
    Refused (``busy``) while the schedule is being sent."""
    row = await db.scalar(select(ReportSchedule).where(ReportSchedule.id == sched.id).with_for_update(skip_locked=True).execution_options(populate_existing=True))
    if row is None or (row.last_status == "sending" and row.last_run_at and _now() - row.last_run_at < INTERRUPTED_AFTER):
        await db.rollback()
        return "busy"
    row.last_status, row.last_run_at, row.last_detail = "sending", _now(), None
    sched_id = row.id
    await db.commit()
    return await deliver(db, sched_id, _now(), manual_by=by)      # the audit actor is the person who asked (set by the request)


async def problems(db: AsyncSession) -> list[ReportSchedule]:
    """The enabled schedules whose last send did not happen (skipped or failed): what the alarm ``report_not_sent`` stands for."""
    return list((await db.scalars(select(ReportSchedule).where(ReportSchedule.enabled.is_(True), ReportSchedule.last_status.in_(("skipped", "failed"))))).all())
