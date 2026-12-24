"""Scheduled reports by e-mail (1.47, A-8).

    GET    /report-schedules              reports.read   the schedules, which kinds the caller may plan, whether e-mail is set up, the known recipients and (admins) the groups
    GET    /report-schedules/summary      reports.read   for the dashboard card: counts, the next sends, the schedules whose last send did not happen
    POST   /report-schedules              reports.plan   plan a report
    PUT    /report-schedules/{id}         reports.plan   change it (``expected_version``: the version the editor was filled from)
    DELETE /report-schedules/{id}         reports.plan   delete it
    POST   /report-schedules/{id}/send    reports.plan   send it now (to try it); the period ends now, the next slot does not move

Rules (all re-checked when a slot is due, see ``report_schedule_service``): the planner needs the read right of the kind (a report shows what that page shows);
recipients outside the notification recipients and a device-group filter need ``settings.write``. There is no PDF on the server: "Print as PDF" is the print view of
the report page. Nothing here writes to a firewall; the audit trail records every change (request log) and every send (recipients and kind, never content).
"""
import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.policy import DeviceGroup
from app.models.report_schedule import ReportSchedule
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.services import edit_version, notification_settings_service, report_content_service as content, report_schedule_service as service

router = APIRouter(prefix="/report-schedules", tags=["reports"])


class ScheduleWrite(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: Literal["changes", "security", "recertification", "baselines"]
    cadence: Literal["daily", "weekly", "monthly"]
    weekday: int | None = Field(default=None, ge=0, le=6)            # 0 = Monday (weekly)
    day_of_month: int | None = Field(default=None, ge=1, le=28)      # monthly
    hour_utc: int = Field(default=6, ge=0, le=23)
    recipients: list[str] = Field(min_length=1, max_length=service.MAX_RECIPIENTS)
    language: Literal["en", "de"] = "en"
    group_id: uuid.UUID | None = None
    enabled: bool = True
    expected_version: str | None = Field(default=None, max_length=32)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        value = " ".join(value.replace("\x00", "").split())
        if not value:
            raise ValueError("name must not be empty")
        return value


def version_of(row: ReportSchedule) -> str:
    """What the editor changes (not the outcome of the last send, which moves on its own)."""
    return edit_version.version_of(name=row.name, kind=row.kind, cadence=row.cadence, weekday=row.weekday, day_of_month=row.day_of_month, hour=row.hour_utc,
                                   recipients=list(row.recipients or []), language=row.language, group=str(row.group_id) if row.group_id else None, enabled=row.enabled)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def read(row: ReportSchedule, group_names: dict) -> dict:
    return {
        "id": str(row.id), "name": row.name, "kind": row.kind, "cadence": row.cadence, "weekday": row.weekday, "day_of_month": row.day_of_month, "hour_utc": row.hour_utc,
        "recipients": list(row.recipients or []), "language": row.language, "group_id": str(row.group_id) if row.group_id else None,
        "group_name": group_names.get(row.group_id) if row.group_id else None, "enabled": row.enabled, "planned_by": row.planned_by,
        "next_run_at": _iso(row.next_run_at), "last_run_at": _iso(row.last_run_at), "last_status": row.last_status,
        "last_reason": (row.last_detail or {}).get("reason"), "version": version_of(row),
    }


async def _group_names(db: AsyncSession) -> dict:
    return {g.id: g.name for g in (await db.scalars(select(DeviceGroup))).all()}


async def _get(db: AsyncSession, schedule_id: uuid.UUID) -> ReportSchedule:
    row = await db.get(ReportSchedule, schedule_id, populate_existing=True)
    if row is None:
        raise api_error(404, ErrorCode.REPORT_NOT_FOUND)
    return row


@router.get("")
async def list_schedules(request: Request, db: AsyncSession = Depends(get_db)):
    rows = (await db.scalars(select(ReportSchedule).order_by(ReportSchedule.name, ReportSchedule.id))).all()
    names = await _group_names(db)
    settings_row = await notification_settings_service.get_settings(db)
    admin = permissions.has(request, "settings.write")
    return {
        "items": [read(r, names) for r in rows],
        "kinds": [{"kind": k, "right": content.READ_RIGHT[k], "allowed": permissions.has(request, content.READ_RIGHT[k])} for k in content.KINDS],
        "smtp_configured": bool(settings_row.smtp_host and settings_row.smtp_from_address),
        "known_recipients": sorted(await service.known_recipients(db)) if permissions.has(request, "notifications.read") or admin else [],
        "may_enter_recipients": admin,
        "groups": [{"id": str(i), "name": n} for i, n in sorted(names.items(), key=lambda kv: kv[1].lower())] if admin else [],
        "max_schedules": service.MAX_SCHEDULES, "max_recipients": service.MAX_RECIPIENTS,
    }


@router.get("/summary")
async def summary(db: AsyncSession = Depends(get_db)):
    """Counts and the next sends for the dashboard card; no recipient and no content."""
    rows = (await db.scalars(select(ReportSchedule).order_by(ReportSchedule.next_run_at, ReportSchedule.id))).all()
    enabled = [r for r in rows if r.enabled]
    problems = [r for r in enabled if r.last_status in ("skipped", "failed")]
    brief = lambda r: {"id": str(r.id), "name": r.name, "kind": r.kind, "next_run_at": _iso(r.next_run_at), "last_status": r.last_status, "last_reason": (r.last_detail or {}).get("reason")}
    return {"total": len(rows), "enabled": len(enabled), "problems": len(problems), "next": [brief(r) for r in enabled[:3]], "problem_items": [brief(r) for r in problems[:3]]}


async def _checked(request: Request, db: AsyncSession, payload: ScheduleWrite, existing: ReportSchedule | None) -> tuple[list[str], dict]:
    """The rules of planning that are not about the shape of the data (the shape is the schema's job). Returns (normalised recipients, the rhythm fields)."""
    if not permissions.has(request, content.READ_RIGHT[payload.kind]):
        raise api_error(403, ErrorCode.REPORT_KIND_NOT_READABLE, permission=content.READ_RIGHT[payload.kind])
    if payload.cadence == "weekly" and payload.weekday is None or payload.cadence == "monthly" and payload.day_of_month is None:
        raise api_error(422, ErrorCode.REPORT_INVALID, field="weekday" if payload.cadence == "weekly" else "day_of_month")
    recipients = service.normalize_recipients(payload.recipients)
    if recipients is None:
        raise api_error(422, ErrorCode.REPORT_RECIPIENTS_INVALID, max=service.MAX_RECIPIENTS)
    admin = permissions.has(request, "settings.write")
    if not admin and service.outside(recipients, await service.known_recipients(db)):
        raise api_error(403, ErrorCode.REPORT_RECIPIENT_NOT_ALLOWED)
    if payload.group_id is not None and (existing is None or existing.group_id != payload.group_id):
        if not admin:
            raise api_error(403, ErrorCode.REPORT_GROUP_FILTER_ADMIN)
        if await db.get(DeviceGroup, payload.group_id) is None:
            raise api_error(422, ErrorCode.REPORT_GROUP_NOT_FOUND)
    if payload.group_id is None and existing is not None and existing.group_id is not None and not admin:
        raise api_error(403, ErrorCode.REPORT_GROUP_FILTER_ADMIN)     # taking the filter away widens the report: the same people as setting it
    rhythm = {"cadence": payload.cadence, "weekday": payload.weekday if payload.cadence == "weekly" else None,
              "day_of_month": payload.day_of_month if payload.cadence == "monthly" else None, "hour_utc": payload.hour_utc}
    return recipients, rhythm


@router.post("", status_code=201)
async def create_schedule(payload: ScheduleWrite, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    if (await db.scalar(select(func.count()).select_from(ReportSchedule))) >= service.MAX_SCHEDULES:
        raise api_error(409, ErrorCode.REPORT_LIMIT_REACHED, max=service.MAX_SCHEDULES)
    recipients, rhythm = await _checked(request, db, payload, None)
    now = datetime.now(timezone.utc)
    row = ReportSchedule(name=payload.name, kind=payload.kind, **rhythm, recipients=recipients, language=payload.language, group_id=payload.group_id,
                         enabled=payload.enabled, planned_by=user.username, created_at=now, updated_at=now,
                         next_run_at=service.slot_after(rhythm["cadence"], rhythm["weekday"], rhythm["day_of_month"], rhythm["hour_utc"], now))
    db.add(row)
    await db.commit()
    return read(row, await _group_names(db))


@router.put("/{schedule_id}")
async def update_schedule(schedule_id: uuid.UUID, payload: ScheduleWrite, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await _get(db, schedule_id)
    edit_version.ensure_current(payload.expected_version, version_of(row))
    recipients, rhythm = await _checked(request, db, payload, row)
    now = datetime.now(timezone.utc)
    moved = (row.cadence, row.weekday, row.day_of_month, row.hour_utc, row.enabled) != (rhythm["cadence"], rhythm["weekday"], rhythm["day_of_month"], rhythm["hour_utc"], payload.enabled)
    row.name, row.kind, row.recipients, row.language, row.group_id, row.enabled = payload.name, payload.kind, recipients, payload.language, payload.group_id, payload.enabled
    row.cadence, row.weekday, row.day_of_month, row.hour_utc = rhythm["cadence"], rhythm["weekday"], rhythm["day_of_month"], rhythm["hour_utc"]
    row.planned_by, row.updated_at = user.username, now       # the rights of whoever changed it last are the ones checked at the next send
    if moved:
        row.next_run_at = service.next_slot(row, now)
    if row.last_status in ("skipped", "failed"):
        row.last_status, row.last_detail = None, None         # changed on purpose: the old outcome does not stand for the new settings (the alarm closes)
    await db.commit()
    return read(row, await _group_names(db))


@router.delete("/{schedule_id}", status_code=204)
async def delete_schedule(schedule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    row = await _get(db, schedule_id)
    await db.delete(row)
    await db.commit()


@router.post("/{schedule_id}/send")
async def send_now(schedule_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await _get(db, schedule_id)
    # The report is made with the rights of whoever planned the schedule (not the caller's) and goes to ITS recipients: somebody else may trigger it only as an administrator
    # (1.47 review L5). Whoever wants to try another person's schedule changes it first (the editor then makes them the planner).
    if row.planned_by != user.username and not permissions.has(request, "settings.write"):
        raise api_error(403, ErrorCode.REPORT_SEND_NOT_OWN)
    settings_row = await notification_settings_service.get_settings(db)
    if not settings_row.smtp_host or not settings_row.smtp_from_address:
        raise api_error(409, ErrorCode.REPORT_SMTP_NOT_CONFIGURED)
    outcome = await service.send_now(db, row, user.username)
    if outcome == "busy":
        raise api_error(409, ErrorCode.REPORT_BUSY)
    return read(await _get(db, schedule_id), await _group_names(db)) | {"outcome": outcome}
