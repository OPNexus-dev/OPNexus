import uuid
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.errors import ErrorCode, api_error
from app.database import get_db
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.models.host import OpnsenseHost
from app.models.notification import NotificationChannel, NotificationMute, NotificationProblem
from app.schemas.notification import (
    AckRequest,
    MuteCreate,
    MuteRead,
    NotificationChannelCreate,
    NotificationChannelRead,
    NotificationChannelUpdate,
    NotificationProblemRead,
    NotificationSettingsRead,
    NotificationSettingsUpdate,
    TestNotificationRequest,
)
from app.services import approval_policy, audit_service, delivery_failures, edit_version, notification_channels, notification_dedup, notification_delivery, notification_i18n, notification_mute_service, notification_secret_store, notification_settings_service, url_guard

router = APIRouter(prefix="/notifications", tags=["notifications"])


def _redact_url(url: str | None) -> str | None:
    """Webhook URLs very often carry the credential itself (a token in the path or
    query), so anyone who can read the URL can post to the receiver. Readers see
    only where it points."""
    if not url:
        return url
    parts = urlsplit(url)
    if not parts.hostname:
        return "…"
    return f"{parts.scheme}://{parts.hostname}{f':{parts.port}' if parts.port else ''}/…"


@router.get("/settings", response_model=NotificationSettingsRead)
async def read_settings(request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await notification_settings_service.get_settings(db)
    result = NotificationSettingsRead.model_validate(row).model_copy(update={"version": notification_settings_service.version_of(row)})
    if not permissions.has(request, "settings.write"):
        result = result.model_copy(update={"webhook_url": _redact_url(result.webhook_url)})
    return result


@router.put("/settings", response_model=NotificationSettingsRead)
async def update_settings(payload: NotificationSettingsUpdate, request: Request, db: AsyncSession = Depends(get_db)):
    if (payload.approval_requests_enabled is not None and getattr(request.state, "api_token", None) is not None
            and payload.approval_requests_enabled != (await notification_settings_service.get_settings(db)).approval_requests_enabled
            and approval_policy.is_on(await approval_policy.read_settings(db))):
        # The switch of the approval messages belongs to the duty (R18): while it is on, like the duty's own settings it is not for a token
        # (a token that could mute it could take the second pair of eyes out of the loop unseen). Sending the value it already has is fine,
        # and with the duty off the switch is an ordinary setting.
        raise api_error(403, ErrorCode.API_TOKEN_SCOPE_FORBIDDEN, scope="session")
    if payload.webhook_url:
        try:
            payload.webhook_url = url_guard.validate_url(payload.webhook_url)
        except ValueError as exc:
            raise api_error(422, ErrorCode.NOTIFICATION_WEBHOOK_URL_INVALID, reason=str(exc)) from None
    row = await notification_settings_service.update_settings(db, payload)
    return NotificationSettingsRead.model_validate(row).model_copy(update={"version": notification_settings_service.version_of(row)})


def _problem_read(row: NotificationProblem, mutes: list[NotificationMute]) -> NotificationProblemRead:
    host = notification_mute_service.host_of(row)
    try:
        host_id = uuid.UUID(host) if host else None
    except ValueError:
        host_id = None      # a check that stored something else under "host_id": nothing to link to
    return NotificationProblemRead.model_validate(row).model_copy(update={
        "muted_until": notification_mute_service.muted_until(mutes, row) if row.status == "open" else None,
        "mutable": notification_mute_service.may_be_muted(row.problem_type),
        "host_id": host_id,
    })


@router.get("/problems", response_model=list[NotificationProblemRead])
async def list_problems(
    include_resolved: bool = False,
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    clauses = [] if include_resolved else [NotificationProblem.status == "open"]
    result = await db.execute(
        select(NotificationProblem)
        .where(*clauses)
        .order_by(NotificationProblem.last_seen_at.desc())
        .limit(limit)
    )
    mutes = await notification_mute_service.active_mutes(db)
    return [_problem_read(row, mutes) for row in result.scalars().all()]


# ── Acknowledge and mute (1.46) ─────────────────────────────────────────────────

async def _open_problem(db: AsyncSession, problem_id: uuid.UUID) -> NotificationProblem:
    row = await db.get(NotificationProblem, problem_id)
    if row is None:
        raise api_error(404, ErrorCode.NOTIFICATION_PROBLEM_NOT_FOUND)
    if row.status != "open":
        raise api_error(409, ErrorCode.NOTIFICATION_PROBLEM_NOT_OPEN)
    return row


def _problem_audit(row: NotificationProblem) -> dict:
    return {"kind": "notification", "entity_id": str(row.id), "entity_name": row.problem_type,
            "host_id": notification_mute_service.host_of(row), "host_name": (row.context or {}).get("host_name")}


@router.post("/problems/{problem_id}/ack", response_model=NotificationProblemRead)
async def acknowledge_problem(
    problem_id: uuid.UUID, payload: AckRequest, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user),
):
    """Somebody is looking after this open problem. Changes nothing about detection or about messages already sent."""
    row = await _open_problem(db, problem_id)
    notification_mute_service.acknowledge(row, user.username, payload.note)
    await db.commit()
    await audit_service.persist(action="alarm_ack", status="accepted", message=row.ack_note, **_problem_audit(row))
    return _problem_read(row, await notification_mute_service.active_mutes(db))


@router.delete("/problems/{problem_id}/ack", response_model=NotificationProblemRead)
async def withdraw_acknowledgement(problem_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await _open_problem(db, problem_id)
    notification_dedup.clear_acknowledgement(row)
    await db.commit()
    await audit_service.persist(action="alarm_unack", status="accepted", **_problem_audit(row))
    return _problem_read(row, await notification_mute_service.active_mutes(db))


async def _mute_read(db: AsyncSession, rows: list[NotificationMute]) -> list[MuteRead]:
    names = {h.id: h.name for h in (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_({r.host_id for r in rows})))).all()} if rows else {}
    return [MuteRead.model_validate(r).model_copy(update={"host_name": names.get(r.host_id)}) for r in rows]


@router.get("/mutes", response_model=list[MuteRead])
async def list_mutes(db: AsyncSession = Depends(get_db)):
    """The mutes that are running now (an ended one is removed by the next check cycle and is not listed any more)."""
    return await _mute_read(db, await notification_mute_service.active_mutes(db))


@router.post("/mutes", response_model=MuteRead, status_code=201)
async def create_mute(payload: MuteCreate, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    token = getattr(request.state, "api_token", None)
    if token is not None and token.scope != "admin":
        # P12 M-2: a mute silences a firewall, so it is for a person in a session (or an admin token), not for a deploy or read token of a pipeline.
        # Acknowledging one alarm stays open to every token that holds the right.
        raise api_error(403, ErrorCode.API_TOKEN_SCOPE_FORBIDDEN, scope=token.scope)
    host = await db.get(OpnsenseHost, payload.host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    forbidden = sorted(set(payload.problem_types) & notification_mute_service.NEVER_MUTED)
    if forbidden:
        raise api_error(422, ErrorCode.NOTIFICATION_MUTE_TYPES_FORBIDDEN, types=", ".join(forbidden))
    # The limit counts the mutes that run; renewing one that exists adds none (N8).
    if (len(await notification_mute_service.active_mutes(db)) >= notification_mute_service.MAX_ACTIVE_MUTES
            and not await notification_mute_service.has_running(db, payload.host_id, list(payload.problem_types))):
        raise api_error(422, ErrorCode.NOTIFICATION_MUTE_LIMIT, limit=str(notification_mute_service.MAX_ACTIVE_MUTES))
    try:
        row = await notification_mute_service.create_mute(db, payload.host_id, payload.hours, list(payload.problem_types), payload.reason, user.username)
    except notification_mute_service.MuteChainEnded as ended:
        raise api_error(422, ErrorCode.NOTIFICATION_MUTE_CHAIN_LIMIT, days=str(notification_mute_service.MAX_MUTE_CHAIN.days),
                        until=ended.until.isoformat(timespec="minutes")) from None
    await db.commit()
    # The audit entry is also what the channels are told (notification_checks.check_alarm_mutes): who muted which firewall until when.
    await audit_service.persist(
        kind="notification", action="alarm_mute", status="accepted", entity_id=str(row.id), entity_name=host.name,
        host_id=str(host.id), host_name=host.name,
        message=f"{row.until.isoformat(timespec='minutes')}" + (f": {row.reason}" if row.reason else ""),
        details={"until": row.until.isoformat(), "problem_types": row.problem_types, "reason": row.reason},
    )
    return (await _mute_read(db, [row]))[0]


@router.delete("/mutes/{mute_id}", status_code=204)
async def delete_mute(mute_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await db.get(NotificationMute, mute_id)
    if row is None:
        raise api_error(404, ErrorCode.NOTIFICATION_MUTE_NOT_FOUND)
    host = await db.get(OpnsenseHost, row.host_id)
    await db.delete(row)
    await db.commit()
    await audit_service.persist(
        kind="notification", action="alarm_unmute", status="accepted", entity_id=str(mute_id),
        entity_name=host.name if host else None, host_id=str(row.host_id), host_name=host.name if host else None,
        details={"problem_types": row.problem_types},
    )


@router.post("/test")
async def test_notification(payload: TestNotificationRequest, db: AsyncSession = Depends(get_db)):
    settings_row = await notification_settings_service.get_settings(db)
    notification_i18n.set_current(await notification_i18n.effective_language(db, settings_row.language))
    fake_problem = NotificationProblem(
        problem_type="test",
        dedup_key="test",
        context={"message": "Dies ist eine Testbenachrichtigung von OPNexus."},
    )
    try:
        if payload.channel == "webhook":
            await notification_delivery.send_webhook(settings_row, fake_problem, "opened")
        else:
            subject, body = notification_delivery.render_message(fake_problem, "opened")
            await notification_delivery.send_email(settings_row, subject, body)
    except notification_delivery.NotificationDeliveryError as exc:
        raise api_error(502, ErrorCode.UPSTREAM_REQUEST_FAILED) from exc
    return {"success": True}


# ── Additional channels (ntfy, Gotify, Telegram, Teams, Matrix) ────────────────

def _channel_read(row: NotificationChannel, administrator: bool) -> NotificationChannelRead:
    read = NotificationChannelRead.model_validate(row)
    # An ntfy topic or a chat id is as good as a password for whoever knows it: only admins see the settings.
    if not administrator:
        return read.model_copy(update={"config": {}})
    failure = delivery_failures.last_failure(row.id)       # F5: the last failed delivery (memory only, no table)
    return read.model_copy(update={"last_error_at": failure[0], "last_error": failure[1]}) if failure else read


async def _get_channel(db: AsyncSession, channel_id: uuid.UUID) -> NotificationChannel:
    row = await db.get(NotificationChannel, channel_id)
    if row is None:
        raise api_error(404, ErrorCode.NOTIFICATION_CHANNEL_NOT_FOUND)
    return row


def _invalid(exc: ValueError):
    return api_error(422, ErrorCode.NOTIFICATION_CHANNEL_INVALID, reason=str(exc))


@router.get("/channels", response_model=list[NotificationChannelRead])
async def list_channels(request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    rows = await db.scalars(select(NotificationChannel).order_by(NotificationChannel.name))
    administrator = permissions.has(request, "settings.write")
    return [_channel_read(r, administrator) for r in rows.all()]


@router.post("/channels", response_model=NotificationChannelRead, status_code=201)
async def create_channel(payload: NotificationChannelCreate, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    try:
        config = notification_channels.clean_config(payload.channel_type, payload.config)
        secret = notification_channels.clean_secret(payload.channel_type, payload.secret) if payload.secret else None
    except ValueError as exc:
        raise _invalid(exc) from None
    row = NotificationChannel(
        name=payload.name.strip(), channel_type=payload.channel_type, enabled=payload.enabled, config=config,
        secret_set=secret is not None,
    )
    row.id = uuid.uuid4()
    if secret is None and notification_channels.missing_requirements(row) == "Zugangsdaten fehlen":
        raise _invalid(ValueError("Zugangsdaten fehlen"))
    db.add(row)
    try:
        await db.flush()
    except IntegrityError:
        await db.rollback()
        raise api_error(409, ErrorCode.NOTIFICATION_CHANNEL_NAME_TAKEN) from None
    if secret is not None:
        notification_secret_store.save_secret(notification_channels.secret_name(row.id), secret)
    await db.commit()
    return _channel_read(row, True)      # only someone who may write the settings gets here


@router.put("/channels/{channel_id}", response_model=NotificationChannelRead)
async def update_channel(
    channel_id: uuid.UUID, payload: NotificationChannelUpdate,
    db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user),
):
    row = await _get_channel(db, channel_id)
    await edit_version.check(db, payload.expected_updated_at, row.updated_at, "notification", str(row.id), named=False)
    try:
        if payload.config is not None:
            row.config = notification_channels.clean_config(row.channel_type, payload.config)
        new_secret = notification_channels.clean_secret(row.channel_type, payload.secret) if payload.secret else None
    except ValueError as exc:
        raise _invalid(exc) from None
    if payload.name is not None:
        row.name = payload.name.strip()
    if payload.enabled is not None:
        row.enabled = payload.enabled
    if payload.clear_secret:
        notification_secret_store.delete_secret(notification_channels.secret_name(row.id))
        row.secret_set = False
    elif new_secret is not None:
        notification_secret_store.save_secret(notification_channels.secret_name(row.id), new_secret)
        row.secret_set = True
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise api_error(409, ErrorCode.NOTIFICATION_CHANNEL_NAME_TAKEN) from None
    return _channel_read(row, True)      # only someone who may write the settings gets here


@router.delete("/channels/{channel_id}", status_code=204)
async def delete_channel(channel_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    row = await _get_channel(db, channel_id)
    notification_secret_store.delete_secret(notification_channels.secret_name(row.id))
    delivery_failures.forget(row.id)
    await db.delete(row)
    await db.commit()


@router.post("/channels/{channel_id}/test")
async def test_channel(channel_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    row = await _get_channel(db, channel_id)
    notification_i18n.set_current(await notification_i18n.effective_language(db, (await notification_settings_service.get_settings(db)).language))
    try:
        await notification_channels.send_test(row)
    except notification_delivery.NotificationDeliveryError as exc:
        # The text names the channel and the HTTP status; it never contains a URL or a token.
        delivery_failures.record_failure(row.id, str(exc))
        raise api_error(502, ErrorCode.NOTIFICATION_CHANNEL_TEST_FAILED, reason=str(exc)) from None
    delivery_failures.record_success(row.id)
    return {"success": True}
