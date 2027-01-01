from typing import Any, Literal
from urllib.parse import urlsplit
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.dialects.postgresql import insert
from app import runtime_settings
from app.config import settings
from app.database import get_db
from app.models.preferences import UserPreferences
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.errors import ErrorCode, api_error
from app.services import audit_service, auth_service, disk_guard, edit_version, resource_monitor_service

router=APIRouter(prefix='/settings',tags=['settings'])

class Preferences(BaseModel):
    theme: Literal['light','dark','system'] | None = None
    language: Literal['de','en'] | None = None
    setup_done: bool | None = None

@router.get('')
async def read(user: AdminUser=Depends(current_user),db:AsyncSession=Depends(get_db)):
    preferences=await db.get(UserPreferences,user.id)
    return {'username':user.username,'theme':preferences.theme if preferences else 'system',
            'language':preferences.language if preferences else None,
            'setup_done':preferences.setup_done if preferences else False,
            'deploy_confirm_window_seconds':runtime_settings.value("deploy_confirm_window_seconds"),
            'session_lifetime_seconds':runtime_settings.value("session_lifetime_days")}

@router.put('')
async def update(payload:Preferences,user:AdminUser=Depends(current_user),db:AsyncSession=Depends(get_db)):
    username = user.username
    current = await db.get(UserPreferences, user.id)
    theme = payload.theme or (current.theme if current else 'system')
    language = payload.language or (current.language if current else None)
    setup_done = payload.setup_done if payload.setup_done is not None else bool(current.setup_done if current else False)
    await db.execute(insert(UserPreferences).values(user_id=user.id,theme=theme,language=language,setup_done=setup_done).on_conflict_do_update(index_elements=['user_id'],set_={'theme':theme,'language':language,'setup_done':setup_done}))
    await db.commit()
    return {'username':username,'theme':theme,'language':language,'setup_done':setup_done,
            'deploy_confirm_window_seconds':runtime_settings.value("deploy_confirm_window_seconds"),
            'session_lifetime_seconds':runtime_settings.value("session_lifetime_days")}



# ── Settings › Betrieb: values that used to need the .env (app/runtime_settings.py) ──────────────────────────

class SystemSettingsUpdate(BaseModel):
    # key -> new value; null (or "") resets the setting to its default.
    values: dict[str, Any] = Field(max_length=50)
    expected_version: str | None = Field(default=None, max_length=32)   # R23: the ``version`` of the settings this editor was filled from


def _opened_as_localhost(request: Request) -> bool:
    """The default installation answers under localhost only. The bundled proxy sends X-Forwarded-For there too, but which address
    the sign-ins of this one machine count on does not matter."""
    host = (request.headers.get('x-forwarded-host') or request.headers.get('host') or '').rsplit(',', 1)[-1].strip()
    try:
        return urlsplit('//' + host).hostname in ('localhost', '127.0.0.1', '::1')
    except ValueError:
        return False


def _system_view(request: Request) -> dict:
    view = {'settings': runtime_settings.describe(), 'version': runtime_settings.version()}
    # Only a hint for Settings > Sign-in: a proxy names the client, but it is not trusted, so every failed sign-in counts on the proxy's address.
    if not settings.trust_proxy_headers and request.headers.get('x-forwarded-for') and not _opened_as_localhost(request):
        view['proxy_untrusted'] = True
    return view


@router.get('/system')
async def read_system(request: Request, user: AdminUser = Depends(current_user)):
    return _system_view(request)


def _check_second_factor_switch(request: Request, user: AdminUser, values: dict) -> None:
    """The mandatory second factor is changed by a person at a browser, never by a token; it is switched ON only by somebody who
    signed in with a second factor of their own (that proves that setting one up works here)."""
    if 'require_second_factor' not in values:
        return
    new = values['require_second_factor']
    new = bool(settings.require_second_factor) if runtime_settings.is_reset(new) else new
    if new == runtime_settings.value('require_second_factor'):
        return
    if getattr(request.state, 'api_token', None) is not None or (new is True and not (user.auth_source == 'local' and user.totp_enabled)):
        raise api_error(409, ErrorCode.SECOND_FACTOR_SWITCH_NEEDS_OWN)


async def _idle_timeout_changes(db: AsyncSession, values: dict) -> None:
    key = 'session_idle_timeout_minutes'
    if key not in values:
        return
    raw = values[key]
    # A value save() would refuse is refused here already (SettingError), before it reaches any arithmetic.
    new_seconds = settings.session_idle_timeout if runtime_settings.is_reset(raw) else runtime_settings.validate(runtime_settings.BY_KEY[key], raw) * 60
    await auth_service.apply_idle_timeout_change(db, runtime_settings.value(key), new_seconds)


@router.get('/system/storage')
async def read_storage(user: AdminUser = Depends(current_user), db: AsyncSession = Depends(get_db)):
    """What the measurements take on disk and about how much they will take at the current settings (1.48)."""
    report = await resource_monitor_service.storage_report(
        db, interval_seconds=runtime_settings.value("resource_poll_interval_seconds"),
        detail_days=runtime_settings.value("resource_sample_detail_days"),
        retention_days=runtime_settings.value("resource_sample_retention_days"))
    space = disk_guard.free_space()
    return report | {'disk_free_bytes': space[0] if space else None, 'disk_total_bytes': space[1] if space else None}


@router.put('/system')
async def update_system(payload: SystemSettingsUpdate, request: Request, user: AdminUser = Depends(current_user),
                        db: AsyncSession = Depends(get_db)):
    _check_second_factor_switch(request, user, payload.values)
    await edit_version.check(db, payload.expected_version, runtime_settings.version(), 'settings', 'system', actions=('edit', 'system_settings'))
    before = {item['key']: item for item in runtime_settings.describe()}
    changes = {}
    for key, new in payload.values.items():
        spec = runtime_settings.BY_KEY.get(key)
        if spec is None:
            continue  # rejected by save() below with a proper error
        if spec.kind in ('secret_url', 'pem'):  # never put the secret (or a whole certificate) into the audit trail
            changes[key] = {'old': 'gesetzt' if before[key].get('is_set') else 'leer', 'new': 'leer' if not new else 'gesetzt'}
        else:
            changes[key] = {'old': before[key]['value'], 'new': new if new not in ('', None) else before[key]['default']}
    try:
        if changes:
            db.add(audit_service.make_event(
                kind='settings', action='system_settings', status='accepted', entity_id='system',
                message='Betriebseinstellungen geändert', details={'changes': changes}))
        await _idle_timeout_changes(db, payload.values)      # committed together with the setting, rolled back with it
        await runtime_settings.save(db, payload.values, user.username)
    except runtime_settings.SettingError as exc:
        await db.rollback()
        raise api_error(422, ErrorCode.SETTING_INVALID, setting=exc.key, reason=exc.reason) from None
    return _system_view(request)
