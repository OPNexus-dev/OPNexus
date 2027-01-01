"""Addresses, ports and certificate mode of OPNexus (Settings › Login & access, 1.48).

A thin, validated door to the updater: preview, apply, confirm from the new address, revert. Every value is checked here, again in the updater and
again (decisively) in the CLI that writes it. Writing needs a session (no API token) and the right to change the system."""
import logging
import re
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.api_token import ApiToken
from app.models.oidc import OidcSettings
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.services import audit_service, updater_client
from app.services.proxy_settings_service import ENTITY

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/system", tags=["system"])

# fullmatch, not `$`: a trailing newline must not slip through.
SITE_RE = re.compile(r"[A-Za-z0-9\[][A-Za-z0-9\[\]:./-]{0,259}")
SNI_RE = re.compile(r"[A-Za-z0-9\[:][A-Za-z0-9\[\]:.-]{0,252}")
IPV4_RE = re.compile(r"((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])")
HOST_RE = re.compile(r"[A-Za-z0-9\[][A-Za-z0-9\[\]:.-]{0,259}")


class ProxyChange(BaseModel):
    """What to change; a key that is left out stays as it is."""
    model_config = ConfigDict(extra="forbid")

    sites: list[str] | None = Field(default=None, min_length=1, max_length=40)
    default_sni: str | None = Field(default=None, max_length=253)
    cert_mode: Literal["auto", "internal"] | None = None
    https_port: StrictInt | None = Field(default=None, ge=1, le=65535)
    http_port: StrictInt | None = Field(default=None, ge=1, le=65535)
    bind: str | None = Field(default=None, max_length=15)
    http_redirect: StrictBool | None = None

    @field_validator("sites")
    @classmethod
    def _sites(cls, value):
        if value is not None and not all(SITE_RE.fullmatch(item) for item in value):
            raise ValueError("invalid address")
        return value

    @field_validator("default_sni")
    @classmethod
    def _sni(cls, value):
        if value is not None and not SNI_RE.fullmatch(value):
            raise ValueError("invalid address")
        return value

    @field_validator("bind")
    @classmethod
    def _bind(cls, value):
        if value is not None and not IPV4_RE.fullmatch(value):
            raise ValueError("invalid bind address")
        return value

    def body(self) -> dict:
        data = self.model_dump(exclude_none=True)
        if not data:
            raise api_error(422, ErrorCode.PROXY_INVALID)
        return data


class ProxyApply(ProxyChange):
    plan_id: str = Field(pattern=r"^[0-9a-f]{64}$", max_length=64)

    def body(self) -> dict:
        data = self.model_dump(exclude_none=True)
        if len(data) < 2:
            raise api_error(422, ErrorCode.PROXY_INVALID)
        return data


_REJECTIONS = {
    "busy": ErrorCode.PROXY_BUSY, "proxy_pending": ErrorCode.PROXY_PENDING, "nothing_pending": ErrorCode.PROXY_NOTHING_PENDING,
    "wrong_address": ErrorCode.PROXY_WRONG_ADDRESS, "not_confirmable": ErrorCode.PROXY_NOT_CONFIRMABLE, "ha_standby": ErrorCode.PROXY_STANDBY,
    "not_release_mode": ErrorCode.PROXY_NOT_RELEASE, "bad_request": ErrorCode.PROXY_INVALID,
}


async def _forward(call) -> dict:
    try:
        return await call
    except updater_client.UpdaterUnavailable:
        raise api_error(503, ErrorCode.UPDATER_UNAVAILABLE)
    except updater_client.UpdaterRejected as rejected:
        code = _REJECTIONS.get(rejected.code)
        if code is None:
            raise api_error(409, ErrorCode.UPDATER_REJECTED, reason=rejected.detail or rejected.code)
        raise api_error(422 if code is ErrorCode.PROXY_INVALID else 409, code)


async def _side_effects(db: AsyncSession) -> dict:
    """Things outside the proxy that a new address or port breaks: the sign-in at the identity provider and scripts with a token."""
    oidc = await db.scalar(select(OidcSettings.enabled).limit(1))
    tokens = await db.scalar(select(func.count()).select_from(ApiToken).where(or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > func.now())))
    return {"oidc": bool(oidc), "api_tokens": int(tokens or 0)}


@router.get("/proxy")
async def proxy_state(request: Request, user: AdminUser = Depends(current_user)) -> dict:
    """The values the proxy runs with, the open change and the last result. Without the updater only what the backend itself knows (for the
    command line the page then shows)."""
    known = {"cookie_secure": settings.cookie_secure, "trust_proxy_headers": settings.trust_proxy_headers}
    try:
        result = await updater_client.proxy_status()
    except updater_client.UpdaterUnavailable as exc:
        return {"available": False, "reason": str(exc), **known}
    except updater_client.UpdaterRejected as rejected:
        return {"available": False, "reason": rejected.code, **known}
    return {"available": True, **known, **result}


@router.get("/proxy/pending")
async def proxy_pending(user: AdminUser = Depends(current_user)) -> dict:
    """Cheap enough for every page: is a change waiting for confirmation, and what happened last."""
    try:
        view = await updater_client.proxy_view()
    except (updater_client.UpdaterUnavailable, updater_client.UpdaterRejected):
        return {"available": False, "pending": None, "last": None, "job": None, "now": None}
    return {"available": True, **view}


@router.post("/proxy/plan")
async def proxy_plan(payload: ProxyChange, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)) -> dict:
    """What a change would do: differences, warnings, whether it needs a confirmation, and the id `apply` must send back."""
    result = await _forward(updater_client.proxy_plan(payload.body()))
    plan = result.get("plan") or {}
    effects = await _side_effects(db)
    if plan.get("changed") and any(k in plan["changed"] for k in ("OPNEXUS_SITES", "PROXY_HTTPS_PORT", "OPNEXUS_DEFAULT_SNI")):
        warnings = plan.setdefault("warnings", [])
        if effects["oidc"]:
            warnings.append({"code": "oidc", "value": ""})
        if effects["api_tokens"]:
            warnings.append({"code": "api_tokens", "value": str(effects["api_tokens"])})
    return {"plan": plan}


async def _record(db: AsyncSession, action: str, message: str, change_id: str, details: dict) -> None:
    db.add(audit_service.make_event(kind="settings", action=action, status="accepted", entity_id=f"{ENTITY}:{change_id}", message=message,
                                    details={"change_id": change_id, **details}))
    await db.commit()


@router.post("/proxy/apply", status_code=202)
async def proxy_apply(payload: ProxyApply, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)) -> dict:
    """Applies a previewed change. The job runs on in the updater; the web interface is away for a few seconds."""
    body = payload.body()
    result = await _forward(updater_client.proxy_apply(body))
    job = result.get("job") or {}
    await _record(db, "proxy_settings_apply", "Adressen oder Ports von OPNexus geändert", str(job.get("id") or ""),
                 {"values": {k: v for k, v in body.items() if k != "plan_id"}, "plan_id": body["plan_id"]})
    return result


def _host_of(request: Request) -> str:
    host = request.headers.get("host", "")
    if not HOST_RE.fullmatch(host):
        raise api_error(409, ErrorCode.PROXY_WRONG_ADDRESS)
    return host


@router.post("/proxy/confirm", status_code=202)
async def proxy_confirm(request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)) -> dict:
    """Keeps a change that waits for it. Only a request that arrived under one of the NEW addresses counts: that is the proof that the way from
    this browser to OPNexus works."""
    result = await _forward(updater_client.proxy_confirm(_host_of(request)))
    job = result.get("job") or {}
    await _record(db, "proxy_settings_confirm", "Änderung an Adressen oder Ports bestätigt", str(job.get("id") or ""),
                 {"host": request.headers.get("host", "")})
    return result


@router.post("/proxy/revert", status_code=202)
async def proxy_revert(db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)) -> dict:
    """Takes back a change that is still open."""
    result = await _forward(updater_client.proxy_revert())
    job = result.get("job") or {}
    await _record(db, "proxy_settings_revert", "Änderung an Adressen oder Ports zurückgenommen", str(job.get("id") or ""), {"reason": "manual"})
    return result
