"""Firewall GUI access through the gui-gateway container (1.27).

Public API (session cookie, admin only, never API tokens):
* POST /api/hosts/{id}/gui-ticket — one-time ticket + the slot URL the browser opens (noopener).
* GET/PUT /api/settings/gui-access — switch, idle/absolute timeout, number of slots.

Internal API for the gateway only (NOT under /api, so the proxy never forwards it; shared secret
GUI_GATEWAY_TOKEN in the X-Onx-Gateway-Token header, compared in constant time):
* POST /internal/gui/redeem, /internal/gui/revalidate, /internal/gui/end.
The answers never contain firewall credentials: only the firewall origin, its pinned (public) CA
certificate, the overlay proxy address and the timeouts.
"""
import hashlib
import hmac
import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field, model_validator
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.user import AdminUser
from app.routers.auth import SECURE_COOKIE_NAME, current_user
from app.services import edit_version
from app.services import gui_ticket_service as svc

router = APIRouter(tags=["gui-access"])
internal_router = APIRouter(prefix="/internal/gui", include_in_schema=False)


class GuiTicketRead(BaseModel):
    url: str
    slot: int
    expires_in: int


@router.post("/hosts/{host_id}/gui-ticket", response_model=GuiTicketRead)
async def create_ticket(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db),
                        user: AdminUser = Depends(current_user)):
    if not svc.gateway_configured():
        raise api_error(status.HTTP_409_CONFLICT, ErrorCode.GUI_GATEWAY_NOT_CONFIGURED)
    session_cookie = request.cookies.get(SECURE_COOKIE_NAME, "")
    if not settings.cookie_secure or not session_cookie:
        raise api_error(status.HTTP_409_CONFLICT, ErrorCode.GUI_REQUIRES_HTTPS)
    row = await svc.get_settings(db)
    if not row.enabled:
        raise api_error(status.HTTP_409_CONFLICT, ErrorCode.GUI_ACCESS_DISABLED)
    host = await db.get(OpnsenseHost, host_id)
    if host is None:
        raise api_error(status.HTTP_404_NOT_FOUND, ErrorCode.HOST_NICHT_GEFUNDEN)
    refusal = svc.host_refusal(host)
    if refusal:
        raise api_error(status.HTTP_409_CONFLICT, ErrorCode.GUI_HOST_NOT_ELIGIBLE, reason=refusal)
    try:
        return await svc.issue_ticket(db, user=user, session_token=session_cookie, host=host,
                                      request_host=request.headers.get("host", ""))
    except svc.GuiAccessError as exc:
        raise api_error(exc.status, exc.code, **exc.params)


class GuiAccessSettingsRead(BaseModel):
    enabled: bool
    idle_timeout_minutes: int
    absolute_timeout_minutes: int
    slot_count: int
    available: bool
    unavailable_reasons: list[str]
    slots: list[int]
    updated_by: str | None
    updated_at: datetime | None
    version: str      # R23: send it back as ``expected_version``


class GuiAccessSettingsUpdate(BaseModel):
    enabled: bool
    idle_timeout_minutes: int = Field(ge=1, le=240)
    absolute_timeout_minutes: int = Field(ge=5, le=720)
    slot_count: int = Field(ge=1, le=svc.MAX_SLOTS)
    expected_version: str | None = Field(default=None, max_length=32)   # R23: the ``version`` of the settings this editor was filled from

    @model_validator(mode="after")
    def _idle_within_absolute(self):
        if self.idle_timeout_minutes > self.absolute_timeout_minutes:
            raise ValueError("idle_timeout_minutes must not exceed absolute_timeout_minutes")
        return self


def _version(row) -> str:
    return edit_version.version_of(enabled=row.enabled, idle=row.idle_timeout_minutes, absolute=row.absolute_timeout_minutes, slots=row.slot_count)


def _settings_read(row) -> dict:
    reasons = svc.unavailable_reasons()
    return {"enabled": row.enabled, "idle_timeout_minutes": row.idle_timeout_minutes,
            "absolute_timeout_minutes": row.absolute_timeout_minutes, "slot_count": row.slot_count,
            "available": not reasons, "unavailable_reasons": reasons, "slots": svc.active_slots(row),
            "updated_by": row.updated_by, "updated_at": row.updated_at, "version": _version(row)}


@router.get("/settings/gui-access", response_model=GuiAccessSettingsRead)
async def read_settings(request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await svc.get_settings(db)
    await db.commit()
    return _settings_read(row)


@router.put("/settings/gui-access", response_model=GuiAccessSettingsRead)
async def update_settings(payload: GuiAccessSettingsUpdate, request: Request, db: AsyncSession = Depends(get_db),
                          user: AdminUser = Depends(current_user)):
    row = await svc.get_settings(db)
    await edit_version.check(db, payload.expected_version, _version(row), "settings", "gui-access", by=row.updated_by, at=row.updated_at)
    if payload.enabled and svc.unavailable_reasons():
        # Never switchable on without HTTPS cookies and a configured gateway.
        raise api_error(status.HTTP_409_CONFLICT, ErrorCode.GUI_GATEWAY_NOT_CONFIGURED,
                        reasons=", ".join(svc.unavailable_reasons()))
    row.enabled = payload.enabled
    row.idle_timeout_minutes = payload.idle_timeout_minutes
    row.absolute_timeout_minutes = payload.absolute_timeout_minutes
    row.slot_count = payload.slot_count
    row.updated_by = user.username
    row.updated_at = datetime.now(timezone.utc)
    if not payload.enabled:
        await svc.end_all(db, "disabled")
    await db.commit()
    return _settings_read(row)


# ── internal: gateway only ────────────────────────────────────────────────

def _gateway_auth(x_onx_gateway_token: str = Header(default="")) -> None:
    expected = settings.gui_gateway_token
    if len(expected) < svc.MIN_GATEWAY_TOKEN_LENGTH:
        raise HTTPException(status_code=404)
    # Fixed-length digests: the comparison time does not depend on the presented value.
    if not hmac.compare_digest(hashlib.sha256(x_onx_gateway_token.encode()).digest(),
                               hashlib.sha256(expected.encode()).digest()):
        raise HTTPException(status_code=401)


_HEX64 = r"^[0-9a-f]{64}$"


class RedeemRequest(BaseModel):
    ticket_hash: str = Field(pattern=_HEX64)
    session_hash: str = Field(pattern=_HEX64)
    slot: int = Field(ge=1, le=65535)
    client_ip: str | None = Field(default=None, max_length=45)


class RevalidateRequest(BaseModel):
    gui_session_id: uuid.UUID
    session_hash: str = Field(pattern=_HEX64)
    # Fingerprint of the target as handed out at redeem time (optional: an older gateway image omits it).
    target_fp: str | None = Field(default=None, pattern=_HEX64)
    # The person did something in the firewall's interface since the last re-check (idle timeout of the OPNexus session).
    active: bool = False


class EndRequest(BaseModel):
    gui_session_id: uuid.UUID
    session_hash: str = Field(pattern=_HEX64)
    reason: Literal["idle", "absolute", "logout", "revoked", "superseded", "shutdown"]


@internal_router.post("/redeem", dependencies=[Depends(_gateway_auth)])
async def internal_redeem(payload: RedeemRequest, db: AsyncSession = Depends(get_db)):
    result = await svc.redeem(db, ticket_hash=payload.ticket_hash, session_hash=payload.session_hash,
                              slot=payload.slot, client_ip=payload.client_ip)
    if not result["ok"]:
        raise HTTPException(status_code=403, detail={"ok": False, "reason": result["reason"]})
    return result


@internal_router.post("/revalidate", dependencies=[Depends(_gateway_auth)])
async def internal_revalidate(payload: RevalidateRequest, db: AsyncSession = Depends(get_db)):
    return await svc.revalidate(db, gui_session_id=payload.gui_session_id, session_hash=payload.session_hash,
                                 target_fp=payload.target_fp, active=payload.active)


class WriteCheckRequest(BaseModel):
    gui_session_id: uuid.UUID
    session_hash: str = Field(pattern=_HEX64)
    method: str = Field(max_length=10)
    path: str = Field(max_length=2048)


def _read_endpoint(path: str) -> bool:
    """A POST to an OPNsense search/get endpoint only reads. Matched on a path that must already be in normal form:
    any percent-encoding, dot segment, empty segment, ';' or backslash disqualifies the exemption (r5, review F5:
    `/api/firewall/filter/get/../setRule/<uuid>` used to match the raw-path regex while upstream saw setRule)."""
    import re
    from urllib.parse import unquote
    if "%" in path or "//" in path or ";" in path or "\\" in path or unquote(path) != path:
        return False
    if any(seg in (".", "..") for seg in path.split("/")):
        return False
    return re.fullmatch(r"/api/[a-z0-9_]+/[a-z0-9_]+/(search|get)[A-Za-z_]*(/[A-Za-z0-9_:-]+)*/?", path) is not None


@internal_router.post("/write-check", dependencies=[Depends(_gateway_auth)])
async def internal_write_check(payload: WriteCheckRequest, db: AsyncSession = Depends(get_db)):
    """Guarded Change write lock for the firewall GUI reached through OPNexus: a changing request of a GUI session is refused
    while a Guarded Change operation holds the firewall (services/guarded_change/gate.py). Fails closed in the gateway."""
    import re
    import secrets as _secrets
    from app.models.gui_access import GuiSession
    from app.services.guarded_change import gate
    gs = await db.get(GuiSession, payload.gui_session_id)
    if gs is None or not _secrets.compare_digest(gs.session_hash, payload.session_hash):
        return {"allowed": False, "reason": "unknown_session"}
    method = payload.method.upper()
    if method in gate.SAFE_METHODS or _read_endpoint(payload.path):
        return {"allowed": True}
    # r6: under the SHARED slot (a Guarded Change start holds it exclusively): check the lock and register the write as in
    # flight in one transaction - a start that comes later waits until the gateway reports it done (write-done)
    from datetime import datetime, timedelta, timezone
    from app.models.guarded_change import GuardedChangeGuiWrite
    await gate.take_shared_xact(db, gs.host_id)
    holding = await gate.holder(db, gs.host_id)
    if holding is not None:
        await db.rollback()
        return {"allowed": False, "reason": "guarded_change_locked", **gate.lock_params(holding)}
    # Beta 1.5: an operation of ANOTHER OPNexus installation on this firewall (services/guarded_change/remote_lock.py)
    from app.models.host import OpnsenseHost
    from app.services.guarded_change import remote_lock
    host = await db.get(OpnsenseHost, gs.host_id)
    foreign = await remote_lock.foreign_operation(host) if host is not None else None
    if foreign is not None:
        await db.rollback()
        return {"allowed": False, "reason": "guarded_change_locked_other_installation",
                "message": remote_lock.message(host.name, foreign)}
    w = GuardedChangeGuiWrite(id=uuid.uuid4(), host_id=gs.host_id, gui_session_id=gs.id, method=method[:10],
                           path=payload.path[:300], expires_at=datetime.now(timezone.utc) + timedelta(seconds=GUI_WRITE_TTL))
    db.add(w)
    await db.commit()
    return {"allowed": True, "write_id": str(w.id)}


GUI_WRITE_TTL = 180       # > the gateway's upstream timeout (60 s per phase); normally released by write-done


class WriteDoneRequest(BaseModel):
    gui_session_id: uuid.UUID
    session_hash: str = Field(pattern=_HEX64)
    write_id: uuid.UUID


@internal_router.post("/write-done", dependencies=[Depends(_gateway_auth)])
async def internal_write_done(payload: WriteDoneRequest, db: AsyncSession = Depends(get_db)):
    """The gateway finished forwarding an allowed write (answer delivered or failed)."""
    import secrets as _secrets
    from sqlalchemy import delete
    from app.models.gui_access import GuiSession
    from app.models.guarded_change import GuardedChangeGuiWrite
    gs = await db.get(GuiSession, payload.gui_session_id)
    if gs is None or not _secrets.compare_digest(gs.session_hash, payload.session_hash):
        return {"ok": False}
    await db.execute(delete(GuardedChangeGuiWrite).where(GuardedChangeGuiWrite.id == payload.write_id,
                                                      GuardedChangeGuiWrite.gui_session_id == gs.id))
    await db.commit()
    return {"ok": True}


@internal_router.post("/end", dependencies=[Depends(_gateway_auth)])
async def internal_end(payload: EndRequest, db: AsyncSession = Depends(get_db)):
    return {"ok": await svc.end(db, gui_session_id=payload.gui_session_id, session_hash=payload.session_hash,
                                reason=payload.reason)}
