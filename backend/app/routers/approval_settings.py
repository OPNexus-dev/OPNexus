"""The switch of the four-eyes approval (R18): off (default), all firewalls, or selected firewalls.

    GET /settings/approvals   approvals.read   the settings, the picked firewalls (and their cluster partners), how many accounts may decide, a version
    PUT /settings/approvals   settings.write   change them (``expected_version`` optional, as everywhere since 1.42)

Switching the duty off withdraws every open request and says so in the audit log: there is no second emergency way around it,
the switch is the way out (DESIGN-APPROVAL 3.3). The settings live in a table of their own, so GET /api/hosts and the governance
settings stay exactly as they were.
"""
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.approval import (APPLIES_TO, MAX_EXPIRY_HOURS, MIN_EXPIRY_HOURS, MODES, ApprovalHost, ApprovalSettings)
from app.models.host import OpnsenseHost
from app.models.user import AdminUser
from app.routers.auth import current_user
from app.schemas.approval import ApprovalSettingsRead, ApprovalSettingsUpdate
from app.services import approval_policy, audit_service, edit_version
from app.services import approval_registry as registry
from app.singleton import get_or_create

router = APIRouter(prefix="/settings/approvals", tags=["approvals"])


def _bad(field: str, reason: str):
    return api_error(422, ErrorCode.APPROVAL_SETTINGS_INVALID, field=field, reason=reason)


def settings_version(row: ApprovalSettings, host_ids) -> str:
    """The fingerprint of what the page edits (R23): the four values, the picked firewalls and (Q-1) the areas that are exempt."""
    return edit_version.version_of(mode=row.mode, applies_to=row.applies_to, allow_self_approval=bool(row.allow_self_approval),
                                   expiry_hours=row.expiry_hours, host_ids=sorted(str(h) for h in host_ids),
                                   exempt_areas=sorted(approval_policy.exempt_of(row)))


async def _read(db: AsyncSession, row: ApprovalSettings) -> ApprovalSettingsRead:
    picked = sorted(await approval_policy.selected_host_ids(db), key=str)
    return ApprovalSettingsRead(
        mode=row.mode, applies_to=row.applies_to, allow_self_approval=bool(row.allow_self_approval), expiry_hours=row.expiry_hours,
        host_ids=[str(h) for h in picked], areas=approval_policy.areas_under_duty(row), available_areas=list(registry.available_areas()),
        effective_host_ids=[str(h) for h in await approval_policy.expanded_host_ids(db, picked)],
        approver_accounts=len(await approval_policy.approver_account_ids(db)), version=settings_version(row, picked),
        updated_at=row.updated_at, updated_by=row.updated_by or "")


@router.get("", response_model=ApprovalSettingsRead)
async def read(db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    return await _read(db, await get_or_create(db, ApprovalSettings))


async def _clean_host_ids(db: AsyncSession, values: list[str]) -> list[uuid.UUID]:
    ids: list[uuid.UUID] = []
    for raw in values:
        try:
            host_id = uuid.UUID(str(raw))
        except ValueError:
            raise _bad("host_ids", "not_an_id") from None
        if host_id not in ids:
            ids.append(host_id)
    known = set((await db.scalars(select(OpnsenseHost.id).where(OpnsenseHost.id.in_(ids)))).all()) if ids else set()
    if set(ids) - known:
        raise _bad("host_ids", "unknown_host")
    return ids


def _exempt_from(areas: list[str], old_exempt: frozenset[str]) -> frozenset[str]:
    """The exempt areas that follow from the areas UNDER the duty the page sends. An area that is not offered (no route yet: accounts, plugins, ids)
    and is not exempt stays under the duty, whatever the page sends: only what this release shows can be taken out. Refuses an unknown key, and a
    selection that leaves no offered area under the duty (to require nothing, the duty is switched off)."""
    for key in areas:
        if not isinstance(key, str) or key not in registry.APPROVAL_AREAS:
            raise _bad("areas", "unknown_area")
    available = set(registry.available_areas())
    exempt = frozenset((available | old_exempt) - set(areas))
    if available and available <= exempt:
        raise _bad("areas", "none_left")
    return exempt


@router.put("", response_model=ApprovalSettingsRead)
async def update(payload: ApprovalSettingsUpdate, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await get_or_create(db, ApprovalSettings)
    before_hosts = sorted(await approval_policy.selected_host_ids(db), key=str)
    old_exempt = approval_policy.exempt_of(row)
    before = {"mode": row.mode, "applies_to": row.applies_to, "allow_self_approval": bool(row.allow_self_approval),
              "hosts": await approval_policy.expanded_host_ids(db, before_hosts), "exempt_areas": sorted(old_exempt)}
    edit_version.ensure_current(payload.expected_version, settings_version(row, before_hosts))
    if payload.mode is not None and payload.mode not in MODES:
        raise _bad("mode", "|".join(MODES))
    if payload.applies_to is not None and payload.applies_to not in APPLIES_TO:
        raise _bad("applies_to", "|".join(APPLIES_TO))
    if payload.expiry_hours is not None and not MIN_EXPIRY_HOURS <= payload.expiry_hours <= MAX_EXPIRY_HOURS:
        raise _bad("expiry_hours", f"{MIN_EXPIRY_HOURS}..{MAX_EXPIRY_HOURS}")
    new_hosts = await _clean_host_ids(db, payload.host_ids) if payload.host_ids is not None else None
    new_exempt = _exempt_from(payload.areas, old_exempt) if payload.areas is not None else old_exempt

    changes: dict[str, dict] = {}
    for field in ("mode", "applies_to", "allow_self_approval", "expiry_hours"):
        value = getattr(payload, field)
        if value is not None and value != getattr(row, field):
            changes[field] = {"old": getattr(row, field), "new": value}
            setattr(row, field, value)
    if new_hosts is not None and sorted(new_hosts, key=str) != before_hosts:
        names = {h.id: h.name for h in (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_({*before_hosts, *new_hosts})))).all()}
        changes["hosts"] = {"old": sorted(names.get(h, str(h)) for h in before_hosts), "new": sorted(names.get(h, str(h)) for h in new_hosts)}
        for existing in (await db.scalars(select(ApprovalHost))).all():
            if existing.host_id not in new_hosts:
                await db.delete(existing)
        for host_id in new_hosts:
            if host_id not in before_hosts:
                db.add(ApprovalHost(host_id=host_id, created_by=user.username[:150]))

    if new_exempt != old_exempt:
        row.exempt_areas = sorted(new_exempt)
        changes["areas"] = {"old": [a for a in registry.APPROVAL_AREAS if a not in old_exempt], "new": [a for a in registry.APPROVAL_AREAS if a not in new_exempt]}

    withdrawn: list[uuid.UUID] = []
    if changes:
        row.updated_at, row.updated_by = datetime.now(timezone.utc), user.username[:150]
        now_hosts = new_hosts if new_hosts is not None else before_hosts
        weakened = approval_policy.weakenings(before, {"mode": row.mode, "applies_to": row.applies_to, "allow_self_approval": bool(row.allow_self_approval),
                                                       "hosts": await approval_policy.expanded_host_ids(db, now_hosts), "exempt_areas": sorted(new_exempt)})
        switched_off = "switched_off" in weakened     # also "selected" without any firewall: that requires nothing, so it is "off" (F2)
        if switched_off:
            withdrawn = await approval_policy.withdraw_open_requests(db, "approvals_disabled", user.username)
        db.add(audit_service.make_event(
            kind="approval_settings", action="edit", status="accepted", entity_id="approvals",
            message="Freigabepflicht ausgeschaltet" if switched_off else "Freigabepflicht abgeschwächt" if weakened else "Einstellungen der Freigabepflicht geändert",
            details={"changes": changes, "withdrawn": [str(w) for w in withdrawn], "weakened": weakened, "switched_off": switched_off,
                     **({"areas_removed": [a for a in registry.APPROVAL_AREAS if a in new_exempt - old_exempt]} if "areas_removed" in weakened else {})}))
    await db.commit()
    return await _read(db, row)
