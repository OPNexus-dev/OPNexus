"""Separation of duties: with ``operators_may_deploy`` off, only admins roll changes out (AuthMiddleware enforces it).

The rule-cleanup settings (1.31) live here too: how many rules one cleanup may touch, how long a rule must stay
switched off before it may be deleted, the management sources (addresses the firewalls are managed from; no rule
that could match them is ever cleaned up) and extra management ports (besides the API port, 443, 80 and 22). Only an admin writes any of it (middleware: ``/api/settings/...`` is
admin-only for operators and tokens below scope admin; checked again here) and every change is audited with the
old and the new values."""
import ipaddress
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.singleton import get_or_create
from app.database import get_db
from app import permissions
from app.errors import ErrorCode, api_error
from app.models.governance import GovernanceSettings
from app.models.user import AdminUser
from app.routers.auth import client_ip, current_user
from app.services import audit_service, edit_version

router = APIRouter(prefix="/settings/governance", tags=["governance"])

MAX_CLEANUP_RULES = 25      # same ceiling as services/rule_cleanup_service.MAX_RULES_CEILING
MAX_DELETE_MIN_DAYS = 365
MAX_MANAGEMENT_SOURCES = 20
MAX_MANAGEMENT_PORTS = 20
# Rule lifecycle (R22): allowed ranges of the three numbers (docs/DESIGN-CAPACITY-LIFECYCLE.md B12).
LIFECYCLE_RANGES = {"rule_review_interval_days": (30, 1095), "rule_review_warn_days": (0, 90), "rule_expiry_warn_days": (0, 30)}


class GovernanceRead(BaseModel):
    operators_may_deploy: bool
    require_deploy_comment: bool = False
    blueprints_enabled: bool = False       # R20: new firewall from a blueprint (menu entry and host action), default off
    guarded_change_enabled: bool = False       # Guarded Change (beta) shown in the web interface; default off (never stops a running guard)
    guarded_change_experimental_enabled: bool = False   # Guarded Change's experimental change types may be started; default off
    cleanup_max_rules: int = 10
    cleanup_delete_min_days: int = 7
    # The list itself is shown to admins only; everybody else sees just whether it is set.
    cleanup_management_sources: list[str] = Field(default_factory=list)
    cleanup_management_sources_configured: bool = False
    # Extra management ports (besides API port, 443, 80, 22): also admins only, others see the flag.
    cleanup_management_ports: list[int] = Field(default_factory=list)
    cleanup_management_ports_configured: bool = False
    # The address this request came from, as a suggestion for the management sources (B12; admins only). Only a
    # suggestion: the firewalls may see the workstation under another address (NAT, VPN).
    your_address: str | None = None
    # Rule lifecycle (R22): owner, ticket, review date and expiry per rule. Off by default; everybody signed in may read the switch
    # (the interface shows or hides the lifecycle by it).
    rule_lifecycle_enabled: bool = False
    rule_review_interval_days: int = 365
    rule_review_warn_days: int = 14
    rule_expiry_warn_days: int = 7
    version: str = ""      # R23: send it back as ``expected_version``; computed from the stored values, also for readers who see no lists


class GovernanceUpdate(BaseModel):
    operators_may_deploy: bool | None = None
    require_deploy_comment: bool | None = None
    blueprints_enabled: bool | None = None
    guarded_change_enabled: bool | None = None
    guarded_change_experimental_enabled: bool | None = None
    cleanup_max_rules: int | None = None
    cleanup_delete_min_days: int | None = None
    cleanup_management_sources: list[str] | None = None
    cleanup_management_ports: list[Any] | None = None  # validated in clean_management_ports (no bool coercion)
    rule_lifecycle_enabled: bool | None = None
    rule_review_interval_days: int | None = None
    rule_review_warn_days: int | None = None
    rule_expiry_warn_days: int | None = None
    expected_version: str | None = Field(default=None, max_length=32)   # R23: the ``version`` of the settings this editor was filled from


def _bad(field: str, reason: str):
    return api_error(422, ErrorCode.BEREINIGUNG_EINSTELLUNG_UNGUELTIG, field=field, reason=reason)


def clean_management_sources(values: list[str]) -> list[str]:
    """IP addresses and CIDR networks only (no host names: they could resolve differently later), canonical form,
    without duplicates; not the whole address space, which would protect every rule."""
    if len(values) > MAX_MANAGEMENT_SOURCES:
        raise _bad("cleanup_management_sources", "too_many")
    cleaned: list[str] = []
    for raw in values:
        text = str(raw).strip()
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise _bad("cleanup_management_sources", "not_an_address") from None
        if net.prefixlen == 0:
            raise _bad("cleanup_management_sources", "everything")
        entry = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        if entry not in cleaned:
            cleaned.append(entry)
    return cleaned


def clean_management_ports(values) -> list[int]:
    """TCP ports 1..65535, at most MAX_MANAGEMENT_PORTS, without duplicates, sorted."""
    if len(values) > MAX_MANAGEMENT_PORTS:
        raise _bad("cleanup_management_ports", "too_many")
    ports: set[int] = set()
    for raw in values:
        text = str(raw).strip()
        if isinstance(raw, bool) or not text.isdigit() or not 1 <= int(text) <= 65535:
            raise _bad("cleanup_management_ports", "not_a_port")
        ports.add(int(text))
    return sorted(ports)


def version_of(row: GovernanceSettings) -> str:
    return edit_version.version_of(
        operators_may_deploy=bool(row.operators_may_deploy), require_deploy_comment=bool(row.require_deploy_comment),
        blueprints_enabled=bool(row.blueprints_enabled), guarded_change_enabled=bool(row.guarded_change_enabled),
        guarded_change_experimental_enabled=bool(row.guarded_change_experimental_enabled),
        cleanup_max_rules=row.cleanup_max_rules or 10, cleanup_delete_min_days=row.cleanup_delete_min_days or 7,
        cleanup_management_sources=list(row.cleanup_management_sources or []), cleanup_management_ports=sorted(row.cleanup_management_ports or []),
        rule_lifecycle_enabled=bool(row.rule_lifecycle_enabled), rule_review_interval_days=row.rule_review_interval_days or 365,
        rule_review_warn_days=row.rule_review_warn_days if row.rule_review_warn_days is not None else 14,
        rule_expiry_warn_days=row.rule_expiry_warn_days if row.rule_expiry_warn_days is not None else 7)


def _read(row: GovernanceSettings, administrator: bool) -> GovernanceRead:
    sources = list(row.cleanup_management_sources or [])
    ports = list(row.cleanup_management_ports or [])
    return GovernanceRead(
        version=version_of(row), operators_may_deploy=row.operators_may_deploy, require_deploy_comment=bool(row.require_deploy_comment), blueprints_enabled=bool(row.blueprints_enabled),
        guarded_change_enabled=bool(row.guarded_change_enabled),
        guarded_change_experimental_enabled=bool(row.guarded_change_experimental_enabled),
        cleanup_max_rules=row.cleanup_max_rules or 10, cleanup_delete_min_days=row.cleanup_delete_min_days or 7,
        cleanup_management_sources=sources if administrator else [],
        cleanup_management_sources_configured=bool(sources),
        cleanup_management_ports=ports if administrator else [],
        cleanup_management_ports_configured=bool(ports),
        rule_lifecycle_enabled=bool(row.rule_lifecycle_enabled), rule_review_interval_days=row.rule_review_interval_days or 365,
        rule_review_warn_days=row.rule_review_warn_days if row.rule_review_warn_days is not None else 14,
        rule_expiry_warn_days=row.rule_expiry_warn_days if row.rule_expiry_warn_days is not None else 7)


async def get_settings(db: AsyncSession) -> GovernanceSettings:
    return await get_or_create(db, GovernanceSettings, operators_may_deploy=True)


def _suggestion(request: Request) -> str | None:
    if not permissions.has(request, "settings.write"):
        return None
    try:
        return str(ipaddress.ip_address(client_ip(request)))
    except ValueError:
        return None


@router.get("", response_model=GovernanceRead)
async def read(request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    """Readable by everybody signed in (the UI explains why a deploy was refused)."""
    return _read(await get_settings(db), permissions.has(request, "settings.write")).model_copy(update={"your_address": _suggestion(request)})


@router.put("", response_model=GovernanceRead)
async def update(payload: GovernanceUpdate, request: Request, db: AsyncSession = Depends(get_db), user: AdminUser = Depends(current_user)):
    row = await get_settings(db)
    await edit_version.check(db, payload.expected_version, version_of(row), "settings", "governance", actions=("edit", "cleanup_settings"))
    changes: dict[str, dict] = {}
    if payload.cleanup_max_rules is not None:
        if not 1 <= payload.cleanup_max_rules <= MAX_CLEANUP_RULES:
            raise _bad("cleanup_max_rules", f"1..{MAX_CLEANUP_RULES}")
    if payload.cleanup_delete_min_days is not None:
        if not 1 <= payload.cleanup_delete_min_days <= MAX_DELETE_MIN_DAYS:
            raise _bad("cleanup_delete_min_days", f"1..{MAX_DELETE_MIN_DAYS}")
    for field in LIFECYCLE_RANGES:
        value = getattr(payload, field)
        if value is not None and not LIFECYCLE_RANGES[field][0] <= value <= LIFECYCLE_RANGES[field][1]:
            raise api_error(422, ErrorCode.RULE_LIFECYCLE_SETTING_INVALID, field=field, reason=f"{LIFECYCLE_RANGES[field][0]}..{LIFECYCLE_RANGES[field][1]}")
    sources = clean_management_sources(payload.cleanup_management_sources) if payload.cleanup_management_sources is not None else None
    ports = clean_management_ports(payload.cleanup_management_ports) if payload.cleanup_management_ports is not None else None
    for field, value in (("cleanup_max_rules", payload.cleanup_max_rules), ("cleanup_delete_min_days", payload.cleanup_delete_min_days),
                         ("cleanup_management_sources", sources), ("cleanup_management_ports", ports)):
        if value is not None and value != getattr(row, field):
            changes[field] = {"old": getattr(row, field), "new": value}
            setattr(row, field, value)
    if payload.operators_may_deploy is not None:
        row.operators_may_deploy = payload.operators_may_deploy
    if payload.require_deploy_comment is not None and payload.require_deploy_comment != bool(row.require_deploy_comment):
        row.require_deploy_comment = payload.require_deploy_comment
        db.add(audit_service.make_event(
            kind="settings", action="cleanup_settings", status="accepted", entity_id="governance",
            message="Pflichtkommentar beim Ausrollen eingeschaltet" if payload.require_deploy_comment else "Pflichtkommentar beim Ausrollen ausgeschaltet",
            details={"require_deploy_comment": payload.require_deploy_comment}))
    lifecycle: dict[str, dict] = {}
    for field in ("rule_lifecycle_enabled", *LIFECYCLE_RANGES):
        value = getattr(payload, field)
        if value is not None and value != getattr(row, field):
            lifecycle[field] = {"old": getattr(row, field), "new": value}
            setattr(row, field, value)
    if "rule_lifecycle_enabled" in lifecycle and payload.rule_lifecycle_enabled:
        # An expiry that passed while the feature was off is not carried out afterwards (state "missed", the job decides by this time).
        row.rule_lifecycle_enabled_at = datetime.now(timezone.utc)
    if lifecycle:
        db.add(audit_service.make_event(kind="rule_lifecycle", action="settings", status="success", entity_id="governance", details={"changes": lifecycle}))
    if payload.blueprints_enabled is not None and payload.blueprints_enabled != bool(row.blueprints_enabled):
        row.blueprints_enabled = payload.blueprints_enabled
        db.add(audit_service.make_event(
            kind="settings", action="cleanup_settings", status="accepted", entity_id="governance",
            message="Blueprints eingeschaltet" if payload.blueprints_enabled else "Blueprints ausgeschaltet",
            details={"blueprints_enabled": payload.blueprints_enabled}))
    if payload.guarded_change_enabled is not None and payload.guarded_change_enabled != bool(row.guarded_change_enabled):
        row.guarded_change_enabled = payload.guarded_change_enabled
        db.add(audit_service.make_event(
            kind="settings", action="settings", status="accepted", entity_id="governance",
            message="Guarded Change eingeblendet" if payload.guarded_change_enabled else "Guarded Change ausgeblendet",
            details={"guarded_change_enabled": payload.guarded_change_enabled}))
    if payload.guarded_change_experimental_enabled is not None and \
            payload.guarded_change_experimental_enabled != bool(row.guarded_change_experimental_enabled):
        row.guarded_change_experimental_enabled = payload.guarded_change_experimental_enabled
        db.add(audit_service.make_event(
            kind="settings", action="settings", status="accepted", entity_id="governance",
            message="Experimentelle Guarded-Change-Änderungsarten eingeschaltet" if payload.guarded_change_experimental_enabled
            else "Experimentelle Guarded-Change-Änderungsarten ausgeschaltet",
            details={"guarded_change_experimental_enabled": payload.guarded_change_experimental_enabled}))
    if changes:
        db.add(audit_service.make_event(
            kind="settings", action="cleanup_settings", status="accepted", entity_id="governance",
            message="Einstellungen der Regel-Bereinigung geändert", details={"changes": changes}))
    await db.commit()
    return _read(row, permissions.has(request, "settings.write")).model_copy(update={"your_address": _suggestion(request)})
