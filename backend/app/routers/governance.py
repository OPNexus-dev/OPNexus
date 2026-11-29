"""Separation of duties: with ``operators_may_deploy`` off, only admins roll changes out (AuthMiddleware enforces it).

The rule-cleanup settings (1.31) live here too: how many rules one cleanup may touch, how long a rule must stay
switched off before it may be deleted, the management sources (addresses the firewalls are managed from; no rule
that could match them is ever cleaned up) and extra management ports (besides the API port, 443, 80 and 22). Only an admin writes any of it (middleware: ``/api/settings/...`` is
admin-only for operators and tokens below scope admin; checked again here) and every change is audited with the
old and the new values."""
import ipaddress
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
from app.services import audit_service

router = APIRouter(prefix="/settings/governance", tags=["governance"])

MAX_CLEANUP_RULES = 25      # same ceiling as services/rule_cleanup_service.MAX_RULES_CEILING
MAX_DELETE_MIN_DAYS = 365
MAX_MANAGEMENT_SOURCES = 20
MAX_MANAGEMENT_PORTS = 20


class GovernanceRead(BaseModel):
    operators_may_deploy: bool
    require_deploy_comment: bool = False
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


class GovernanceUpdate(BaseModel):
    operators_may_deploy: bool | None = None
    require_deploy_comment: bool | None = None
    cleanup_max_rules: int | None = None
    cleanup_delete_min_days: int | None = None
    cleanup_management_sources: list[str] | None = None
    cleanup_management_ports: list[Any] | None = None  # validated in clean_management_ports (no bool coercion)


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


def _read(row: GovernanceSettings, administrator: bool) -> GovernanceRead:
    sources = list(row.cleanup_management_sources or [])
    ports = list(row.cleanup_management_ports or [])
    return GovernanceRead(
        operators_may_deploy=row.operators_may_deploy, require_deploy_comment=bool(row.require_deploy_comment), cleanup_max_rules=row.cleanup_max_rules or 10,
        cleanup_delete_min_days=row.cleanup_delete_min_days or 7,
        cleanup_management_sources=sources if administrator else [],
        cleanup_management_sources_configured=bool(sources),
        cleanup_management_ports=ports if administrator else [],
        cleanup_management_ports_configured=bool(ports))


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
    changes: dict[str, dict] = {}
    if payload.cleanup_max_rules is not None:
        if not 1 <= payload.cleanup_max_rules <= MAX_CLEANUP_RULES:
            raise _bad("cleanup_max_rules", f"1..{MAX_CLEANUP_RULES}")
    if payload.cleanup_delete_min_days is not None:
        if not 1 <= payload.cleanup_delete_min_days <= MAX_DELETE_MIN_DAYS:
            raise _bad("cleanup_delete_min_days", f"1..{MAX_DELETE_MIN_DAYS}")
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
    if changes:
        db.add(audit_service.make_event(
            kind="settings", action="cleanup_settings", status="accepted", entity_id="governance",
            message="Einstellungen der Regel-Bereinigung geändert", details={"changes": changes}))
    await db.commit()
    return _read(row, permissions.has(request, "settings.write")).model_copy(update={"your_address": _suggestion(request)})
