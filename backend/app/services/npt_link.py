"""NPTv6 entry to sync_link.py (1.47, B-6): the rule of a firewall, found again after OPNsense's HA config sync replaced it."""
from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.models.npt import NptDeployment
from app.services import sync_link
from app.services.sync_link import Resolved  # noqa: F401 - part of this module's interface


async def resolve_uuid(db: AsyncSession, npt_id, host: OpnsenseHost, stored_uuid: str | None) -> Resolved:
    return await sync_link.resolve_uuid(db, sync_link.NPT, npt_id, host, stored_uuid)


async def relink(db: AsyncSession, rule, host: OpnsenseHost, existing: NptDeployment | None, resolved: Resolved) -> NptDeployment:
    return await sync_link.relink(db, sync_link.NPT, rule, host, existing, resolved)
