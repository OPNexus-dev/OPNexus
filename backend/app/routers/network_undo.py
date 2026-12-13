"""Undo from the change history (1.44 Phase 2, P2-21): read only; needs `audit.read` (table) and `hosts.read` + `hosts.prepare` (handler).

``GET /api/hosts/{host_id}/network/undo/{event_id}`` works out the counter-change of one history entry and checks that the object on the
firewall still holds what that change left. It writes nothing: the counter-change is previewed, confirmed and executed through the existing
routes (``POST .../network/changes`` or ``.../network/batches``), so there is no new write route and no new register entry.
"""
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.routers.hosts import _upstream_error
from app.schemas.network_undo import NetworkUndoPlan
from app.services import dhcp_leases, network_undo_service
from app.services.opnsense_client import OpnsenseAPIError

router = APIRouter(prefix="/hosts/{host_id}/network/undo", tags=["network-undo"])


@router.get("/{event_id}", response_model=NetworkUndoPlan)
async def undo_plan(host_id: uuid.UUID, event_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    # The answer carries values the history stored (the route table asks for `audit.read`) and compares them with the live object (as ``GET .../item``,
    # which asks for `hosts.read`): a role may hold one without the other.
    # The button that uses it needs `hosts.prepare` (P2-21): the answer carries the option values the history stored (a boot file, a TFTP or LDAP URL).
    for needed in ("hosts.read", "hosts.prepare"):
        if not permissions.has(request, needed):
            raise api_error(403, ErrorCode.PERMISSION_MISSING, permission=needed)
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    try:
        return await network_undo_service.plan(db, host, event_id, account=dhcp_leases.account_key(request))
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
