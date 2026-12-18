"""Forget one Kea lease (1.46 K6). Paths live under /api/hosts/{host_id}/dhcp/leases/delete.

Two routes, each with a row in route_permissions.py (section `# ── dhcp`): the preview (`hosts.leases`: it reads the lease table, which is personal data) and
the execute (`hosts.operate` in the table, and `hosts.leases` checked here: whoever may not see the leases may not delete one; register entry
``dhcp_lease.delete``: approval duty like the other gated routes). What is deleted, what is not stored and why it cannot be taken back: kea_lease_delete_service.
Like the lease table itself, both routes refuse a firewall that is switched off in OPNexus and are counted per account."""
import asyncio
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.routers.hosts import _upstream_error
from app.routers.network_batch import run_to_the_end
from app.schemas.kea_lease import KeaLeaseDeleteExecute, KeaLeaseDeletePreview, KeaLeaseDeleteRequest, KeaLeaseDeleteResult
from app.services import approval_gate, dhcp_leases, kea_lease_delete_service
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/hosts/{host_id}/dhcp/leases/delete", tags=["dhcp"])

# One preview per account every PREVIEW_SECONDS (N7: short, so that the next lease can be forgotten right after the dialog of the last one),
# one execute attempt per account every EXECUTE_SECONDS (N4: a wrong token costs a firewall read, so it is counted, too).
PREVIEW_SECONDS = 2
EXECUTE_SECONDS = 3


async def _live_host(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    if not host.enabled:
        raise api_error(409, ErrorCode.HOST_IST_DEAKTIVIERT)
    return host


def _require_leases(request: Request) -> None:
    if not permissions.has(request, "hosts.leases"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="hosts.leases")


@router.post("/preview", response_model=KeaLeaseDeletePreview)
async def preview_delete(host_id: uuid.UUID, payload: KeaLeaseDeleteRequest, request: Request, db: AsyncSession = Depends(get_db)):
    host = await _live_host(db, host_id)
    wait = dhcp_leases.claim(host.id, "lease_delete", PREVIEW_SECONDS, account=dhcp_leases.account_key(request))
    if wait:
        raise api_error(429, ErrorCode.DHCP_LEASES_THROTTLED, wait=wait)
    try:
        return await kea_lease_delete_service.preview(db, host, payload.address)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc


@router.post("", response_model=KeaLeaseDeleteResult)
async def execute_delete(host_id: uuid.UUID, payload: KeaLeaseDeleteExecute, request: Request, db: AsyncSession = Depends(get_db)):
    _require_leases(request)
    await policy_lock(db)
    host = await _live_host(db, host_id)
    wait = dhcp_leases.claim(host.id, "lease_delete_execute", EXECUTE_SECONDS, account=dhcp_leases.account_key(request))
    if wait:
        raise api_error(429, ErrorCode.DHCP_LEASES_THROTTLED, wait=wait)
    await approval_gate.enforce("dhcp_lease.delete", db, host, payload=payload)      # after the claim: a refusal for the throttle must not use up an approval
    # Shielded like the batch: a closed browser must neither give the lease back while the firewall deletes nor leave the audit row at "started".
    task = asyncio.ensure_future(kea_lease_delete_service.execute(
        db, host, payload.address, payload.preview_token, payload.acknowledge, acknowledged_risks=payload.acknowledged_risks))
    result = await run_to_the_end(task)
    # The table the person looks at is read again right after: give the 10 s of the lease read back (this account's own allowance only).
    dhcp_leases.release(host.id, f"leases:{dhcp_leases.account_key(request)}")
    return result
