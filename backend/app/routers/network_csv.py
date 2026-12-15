"""CSV export and import routes (1.44 Phase 2, P2-19). Paths live under /api/hosts/{host_id}/csv/... (the MCP tool refuses them: personal data).

* ``GET /hosts/{id}/csv/dns_host`` (`hosts.read`): the Unbound host overrides. Nothing personal.
* ``GET /hosts/{id}/csv/kea_reservation | dhcp_host | isc_staticmap`` (`hosts.leases`): reservations and assignments with MAC addresses and names. A personal
  view: audited (`dhcp` / `csv.export`: firewall, number of rows, service - never a row), throttled per account.
* ``POST /hosts/{id}/csv/{kind}/parse`` (`hosts.prepare`, and `hosts.read` in the handler: the answer holds the current values of the objects it
  changes): READS the file and the firewall and answers the rows of a batch change. It writes nothing - the batch routes of P2-06 check and execute
  it (source "csv"; approval duty, one backup, compensation). There is NO write route here.
"""
import base64
import binascii
import uuid

import anyio
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app import permissions
from app.database import get_db
from app.errors import ErrorCode, api_error
from app.routers.dhcp import _live_host
from app.routers.hosts import _upstream_error
from app.schemas.network_csv import CsvParseRequest, CsvParseResult
from app.services import dhcp_leases, network_csv
from app.services.opnsense_client import OpnsenseAPIError

router = APIRouter(tags=["network-csv"])

INTERVAL = 5        # seconds between two exports (and between two parses) of one firewall per account: each reads the firewall


async def _export(host_id: uuid.UUID, kind: str, request: Request, db: AsyncSession) -> Response:
    host = await _live_host(db, host_id)
    account = dhcp_leases.account_key(request)
    wait = dhcp_leases.claim(host.id, f"csv_export_{kind}", INTERVAL, account=account)      # one slot per kind: the four lists are four reads
    if wait:
        raise api_error(429, ErrorCode.CSV_THROTTLED, wait=wait)
    try:
        rows = await network_csv.export_rows(host, kind, account=account)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
    body = network_csv.write_csv(kind, rows)
    # The name of the file: ASCII only (a header is Latin-1; a firewall called "Łódź" or "фаервол" must not make the download a 500)
    name = "".join(ch if ch.isascii() and ch.isalnum() or ch in "-_" else "-" for ch in host.name)[:60].strip("-") or "firewall"
    headers = {"Content-Disposition": f'attachment; filename="{name}-{kind}.csv"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    if len(rows) > network_csv.EXPORT_MAX_ROWS:
        headers["X-OPNexus-Truncated"] = "1"
    response = Response(content=body, media_type="text/csv; charset=utf-8", headers=headers)
    # Looking at the devices of a firewall is audited like the lease table: who, which firewall, how many rows, which service - no content.
    # Written only now: an export that could not be built was not shown to anybody.
    service = network_csv.SERVICE_OF.get(kind)
    await dhcp_leases.audit_personal_view("csv.export", host, rows=min(len(rows), network_csv.EXPORT_MAX_ROWS), services=[service] if service else None, listing=kind)
    return response


# One function per kind: the route table gives each its own permission (the Unbound export is no personal data, the others hold MAC addresses).
@router.get("/hosts/{host_id}/csv/dns_host")
async def export_dns_host(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    return await _export(host_id, "dns_host", request, db)


@router.get("/hosts/{host_id}/csv/kea_reservation")
async def export_kea_reservation(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    return await _export(host_id, "kea_reservation", request, db)


@router.get("/hosts/{host_id}/csv/dhcp_host")
async def export_dhcp_host(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    return await _export(host_id, "dhcp_host", request, db)


@router.get("/hosts/{host_id}/csv/isc_staticmap")
async def export_isc_staticmap(host_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    return await _export(host_id, "isc_staticmap", request, db)


@router.post("/hosts/{host_id}/csv/{kind}/parse", response_model=CsvParseResult)
async def parse_csv(host_id: uuid.UUID, kind: str, payload: CsvParseRequest, request: Request, db: AsyncSession = Depends(get_db)):
    """The file as the rows of a batch change, with a verdict per line. Writes nothing; the answer's ``batch`` goes to the batch preview and execute."""
    if not permissions.has(request, "hosts.read"):
        raise api_error(403, ErrorCode.PERMISSION_MISSING, permission="hosts.read")
    if kind not in network_csv.IMPORT_KINDS:
        raise network_csv.CsvInvalid("export_only" if kind in network_csv.EXPORT_KINDS else "kind").http()
    try:
        data = base64.b64decode("".join(payload.content_b64.split()), validate=True)     # line breaks a client wraps the text with are skipped
    except (binascii.Error, ValueError):
        raise network_csv.CsvInvalid("encoding").http() from None
    host = await _live_host(db, host_id)
    wait = dhcp_leases.claim(host.id, "csv_parse", INTERVAL, account=dhcp_leases.account_key(request))        # before any work: a file that cannot be read costs a slot too
    if wait:
        raise api_error(429, ErrorCode.CSV_THROTTLED, wait=wait)
    try:
        await anyio.to_thread.run_sync(network_csv.check_file, data, kind)       # nothing the firewall has to answer for a file that cannot be read
    except network_csv.CsvInvalid as exc:
        raise exc.http() from None
    try:
        existing, subnets = await network_csv.load_existing(host, kind)
    except OpnsenseAPIError as exc:
        raise _upstream_error(host, exc) from exc
    try:
        return await anyio.to_thread.run_sync(network_csv.plan, kind, data, existing, subnets)
    except network_csv.CsvInvalid as exc:
        raise exc.http() from None
