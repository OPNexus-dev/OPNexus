"""The fleet settings matrix (1.47, A-7): which firewall has which system setting, read from the newest stored config.xml (nothing is asked of a firewall).

* ``GET /api/fleet-settings`` (`hosts.read`): the firewalls (name, cluster, device groups, age of the copy) and the rows of every setting that is no personal
  data. ``?reference_host_id=`` makes one firewall the baseline ("Sollwert"; only a hint, nothing is written).
* ``GET /api/fleet-settings/accounts`` (`hosts.accounts`, personal data): the user and group rows, names / disabled / second factor only. The main answer never
  holds them, so a role without the right gets no name even by a trick. The view is audited without content (kind `fleet_settings`, action `accounts.view`: how many
  firewalls and rows, never a name). Not reachable through MCP (`routers/mcp.py`).

The service says what is read and what never is (`services/fleet_settings.py`).
"""
import uuid

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.policy import DeviceGroup
from app.services import audit_service, fleet_settings

router = APIRouter(prefix="/fleet-settings", tags=["fleet-settings"])


async def _fleet(db: AsyncSession, reference_host_id: uuid.UUID | None):
    hosts = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all()
    if reference_host_id is not None and reference_host_id not in {h.id for h in hosts}:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    loaded = await fleet_settings.load_fleet([h.id for h in hosts])
    return hosts, loaded


def _reference(reference_host_id: uuid.UUID | None, loaded: dict):
    if reference_host_id is None:
        return None, None
    ref = str(reference_host_id)
    return ref, {"host_id": ref, "state": loaded[ref]["state"]}


@router.get("")
async def matrix(reference_host_id: uuid.UUID | None = None, db: AsyncSession = Depends(get_db)):
    hosts, loaded = await _fleet(db, reference_host_id)
    groups: dict[uuid.UUID, list[str]] = {h.id: [] for h in hosts}
    for group in (await db.scalars(select(DeviceGroup).options(selectinload(DeviceGroup.hosts)).order_by(DeviceGroup.name))).all():
        for member in group.hosts:
            if member.id in groups:
                groups[member.id].append(group.name)
    ref, ref_info = _reference(reference_host_id, loaded)
    return {
        "hosts": [{"id": str(h.id), "name": h.name, "cluster": h.cluster_name, "groups": groups[h.id],
                   "backup": {"state": loaded[str(h.id)]["state"], "at": loaded[str(h.id)]["at"]}} for h in hosts],
        "reference": ref_info,
        "rows": fleet_settings.build_rows(loaded, reference=ref, accounts=False),
        "truncated": fleet_settings.truncated_kinds(loaded, accounts=False),
    }


@router.get("/accounts")
async def accounts(reference_host_id: uuid.UUID | None = None, db: AsyncSession = Depends(get_db)):
    """Personal data: the route table needs `hosts.accounts` before this runs."""
    hosts, loaded = await _fleet(db, reference_host_id)
    ref, _ = _reference(reference_host_id, loaded)
    rows = fleet_settings.build_rows(loaded, reference=ref, accounts=True)
    await audit_service.persist(kind="fleet_settings", action="accounts.view", status="ok",
                                details={"hosts": sum(1 for v in loaded.values() if v["state"] == "ok"), "rows": len(rows)})
    return {"rows": rows, "truncated": fleet_settings.truncated_kinds(loaded, accounts=True)}
