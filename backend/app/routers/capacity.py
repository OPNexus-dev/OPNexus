import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import capacity_check

router = APIRouter(prefix="/hosts/{host_id}/capacity", tags=["host-capacity"])


@router.get("")
async def host_capacity(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Table entries used / limit, states, and the largest tables of one firewall (R19). Read on demand from the firewall, not stored;
    a firewall that cannot be read answers 200 with ``status: unavailable`` and a reason."""
    host = await db.get(OpnsenseHost, host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return await capacity_check.host_capacity(host)
