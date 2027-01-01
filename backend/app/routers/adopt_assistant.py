"""The take-over assistant (services/adopt_assistant_service.py):

  GET  /adopt/overview?host_id=   everything unmanaged on the firewall, in take-over order, with a suggestion per object
  POST /adopt/apply               take over / link the chosen objects {host_id, choices}; answers one result per choice

Creates central records only; nothing is written to the firewall."""
import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.schemas.adopt import AssistantApply, AssistantApplyResult, AssistantOverview
from app.services import adopt_assistant_service
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/adopt", tags=["adopt"])


async def _host(db: AsyncSession, host_id: uuid.UUID) -> OpnsenseHost:
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return host


@router.get("/overview", response_model=AssistantOverview)
async def overview(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return await adopt_assistant_service.overview(db, await _host(db, host_id))


@router.post("/apply", response_model=AssistantApplyResult)
async def apply(payload: AssistantApply, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    results = await adopt_assistant_service.apply(db, await _host(db, payload.host_id), payload.choices)
    await db.commit()
    return {"results": results}
