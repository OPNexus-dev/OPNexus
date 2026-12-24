from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.carp_event import CarpEvent
from app.models.host import OpnsenseHost
from app.schemas.carp_event import CarpEventRead
from app.schemas.ha_readiness import ClusterHa
from app.services import ha_readiness_service

router = APIRouter(prefix="/cluster", tags=["cluster"])


@router.get("/carp-events", response_model=list[CarpEventRead])
async def list_carp_events(
    cluster_name: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    clauses = [] if cluster_name is None else [CarpEvent.cluster_name == cluster_name]
    result = await db.execute(
        select(CarpEvent).where(*clauses).order_by(CarpEvent.detected_at.desc()).limit(limit)
    )
    return list(result.scalars().all())


@router.get("/ha", response_model=ClusterHa)
async def cluster_ha(cluster_name: str = Query(min_length=1, max_length=120), db: AsyncSession = Depends(get_db)):
    """Read-only state of the firewalls' own HA (pfsync, CARP, config sync) for one cluster, with findings."""
    hosts = list((await db.scalars(
        select(OpnsenseHost).where(OpnsenseHost.cluster_name == cluster_name).order_by(OpnsenseHost.name))).all())
    return await ha_readiness_service.cluster_ha(cluster_name, hosts)
