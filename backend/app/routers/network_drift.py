import uuid
from collections import defaultdict

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.host import OpnsenseHost
from app.services import network_drift_cache, network_drift_service

router = APIRouter(prefix="/network", tags=["network"])


@router.get("/drift")
async def network_drift(host_id: uuid.UUID | None = None, db: AsyncSession = Depends(get_db)):
    """Per cluster: differences in the network configuration between its nodes (live read of every node). ``host_id``: only the cluster of that firewall
    (the DNS page reads its own banner; a firewall that is in no cluster gives an empty list and no read)."""
    hosts = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all()
    by_cluster: dict[str, list[OpnsenseHost]] = defaultdict(list)
    for host in hosts:
        if host.cluster_name:
            by_cluster[host.cluster_name].append(host)
    clusters = []
    only = next((h.cluster_name for h in hosts if h.id == host_id), None) if host_id else None
    for name, members in sorted(by_cluster.items()):
        if len(members) < 2 or (host_id and name != only):
            continue
        grace = network_drift_service.grace_period()
        # one read of both nodes is shared for ``TTL_SECONDS`` and dropped by every network change or sync (review 1.46 K9); the pair and the grace period are part of the key
        key = (name, tuple(sorted(str(h.id) for h in members)), int(grace.total_seconds()))
        entry = network_drift_cache.get(key)
        if entry is None:
            stamp = network_drift_cache.generation()
            differences, compared, unreachable = await network_drift_service.compute_cluster(members, db)   # reads the state of the periodic check, writes nothing
            entry = {"name": name, "hosts": [h.name for h in members], "compared": compared,
                     "unreachable": unreachable, "differences": differences, "host_ids": {h.name: str(h.id) for h in members},
                     "grace_hours": int(grace.total_seconds() // 3600)}
            network_drift_cache.put(key, entry, stamp)
        clusters.append(entry)
    return {"clusters": clusters}
