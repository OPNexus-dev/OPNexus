"""Plugin inventory and IDS status of the firewalls (1.46, package P2). Read only: the firewalls are asked with GET (and one search) calls, nothing is
written, nothing is stored. Both routes need `hosts.read` (route_permissions.py)."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.schemas.plugin_inventory import IdsFleet, PluginFleet
from app.services import ids_status_service, plugin_inventory_service

router = APIRouter(tags=["plugins"])


@router.get("/plugins/fleet", response_model=PluginFleet)
async def plugins_fleet(cluster: str | None = Query(None, max_length=120), fresh: bool = False, db: AsyncSession = Depends(get_db)):
    """The installed plugins of every enabled firewall (of one cluster with `cluster`) as a matrix with the differences inside HA pairs and across
    the fleet. Cached for 300 s; `fresh=1` reads again (at most every 30 s per scope, otherwise the cache answers without an error)."""
    return await plugin_inventory_service.fleet(db, cluster, fresh)


@router.get("/ids/fleet", response_model=IdsFleet)
async def ids_fleet(cluster: str | None = Query(None, max_length=120), fresh: bool = False, db: AsyncSession = Depends(get_db)):
    """The IDS/IPS (Suricata) state of every enabled firewall (of one cluster with `cluster`): on or off, mode, rule sets and their age, policies, and
    the findings inside HA pairs. Cached like the plugin inventory."""
    return await ids_status_service.fleet(db, cluster, fresh)
