"""Reading firewall categories from a firewall (1.47, B-1a) and the read-only target check.

``list_live``: the rows of ``firewall/category/search_item`` as plain dicts (uuid, name, colour in lower case without '#', auto as bool). The "(No Category)"
placeholder row of a search with an id is never part of this list.

``target_check``: what the preview cannot know because it reads the database only - may the API user read and write categories, does the firewall already
have a category of that name (it is taken over, only the colour changes), is that one an "automatic" one, does the firewall only RECEIVE the sync item
"Firewall Categories" from a node that is not a target, does a pair sync rules, aliases or NAT without the categories. Reads firewalls, writes nothing; the
answer is codes with parameters (the texts are ``network.blocks|warnings.<code>`` in the web interface)."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.services import ha_sync_service, opnsense_client
from app.services.network_kinds_core import risk
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError
from app.services.policy_service import effective_hosts


def _truthy(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes")


def normalise(row: dict) -> dict:
    return {
        "uuid": str(row.get("uuid") or "").strip(),
        "name": str(row.get("name") or "").strip(),
        "color": str(row.get("color") or "").strip().lstrip("#").lower(),
        "auto": _truthy(row.get("auto")),
    }


async def list_live(host: OpnsenseHost) -> list[dict]:
    """The categories of ``host``: every row with a UUID and a name."""
    data = await opnsense_client.search_categories(host)
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise OpnsenseAPIError(f"Kategorien lesen: Keine auswertbare Antwort von {host.name}")
    out = [normalise(r) for r in rows if isinstance(r, dict)]
    return [r for r in out if r["uuid"] and r["name"]]


def state_of(row: dict) -> dict:
    """The payload form of a live row: what OPNexus compares and restores (name, colour, auto flag)."""
    return {"name": row["name"], "color": row["color"], "auto": "1" if row["auto"] else "0"}


async def _sync_incomplete(db: AsyncSession, host: OpnsenseHost) -> dict | None:
    """The pair syncs rules, aliases or NAT from this node but not the categories: copied objects then point at categories the partner does not have."""
    if not host.cluster_name:
        return None
    try:
        answer = await opnsense_client.get_hasync(host)
    except OpnsenseAPIError:
        return None
    if not ha_sync_service.has_sync_target(answer):
        return None
    items = ha_sync_service.sync_items(answer)
    wanted = {ha_sync_service.RULES: "Firewall Rules", ha_sync_service.ALIASES: "Aliases", ha_sync_service.NAT: "NAT"}
    synced = sorted(i for i in items if i in wanted)
    if not synced or ha_sync_service.CATEGORIES in items:
        return None
    nodes = list((await db.scalars(select(OpnsenseHost).where(
        OpnsenseHost.cluster_name == host.cluster_name, OpnsenseHost.enabled.is_(True)).order_by(OpnsenseHost.name))).all())
    received = await ha_sync_service.receiver_items(nodes)
    receivers = sorted(n for n, got in received.items() if n != host.name and got & set(synced))
    return {"items": ", ".join(wanted[i] for i in synced), "receiver": ", ".join(receivers) or "?"}


async def target_check(db: AsyncSession, category, hosts: list[OpnsenseHost]) -> dict:
    """``hosts``: the enabled targets the category would be written to."""
    target_names = {h.name for h in effective_hosts(category) if h.enabled}
    results = []
    for host in hosts:
        blocks: list[dict] = []
        warnings: list[dict] = []
        status = "ok"
        live: list[dict] | None = None
        try:
            live = await list_live(host)
        except OpnsenseForbiddenError:
            blocks.append(risk("category_forbidden", host=host.name))
        except OpnsenseAPIError:
            status = "unavailable"          # not reachable (or an old version): the deploy reports its own error
        if live is not None:
            own = {d.opnsense_category_uuid for d in category.deployments if d.host_id == host.id and d.opnsense_category_uuid}
            same = next((r for r in live if r["name"] == category.name), None)
            if same is not None and same["uuid"] not in own:
                warnings.append(risk("category_will_link", host=host.name, name=category.name,
                                     same="yes" if (category.color or "").strip().lstrip("#").lower() == same["color"] else "no"))
                if same["auto"]:
                    warnings.append(risk("category_was_auto", host=host.name, name=category.name))
        sync = await ha_sync_service.sync_role(db, host, ha_sync_service.CATEGORIES)
        if sync.role == "receiver" and sync.source_host not in target_names:
            blocks.append(risk("category_ha_sync_receiver", host=host.name, source=sync.source_host))
        elif sync.role == "unknown":
            warnings.append(risk("category_ha_sync_unclear", host=host.name, unreadable=", ".join(sync.unreadable) or host.name))
        else:
            incomplete = await _sync_incomplete(db, host)
            if incomplete is not None:
                warnings.append(risk("category_sync_incomplete", source=host.name, **incomplete))
        results.append({"host_id": str(host.id), "host_name": host.name, "status": status, "blocks": blocks, "warnings": warnings})
    return {"hosts": results}
