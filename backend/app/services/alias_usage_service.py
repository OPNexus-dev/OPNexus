"""Which centrally managed objects use this alias? ("Used by", R5)

A pure database view over what OPNexus manages itself: central rules, port forwards, 1:1 NAT, outbound NAT, hierarchy
rules and the content of other aliases. Objects that only exist on a firewall (created by hand there) are not part of
it; the interface says so. The same answer protects the alias from being deleted while something still refers to it.
"""
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.alias import FirewallAlias
from app.models.one_to_one import OneToOneRule
from app.models.outbound_nat import OutboundNatRule
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy import DeviceGroup
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.models.port_forward import PortForwardRule
from app.models.rule import FirewallRule
from app.services import alias_content, opnsense_client
from app.services.policy_hierarchy_service import effective_hosts as hierarchy_effective_hosts
from app.services.policy_hierarchy_target_service import hydrate_hierarchy_targets
from app.services.policy_service import effective_hosts

FIELDS = ("source_net", "source_port", "destination_net", "destination_port", "target", "local_port", "target_port")
# kind -> (model, fields that can hold an alias name)
SOURCES = {
    "rule": FirewallRule,
    "port_forward": PortForwardRule,
    "one_to_one": OneToOneRule,
    "outbound_nat": OutboundNatRule,
    "hierarchy_rule": PolicyHierarchyRule,
}
MAX_LISTED = 25


async def _hosts_of_uses(db: AsyncSession, alias: FirewallAlias) -> dict:
    """host id -> host for every firewall that the alias itself or anything using it is assigned or rolled out to."""
    hosts: dict = {h.id: h for h in effective_hosts(alias)}
    all_groups = None
    for item in await _all_uses(db, alias):
        model = FirewallAlias if item["kind"] == "alias" else SOURCES[item["kind"]]
        options = [selectinload(model.deployments).selectinload(model.deployments.property.mapper.class_.host)]
        if model is not PolicyHierarchyRule:
            options += [selectinload(model.targets), selectinload(model.groups).selectinload(DeviceGroup.hosts)]
        row = (await db.execute(select(model).where(model.id == uuid.UUID(item["id"])).options(*options)
                                .execution_options(populate_existing=True))).scalar_one()
        if model is PolicyHierarchyRule:
            if all_groups is None:
                all_groups = list((await db.scalars(select(PolicyHierarchyGroup).options(selectinload(PolicyHierarchyGroup.hosts)))).all())
            found = hierarchy_effective_hosts(row, all_groups)
        else:
            await hydrate_hierarchy_targets(db, [row])
            found = effective_hosts(row)
        hosts.update({h.id: h for h in [*found, *(d.host for d in row.deployments)]})
    return hosts


async def kept_on_firewalls(db: AsyncSession, alias: FirewallAlias) -> dict | None:
    """May a used alias that was NEVER rolled out be deleted as a mere OPNexus record? Only when every firewall concerned holds an
    alias of this name already (made outside OPNexus), so that whatever uses the name keeps working. Returns
    ``{"hosts": [names], "differs": [names whose content is not the central one]}``, else None (also when a firewall cannot be read).
    Reads the firewalls, writes nothing."""
    if alias.deployments:
        return None
    hosts = sorted((h for h in (await _hosts_of_uses(db, alias)).values() if h.enabled), key=lambda h: h.name)
    if not hosts:
        return None
    differs = []
    for host in hosts:
        try:
            data = await opnsense_client.search_aliases(host)
        except Exception:  # noqa: BLE001 - a firewall that cannot be read proves nothing: the delete stays refused
            return None
        rows = [r for r in data.get("rows", []) if str(r.get("name") or "").strip() == alias.name]
        if not rows:
            return None
        if not alias_content.same(rows[0].get("content"), alias.content) or str(rows[0].get("type") or "").strip() != alias.type:
            differs.append(host.name)
    return {"hosts": [h.name for h in hosts], "differs": differs}


def _refers(value, name: str) -> bool:
    """OPNsense writes an alias name as the whole field value; "!name" (inverted) and a comma list are tolerated."""
    if not value:
        return False
    return any(part.strip().lstrip("!") == name for part in str(value).split(","))


async def _all_uses(db: AsyncSession, alias: FirewallAlias) -> list[dict]:
    items: list[dict] = []
    for kind, model in SOURCES.items():
        for row in (await db.scalars(select(model))).all():
            fields = [f for f in FIELDS if hasattr(row, f) and _refers(getattr(row, f), alias.name)]
            if fields:
                items.append({"kind": kind, "id": str(row.id), "name": getattr(row, "description", "") or str(row.id), "fields": fields})
    for other in (await db.scalars(select(FirewallAlias).where(FirewallAlias.id != alias.id))).all():
        if any(line.strip() == alias.name for line in (other.content or "").splitlines()):
            items.append({"kind": "alias", "id": str(other.id), "name": other.name, "fields": ["content"]})
    items.sort(key=lambda i: (i["kind"], i["name"].lower()))
    return items


async def usage(db: AsyncSession, alias: FirewallAlias) -> dict:
    items = await _all_uses(db, alias)
    return {"total": len(items), "items": items[:MAX_LISTED], "truncated": len(items) > MAX_LISTED}
