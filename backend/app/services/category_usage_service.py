"""Which central objects use a category (1.47, B-1b): the rules and aliases that carry it. The answer has the shape of alias_usage_service.usage, so the delete
guard and the page need no special case. Database only.

``open_references`` is the second half of the delete guard: a rule or alias whose deployment is not settled yet still names the category in its
``previous_payload`` or ``last_payload``, and its rollback needs the category to resolve it - so the category stays until that is settled."""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.category import FirewallCategory, alias_categories, rule_categories
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.services import category_wire
from app.services.deploy_flow import unsettled

MAX_LISTED = 25


async def usage(db: AsyncSession, category: FirewallCategory) -> dict:
    items: list[dict] = []
    for row in (await db.scalars(select(FirewallRule).join(rule_categories, rule_categories.c.rule_id == FirewallRule.id)
                                 .where(rule_categories.c.category_id == category.id))).unique().all():
        items.append({"kind": "rule", "id": str(row.id), "name": row.description or str(row.id), "fields": ["categories"]})
    for row in (await db.scalars(select(FirewallAlias).join(alias_categories, alias_categories.c.alias_id == FirewallAlias.id)
                                 .where(alias_categories.c.category_id == category.id))).unique().all():
        items.append({"kind": "alias", "id": str(row.id), "name": row.name, "fields": ["categories"]})
    items.sort(key=lambda i: (i["kind"], i["name"].lower()))
    return {"total": len(items), "items": items[:MAX_LISTED], "truncated": len(items) > MAX_LISTED}


async def open_references(db: AsyncSession, category: FirewallCategory) -> list[str]:
    """Names of rules and aliases with an unsettled deployment (pending, outcome unknown, armed error) that names the category in its payloads."""
    wanted = str(category.id)
    names: list[str] = []
    for model, deployment, fk, owner, label in ((FirewallRule, RuleDeployment, "rule_id", FirewallRule, "description"),
                                                (FirewallAlias, AliasDeployment, "alias_id", FirewallAlias, "name")):
        for dep in (await db.scalars(select(deployment).where(unsettled(deployment)))).all():
            if wanted in category_wire.central_ids(dep.previous_payload) or wanted in category_wire.central_ids(dep.last_payload):
                row = await db.get(owner, getattr(dep, fk))
                names.append(getattr(row, label, None) or str(getattr(dep, fk)))
    return sorted(set(names))
