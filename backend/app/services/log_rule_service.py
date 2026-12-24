"""Which OPNexus rule wrote a firewall log line? (R17)

A pf log line carries ``rid``: the label of the rule that matched. The rules OPNsense generates itself use their own uuid
as the rid; a rule OPNexus deployed has the uuid the firewall gave it (``opnsense_rule_uuid`` of its deployment), so the
rid is looked up there, on the same firewall (every firewall has its own copy of a rule). The match ignores the dashes
and the case of a uuid: nothing is guessed beyond that. A line whose rid is not a rule OPNexus deployed (automatic rules,
rules made by hand, rules from before OPNexus) gets no link.
"""
import re
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.log_entry import FirewallLogEntry
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment

_RID = re.compile(r"^[0-9a-fA-F-]{32,36}\Z")


def normalise(value) -> str | None:
    """The uuid or hash as lowercase hex without dashes; None for anything that is no 32-digit id."""
    text = str(value or "").strip()
    if not _RID.match(text):
        return None
    flat = text.replace("-", "").lower()
    return flat if len(flat) == 32 else None


def _variants(flat: str) -> set[str]:
    return {flat, f"{flat[:8]}-{flat[8:12]}-{flat[12:16]}-{flat[16:20]}-{flat[20:]}"}


async def resolve(db: AsyncSession, rows: list[FirewallLogEntry]) -> dict[uuid.UUID, dict]:
    """{log entry id: {"kind": "rule"|"hierarchy", "id": rule id, "name": description}} for the entries that map to a rule."""
    wanted: dict[uuid.UUID, tuple[uuid.UUID, str]] = {}
    for row in rows:
        flat = normalise((row.raw or {}).get("rid"))
        if flat:
            wanted[row.id] = (row.host_id, flat)
    if not wanted:
        return {}
    candidates = {v for _, flat in wanted.values() for v in _variants(flat)}
    hosts = {host for host, _ in wanted.values()}
    found: dict[tuple[uuid.UUID, str], dict] = {}
    rule_rows = await db.execute(
        select(RuleDeployment.host_id, RuleDeployment.opnsense_rule_uuid, FirewallRule.id, FirewallRule.description)
        .join(FirewallRule, FirewallRule.id == RuleDeployment.rule_id)
        .where(RuleDeployment.host_id.in_(hosts), RuleDeployment.opnsense_rule_uuid.in_(candidates)))
    for host, live, rule_id, name in rule_rows:
        found[(host, normalise(live))] = {"kind": "rule", "id": rule_id, "name": name}
    hierarchy_rows = await db.execute(
        select(PolicyHierarchyRuleDeployment.host_id, PolicyHierarchyRuleDeployment.opnsense_policy_hierarchy_uuid,
               PolicyHierarchyRule.id, PolicyHierarchyRule.description)
        .join(PolicyHierarchyRule, PolicyHierarchyRule.id == PolicyHierarchyRuleDeployment.policy_hierarchy_id)
        .where(PolicyHierarchyRuleDeployment.host_id.in_(hosts), PolicyHierarchyRuleDeployment.opnsense_policy_hierarchy_uuid.in_(candidates)))
    for host, live, rule_id, name in hierarchy_rows:
        found.setdefault((host, normalise(live)), {"kind": "hierarchy", "id": rule_id, "name": name})
    return {entry: found[key] for entry, key in wanted.items() if key in found}
