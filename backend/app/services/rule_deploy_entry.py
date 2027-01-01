"""The entry of "deploy this rule" for callers that have no route: the expiry job of the rule lifecycle (R22-3, ``origin="job"``).

It is ``checked_deploy.deploy_checked`` for the rule kind - the same function the routes call, so the job passes through every check a
person's deploy passes through (maintenance lock, interface and alias equality, management-path guard, confirmation window).
``routers/rules.py`` calls it with the R18 gate of the route; the job calls it with ``origin="job"``, ``strict_guard=True`` and no gate."""
import dataclasses
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.services import checked_deploy, rule_deploy_service, rule_management_guard_service
from app.services.checked_deploy import CheckedDeploy, Gate, Origin


async def deploy_checked(db: AsyncSession, rule_id: uuid.UUID, preview_token: str | None = None, acknowledge: bool = False,
                         comment: str | None = None, *, gate: Gate | None = None, strict_guard: bool = False,
                         origin: Origin = "request", prepare_only: bool = False) -> CheckedDeploy | checked_deploy.Prepared:
    """``prepare_only``: only the checks in front of the guard and the push (the bulk rollout checks every rule first)."""
    kind = checked_deploy.RULE
    if prepare_only:
        return await checked_deploy.prepare_checked(db, kind, rule_id, preview_token=preview_token, comment=comment, gate=gate, origin=origin)
    if origin == "job":
        # The job writes the switch-off of ONE rule. It does not re-assert the order of the hierarchy rules afterwards: that would roll out an
        # order change nobody released (the draft check sees only the rule's own rows). Everything else is the normal deploy.
        kind = dataclasses.replace(kind, deploy=lambda db, e, hosts: rule_deploy_service.deploy_rule(db, e, hosts, reassert_hierarchy=False))
        with rule_management_guard_service.without_reorder():
            return await checked_deploy.deploy_checked(db, kind, rule_id, preview_token=preview_token, acknowledge=acknowledge,
                                                       comment=comment, gate=gate, strict_guard=strict_guard, origin=origin)
    return await checked_deploy.deploy_checked(db, kind, rule_id, preview_token=preview_token, acknowledge=acknowledge,
                                               comment=comment, gate=gate, strict_guard=strict_guard, origin=origin)
