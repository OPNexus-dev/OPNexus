"""What is waiting for "keep it" right now (1.48 A1): the bar on every page reads this. Database only, no firewall call.

A change that is rolled out and not confirmed in time is taken back by the sweeper. The bar shows the time that is left, on
whatever page the person is, offers the confirm calls each kind already has, and "take back now": that only moves the
deadline to this moment, so the very sweeper that would act later acts in its next round, with all its own safeguards
(held-back changes, open maintenance, one apply per firewall). Nothing here writes to a firewall itself.
"""
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.category import CategoryDeployment, FirewallCategory
from app.models.fleet_job import FleetJob, FleetJobItem
from app.models.fw_account import FwAccount, FwAccountDeployment, FwGroup, FwGroupDeployment
from app.models.guarded_change import GuardedChangeOperation
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.models.npt import NptDeployment, NptRule
from app.models.one_to_one import OneToOneRule
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat import OutboundNatRule
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.port_forward import PortForwardRule
from app.models.port_forward_deployment import PortForwardDeployment
from app.models.rule import FirewallRule
from app.models.rule_cleanup import RuleCleanupOperation
from app.models.rule_deployment import RuleDeployment
from app.models.rule_order import RuleOrderChange
from app.services.policy_service import policy_lock

router = APIRouter(prefix="/pending-confirmations", tags=["pending-confirmations"])


class _Kind:
    """One kind of rolled-out object: its deployment rows, where the name comes from, who may see it and who may decide."""

    def __init__(self, model, fk: str, parent, name, link: str, read: str, decide: str, confirm: str | None):
        self.model, self.fk, self.parent, self.name = model, fk, parent, name
        self.link, self.read, self.decide, self.confirm = link, read, decide, confirm


def _policy(model, fk, parent, name, link, confirm):
    return _Kind(model, fk, parent, name, link, "policy.read", "policy.write", confirm)


KINDS: dict[str, _Kind] = {
    "rule": _policy(RuleDeployment, "rule_id", FirewallRule, FirewallRule.description, "/rules?rule={}", "/rules/{}/confirm"),
    "alias": _policy(AliasDeployment, "alias_id", FirewallAlias, FirewallAlias.name, "/aliases?alias={}", "/aliases/{}/confirm"),
    "category": _policy(CategoryDeployment, "category_id", FirewallCategory, FirewallCategory.name, "/categories?category={}", "/categories/{}/confirm"),
    "port_forward": _policy(PortForwardDeployment, "port_forward_id", PortForwardRule, PortForwardRule.description,
                            "/nat?rule={}", "/port-forward/{}/confirm"),
    "one_to_one": _policy(OneToOneDeployment, "one_to_one_id", OneToOneRule, OneToOneRule.description,
                          "/nat/one-to-one?rule={}", "/one-to-one/{}/confirm"),
    "npt": _policy(NptDeployment, "npt_id", NptRule, NptRule.description, "/nat/npt?rule={}", "/npt/{}/confirm"),
    "outbound_nat": _policy(OutboundNatDeployment, "outbound_nat_id", OutboundNatRule, OutboundNatRule.description,
                            "/nat/outbound?rule={}", "/outbound-nat/{}/confirm"),
    "policy_hierarchy": _policy(PolicyHierarchyRuleDeployment, "policy_hierarchy_id", PolicyHierarchyRule, PolicyHierarchyRule.description,
                                "/policy-hierarchy", "/policy-hierarchy/rules/{}/confirm"),
    "fw_account": _Kind(FwAccountDeployment, "fw_account_id", FwAccount, FwAccount.username, "/accounts/{}",
                        "hosts.accounts", "accounts.deploy", "/fw-accounts/{}/confirm"),
    "fw_group": _Kind(FwGroupDeployment, "fw_group_id", FwGroup, FwGroup.name, "/accounts/groups",
                      "hosts.accounts", "accounts.deploy", "/fw-groups/{}/confirm"),
}


class PendingConfirmation(BaseModel):
    kind: str
    id: uuid.UUID
    name: str
    hosts: list[str]
    deadline: datetime
    link: str
    # API paths (without /api) the bar may POST to; None: not decided here (not allowed, or this kind is decided on its page).
    confirm_path: str | None = None
    revert_path: str | None = None


class PendingConfirmations(BaseModel):
    now: datetime
    items: list[PendingConfirmation]


def _item(rows: list[tuple[uuid.UUID, str, datetime, str]], **fields) -> list[PendingConfirmation]:
    """One entry per object from (id, name, deadline, firewall) rows: the earliest deadline, every firewall once."""
    grouped: dict[uuid.UUID, dict] = {}
    for key, name, deadline, host in rows:
        entry = grouped.setdefault(key, {"name": name, "deadline": deadline, "hosts": set()})
        entry["deadline"] = min(entry["deadline"], deadline)
        entry["hosts"].add(host)
    return [PendingConfirmation(id=key, name=entry["name"] or "-", deadline=entry["deadline"], hosts=sorted(entry["hosts"]),
                                **{k: v.format(key) if isinstance(v, str) and k != "kind" else v for k, v in fields.items()})
            for key, entry in grouped.items()]


def _guarded_name(op: GuardedChangeOperation) -> str:
    """What the person calls the changed object; the firewall's name when the change does not carry one."""
    change = op.change or {}
    for part in [change] + list(change.get("parts") or []):
        name = (part.get("rule") or {}).get("description") or part.get("name") or (part.get("vip") or {}).get("subnet") \
            or (part.get("route") or {}).get("network")
        if name:
            return str(name)[:120]
    return op.host_name


async def _guarded_change(request: Request, db: AsyncSession, held) -> list[PendingConfirmation]:
    """Open Guarded Change operations. Only a basic-protection operation that waits for "keep" offers the two buttons
    (kind guarded_change_keep); everything else that is still running is listed with its time and a link."""
    from app.services.guarded_change.service import AREA_RIGHT, parts_of
    rows = (await db.scalars(select(GuardedChangeOperation).where(
        GuardedChangeOperation.state.not_in(("done", "released"))))).all()
    out = []
    for op in rows:
        waiting = op.level == "basic" and op.state == "awaiting_keep"
        may = waiting and "guarded_change.operate" in held and getattr(request.state, "api_token", None) is None \
            and all(AREA_RIGHT.get(p.get("type") or "rule") in held for p in parts_of(op.change or {}))
        base = f"/guarded-change/operations/{op.id}"
        start = op.created_at if op.created_at.tzinfo else op.created_at.replace(tzinfo=timezone.utc)
        deadline = op.deadline_at or start + timedelta(seconds=op.window_seconds)
        out.append(PendingConfirmation(
            kind="guarded_change_keep" if waiting else "guarded_change", id=op.id, name=_guarded_name(op), hosts=[op.host_name],
            deadline=deadline if deadline.tzinfo else deadline.replace(tzinfo=timezone.utc), link=f"/guarded-change/history/{op.id}",
            confirm_path=f"{base}/keep" if may else None, revert_path=f"{base}/abort" if may else None))
    return out


@router.get("", response_model=PendingConfirmations)
async def pending(request: Request, db: AsyncSession = Depends(get_db)):
    held = getattr(request.state, "permissions", frozenset())
    items: list[PendingConfirmation] = []
    for kind, spec in KINDS.items():
        if spec.read not in held:
            continue
        model = spec.model
        rows = (await db.execute(
            select(getattr(model, spec.fk), spec.name, model.revert_deadline, OpnsenseHost.name)
            .join(spec.parent, getattr(model, spec.fk) == spec.parent.id)
            .join(OpnsenseHost, model.host_id == OpnsenseHost.id)
            .where(model.status == "pending", model.revert_deadline.is_not(None))
        )).all()
        may = spec.decide in held
        area = "accounts" if spec.decide == "accounts.deploy" else "policy"
        items += _item(rows, kind=kind, link=spec.link, confirm_path=spec.confirm if may else None,
                       revert_path=f"/pending-confirmations/{area}/{kind}/{{}}/revert" if may else None)

    if "policy.read" in held:
        # A moved rule (one window per firewall): both ways exist already. API tokens may not decide these.
        may = "policy.write" in held and getattr(request.state, "api_token", None) is None
        rows = (await db.execute(
            select(RuleOrderChange.host_id, OpnsenseHost.name, RuleOrderChange.revert_deadline, OpnsenseHost.name)
            .join(OpnsenseHost, RuleOrderChange.host_id == OpnsenseHost.id)
            .where(RuleOrderChange.status == "pending", RuleOrderChange.revert_deadline.is_not(None))
        )).all()
        items += _item(rows, kind="rule_order", link="/rules/live", confirm_path="/rule-order/hosts/{}/confirm" if may else None,
                       revert_path="/rule-order/hosts/{}/revert" if may else None)
        # Decided on their own pages (what has to be checked first is shown there): the bar only shows the clock and leads there.
        rows = (await db.execute(
            select(RuleCleanupOperation.id, OpnsenseHost.name, RuleCleanupOperation.revert_deadline, OpnsenseHost.name)
            .join(OpnsenseHost, RuleCleanupOperation.host_id == OpnsenseHost.id)
            .where(RuleCleanupOperation.status == "awaiting_confirm", RuleCleanupOperation.revert_deadline.is_not(None))
        )).all()
        items += _item(rows, kind="rule_cleanup", link="/analysis/cleanup")

    if "hosts.read" in held:
        rows = (await db.execute(
            select(IdsProfileDeployment.profile_id, IdsProfile.name, IdsProfileDeployment.revert_deadline, OpnsenseHost.name)
            .join(IdsProfile, IdsProfileDeployment.profile_id == IdsProfile.id)
            .join(OpnsenseHost, IdsProfileDeployment.host_id == OpnsenseHost.id)
            .where(IdsProfileDeployment.status == "pending", IdsProfileDeployment.revert_deadline.is_not(None))
        )).all()
        items += _item(rows, kind="ids_profile", link="/ids/profiles/{}")
        rows = (await db.execute(
            select(FleetJob.id, FleetJob.subject, FleetJobItem.revert_deadline, FleetJobItem.host_name)
            .join(FleetJobItem, FleetJobItem.job_id == FleetJob.id)
            .where(FleetJob.kind == "setting_rollout", FleetJobItem.status == "pending_confirm", FleetJobItem.revert_deadline.is_not(None))
        )).all()
        items += _item([(key, str((subject or {}).get("key") or "-"), deadline, host) for key, subject, deadline, host in rows],
                       kind="setting_rollout", link="/hostsystem/rollouts")

    if "guarded_change.read" in held:
        items += await _guarded_change(request, db, held)

    items.sort(key=lambda i: (i.deadline, i.kind, i.name))
    return PendingConfirmations(now=datetime.now(timezone.utc), items=items)


async def _revert_now(db: AsyncSession, kind: str, entity_id: uuid.UUID) -> dict:
    spec = KINDS[kind]
    # Under the lock of the deploys and sweepers: a roll-out that is under way arms its windows before this looks at them.
    await policy_lock(db)
    now = datetime.now(timezone.utc)
    rows = (await db.scalars(
        select(spec.model).where(getattr(spec.model, spec.fk) == entity_id, spec.model.status.in_(("pending", "error")), spec.model.revert_deadline > now)
        .with_for_update()      # against a confirm at the same moment: one of the two wins as a whole
    )).all()
    for row in rows:
        row.revert_deadline = now
    await db.commit()
    return {"count": len(rows)}


@router.post("/policy/{kind}/{entity_id}/revert")
async def revert_policy(kind: Literal["rule", "alias", "category", "port_forward", "one_to_one", "npt", "outbound_nat", "policy_hierarchy"],
                        entity_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return await _revert_now(db, kind, entity_id)


@router.post("/accounts/{kind}/{entity_id}/revert")
async def revert_accounts(kind: Literal["fw_account", "fw_group"], entity_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    return await _revert_now(db, kind, entity_id)
