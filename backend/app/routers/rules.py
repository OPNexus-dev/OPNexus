import json
import logging
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Body, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.errors import ErrorCode, api_error
from app.database import get_db
from app.services import approval_gate, audit_service, bulk_rule_service, deploy_flow
from app.models.host import OpnsenseHost
from app.models.policy import DeviceGroup, RuleRevision
from app.services.policy_service import effective_hosts, snapshot, revision, preview, policy_lock, ensure_editable, RULE_FIELDS, workflow
from app.models.category import FirewallCategory
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.schemas.rule import (BulkConfirmRequest, BulkConfirmResult, BulkDeleteRequest, BulkDeleteResult, BulkDeleteRuleResult, BulkDeployRequest, BulkDeployResult, BulkRuleResult,
                              DeploymentResult, RuleAdopted, RuleCreate, RuleRead, RuleEdit, DeployApproval)
from app.services.rule_deploy_service import _build_payload as _payload_for
from app.services.opnsense_client import OpnsenseAPIError
from app.services.deploy_flow import is_order_held
from app.services.rule_deploy_service import confirm_rule, held_back_on, revert_together, undeploy_rule, revert_deployment
from app.services import category_assign_service, category_wire, checked_deploy, rule_deploy_entry
from app.services import live_state_service, management_guard, rule_adopt_service, rule_management_guard_service, rule_overlap_service, rule_usage_service, variables_service
from app.services.adopt_common import LINK_ERRORS, link_api_error
from app.schemas.rule import AdoptRequest, BULK_LIMIT, UnmanagedRule
from app.schemas.rule_lifecycle import RuleLifecycleRead
from app.services import rule_lifecycle_store

router = APIRouter(prefix="/rules", tags=["rules"])
logger = logging.getLogger(__name__)


_load_options = checked_deploy.rule_load_options     # the loading lives with the checked deploy (services/checked_deploy.py)
_load_rule = checked_deploy.load_rule


def _to_read(
    rule: FirewallRule,
    hosts: list[OpnsenseHost],
    deployments: list[RuleDeployment],
    lifecycle: RuleLifecycleRead | None = None,
) -> RuleRead:
    hosts_by_id = {host.id: host for host in effective_hosts(rule)}
    hosts_by_id.update({d.host_id: d.host for d in deployments if d.host is not None})
    state, counts = workflow(rule, deployments)
    return RuleRead(
        workflow_state=state,
        workflow_counts=counts,
        lifecycle=lifecycle,
        id=rule.id,
        config_key=rule.config_key,
        description=rule.description,
        interface=rule.interface,
        direction=rule.direction,
        ipprotocol=rule.ipprotocol,
        protocol=rule.protocol,
        action=rule.action,
        source_net=rule.source_net,
        source_port=rule.source_port,
        destination_net=rule.destination_net,
        destination_port=rule.destination_port,
        enabled=rule.enabled,
        log=rule.log,
        placement=rule.placement,
        created_at=rule.created_at,
        updated_at=rule.updated_at,
        target_host_ids=[host.id for host in rule.targets],
        target_group_ids=[g.id for g in rule.groups],
        effective_host_ids=[h.id for h in effective_hosts(rule)],
        **category_assign_service.read_fields(rule),
        deployments=[
            DeploymentResult(
                host_id=d.host_id,
                host_name=hosts_by_id[d.host_id].name if d.host_id in hosts_by_id else "?",
                status=d.status,
                message=d.message,
                revert_deadline=d.revert_deadline,
            )
            for d in deployments
        ],
    )


@router.get("", response_model=list[RuleRead])
async def list_rules(category: uuid.UUID | None = None, db: AsyncSession = Depends(get_db)):
    """``?category=<id>``: only the rules that carry this category (database only)."""
    query = select(FirewallRule).options(*_load_options())
    if category is not None:
        query = query.where(FirewallRule.categories.any(FirewallCategory.id == category))
    result = await db.execute(query)
    rules = result.scalars().unique().all()
    lifecycle = await rule_lifecycle_store.read_map(db)   # empty while the rule lifecycle is off
    return [_to_read(rule, rule.targets, rule.deployments, lifecycle.get(rule.id)) for rule in rules]


@router.get("/usage")
async def rule_usage(db: AsyncSession = Depends(get_db)):
    """When each central rule last matched something (stored pf counter observations, merged over its deployments).
    Declared before ``/{rule_id}/...`` so "usage" is never read as an id."""
    rules = (await db.scalars(select(FirewallRule).options(selectinload(FirewallRule.deployments)))).all()
    return await rule_usage_service.usage_for_rules(db, list(rules))


@router.get("/unmanaged", response_model=list[UnmanagedRule])
async def list_unmanaged_rules(host_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Rules found on the host that OPNexus does not manage yet (live read)."""
    host = await db.get(OpnsenseHost, host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    try:
        return await rule_adopt_service.list_unmanaged(db, host)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc


@router.post("/adopt", response_model=RuleAdopted, status_code=201)
async def adopt_rule(payload: AdoptRequest, db: AsyncSession = Depends(get_db)):
    """Takes over a hand-made rule. Writes nothing to the firewall."""
    await policy_lock(db)
    host = await db.get(OpnsenseHost, payload.host_id)
    if not host:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    # Taking over a hand-made rule that a rule cleanup (1.31) is switching off/deleting would make it "managed"
    # under the cleanup's feet: not while one is open on this host or its cluster.
    from app.services.host_maintenance_service import ensure_no_open_cleanup
    await ensure_no_open_cleanup(db, [host])
    try:
        rule = await rule_adopt_service.adopt(db, host, payload.rule_uuid, link_to=payload.link_to, interface_role=payload.interface_role,
                                              categories_from=payload.categories_from)
    except rule_adopt_service.RuleNotFoundOnHost as exc:
        raise api_error(404, ErrorCode.REGEL_NICHT_GEFUNDEN) from exc
    except rule_adopt_service.NotAdoptable as exc:
        raise api_error(409, ErrorCode.RULE_NOT_ADOPTABLE, reasons=", ".join(exc.reasons),
                        reason_details=json.dumps(exc.details, ensure_ascii=False)) from exc
    except LINK_ERRORS as exc:
        raise link_api_error(exc) from exc
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=host.name) from exc
    kept = list(getattr(rule, "adopt_kept", []))
    await db.commit()
    # The new object sits in the session without its relationships loaded; db.get() would return it as-is.
    rule = (await db.execute(
        select(FirewallRule).where(FirewallRule.id == rule.id).options(*_load_options())
        .execution_options(populate_existing=True)
    )).scalar_one()
    return RuleAdopted(**_to_read(rule, rule.targets, rule.deployments).model_dump(), kept=kept)


@router.post("", response_model=RuleRead, status_code=201)
async def create_rule(payload: RuleCreate, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    hosts, groups = await resolve_targets(db, payload)
    categories = await category_assign_service.resolve(db, payload.category_ids)

    rule = FirewallRule(
        description=payload.description,
        interface=payload.interface,
        direction=payload.direction,
        ipprotocol=payload.ipprotocol,
        protocol=payload.protocol,
        action=payload.action,
        source_net=payload.source_net,
        source_port=payload.source_port,
        destination_net=payload.destination_net,
        destination_port=payload.destination_port,
        enabled=payload.enabled,
        log=payload.log,
        placement=payload.placement,
        targets=hosts,
        groups=groups,
    )
    category_assign_service.assign(rule, categories)
    db.add(rule)
    await db.flush()
    revision(db, rule, "Regel angelegt")
    await db.commit()
    # All attributes we need (id, created_at, ...) were set client-side
    # before commit, and `hosts`/an empty deployment list are already in
    # hand — no need to touch any lazy relationship on `rule` here.
    return _to_read(rule, hosts, [])


def _bulk_status(rule: RuleRead) -> str:
    bad = any(d.status in ("error", "revert_failed") for d in rule.deployments)
    return "attention" if bad else "deployed"


async def _rules_for_approval(db: AsyncSession, items) -> list[FirewallRule]:
    """The existing rules of a bulk deploy, for the approval gate (R18). Nothing is read while the duty is off; a rule that does not
    exist is left out here and reported per item by the loop, as before."""
    from app.services import approval_policy
    if not approval_policy.is_on(await approval_policy.read_settings(db)):
        return []
    rules = [await db.get(FirewallRule, rule_id, options=_load_options()) for rule_id in dict.fromkeys(i.rule_id for i in items)]
    return [rule for rule in rules if rule is not None]


@router.post("/bulk/deploy", response_model=BulkDeployResult)
async def bulk_deploy(body: BulkDeployRequest, db: AsyncSession = Depends(get_db)):
    """Deploys several rules in one request: every rule passes the checks of a single deploy (its own preview approval,
    consistency checks, pending window and auto-revert), one being refused does not stop the others. They are written together and
    applied once per firewall (``services/bulk_rule_service``); with ``deploy_parallel_firewalls`` 1 one after the other, each through
    exactly the single-rule path. Declared before ``/{rule_id}/...`` so "bulk" is never read as an id."""
    await approval_gate.enforce_bulk("rules.bulk_deploy", db, await _rules_for_approval(db, body.items))
    if deploy_flow.parallel_limit() > 1:
        return await _bulk_deploy_together(db, body)
    results: list[BulkRuleResult] = []
    seen: set[uuid.UUID] = set()
    stopped = False
    for item in body.items:
        if item.rule_id in seen:
            continue
        seen.add(item.rule_id)
        if stopped:
            results.append(BulkRuleResult(rule_id=item.rule_id, status="skipped"))
            continue
        try:
            rule = await _deploy_checked(db, item.rule_id, item.preview_token, item.acknowledge_management_risk, body.comment)
            results.append(BulkRuleResult(rule_id=item.rule_id, status=_bulk_status(rule), rule=rule))
        except HTTPException as exc:
            await db.rollback()
            detail = exc.detail if isinstance(exc.detail, dict) else {"code": ErrorCode.UPSTREAM_REJECTED.value, "params": {"reason": str(exc.detail)}}
            results.append(BulkRuleResult(rule_id=item.rule_id, status="failed", error=detail))
        except OpnsenseAPIError as exc:
            await db.rollback()
            results.append(BulkRuleResult(rule_id=item.rule_id, status="failed",
                                          error={"code": ErrorCode.UPSTREAM_REJECTED.value, "params": {"reason": str(exc)}}))
        except Exception:
            logger.exception("bulk deploy: unexpected error on rule %s, stopping", item.rule_id)
            await db.rollback()
            stopped = True
            results.append(BulkRuleResult(rule_id=item.rule_id, status="failed",
                                          error={"code": ErrorCode.BULK_DEPLOY_UNEXPECTED.value, "params": {}}))
        finally:
            db.expunge_all()  # the next rule is read fresh, never from this one's identity map
    return _bulk_result(results)


def _bulk_result(results: list[BulkRuleResult]) -> BulkDeployResult:
    count = lambda status: sum(1 for r in results if r.status == status)
    return BulkDeployResult(results=results, deployed=count("deployed"), attention=count("attention"),
                            failed=count("failed"), skipped=count("skipped"))


async def _bulk_deploy_together(db: AsyncSession, body: BulkDeployRequest) -> BulkDeployResult:
    items = list({item.rule_id: item for item in reversed(body.items)}.values())[::-1]      # the first entry of a rule counts

    async def prepare(item):
        return await _deploy_checked(db, item.rule_id, item.preview_token, item.acknowledge_management_risk, body.comment, prepare_only=True)

    outcomes = await bulk_rule_service.deploy(db, items, prepare)
    results = []
    for outcome in outcomes:
        if outcome.status != "pushed":
            results.append(BulkRuleResult(rule_id=outcome.rule_id, status=outcome.status, error=outcome.error))
            continue
        db.expunge_all()
        rule = await _load_rule(db, outcome.rule_id)
        read = _to_read(rule, outcome.hosts, rule.deployments, await rule_lifecycle_store.read_one(db, rule.id))
        results.append(BulkRuleResult(rule_id=outcome.rule_id, status=_bulk_status(read), rule=read))
    return _bulk_result(results)


@router.post("/bulk/delete", response_model=BulkDeleteResult)
async def bulk_delete(body: BulkDeleteRequest, db: AsyncSession = Depends(get_db)):
    """Delete several central rules (and, unless ``keep_on_firewalls``, take them off their firewalls) as one operation: every rule passes
    the checks of the single delete, the management path is judged for all removals together, and each firewall is applied once. A rule that
    needs an approval (four-eyes duty) is refused here: it is deleted on its own, which asks for the approval."""
    items = list({item.rule_id: item for item in reversed(body.items)}.values())[::-1]

    async def check(rule_id: uuid.UUID) -> FirewallRule:
        rule = await _load_rule(db, rule_id)
        if not await approval_gate.ensure_free_to_deploy("rules.delete", db, rule):
            raise api_error(409, ErrorCode.APPROVAL_REQUIRED, hosts=", ".join(sorted(d.host.name for d in rule.deployments if d.host)),
                            can_request=False)
        if any(d.status in ("pending", "revert_failed") for d in rule.deployments):
            raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_KLAEREN)
        if body.keep_on_firewalls and any(d.revert_deadline is not None for d in rule.deployments):
            raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_KLAEREN)
        return rule

    outcomes = await bulk_rule_service.delete(db, items, check, keep_on_firewalls=body.keep_on_firewalls)
    results = [BulkDeleteRuleResult(rule_id=o.rule_id, status=o.status, error=o.error) for o in outcomes]
    return BulkDeleteResult(results=results, deleted=sum(r.status == "deleted" for r in results),
                            failed=sum(r.status == "failed" for r in results))


@router.get("/bulk/management-check")
async def bulk_management_check(rule_id: list[uuid.UUID] = Query(min_length=1, max_length=BULK_LIMIT), db: AsyncSession = Depends(get_db)):
    """Read-only hint for the bulk dialog (R12): would these rules, deployed one after the other, block the way OPNexus or
    a management source reaches a firewall? Every rule can be harmless alone and still not be in combination. Reads the
    firewalls, writes nothing. Declared before ``/{rule_id}/...`` so "bulk" is never read as an id."""
    rules = []
    for rid in dict.fromkeys(rule_id):
        rule = await _load_rule(db, rid)
        rules.append((rule, variables_service.applicable_hosts(_payload_for, rule, [h for h in effective_hosts(rule) if h.enabled])))
    return await rule_management_guard_service.check_rules(db, rules)


@router.post("/bulk/confirm", response_model=BulkConfirmResult)
async def bulk_confirm(body: BulkConfirmRequest, db: AsyncSession = Depends(get_db)):
    """"I still have access" for several rules at once - the same confirm as the single endpoint, per rule."""
    results: list[BulkRuleResult] = []
    confirmed = 0
    for rule_id in dict.fromkeys(body.rule_ids):
        try:
            rule = await _load_rule(db, rule_id)
            done = await confirm_rule(db, rule)
            confirmed += len(done)
            # "skipped" = there was nothing open to confirm for this rule (already confirmed, expired or never deployed)
            results.append(BulkRuleResult(rule_id=rule_id, status="deployed" if done else "skipped",
                                          rule=_to_read(rule, rule.targets, rule.deployments, await rule_lifecycle_store.read_one(db, rule.id))))
        except HTTPException as exc:
            await db.rollback()
            results.append(BulkRuleResult(rule_id=rule_id, status="failed", error=exc.detail if isinstance(exc.detail, dict) else None))
        finally:
            db.expunge_all()
    return BulkConfirmResult(confirmed=confirmed, results=results)


async def _deploy_checked(db: AsyncSession, rule_id: uuid.UUID, preview_token: str | None,
                          acknowledge_management_risk: bool = False, comment: str | None = None, prepare_only: bool = False):
    """The one write path of "deploy this rule": approval check, consistency checks, deploy. Shared by the single and
    the bulk endpoint so a bulk deploy can never skip a check the single one makes. The checks themselves are
    ``services/checked_deploy.py`` (the same function the expiry job of the rule lifecycle calls); the route brings the R18 gate."""
    async def gate(rule: FirewallRule) -> None:
        await approval_gate.enforce("rules.deploy", db, rule)
    done = await rule_deploy_entry.deploy_checked(db, rule_id, preview_token, acknowledge_management_risk, comment, gate=gate, prepare_only=prepare_only)
    if prepare_only:
        return done
    rule = done.entity
    return _to_read(rule, done.hosts, rule.deployments, await rule_lifecycle_store.read_one(db, rule.id))


@router.post("/{rule_id}/deploy", response_model=RuleRead)
async def deploy(rule_id: uuid.UUID, approval: DeployApproval | None = Body(default=None), db: AsyncSession = Depends(get_db)):
    return await _deploy_checked(db, rule_id, approval.preview_token if approval else None,
                                 approval.acknowledge_management_risk if approval else False,
                                 approval.comment if approval else None)


@router.post("/{rule_id}/confirm", response_model=RuleRead)
async def confirm(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    # Mirrors the deploy endpoint below: confirm_rule mutates the same
    # RuleDeployment objects already loaded onto rule.deployments (same
    # session, same identity map), so it's visible immediately with no
    # reload — deliberately avoiding an expire+db.get() round trip here,
    # which previously surfaced a MissingGreenlet bug under pool_pre_ping
    # (see rule_deploy_service history).
    rule = await _load_rule(db, rule_id)
    await confirm_rule(db, rule)
    return _to_read(rule, rule.targets, rule.deployments, await rule_lifecycle_store.read_one(db, rule.id))


def _removal_hosts(rule: FirewallRule, action: str, host_id: uuid.UUID | None) -> list[OpnsenseHost]:
    """The firewalls the rule is taken off: the one target ("remove") or every firewall it is deployed to ("delete")."""
    return [d.host for d in rule.deployments if d.host is not None and d.opnsense_rule_uuid and (action == "delete" or d.host_id == host_id)]


async def _refuse_unacknowledged_removal(db: AsyncSession, rule: FirewallRule, hosts: list[OpnsenseHost], acknowledged: bool) -> None:
    """Taking a rule off a firewall cannot be undone by the automatic revert; a sure finding needs the acknowledgement (R12)."""
    if not hosts:
        return
    await management_guard.checked(lambda: rule_management_guard_service.check_removal(db, rule, hosts, fresh=True), acknowledged)


@router.delete("/{rule_id}", status_code=204)
async def delete_rule(rule_id: uuid.UUID, acknowledge_management_risk: bool = False, keep_on_firewalls: bool = False, db: AsyncSession = Depends(get_db)):
    """Delete the central rule. By default the rule is taken off every firewall it is on. ``keep_on_firewalls``: let go of it (U1) - the central rule goes, the rule stays on
    the firewalls as it is, nothing is sent to them (the way out for a rule that was adopted from a firewall only to look at it)."""
    rule = await _load_rule(db, rule_id)
    await approval_gate.enforce("rules.delete", db, rule)
    if any(d.status in ("pending", "revert_failed") for d in rule.deployments):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_KLAEREN)
    if keep_on_firewalls:
        # Letting go also drops the deployment rows, so the revert sweeper would never see them: refuse while any of them still has its automatic revert armed
        # (a failed positioning stays "error" + armed on purpose) - the unconfirmed rule would stay on the firewall untracked.
        if any(d.revert_deadline is not None for d in rule.deployments):
            raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_KLAEREN)
        kept = sorted(d.host.name for d in rule.deployments if d.host is not None and d.opnsense_rule_uuid)
        await audit_service.persist(kind="rule", action="delete", status="ok", entity_id=str(rule.id), entity_name=rule.description, details={"kept_on_firewalls": kept})
        await db.delete(rule)
        await db.commit()
        return
    await _refuse_unacknowledged_removal(db, rule, _removal_hosts(rule, "delete", None), acknowledge_management_risk)
    try:
        await undeploy_rule(db, rule)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)) from exc
    await db.refresh(rule, attribute_names=["deployments"])
    await db.delete(rule)
    await db.commit()


async def resolve_targets(db, payload):
    hosts = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_(payload.target_host_ids)))).all())
    groups = list((await db.scalars(select(DeviceGroup).where(DeviceGroup.id.in_(payload.target_group_ids)).options(selectinload(DeviceGroup.hosts)))).all())
    if len(hosts) != len(set(payload.target_host_ids)) or len(groups) != len(set(payload.target_group_ids)):
        raise api_error(400, ErrorCode.EIN_ODER_MEHRERE_ZIELE_WURDEN_NICHT_GEFUNDEN)
    return hosts, groups


@router.put("/{rule_id}", response_model=RuleRead)
async def edit_rule(rule_id: uuid.UUID, payload: RuleEdit, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    ensure_editable(rule)
    if rule.updated_at != payload.expected_updated_at:
        raise api_error(409, ErrorCode.REGEL_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_BF51B6B0)
    hosts, groups = await resolve_targets(db, payload)
    categories = await category_assign_service.resolve(db, payload.category_ids)
    if not await db.scalar(select(RuleRevision.id).where(RuleRevision.rule_id == rule.id).limit(1)):
        revision(db, rule, "Vor erster Bearbeitung")
    for field in RULE_FIELDS:
        setattr(rule, field, getattr(payload, field))
    rule.targets, rule.groups = hosts, groups
    category_assign_service.assign(rule, categories)
    # Association-only changes must also invalidate optimistic edits.
    from datetime import datetime, timezone
    rule.updated_at = datetime.now(timezone.utc)
    revision(db, rule, "Entwurf gespeichert")
    await db.commit()
    return _to_read(rule, hosts, rule.deployments, await rule_lifecycle_store.read_one(db, rule.id))


@router.get("/{rule_id}/preview")
async def preview_rule(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    plan = preview(rule)
    if rule.categories_managed:       # database only; the key is only there for a rule that carries categories, other previews stay as they were
        await category_wire.name_changes(db, plan)
        blocks = await category_wire.preview_blocks(db, rule, [h for h in effective_hosts(rule) if h.enabled])
        plan["category_blocks"] = blocks
        if blocks:
            plan["can_deploy"] = False
    checked_deploy.add_deploy_blocks(plan, checked_deploy.RULE.payload_builder, rule, [h for h in effective_hosts(rule) if h.enabled])
    return plan


@router.get("/{rule_id}/live-state")
async def rule_live_state(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Read-only, a SEPARATE call next to the preview: does each firewall the rule is deployed to still hold what was rolled out last (changed
    by hand, missing, not readable), and would a roll-out write there? Preview, token and ``can_deploy`` do not depend on it."""
    # not _load_rule: no write lock is held while firewalls are read
    rule = await db.get(FirewallRule, rule_id, options=checked_deploy.rule_load_options())
    if not rule:
        raise api_error(404, ErrorCode.REGEL_NICHT_GEFUNDEN)
    await db.commit()      # nor a database connection
    return await live_state_service.rule_state(db, rule, effective_hosts(rule))


@router.get("/{rule_id}/overlap")
async def rule_overlap(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Read-only hint next to the preview: would this rule be shadowed by (or duplicate) an earlier rule on its targets,
    and which later rules would it make pointless? Reads the firewalls (cached 60 s), writes nothing, never blocks."""
    rule = await _load_rule(db, rule_id)
    hosts = variables_service.applicable_hosts(_payload_for, rule, [h for h in effective_hosts(rule) if h.enabled])
    return await rule_overlap_service.check_rule(db, rule, hosts)


@router.get("/{rule_id}/management-check")
async def rule_management_check(rule_id: uuid.UUID, action: Literal["deploy", "remove", "delete"] = "deploy", host_id: uuid.UUID | None = None,
                                db: AsyncSession = Depends(get_db)):
    """Read-only hint next to the preview (R11): would this rule block the way OPNexus or a management source reaches the
    firewall? The automatic revert needs that way. Reads the firewalls, writes nothing; a sure finding is what makes the
    deploy ask for an explicit acknowledgement."""
    rule = await _load_rule(db, rule_id)
    if action != "deploy":
        # Taking the rule off a firewall (one target) or deleting it (every firewall it is deployed to), R12.
        return await rule_management_guard_service.check_removal(db, rule, _removal_hosts(rule, action, host_id))
    hosts = variables_service.applicable_hosts(_payload_for, rule, [h for h in effective_hosts(rule) if h.enabled])
    return await rule_management_guard_service.check_rule(db, rule, hosts)


@router.get("/{rule_id}/revisions")
async def list_revisions(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await _load_rule(db, rule_id)
    rows = (await db.scalars(select(RuleRevision).where(RuleRevision.rule_id == rule_id).order_by(RuleRevision.created_at.desc(), RuleRevision.id))).all()
    return [{"id": r.id, "created_at": r.created_at, "note": r.note, "snapshot": r.snapshot} for r in rows]


@router.post("/{rule_id}/deployments/{host_id}/remove", status_code=204)
async def remove_previous_target(rule_id: uuid.UUID, host_id: uuid.UUID, approval: DeployApproval, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    plan = preview(rule)
    if approval.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.ZIELE_ODER_DEPLOYMENT_WURDEN_GEAENDERT_VORSCHAU_AKTUALISIEREN)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host_id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    if not entry["can_remove"]:
        raise api_error(409, ErrorCode.NUR_FRUEHERE_AKTIVE_ZIELE_OHNE_OFFENEN_ROLLBACK_KOENNEN_06DE0ADB)
    deployment = next(d for d in rule.deployments if d.host_id == host_id)
    await approval_gate.enforce("rules.remove", db, rule, host=deployment.host)
    from app.services import opnsense_client
    from app.services.host_maintenance_service import ensure_no_open_cleanup
    await ensure_no_open_cleanup(db, [deployment.host])  # a rule cleanup (1.31) owns the firewall: no other writes
    await _refuse_unacknowledged_removal(db, rule, [deployment.host], approval.acknowledge_management_risk)
    try:
        await opnsense_client.del_rule(deployment.host, deployment.opnsense_rule_uuid)
        await opnsense_client.apply(deployment.host)
    except OpnsenseAPIError as exc:
        deployment.status = "error"
        deployment.message = str(exc)
        await db.commit()
        raise api_error(502, ErrorCode.ENTFERNEN_FEHLGESCHLAGEN_DIE_ZUORDNUNG_BLEIBT_FUER_EINEN_NEUEN_4CF90E4C) from exc
    await db.delete(deployment)
    await db.commit()


@router.post("/{rule_id}/deployments/{host_id}/retry-rollback", status_code=204)
async def retry_rollback(rule_id: uuid.UUID, host_id: uuid.UUID, approval: DeployApproval, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    plan = preview(rule)
    if approval.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.DEPLOYMENT_WURDE_GEAENDERT_VORSCHAU_AKTUALISIEREN)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host_id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    if not entry["can_retry_rollback"]:
        raise api_error(409, ErrorCode.FUER_DIESES_ZIEL_LIEGT_KEIN_WIEDERHOLBARER_ROLLBACK_VOR)
    deployment = next(d for d in rule.deployments if d.host_id == host_id)
    held = [d for d in await held_back_on(db, host_id) if d.id != deployment.id]
    if not is_order_held(deployment):
        held = [d for d in held if not is_order_held(d)]      # a wrong order is only applied when a person asks for that rule
    if held:      # changes that were never applied leave the configuration together, one apply (1.48 review E2)
        await revert_together(db, [deployment, *held])
        reverted = deployment.status != "revert_failed"
    else:
        reverted = await revert_deployment(db, deployment)
    await db.commit()
    if not reverted:
        raise api_error(502, ErrorCode.ROLLBACK_ERNEUT_FEHLGESCHLAGEN_PRUEFE_DIE_ERREICHBARKEIT_DER_FIREWALL)
