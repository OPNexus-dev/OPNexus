import logging
import uuid
from typing import Literal

from fastapi import APIRouter, Body, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.database import get_db
from app.services import approval_gate, checked_deploy, firewall_twin_service
from app.models.policy import PolicyHierarchyRuleRevision
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.schemas.rule import DeploymentResult
from app.schemas.policy_hierarchy import (
    PolicyHierarchyDeployApproval,
    PolicyHierarchyMoveDirection,
    PolicyHierarchyReorder,
    PolicyHierarchyRuleCreate,
    PolicyHierarchyRuleEdit,
    PolicyHierarchyRuleRead,
)
from app.services.policy_hierarchy_deploy_service import _build_payload as _payload_for
from app.services import audit_service, live_state_service, management_guard, rule_management_guard_service, variables_service
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_hierarchy_deploy_service import (
    confirm_hierarchy_rule,
    reassert_group_ordering,
    reassert_targets,
    revert_hierarchy_deployment,
    undeploy_hierarchy_rule,
)
from app.services.policy_hierarchy_service import (
    HIERARCHY_RULE_FIELDS,
    effective_hosts,
    ensure_editable,
    policy_lock,
    preview,
    revision,
    workflow,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/policy-hierarchy", tags=["policy-hierarchy"])


_rule_load_options = checked_deploy.hierarchy_rule_load_options     # the loading lives with the checked deploy (services/checked_deploy.py)
_load_all_groups = checked_deploy.load_all_hierarchy_groups
_load_rule = checked_deploy.load_hierarchy_rule


def _to_read(rule: PolicyHierarchyRule, all_groups: list[PolicyHierarchyGroup]) -> PolicyHierarchyRuleRead:
    hosts_by_id = {h.id: h for h in effective_hosts(rule, all_groups)}
    hosts_by_id.update({d.host_id: d.host for d in rule.deployments if d.host is not None})
    state, counts = workflow(rule, rule.deployments, all_groups)
    return PolicyHierarchyRuleRead(
        workflow_state=state,
        workflow_counts=counts,
        id=rule.id,
        config_key=rule.config_key,
        hierarchy_group_id=rule.hierarchy_group_id,
        rulebase=rule.rulebase,
        sequence=rule.sequence,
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
        created_at=rule.created_at,
        updated_at=rule.updated_at,
        effective_host_ids=[h.id for h in effective_hosts(rule, all_groups)],
        deployments=[
            DeploymentResult(
                host_id=d.host_id,
                host_name=hosts_by_id[d.host_id].name if d.host_id in hosts_by_id else "?",
                status=d.status,
                message=d.message,
                revert_deadline=d.revert_deadline,
            )
            for d in rule.deployments
        ],
    )


async def _get_group_or_400(db: AsyncSession, group_id: uuid.UUID) -> PolicyHierarchyGroup:
    group = await db.get(PolicyHierarchyGroup, group_id)
    if not group:
        raise api_error(400, ErrorCode.POLICY_HIERARCHIE_GRUPPE_NICHT_GEFUNDEN)
    return group


@router.get("/rules", response_model=list[PolicyHierarchyRuleRead])
async def list_rules(db: AsyncSession = Depends(get_db)):
    all_groups = await _load_all_groups(db)
    rules = (await db.scalars(select(PolicyHierarchyRule).options(*_rule_load_options()))).all()
    return [_to_read(rule, all_groups) for rule in rules]


@router.post("/rules", response_model=PolicyHierarchyRuleRead, status_code=201)
async def create_rule(payload: PolicyHierarchyRuleCreate, db: AsyncSession = Depends(get_db)):
    await policy_lock(db)
    await _get_group_or_400(db, payload.hierarchy_group_id)
    # New rules are appended to the end of their (group, rulebase) list;
    # atomic drag-and-drop and up/down controls handle reordering later.
    max_sequence = await db.scalar(
        select(PolicyHierarchyRule.sequence).where(
            PolicyHierarchyRule.hierarchy_group_id == payload.hierarchy_group_id,
            PolicyHierarchyRule.rulebase == payload.rulebase,
        ).order_by(PolicyHierarchyRule.sequence.desc()).limit(1)
    )
    rule = PolicyHierarchyRule(
        hierarchy_group_id=payload.hierarchy_group_id,
        rulebase=payload.rulebase,
        sequence=(max_sequence + 1) if max_sequence is not None else 0,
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
    )
    db.add(rule)
    await db.flush()
    revision(db, rule, "Regel angelegt")
    await db.commit()
    return _to_read(await _load_rule(db, rule.id), await _load_all_groups(db))


@router.put("/rules/{rule_id}", response_model=PolicyHierarchyRuleRead)
async def edit_rule(rule_id: uuid.UUID, payload: PolicyHierarchyRuleEdit, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    ensure_editable(rule)
    if rule.updated_at != payload.expected_updated_at:
        raise api_error(409, ErrorCode.REGEL_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_BF51B6B0)
    await _get_group_or_400(db, payload.hierarchy_group_id)
    if not await db.scalar(select(PolicyHierarchyRuleRevision.id).where(PolicyHierarchyRuleRevision.policy_hierarchy_id == rule.id).limit(1)):
        revision(db, rule, "Vor erster Bearbeitung")
    for field in HIERARCHY_RULE_FIELDS:
        setattr(rule, field, getattr(payload, field))
    rule.hierarchy_group_id = payload.hierarchy_group_id
    rule.rulebase = payload.rulebase
    from datetime import datetime, timezone
    rule.updated_at = datetime.now(timezone.utc)
    revision(db, rule, "Entwurf gespeichert")
    await db.commit()
    return _to_read(rule, await _load_all_groups(db))


@router.put("/groups/{group_id}/rules/{rulebase}/order", response_model=list[PolicyHierarchyRuleRead])
async def reorder_rules(
    group_id: uuid.UUID,
    rulebase: str,
    payload: PolicyHierarchyReorder,
    db: AsyncSession = Depends(get_db),
):
    """Atomically persist a complete drag-and-drop order.

    The complete sibling set and every optimistic timestamp must still
    match. This prevents two administrators from silently overwriting each
    other's order and avoids the partial state produced by several
    sequential up/down requests.
    """
    if rulebase not in ("pre", "post"):
        raise api_error(404, ErrorCode.RULEBASE_NICHT_GEFUNDEN)
    await policy_lock(db)
    await _get_group_or_400(db, group_id)
    siblings = list((await db.scalars(
        select(PolicyHierarchyRule).where(
            PolicyHierarchyRule.hierarchy_group_id == group_id,
            PolicyHierarchyRule.rulebase == rulebase,
        ).options(*_rule_load_options()).order_by(PolicyHierarchyRule.sequence, PolicyHierarchyRule.id)
    )).all())
    if len({item.id for item in payload.items}) != len(payload.items):
        raise api_error(422, ErrorCode.EINE_REGEL_DARF_IN_DER_REIHENFOLGE_NUR_EINMAL_F05DF47C)
    if {rule.id for rule in siblings} != {item.id for item in payload.items}:
        raise api_error(409, ErrorCode.REGELLISTE_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_ERNEUT_529D7203)
    expected = {item.id: item.expected_updated_at for item in payload.items}
    for rule in siblings:
        ensure_editable(rule)
    if any(rule.updated_at != expected[rule.id] for rule in siblings):
        raise api_error(409, ErrorCode.MINDESTENS_EINE_REGEL_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_932925BD)
    by_id = {rule.id: rule for rule in siblings}
    from datetime import datetime, timezone
    changed_at = datetime.now(timezone.utc)
    for sequence, item in enumerate(payload.items):
        rule = by_id[item.id]
        if rule.sequence != sequence:
            rule.sequence = sequence
            rule.updated_at = changed_at
            revision(db, rule, "Reihenfolge per Drag-and-drop geändert")
    await db.commit()
    all_groups = await _load_all_groups(db)
    return [_to_read(await _load_rule(db, item.id), all_groups) for item in payload.items]


@router.post("/rules/{rule_id}/move", response_model=PolicyHierarchyRuleRead)
async def move_rule(rule_id: uuid.UUID, payload: PolicyHierarchyMoveDirection, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    ensure_editable(rule)
    siblings = list((await db.scalars(
        select(PolicyHierarchyRule).where(
            PolicyHierarchyRule.hierarchy_group_id == rule.hierarchy_group_id,
            PolicyHierarchyRule.rulebase == rule.rulebase,
        ).order_by(PolicyHierarchyRule.sequence, PolicyHierarchyRule.id)
    )).all())
    index = next(i for i, r in enumerate(siblings) if r.id == rule.id)
    neighbor_index = index - 1 if payload.direction == "up" else index + 1
    if 0 <= neighbor_index < len(siblings):
        neighbor = siblings[neighbor_index]
        rule.sequence, neighbor.sequence = neighbor.sequence, rule.sequence
        revision(db, rule, "Reihenfolge geändert")
    await db.commit()
    return _to_read(await _load_rule(db, rule_id), await _load_all_groups(db))


@router.post("/rules/{rule_id}/deploy", response_model=PolicyHierarchyRuleRead)
async def deploy(rule_id: uuid.UUID, approval: PolicyHierarchyDeployApproval | None = Body(default=None), db: AsyncSession = Depends(get_db)):
    async def gate(rule: PolicyHierarchyRule) -> None:
        await approval_gate.enforce("hierarchy.deploy", db, rule)
    done = await checked_deploy.deploy_checked(db, checked_deploy.HIERARCHY_RULE, rule_id, preview_token=approval.preview_token if approval else None,
                                               acknowledge=bool(approval and approval.acknowledge_management_risk), gate=gate)
    return _to_read(done.entity, await _load_all_groups(db))


@router.post("/rules/{rule_id}/confirm", response_model=PolicyHierarchyRuleRead)
async def confirm(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    await confirm_hierarchy_rule(db, rule)
    return _to_read(rule, await _load_all_groups(db))


def _removal_hosts(rule, action: str, host_id: uuid.UUID | None) -> list:
    return [d.host for d in rule.deployments if d.host is not None and d.opnsense_policy_hierarchy_uuid and (action == "delete" or d.host_id == host_id)]


async def _refuse_unacknowledged_removal(db: AsyncSession, rule, hosts: list, acknowledged: bool) -> None:
    """Taking a rule off a firewall cannot be undone by the automatic revert; a sure finding needs the acknowledgement (R12)."""
    if not hosts:
        return
    await management_guard.checked(lambda: rule_management_guard_service.check_removal(db, rule, hosts, fresh=True), acknowledged)


@router.get("/rules/{rule_id}/management-check")
async def rule_management_check(rule_id: uuid.UUID, action: Literal["deploy", "remove", "delete"] = "deploy", host_id: uuid.UUID | None = None,
                                db: AsyncSession = Depends(get_db)):
    """Read-only hint next to the preview (R12): would deploying, removing or deleting this rule block the way OPNexus or a
    management source reaches the firewall? Reads the firewalls, writes nothing."""
    rule = await _load_rule(db, rule_id)
    if action != "deploy":
        return await rule_management_guard_service.check_removal(db, rule, _removal_hosts(rule, action, host_id))
    all_groups = await _load_all_groups(db)
    hosts = variables_service.applicable_hosts(_payload_for, rule, [h for h in effective_hosts(rule, all_groups) if h.enabled])
    return await rule_management_guard_service.check_hierarchy_rule(db, rule, hosts)


@router.get("/rules/{rule_id}/firewall-twins")
async def rule_firewall_twins(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Read-only hint next to the preview (RV30): the targets without a deployment of this rule that hold a rule of the same description already (a hierarchy rule cannot be linked to it). Reads the firewalls, writes nothing."""
    rule = await _load_rule(db, rule_id)
    all_groups = await _load_all_groups(db)
    hosts = variables_service.applicable_hosts(_payload_for, rule, [h for h in effective_hosts(rule, all_groups) if h.enabled])
    return await firewall_twin_service.twins("hierarchy_rule", rule, hosts)


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(rule_id: uuid.UUID, acknowledge_management_risk: bool = False, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    await approval_gate.enforce("hierarchy.delete", db, rule)
    if any(d.status in ("pending", "revert_failed") for d in rule.deployments):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_KLAEREN)
    await _refuse_unacknowledged_removal(db, rule, _removal_hosts(rule, "delete", None), acknowledge_management_risk)
    try:
        await undeploy_hierarchy_rule(db, rule)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=str(exc)) from exc
    await db.refresh(rule, attribute_names=["deployments"])
    await db.delete(rule)
    await db.commit()


@router.get("/rules/{rule_id}/live-state")
async def rule_live_state(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Read-only, a SEPARATE call next to the preview: see ``GET /rules/{rule_id}/live-state``."""
    # not _load_rule: no write lock is held while firewalls are read
    rule = await db.get(PolicyHierarchyRule, rule_id, options=_rule_load_options(), populate_existing=True)
    if not rule:
        raise api_error(404, ErrorCode.REGEL_NICHT_GEFUNDEN)
    groups = await _load_all_groups(db)
    await db.commit()      # nor a database connection
    return await live_state_service.hierarchy_rule_state(db, rule, effective_hosts(rule, groups))


@router.get("/rules/{rule_id}/preview")
async def preview_rule(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    all_groups = await _load_all_groups(db)
    plan = preview(rule, all_groups)
    checked_deploy.add_deploy_blocks(plan, checked_deploy.HIERARCHY_RULE.payload_builder, rule, [h for h in effective_hosts(rule, all_groups) if h.enabled])
    return plan


@router.get("/rules/{rule_id}/revisions")
async def list_revisions(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await _load_rule(db, rule_id)
    rows = (await db.scalars(
        select(PolicyHierarchyRuleRevision).where(PolicyHierarchyRuleRevision.policy_hierarchy_id == rule_id)
        .order_by(PolicyHierarchyRuleRevision.created_at.desc(), PolicyHierarchyRuleRevision.id)
    )).all()
    return [{"id": r.id, "created_at": r.created_at, "note": r.note, "snapshot": r.snapshot} for r in rows]


@router.post("/rules/{rule_id}/deployments/{host_id}/remove", status_code=204)
async def remove_previous_target(rule_id: uuid.UUID, host_id: uuid.UUID, approval: PolicyHierarchyDeployApproval, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    all_groups = await _load_all_groups(db)
    plan = preview(rule, all_groups)
    if approval.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.ZIELE_ODER_DEPLOYMENT_WURDEN_GEAENDERT_VORSCHAU_AKTUALISIEREN)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host_id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    if not entry["can_remove"]:
        raise api_error(409, ErrorCode.NUR_FRUEHERE_AKTIVE_ZIELE_OHNE_OFFENEN_ROLLBACK_KOENNEN_06DE0ADB)
    deployment = next(d for d in rule.deployments if d.host_id == host_id)
    await approval_gate.enforce("hierarchy.remove", db, rule, host=deployment.host)
    from app.services import opnsense_client
    from app.services.host_maintenance_service import ensure_no_open_cleanup
    await ensure_no_open_cleanup(db, [deployment.host])  # a rule cleanup (1.31) owns the firewall: no other writes
    await _refuse_unacknowledged_removal(db, rule, [deployment.host], approval.acknowledge_management_risk)
    try:
        await opnsense_client.del_rule(deployment.host, deployment.opnsense_policy_hierarchy_uuid)
        await opnsense_client.apply(deployment.host)
    except OpnsenseAPIError as exc:
        deployment.status = "error"
        deployment.message = str(exc)
        await db.commit()
        raise api_error(502, ErrorCode.ENTFERNEN_FEHLGESCHLAGEN_DIE_ZUORDNUNG_BLEIBT_FUER_EINEN_NEUEN_4CF90E4C) from exc
    await db.delete(deployment)
    await db.commit()


@router.post("/rules/{rule_id}/deployments/{host_id}/retry-rollback", status_code=204)
async def retry_rollback(rule_id: uuid.UUID, host_id: uuid.UUID, approval: PolicyHierarchyDeployApproval, db: AsyncSession = Depends(get_db)):
    rule = await _load_rule(db, rule_id)
    all_groups = await _load_all_groups(db)
    plan = preview(rule, all_groups)
    if approval.preview_token != plan["token"]:
        raise api_error(409, ErrorCode.DEPLOYMENT_WURDE_GEAENDERT_VORSCHAU_AKTUALISIEREN)
    entry = next((h for h in plan["hosts"] if h["host_id"] == str(host_id)), None)
    if entry is None:
        raise api_error(404, ErrorCode.DEPLOYMENT_NICHT_GEFUNDEN)
    if not entry["can_retry_rollback"]:
        raise api_error(409, ErrorCode.FUER_DIESES_ZIEL_LIEGT_KEIN_WIEDERHOLBARER_ROLLBACK_VOR)
    deployment = next(d for d in rule.deployments if d.host_id == host_id)
    reverted = await revert_hierarchy_deployment(db, deployment)
    await db.commit()
    if not reverted:
        raise api_error(502, ErrorCode.ROLLBACK_ERNEUT_FEHLGESCHLAGEN_PRUEFE_DIE_ERREICHBARKEIT_DER_FIREWALL)


@router.get("/groups/{group_id}/reassert-check")
async def reassert_management_check(group_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Read-only hint next to the "reassert ordering" button (R12b-1): would moving the group's rules back to their places block the
    way OPNexus or a management source reaches a firewall? Reads the firewalls, writes nothing."""
    group = await db.get(PolicyHierarchyGroup, group_id)
    if not group:
        raise api_error(404, ErrorCode.GRUPPE_NICHT_GEFUNDEN)
    return await rule_management_guard_service.check_reassert(db, await reassert_targets(db, group))


@router.post("/groups/{group_id}/reassert-ordering")
async def reassert_ordering(group_id: uuid.UUID, acknowledge_management_risk: bool = False, db: AsyncSession = Depends(get_db)):
    """Explicit ordering repair for a group subtree.

    Normal OPNexus rule/alias/NAT deploys also reassert automatically; this
    action remains useful after changing the desired order or after manual
    edits made directly on a firewall.
    """
    await policy_lock(db)
    group = await db.get(PolicyHierarchyGroup, group_id)
    if not group:
        raise api_error(404, ErrorCode.GRUPPE_NICHT_GEFUNDEN)
    await approval_gate.enforce("hierarchy.reassert", db, group)
    # Moving rules is live at once and has no way back of its own: a sure finding needs the acknowledgement (R12, G4).
    targets = await reassert_targets(db, group)
    acknowledged = await management_guard.checked(lambda: rule_management_guard_service.check_reassert(db, targets, fresh=True), acknowledge_management_risk)
    errors = await reassert_group_ordering(db, group)
    if errors:
        raise api_error(502, ErrorCode.ORDERING_FAILED, reason='; '.join(errors))
    if acknowledged:
        # Moving rules writes no deployment row, so the acknowledgement gets an entry of its own (R12b-2).
        # The order is live by now: not being able to write an entry must not turn that into an error.
        for host, _interfaces in targets:
            if any(f["host"] == host.name for f in acknowledged):
                try:
                    await audit_service.record_management_ack(kind="policy_hierarchy", action="reassert-ordering", host=host, entity_id=str(group.id),
                                                              entity_name=group.name, findings=[f for f in acknowledged if f["host"] == host.name])
                except Exception:  # noqa: BLE001
                    logger.warning("Audit entry of the acknowledged management finding for the reassert on %s not written", host.name, exc_info=True)
    return {"status": "ok"}
