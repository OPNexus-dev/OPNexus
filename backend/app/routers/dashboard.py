"""Fleet-wide "what needs my attention" summary for the frontend dashboard
(app/dashboard/page.tsx). Deliberately DB-only — no live OPNsense calls —
so this endpoint stays fast and doesn't fail just because one host is
offline; the dashboard fetches live-only data (certificate expiry, firmware
update availability) itself per host via the existing
/hosts/{id}/certificates and /hosts/{id}/maintenance endpoints, exactly the
way the Certificates and Update Center pages already do, so a slow/offline
host degrades only that one panel instead of the whole page.

"Pending actions" aggregates the same three attention-worthy deployment
statuses ("pending" awaiting confirmation, "error" the deploy call itself
failed, "revert_failed" the rollback call failed) across all deployable
entity kinds (rules, aliases, the three NAT types, policy-hierarchy rules,
IPsec/OpenVPN/WireGuard — the VPN kinds only ever reach "error") plus any host_operations still awaiting manual confirmation
(status in "starting"/"submitted"/"unknown" — mirrors
HostMaintenance.tsx's own definition of "needs a click"). Restore-operation
locks are deliberately NOT included here (no fleet-wide list endpoint
exists for those, only per-host, and it's a rarely-triggered flow) —
a documented v1 gap, not an oversight.
"""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select, true
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.audit import AuditEvent
from app.models.carp_maintenance_window import CarpMaintenanceWindow
from app.models.host import OpnsenseHost
from app.models.fleet_job import FleetJob, FleetJobItem
from app.models.host_operation import HostOperation
from app.models.ipsec_tunnel import IpsecTunnel
from app.models.ipsec_tunnel_deployment import IpsecTunnelDeployment
from app.models.category import CategoryDeployment, FirewallCategory
from app.models.fw_account import FwAccount, FwAccountDeployment, FwGroup, FwGroupDeployment
from app.models.npt import NptRule
from app.models.one_to_one import OneToOneRule
from app.models.npt import NptDeployment
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat import OutboundNatRule
from app.models.openvpn_instance import OpenVpnInstance
from app.models.openvpn_instance_deployment import OpenVpnInstanceDeployment
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.port_forward import PortForwardRule
from app.models.port_forward_deployment import PortForwardDeployment
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.models.wireguard_tunnel import WireguardTunnel
from app.models.wireguard_tunnel_deployment import WireguardTunnelDeployment
from app.schemas.dashboard import ActivityItem, DashboardHost, DashboardSummary, PendingAction
from app.models.resource_sample import HostResourceSample
from app.services import gateway_health_service, notification_settings_service
from app.services.fleet_job_runner import ATTENTION, OPEN
from app.services.host_maintenance_service import OPERATION_LABELS
from app.services.host_status_service import get_statuses_bounded
from app.services.monitor_checks import STALE_AFTER

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

ATTENTION_STATUSES = ("pending", "error", "revert_failed")
STUCK_OPERATION_STATUSES = ("starting", "submitted", "unknown")


async def _rule_actions(db: AsyncSession) -> list[PendingAction]:
    rows = (
        await db.execute(
            select(RuleDeployment, FirewallRule.description, OpnsenseHost.name)
            .join(FirewallRule, RuleDeployment.rule_id == FirewallRule.id)
            .join(OpnsenseHost, RuleDeployment.host_id == OpnsenseHost.id)
            .where(RuleDeployment.status.in_(ATTENTION_STATUSES))
        )
    ).all()
    return [
        PendingAction(
            kind="rule", status=dep.status, entity_name=description, host_name=host_name,
            message=dep.message, created_at=dep.deployed_at, link=f"/rules?rule={dep.rule_id}",
        )
        for dep, description, host_name in rows
    ]


# the page of each NAT type in the web interface
NAT_PAGES = {"port-forward": "/nat", "one-to-one": "/nat/one-to-one", "npt": "/nat/npt", "outbound-nat": "/nat/outbound"}


async def _nat_actions(
    db: AsyncSession, deployment_model, rule_model, fk_attr: str, kind: str, nat_type: str
) -> list[PendingAction]:
    fk_column = getattr(deployment_model, fk_attr)
    rows = (
        await db.execute(
            select(deployment_model, rule_model.description, OpnsenseHost.name)
            .join(rule_model, fk_column == rule_model.id)
            .join(OpnsenseHost, deployment_model.host_id == OpnsenseHost.id)
            .where(deployment_model.status.in_(ATTENTION_STATUSES))
        )
    ).all()
    return [
        PendingAction(
            kind=kind, status=dep.status, entity_name=description, host_name=host_name,
            message=dep.message, created_at=dep.deployed_at,
            link=f"{NAT_PAGES[nat_type]}?rule={getattr(dep, fk_attr)}",
        )
        for dep, description, host_name in rows
    ]


async def _simple_actions(
    db: AsyncSession, deployment_model, parent_model, fk_attr: str, name_column, kind: str, link_template: str
) -> list[PendingAction]:
    """Same shape as _nat_actions for kinds whose entity label is not
    `description` and whose page takes a different query parameter;
    `link_template` is formatted with the parent id."""
    rows = (
        await db.execute(
            select(deployment_model, name_column, OpnsenseHost.name)
            .join(parent_model, getattr(deployment_model, fk_attr) == parent_model.id)
            .join(OpnsenseHost, deployment_model.host_id == OpnsenseHost.id)
            .where(deployment_model.status.in_(ATTENTION_STATUSES))
        )
    ).all()
    return [
        PendingAction(
            kind=kind, status=dep.status, entity_name=name, host_name=host_name,
            message=dep.message, created_at=dep.deployed_at, link=link_template.format(getattr(dep, fk_attr)),
        )
        for dep, name, host_name in rows
    ]


async def _policy_hierarchy_actions(db: AsyncSession) -> list[PendingAction]:
    rows = (
        await db.execute(
            select(PolicyHierarchyRuleDeployment, PolicyHierarchyRule.description,
                   PolicyHierarchyRule.hierarchy_group_id, OpnsenseHost.name)
            .join(PolicyHierarchyRule, PolicyHierarchyRuleDeployment.policy_hierarchy_id == PolicyHierarchyRule.id)
            .join(OpnsenseHost, PolicyHierarchyRuleDeployment.host_id == OpnsenseHost.id)
            .where(PolicyHierarchyRuleDeployment.status.in_(ATTENTION_STATUSES))
        )
    ).all()
    return [
        PendingAction(
            kind="policy_hierarchy", status=dep.status, entity_name=description, host_name=host_name,
            message=dep.message, created_at=dep.deployed_at, link=f"/policy-hierarchy?group={group_id}",
        )
        for dep, description, group_id, host_name in rows
    ]


async def _stuck_host_operations(db: AsyncSession) -> list[PendingAction]:
    rows = (
        await db.scalars(
            select(HostOperation)
            .where(HostOperation.status.in_(STUCK_OPERATION_STATUSES))
            .order_by(HostOperation.created_at.desc())
        )
    ).all()
    return [
        PendingAction(
            kind="host_operation", status=op.status,
            entity_name=OPERATION_LABELS.get(op.action, op.action), host_name=op.host_name,
            message=op.message, created_at=op.created_at, link=f"/hosts/{op.host_id}/maintenance",
        )
        for op in rows
    ]


async def _fleet_job_actions(db: AsyncSession) -> list[PendingAction]:
    """A plugin job that stands still (a firewall failed, a wave is done, the outcome is unclear) waits for a decision on the Plugins page."""
    jobs = (await db.scalars(select(FleetJob).where(FleetJob.status == "paused").order_by(FleetJob.created_at.desc()))).all()
    actions = []
    for job in jobs:
        items = (await db.scalars(select(FleetJobItem).where(FleetJobItem.job_id == job.id).order_by(FleetJobItem.wave, FleetJobItem.position))).all()
        names = [i.host_name for i in items if i.status in ATTENTION] or [i.host_name for i in items if i.status in OPEN]
        actions.append(PendingAction(
            kind="fleet_job", status="paused", entity_name=str((job.subject or {}).get("plugin") or (job.subject or {}).get("profile_name") or job.kind),
            host_name=", ".join(names[:3]) + (" …" if len(names) > 3 else "") if names else "-", message=None,
            created_at=job.step_at or job.created_at, link=f"/ids/rollouts?job={job.id}" if job.kind == "ids_rollout" else f"/plugins/jobs?job={job.id}",
        ))
    return actions


def _time_value(moment: datetime) -> str:
    """A moment as an ISO 8601 time value in UTC (F-L1): the interface writes it in the language and time zone of the reader; the server does not pick a date format."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


async def _carp_auto_revert_actions(db: AsyncSession) -> list[PendingAction]:
    rows = (
        await db.scalars(
            select(CarpMaintenanceWindow)
            .where(CarpMaintenanceWindow.status.in_(("active", "revert_failed")))
            .order_by(CarpMaintenanceWindow.entered_at.desc())
        )
    ).all()
    actions = []
    for window in rows:
        if window.status == "active":
            message = f"Automatischer Rückschalt-Zeitpunkt: {_time_value(window.auto_revert_at) if window.auto_revert_at else 'unbekannt'}"
        else:
            message = window.message
        actions.append(PendingAction(
            kind="carp_auto_revert", status=window.status, entity_name="CARP-Wartungsmodus",
            host_name=window.host_name, message=message, created_at=window.entered_at,
            link=f"/hosts/{window.host_id}/maintenance",
        ))
    return actions


# Which read permission each kind of open action needs: the one the page of that object needs (R29 custom roles; the dashboard route
# itself needs only hosts.read). A new kind must be listed here (the lookup fails loudly, test_dashboard_permissions).
KIND_PERMISSION = {
    "rule": "policy.read", "port_forward": "policy.read", "one_to_one": "policy.read", "npt": "policy.read", "category": "policy.read", "outbound_nat": "policy.read",
    "fw_account": "hosts.accounts", "fw_group": "hosts.accounts",      # 1.47 B-2a: the entry names the account (personal data)
    "policy_hierarchy": "policy.read", "alias": "policy.read",
    "ipsec": "vpn.read", "openvpn": "vpn.read", "wireguard": "vpn.read",
    "host_operation": "maintenance.read", "carp_auto_revert": "maintenance.read", "fleet_job": "maintenance.read",
    "ids_profile": "hosts.read",
}


async def collect_pending_actions(db: AsyncSession, held: frozenset[str] | None = None) -> list[PendingAction]:
    """Everything that needs a human, newest first (shared with the metrics endpoint). ``held`` = the permissions of the
    account that asks: only the kinds it may read are collected (None = all kinds: the metrics endpoint has its own permission)."""
    def wanted(kind: str) -> bool:
        return held is None or KIND_PERMISSION[kind] in held

    pending_actions: list[PendingAction] = []
    if wanted("rule"):
        pending_actions += await _rule_actions(db)
    if wanted("port_forward"):
        pending_actions += await _nat_actions(db, PortForwardDeployment, PortForwardRule, "port_forward_id", "port_forward", "port-forward")
    if wanted("one_to_one"):
        pending_actions += await _nat_actions(db, OneToOneDeployment, OneToOneRule, "one_to_one_id", "one_to_one", "one-to-one")
    if wanted("npt"):
        pending_actions += await _nat_actions(db, NptDeployment, NptRule, "npt_id", "npt", "npt")
    if wanted("outbound_nat"):
        pending_actions += await _nat_actions(db, OutboundNatDeployment, OutboundNatRule, "outbound_nat_id", "outbound_nat", "outbound-nat")
    if wanted("policy_hierarchy"):
        pending_actions += await _policy_hierarchy_actions(db)
    if wanted("alias"):
        pending_actions += await _simple_actions(db, AliasDeployment, FirewallAlias, "alias_id", FirewallAlias.name, "alias", "/aliases?alias={}")
    if wanted("category"):
        pending_actions += await _simple_actions(db, CategoryDeployment, FirewallCategory, "category_id", FirewallCategory.name, "category", "/categories?category={}")
    if wanted("fw_account"):
        pending_actions += await _simple_actions(db, FwAccountDeployment, FwAccount, "fw_account_id", FwAccount.username, "fw_account", "/accounts/{}")
    if wanted("fw_group"):
        pending_actions += await _simple_actions(db, FwGroupDeployment, FwGroup, "fw_group_id", FwGroup.name, "fw_group", "/accounts/groups")
    if wanted("ipsec"):
        pending_actions += await _simple_actions(db, IpsecTunnelDeployment, IpsecTunnel, "tunnel_id", IpsecTunnel.description, "ipsec", "/ipsec?tunnel={}")
    if wanted("openvpn"):
        pending_actions += await _simple_actions(db, OpenVpnInstanceDeployment, OpenVpnInstance, "instance_id", OpenVpnInstance.description, "openvpn", "/openvpn?instance={}")
    if wanted("wireguard"):
        pending_actions += await _simple_actions(db, WireguardTunnelDeployment, WireguardTunnel, "tunnel_id", WireguardTunnel.server_name, "wireguard", "/wireguard?tunnel={}")
    if wanted("ids_profile"):
        pending_actions += await _simple_actions(db, IdsProfileDeployment, IdsProfile, "profile_id", IdsProfile.name, "ids_profile", "/ids/profiles/{}")
    if wanted("host_operation"):
        pending_actions += await _stuck_host_operations(db)
    if wanted("carp_auto_revert"):
        pending_actions += await _carp_auto_revert_actions(db)
    if wanted("fleet_job"):
        pending_actions += await _fleet_job_actions(db)
    pending_actions.sort(key=lambda item: item.created_at, reverse=True)
    return pending_actions


async def _sample_readings_by_host(db: AsyncSession, hosts, muted: set[str]) -> tuple[dict, dict]:
    """(gateways, missing API rights) from each host's newest resource sample; hosts without a fresh sample are left out."""
    gateways: dict = {}
    denied: dict = {}
    now = datetime.now(timezone.utc)
    # One query for all firewalls (it was one per firewall): the newest sample of each, over the index (host_id, sampled_at).
    newest = (
        select(HostResourceSample.sampled_at, HostResourceSample.raw["gateways"].as_json().label("gateways"),
               HostResourceSample.raw["denied"].as_json().label("denied"))
        .where(HostResourceSample.host_id == OpnsenseHost.id)
        .order_by(HostResourceSample.sampled_at.desc())
        .limit(1)
        .lateral()
    )
    rows = {r[0]: r[1:] for r in (await db.execute(
        select(OpnsenseHost.id, newest.c.sampled_at, newest.c.gateways, newest.c.denied).join(newest, true())
        .where(OpnsenseHost.id.in_([h.id for h in hosts]))
    )).all()}
    for host in hosts:
        row = rows.get(host.id)
        if row is None or now - row[0] > STALE_AFTER:
            continue
        if row[1] is not None:
            gateways[host.id] = [
                g.model_copy(update={"alert_enabled": f"{host.id}:{g.name}" not in muted})
                for g in gateway_health_service.from_compact(row[1])
            ]
        if isinstance(row[2], list):
            denied[host.id] = [str(x) for x in row[2]]
    return gateways, denied


def _one_row_per_operation(rows):
    """Newest first in, newest first out, one row per operation (U3b UX4): the request middleware writes "requested" and "accepted" next to the business steps of
    the same ``correlation_id``, and the card showed "Users · Create" twice. The row that stands for the operation is the one the audit list would show as its
    result (``audit_group_service.step_priority``, a later step wins a tie). The row keeps its own status; the name of the object and of the firewall come from a sibling step
    when it has none (the request step only knows the id). Nothing is written or hidden elsewhere: the audit list and the export still hold every step."""
    from app.services.audit_group_service import step_priority
    best: dict[str, int] = {}
    for index in range(len(rows) - 1, -1, -1):          # oldest first: a later step wins a tie
        row = rows[index]
        current = best.get(row.correlation_id)
        if current is None or step_priority(row.status) >= step_priority(rows[current].status):
            best[row.correlation_id] = index
    kept = []
    for index, row in enumerate(rows):
        if best[row.correlation_id] != index:
            continue
        siblings = [other for other in rows if other.correlation_id == row.correlation_id]
        # (read only: the audit table is append-only, the row itself must never be changed)
        kept.append((
            row,
            row.entity_name or next((o.entity_name for o in siblings if o.entity_name), None),
            row.host_name or next((o.host_name for o in siblings if o.host_name), None),
        ))
    return kept


@router.get("", response_model=DashboardSummary)
async def summary(request: Request, db: AsyncSession = Depends(get_db)):
    hosts = (await db.scalars(select(OpnsenseHost).order_by(OpnsenseHost.name))).all()
    # Like the list of firewalls (RV19 F-A3): the start page never waits for a slow or dead firewall; that one is answered from its
    # last completed probe ("unknown" without one) while the probe goes on in the background.
    statuses = await get_statuses_bounded(hosts)
    muted = set((await notification_settings_service.get_settings(db)).gateway_alert_muted or [])
    gateways, denied = await _sample_readings_by_host(db, hosts, muted)
    host_summaries = [
        DashboardHost(
            id=host.id, name=host.name, status=statuses.get(host.id, {}).get("status", "offline"),
            carp_status=statuses.get(host.id, {}).get("carp_status"), cluster_name=host.cluster_name,
            gateways=gateways.get(host.id), api_rights_missing=denied.get(host.id),
        )
        for host in hosts
    ]

    held = getattr(request.state, "permissions", frozenset())
    pending_actions = await collect_pending_actions(db, held)

    # The audit trail names who did what to which object: only for an account that may read it (audit.read).
    activity_rows = [] if "audit.read" not in held else (
        await db.scalars(select(AuditEvent).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(60))
    ).all()
    activity_rows = _one_row_per_operation(activity_rows)[:15]
    recent_activity = [
        ActivityItem(
            id=row.id, created_at=row.created_at, actor=row.actor, kind=row.kind, action=row.action,
            status=row.status, entity_name=entity_name, host_name=host_name, message=row.message,
            automatic=row.status == "acknowledged" and isinstance(row.details, dict) and row.details.get("automatic") is True,
        )
        for row, entity_name, host_name in activity_rows
    ]

    return DashboardSummary(hosts=host_summaries, pending_actions=pending_actions[:30], recent_activity=recent_activity)
