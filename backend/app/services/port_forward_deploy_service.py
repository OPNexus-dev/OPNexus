"""Pushes a centrally-authored Port Forward rule to its target hosts —
structurally a full mirror of rule_deploy_service.py's pending/confirm/
sweep/rollback state machine (kept as a fully separate module so a bug
here can't affect the already-relied-upon rule/alias deploy paths), with
two genuinely different details verified against OPNsense's DNat model:

1. The wire field is "disabled", not "enabled" — this module stores/reads
   PortForwardRule.enabled like every other entity here, but flips polarity
   only in _build_payload when talking to OPNsense.
2. Source/destination are nested objects on the wire ({"source": {"network",
   "port", "not"}, "destination": {...}}), not flat source_net/source_port
   fields like FirewallRule/FirewallAlias.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.host import OpnsenseHost
from app.models.port_forward import PortForwardRule
from app.models.port_forward_deployment import PortForwardDeployment
from app.services.audit_service import tracked_rollback
from app.services import opnsense_client, sync_link, variables_service
from app.services.deploy_flow import HostPush, push_hosts, reassert_push
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError


async def _no_prepare() -> None:
    return None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _build_payload(rule: PortForwardRule, host: OpnsenseHost | None = None) -> dict:
    payload = _base_payload(rule)
    return variables_service.resolve(payload, host) if host is not None else payload


def _base_payload(rule: PortForwardRule) -> dict:
    return {
        "disabled": "0" if rule.enabled else "1",
        "interface": rule.interface,
        "ipprotocol": rule.ipprotocol,
        "protocol": rule.protocol,
        "source": {"network": rule.source_net, "port": rule.source_port or "", "not": "0"},
        "destination": {"network": rule.destination_net, "port": rule.destination_port or "", "not": "0"},
        "target": rule.target,
        "local-port": rule.local_port or "",
        "natreflection": rule.natreflection or "",
        "descr": rule.description,
        "pass": "",  # Never create an associated filter rule implicitly.
    }


RELINK_NOTE = "Die HA-Synchronisation hatte die Regel ersetzt; OPNexus hat die Kopie von {source} verknüpft und aktualisiert."


async def _deploy_to_host(db: AsyncSession, rule: PortForwardRule, host: OpnsenseHost) -> PortForwardDeployment:
    planned = await _plan_host(db, rule, host)
    return await planned.push(db) if isinstance(planned, HostPush) else planned


async def _plan_host(db: AsyncSession, rule: PortForwardRule, host: OpnsenseHost) -> PortForwardDeployment | HostPush:
    """What has to happen on this firewall: the finished deployment when nothing is to be written, else the write and apply.
    Reads only (the HA sync re-link moves the row to the copy's UUID, before anything is written)."""
    payload = _build_payload(rule, host)
    existing = await db.scalar(
        select(PortForwardDeployment).where(
            PortForwardDeployment.port_forward_id == rule.id, PortForwardDeployment.host_id == host.id
        )
    )

    if existing and existing.status in ("success", "reverted") and existing.last_payload == payload:
        existing.status = "success"
        existing.message = None
        existing.revert_deadline = None
        existing.deployed_at = _now()
        return existing

    if existing and existing.status in ("pending", "revert_failed"):
        return existing

    resolved = await sync_link.resolve_uuid(db, sync_link.PORT_FORWARD, rule.id, host, existing.opnsense_port_forward_uuid if existing else None)
    if resolved.relinked_from:
        existing = await sync_link.relink(db, sync_link.PORT_FORWARD, rule, host, existing, resolved)
    prior_uuid = resolved.uuid
    # A rule that is no longer on the node is created again; what the revert then restores is "no rule", not the old content.
    prior_live_payload = existing.last_payload if existing and not resolved.gone else None

    async def write(uuid_, _wire):
        if uuid_:
            await opnsense_client.set_port_forward_rule(host, uuid_, payload)
            return uuid_
        result = await opnsense_client.add_port_forward_rule(host, payload)
        new_uuid = result.get("uuid") if isinstance(result, dict) else None
        if not new_uuid:
            raise OpnsenseAmbiguousError("Firewall hat keine Regel-UUID zurückgegeben; Stand manuell prüfen")
        return new_uuid

    rule_id, host_id = rule.id, host.id
    return HostPush(
        host=host, existing=existing, uuid_attr="opnsense_port_forward_uuid",
        make=lambda **fields: PortForwardDeployment(port_forward_id=rule_id, host_id=host_id, **fields),
        prior_uuid=prior_uuid, prior_live_payload=prior_live_payload, payload=payload,
        prepare=_no_prepare, write=write, apply=lambda: opnsense_client.apply_port_forward(host),
        note=RELINK_NOTE.format(source=resolved.relinked_from) if resolved.relinked_from else None,
    )



async def reassert_to_host(db: AsyncSession, obj: PortForwardRule, host: OpnsenseHost) -> tuple[PortForwardDeployment, bool]:
    """1.47 A-12: puts the state OPNexus last rolled out back on THIS firewall after it was changed by hand there. ``(deployment, written)``; nothing is
    written when the firewall already says the same. Not ``_deploy_to_host``: that one skips the write when ``last_payload`` equals what it would send,
    and it would take a revert back to ``last_payload``; here the revert goes back to what the firewall had (see ``deploy_flow.reassert_push``).
    The checks in front of the push (maintenance, management path, sync receiver) are those of ``checked_deploy.reassert_checked``."""
    existing = await db.scalar(select(PortForwardDeployment).where(PortForwardDeployment.port_forward_id == obj.id, PortForwardDeployment.host_id == host.id))
    return await reassert_push(
        db, kind="port_forward", existing=existing, uuid_attr="opnsense_port_forward_uuid", host=host,
        set_item=lambda uuid_, payload: opnsense_client.set_port_forward_rule(host, uuid_, payload), apply=lambda: opnsense_client.apply_port_forward(host))


async def deploy_port_forward(db: AsyncSession, rule: PortForwardRule, hosts: list[OpnsenseHost]) -> list[PortForwardDeployment]:
    from app.services.host_maintenance_service import ensure_no_maintenance
    from app.services.policy_hierarchy_deploy_service import reassert_after_managed_change
    hosts = variables_service.applicable_hosts(_build_payload, rule, hosts)  # hosts without the interface role take no part
    await ensure_no_maintenance(db, hosts)
    variables_service.ensure_resolvable(_build_payload, rule, hosts)  # before anything is written
    async def prefetch(host):
        if host.cluster_name:                              # the plan reads the list of a cluster node (re-link)
            await opnsense_client.search_port_forward_rules(host)

    async with push_hosts(db, hosts, lambda host: _plan_host(db, rule, host), prefetch) as deployments:
        await db.flush()
        by_host = {host.id: host for host in hosts}
        for deployment in deployments:
            host = by_host[deployment.host_id]
            if deployment.status != "pending":
                continue
            try:
                await reassert_after_managed_change(db, host, {_build_payload(rule, host)["interface"]})
            except OpnsenseAPIError as exc:
                deployment.status = "error"
                deployment.message = f"Port Forward wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: {exc}"
                # The change is live: keep the revert deadline so an unconfirmed result is still undone.
        await db.commit()
    return deployments


async def confirm_port_forward(db: AsyncSession, rule: PortForwardRule) -> list[PortForwardDeployment]:
    result = await db.execute(
        select(PortForwardDeployment).where(
            PortForwardDeployment.port_forward_id == rule.id,
            PortForwardDeployment.status == "pending",
            PortForwardDeployment.revert_deadline > _now(),
        )
    )
    deployments = list(result.scalars().all())
    for deployment in deployments:
        deployment.status = "success"
        deployment.revert_deadline = None
    await db.commit()
    return deployments


async def sweep_expired_port_forward_deployments(db: AsyncSession) -> list[PortForwardDeployment]:
    from app.services.policy_service import policy_lock
    await policy_lock(db)
    result = await db.execute(
        select(PortForwardDeployment).where(
            PortForwardDeployment.status.in_(("pending", "error")), PortForwardDeployment.revert_deadline <= _now()
        )
    )
    from app.services.host_maintenance_service import without_held
    expired = await without_held(db, list(result.scalars().all()))
    touched: list[PortForwardDeployment] = []

    for deployment in expired:
        await revert_deployment(db, deployment)
        touched.append(deployment)

    await db.commit()
    return touched


async def undeploy_port_forward(db: AsyncSession, rule: PortForwardRule) -> None:
    # Deleting writes to the firewalls: not while a rule cleanup (1.31) owns one of them (or its cluster).
    from app.services.host_maintenance_service import ensure_no_open_cleanup_on
    await ensure_no_open_cleanup_on(db, PortForwardDeployment, PortForwardDeployment.port_forward_id == rule.id)
    failures = []
    result = await db.execute(select(PortForwardDeployment).where(PortForwardDeployment.port_forward_id == rule.id))
    for deployment in result.scalars().all():
        host = await db.get(OpnsenseHost, deployment.host_id)
        if host and deployment.opnsense_port_forward_uuid:
            try:
                uuid_ = (await sync_link.follow(db, sync_link.PORT_FORWARD, deployment, host)).uuid
                if uuid_:
                    await opnsense_client.del_port_forward_rule(host, uuid_)
                    await opnsense_client.apply_port_forward(host)
            except OpnsenseAPIError as exc:
                deployment.status = "error"
                deployment.message = str(exc)
                failures.append(f"{host.name} ({str(exc)[:200]})")
                continue
        await db.delete(deployment)
    await db.flush()
    if failures:
        await db.commit()
        raise OpnsenseAPIError("Port-Forward-Regel konnte nicht von allen Hosts entfernt werden: " + ", ".join(failures))


@tracked_rollback("port_forward")
async def revert_deployment(db: AsyncSession, deployment: PortForwardDeployment) -> bool:
    host = await db.get(OpnsenseHost, deployment.host_id)
    if host is None:
        await db.delete(deployment)
        return True
    try:
        resolved = await sync_link.follow(db, sync_link.PORT_FORWARD, deployment, host)
        uuid_ = resolved.uuid
        if deployment.previous_payload is None:
            if uuid_:
                await opnsense_client.del_port_forward_rule(host, uuid_)
                await opnsense_client.apply_port_forward(host)
            await db.delete(deployment)
        else:
            # A rule that is gone from the node by itself has nothing to restore the old content on; a later deploy creates it again.
            if resolved.gone:
                deployment.opnsense_port_forward_uuid = None
            else:
                await opnsense_client.set_port_forward_rule(host, uuid_, deployment.previous_payload)
                await opnsense_client.apply_port_forward(host)
            deployment.last_payload = deployment.previous_payload
            deployment.status = "reverted"
            deployment.message = None
            deployment.revert_deadline = None
        return True
    except OpnsenseAPIError as exc:
        deployment.status = "revert_failed"
        deployment.message = str(exc)
        deployment.revert_deadline = None
        return False
