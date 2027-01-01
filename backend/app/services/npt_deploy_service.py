"""Independent NPTv6 deploy / confirm / rollback state machine (1.47, B-6): the shape of one_to_one_deploy_service.py plus the re-linking of
npt_link.py before every write (an HA sync may have replaced the rule under another UUID)."""
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.npt import NptDeployment, NptRule
from app.services import npt_link, npt_prefix, opnsense_client, variables_service
from app.services.audit_service import tracked_rollback
from app.services.deploy_flow import HostPush, REVERTED_MESSAGE, push_hosts, reassert_push
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError


async def _no_prepare() -> None:
    return None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _build_payload(rule: NptRule, host: OpnsenseHost | None = None) -> dict:
    payload = _base_payload(rule)
    return variables_service.resolve(payload, host) if host is not None else payload


def _base_payload(rule: NptRule) -> dict:
    # Not sent: sequence and categories (they stay as they are on the firewall: setRule only overwrites what is sent), audit, sort_order, prio_group.
    return {
        "description": rule.description,
        "interface": rule.interface,
        "source_net": rule.source_net,
        "destination_net": rule.destination_net,
        "trackif": rule.trackif,
        "enabled": "1" if rule.enabled else "0",
        "log": "1" if rule.log else "0",
    }


RELINK_NOTE = "Die HA-Synchronisation hatte die Regel ersetzt; OPNexus hat die Kopie von {source} verknüpft und aktualisiert."


def ensure_prefixes_after_variables(rule: NptRule, hosts: list[OpnsenseHost]) -> None:
    """Variables are filled in per firewall: the prefix rules are checked again on the result, before anything is written."""
    for host in hosts:
        bad = npt_prefix.invalid_after_variables(_build_payload(rule, host))
        if bad:
            raise api_error(422, ErrorCode.NPT_PREFIX_INVALID_AFTER_VARIABLES, host=host.name, field=bad[0])


async def _deploy_to_host(db: AsyncSession, rule: NptRule, host: OpnsenseHost) -> NptDeployment:
    planned = await _plan_host(db, rule, host)
    return await planned.push(db) if isinstance(planned, HostPush) else planned


async def _plan_host(db: AsyncSession, rule: NptRule, host: OpnsenseHost) -> NptDeployment | HostPush:
    """What has to happen on this firewall: the finished deployment when nothing is to be written, else the write and apply.
    Reads only (the HA sync re-link moves the row to the copy's UUID, before anything is written)."""
    payload = _build_payload(rule, host)
    existing = await db.scalar(
        select(NptDeployment).where(NptDeployment.npt_id == rule.id, NptDeployment.host_id == host.id)
    )

    if existing and existing.status in ("success", "reverted") and existing.last_payload == payload:
        existing.status = "success"
        existing.message = None
        existing.revert_deadline = None
        existing.deployed_at = _now()
        return existing

    if existing and existing.status in ("pending", "revert_failed"):
        return existing

    resolved = await npt_link.resolve_uuid(db, rule.id, host, existing.opnsense_npt_uuid if existing else None)
    if resolved.relinked_from:
        existing = await npt_link.relink(db, rule, host, existing, resolved)
    prior_uuid = resolved.uuid
    # A rule that is no longer on the node is created again; what the revert then restores is "no rule", not the old content.
    prior_live_payload = existing.last_payload if existing and prior_uuid else None

    async def write(uuid_, _wire):
        if uuid_:
            await opnsense_client.set_npt_rule(host, uuid_, payload)
            return uuid_
        result = await opnsense_client.add_npt_rule(host, payload)
        new_uuid = result.get("uuid") if isinstance(result, dict) else None
        if not new_uuid:
            raise OpnsenseAmbiguousError("Firewall hat keine Regel-UUID zurückgegeben; Stand manuell prüfen")
        return new_uuid

    rule_id, host_id = rule.id, host.id
    return HostPush(
        host=host, existing=existing, uuid_attr="opnsense_npt_uuid",
        make=lambda **fields: NptDeployment(npt_id=rule_id, host_id=host_id, **fields),
        prior_uuid=prior_uuid, prior_live_payload=prior_live_payload, payload=payload,
        prepare=_no_prepare, write=write, apply=lambda: opnsense_client.apply_npt(host),
        note=RELINK_NOTE.format(source=resolved.relinked_from) if resolved.relinked_from else None,
    )



async def reassert_to_host(db: AsyncSession, obj: NptRule, host: OpnsenseHost) -> tuple[NptDeployment, bool]:
    """1.47 A-12: puts the state OPNexus last rolled out back on THIS firewall after it was changed by hand there. ``(deployment, written)``; nothing is
    written when the firewall already says the same. Not ``_deploy_to_host``: that one skips the write when ``last_payload`` equals what it would send,
    and it would take a revert back to ``last_payload``; here the revert goes back to what the firewall had (see ``deploy_flow.reassert_push``).
    The checks in front of the push (maintenance, management path, sync receiver) are those of ``checked_deploy.reassert_checked``."""
    existing = await db.scalar(select(NptDeployment).where(NptDeployment.npt_id == obj.id, NptDeployment.host_id == host.id))
    return await reassert_push(
        db, kind="npt", existing=existing, uuid_attr="opnsense_npt_uuid", host=host,
        set_item=lambda uuid_, payload: opnsense_client.set_npt_rule(host, uuid_, payload), apply=lambda: opnsense_client.apply_npt(host))


async def deploy_npt(db: AsyncSession, rule: NptRule, hosts: list[OpnsenseHost]) -> list[NptDeployment]:
    from app.services.host_maintenance_service import ensure_no_maintenance
    from app.services.policy_hierarchy_deploy_service import reassert_after_managed_change
    hosts = variables_service.applicable_hosts(_build_payload, rule, hosts)  # hosts without the interface role take no part
    await ensure_no_maintenance(db, hosts)
    variables_service.ensure_resolvable(_build_payload, rule, hosts)  # before anything is written
    ensure_prefixes_after_variables(rule, hosts)
    async def prefetch(host):
        await opnsense_client.search_npt_rules(host)        # the plan reads the list of each firewall (re-link)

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
                deployment.message = f"NPTv6 wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: {exc}"
                # The change is live: keep the revert deadline so an unconfirmed result is still undone.
        await db.commit()
    return deployments


async def confirm_npt(db: AsyncSession, rule: NptRule) -> list[NptDeployment]:
    result = await db.execute(
        select(NptDeployment).where(
            NptDeployment.npt_id == rule.id,
            NptDeployment.status == "pending",
            NptDeployment.revert_deadline > _now(),
        )
    )
    deployments = list(result.scalars().all())
    for deployment in deployments:
        deployment.status = "success"
        deployment.revert_deadline = None
    await db.commit()
    return deployments


async def sweep_expired_npt_deployments(db: AsyncSession) -> list[NptDeployment]:
    from app.services.policy_service import policy_lock
    await policy_lock(db)
    result = await db.execute(
        select(NptDeployment).where(
            NptDeployment.status.in_(("pending", "error")), NptDeployment.revert_deadline <= _now()
        )
    )
    from app.services.host_maintenance_service import without_held
    expired = await without_held(db, list(result.scalars().all()))
    touched: list[NptDeployment] = []

    for deployment in expired:
        await revert_deployment(db, deployment)
        touched.append(deployment)

    await db.commit()
    return touched


async def undeploy_from_host(db: AsyncSession, deployment: NptDeployment, host: OpnsenseHost) -> None:
    """Take the rule off ``host`` (remove a former target, delete the central rule): after the re-linking, a rule that is not there any more
    counts as removed. The caller deletes the deployment row. Raises OpnsenseAPIError when the firewall refuses."""
    resolved = await npt_link.resolve_uuid(db, deployment.npt_id, host, deployment.opnsense_npt_uuid)
    if resolved.uuid:
        await opnsense_client.del_npt_rule(host, resolved.uuid)
        await opnsense_client.apply_npt(host)


async def undeploy_npt(db: AsyncSession, rule: NptRule) -> None:
    # Deleting writes to the firewalls: not while a rule cleanup (1.31) owns one of them (or its cluster).
    from app.services.host_maintenance_service import ensure_no_open_cleanup_on
    await ensure_no_open_cleanup_on(db, NptDeployment, NptDeployment.npt_id == rule.id)
    failures = []
    result = await db.execute(select(NptDeployment).where(NptDeployment.npt_id == rule.id))
    for deployment in result.scalars().all():
        host = await db.get(OpnsenseHost, deployment.host_id)
        if host and deployment.opnsense_npt_uuid:
            try:
                await undeploy_from_host(db, deployment, host)
            except OpnsenseAPIError as exc:
                deployment.status = "error"
                deployment.message = str(exc)
                failures.append(f"{host.name} ({str(exc)[:200]})")
                continue
        await db.delete(deployment)
    await db.flush()
    if failures:
        await db.commit()
        raise OpnsenseAPIError("NPTv6-Regel konnte nicht von allen Hosts entfernt werden: " + ", ".join(failures))


@tracked_rollback("npt")
async def revert_deployment(db: AsyncSession, deployment: NptDeployment) -> bool:
    host = await db.get(OpnsenseHost, deployment.host_id)
    if host is None:
        await db.delete(deployment)
        return True
    try:
        resolved = await npt_link.resolve_uuid(db, deployment.npt_id, host, deployment.opnsense_npt_uuid)
        if resolved.relinked_from:
            rule = await db.get(NptRule, deployment.npt_id)
            await npt_link.relink(db, rule, host, deployment, resolved)
        uuid_ = resolved.uuid
        if deployment.previous_payload is None:
            if uuid_:
                await opnsense_client.del_npt_rule(host, uuid_)
                await opnsense_client.apply_npt(host)
            await db.delete(deployment)
        elif uuid_ is None:
            # The rule is gone from the node by itself: nothing to restore the old content on. A later deploy creates it again.
            deployment.opnsense_npt_uuid = None
            deployment.last_payload = deployment.previous_payload
            deployment.status = "reverted"
            deployment.message = REVERTED_MESSAGE
            deployment.revert_deadline = None
        else:
            await opnsense_client.set_npt_rule(host, uuid_, deployment.previous_payload)
            await opnsense_client.apply_npt(host)
            deployment.last_payload = deployment.previous_payload
            deployment.status = "reverted"
            deployment.message = REVERTED_MESSAGE
            deployment.revert_deadline = None
        return True
    except OpnsenseAPIError as exc:
        deployment.status = "revert_failed"
        deployment.message = str(exc)
        deployment.revert_deadline = None
        return False
