"""Pushes a centrally-authored alias to its target hosts via the OPNsense
API — the alias equivalent of rule_deploy_service.py. Same deploy lockout
protection: a successful push goes to "pending" with a revert_deadline,
not straight to "success", since editing an alias's content changes
enforcement for every rule that references it on that host. See
rule_deploy_service.py for the full rationale; this mirrors it exactly,
kept as a separate module rather than a shared generic implementation so a
bug in alias handling can't affect the already-relied-upon rule deploy
path.
"""
import json
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.host import OpnsenseHost
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.services.audit_service import tracked_rollback
from app.services import category_wire, opnsense_client, variables_service
from app.services.deploy_flow import push_to_host, reassert_push
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AliasUsedOnFirewall(OpnsenseAPIError):
    """EVERY firewall that failed to delete the alias refused because something there still uses it (typically a rule OPNexus does
    not manage). Nothing was changed on those firewalls; the alias stays in OPNexus (R12b-4). ``refusals`` = [(host, usage)]."""

    def __init__(self, message: str, *, alias: str, refusals: list[tuple[str, str]]):
        super().__init__(message)
        self.alias, self.refusals = alias, refusals

    @property
    def host(self) -> str:
        return ", ".join(h for h, _ in self.refusals)

    @property
    def usage(self) -> str:
        if len(self.refusals) == 1:
            return self.refusals[0][1]
        return "; ".join(f"{h}: {u or '?'}" for h, u in self.refusals)


# OPNsense (Firewall\Api\AliasController::delItemAction): HTTP 500 {"errorMessage": "Cannot delete alias. Currently in use by <where>"} up to
# 26.1; 26.7 and later name the alias: "Cannot delete alias <name>. Currently in use by <where>". The name is therefore optional.
_IN_USE = re.compile(r"Cannot delete alias(?:\s+(?P<alias>[^\s.]+))?\.\s*Currently in use by\s*(?P<usage>.*)", re.IGNORECASE | re.DOTALL)


def in_use_refusal(exc: Exception) -> tuple[str | None, str] | None:
    """(alias name or None when the firewall does not say, what uses it) when this error is the firewall's "alias is in use" refusal, else None."""
    text = str(exc)
    candidates = [text]
    start = text.find("{")
    if start >= 0:
        try:
            body = json.loads(text[start:])
            if isinstance(body, dict) and body.get("errorMessage"):
                candidates.insert(0, str(body["errorMessage"]))
        except ValueError:
            pass
    for candidate in candidates:
        found = _IN_USE.search(candidate)
        if found:
            usage = re.sub(r"\s+", " ", found.group("usage")).strip().strip('"}').strip()
            return found.group("alias"), usage[:300]
    return None


def _build_payload(alias: FirewallAlias, host: OpnsenseHost | None = None) -> dict:
    payload = _base_payload(alias)
    return variables_service.resolve(payload, host) if host is not None else payload


def _base_payload(alias: FirewallAlias) -> dict:
    return {
        "enabled": "1" if alias.enabled else "0",
        "name": alias.name,
        "type": alias.type,
        "content": alias.content,
        "description": alias.description,
        **category_wire.payload_part(alias),   # only while the alias manages its categories; the central ids, translated per firewall when written
    }


async def _deploy_to_host(db: AsyncSession, alias: FirewallAlias, host: OpnsenseHost) -> AliasDeployment:
    payload = _build_payload(alias, host)
    existing = await db.scalar(
        select(AliasDeployment).where(AliasDeployment.alias_id == alias.id, AliasDeployment.host_id == host.id)
    )

    if existing and existing.status in ("success", "reverted") and existing.last_payload == payload:
        existing.status = "success"
        existing.message = None
        existing.revert_deadline = None
        existing.deployed_at = _now()
        return existing

    if existing and existing.status in ("pending", "revert_failed"):
        return existing

    prior_uuid = existing.opnsense_alias_uuid if existing else None
    prior_live_payload = existing.last_payload if existing else None

    async def write(uuid_):
        wire, _ = await category_wire.wire_payload(db, host, payload)      # the category UUIDs of THIS firewall; the payload itself stays central
        if uuid_:
            await opnsense_client.set_alias_item(host, uuid_, wire)
            return uuid_
        result = await opnsense_client.add_alias_item(host, wire)
        new_uuid = result.get("uuid") if isinstance(result, dict) else None
        if not new_uuid:
            raise OpnsenseAmbiguousError("Firewall hat keine Alias-UUID zurückgegeben; Stand manuell prüfen")
        return new_uuid

    deployment = await push_to_host(
        db, existing=existing, uuid_attr="opnsense_alias_uuid",
        make=lambda **fields: AliasDeployment(alias_id=alias.id, host_id=host.id, **fields),
        prior_uuid=prior_uuid, prior_live_payload=prior_live_payload, payload=payload,
        write=write, apply=lambda: opnsense_client.reconfigure_aliases(host),
    )
    return deployment



async def reassert_to_host(db: AsyncSession, obj: FirewallAlias, host: OpnsenseHost) -> tuple[AliasDeployment, bool]:
    """1.47 A-12: puts the state OPNexus last rolled out back on THIS firewall after it was changed by hand there. ``(deployment, written)``; nothing is
    written when the firewall already says the same. Not ``_deploy_to_host``: that one skips the write when ``last_payload`` equals what it would send,
    and it would take a revert back to ``last_payload``; here the revert goes back to what the firewall had (see ``deploy_flow.reassert_push``).
    The checks in front of the push (maintenance, management path, sync receiver) are those of ``checked_deploy.reassert_checked``."""
    existing = await db.scalar(select(AliasDeployment).where(AliasDeployment.alias_id == obj.id, AliasDeployment.host_id == host.id))
    async def set_item(uuid_, payload):
        wire, _ = await category_wire.wire_payload(db, host, payload)      # B-1b: the central category ids become the UUIDs of THIS firewall (nothing changes without the key)
        return await opnsense_client.set_alias_item(host, uuid_, wire)

    return await reassert_push(
        db, kind="alias", existing=existing, uuid_attr="opnsense_alias_uuid", host=host, set_item=set_item, apply=lambda: opnsense_client.reconfigure_aliases(host))


async def deploy_alias(db: AsyncSession, alias: FirewallAlias, hosts: list[OpnsenseHost]) -> list[AliasDeployment]:
    from app.services.host_maintenance_service import ensure_no_maintenance
    from app.services.policy_hierarchy_deploy_service import reassert_after_managed_change
    await ensure_no_maintenance(db, hosts)
    variables_service.ensure_resolvable(_build_payload, alias, hosts)  # before anything is written
    deployments = [await _deploy_to_host(db, alias, host) for host in hosts]
    await db.flush()
    for host, deployment in zip(hosts, deployments):
        if deployment.status != "pending":
            continue
        try:
            await reassert_after_managed_change(db, host)
        except OpnsenseAPIError as exc:
            deployment.status = "error"
            deployment.message = f"Alias wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: {exc}"
            # The change is live: keep the revert deadline so an unconfirmed result is still undone.
    await db.commit()
    return deployments


async def confirm_alias(db: AsyncSession, alias: FirewallAlias) -> list[AliasDeployment]:
    result = await db.execute(
        select(AliasDeployment).where(AliasDeployment.alias_id == alias.id, AliasDeployment.status == "pending", AliasDeployment.revert_deadline > _now())
    )
    deployments = list(result.scalars().all())
    for deployment in deployments:
        deployment.status = "success"
        deployment.revert_deadline = None
    await db.commit()
    return deployments


async def sweep_expired_alias_deployments(db: AsyncSession) -> list[AliasDeployment]:
    from app.services.policy_service import policy_lock
    await policy_lock(db)
    result = await db.execute(
        select(AliasDeployment).where(AliasDeployment.status.in_(("pending", "error")), AliasDeployment.revert_deadline <= _now())
    )
    expired = list(result.scalars().all())
    touched: list[AliasDeployment] = []

    for deployment in expired:
        await revert_alias_deployment(db, deployment)
        touched.append(deployment)

    await db.commit()
    return touched


async def undeploy_alias(db: AsyncSession, alias: FirewallAlias) -> None:
    # Deleting writes to the firewalls: not while a rule cleanup (1.31) owns one of them (or its cluster).
    from app.services.host_maintenance_service import ensure_no_open_cleanup_on
    await ensure_no_open_cleanup_on(db, AliasDeployment, AliasDeployment.alias_id == alias.id)
    failures = []
    refusals: list[tuple[str, str]] = []
    refused_alias: str | None = None
    result = await db.execute(select(AliasDeployment).where(AliasDeployment.alias_id == alias.id))
    for deployment in result.scalars().all():
        host = await db.get(OpnsenseHost, deployment.host_id)
        if host and deployment.opnsense_alias_uuid:
            try:
                await opnsense_client.del_alias_item(host, deployment.opnsense_alias_uuid)
                await opnsense_client.reconfigure_aliases(host)
            except OpnsenseAPIError as exc:
                failures.append(f"{host.name} ({str(exc)[:200]})")
                refusal = in_use_refusal(exc)
                if refusal:
                    # The firewall said no and changed nothing: the deployment there is as it was (no "error" state).
                    refusals.append((host.name, refusal[1]))
                    refused_alias = refused_alias or refusal[0]
                else:
                    deployment.status = "error"
                    deployment.message = str(exc)
                continue
        await db.delete(deployment)
    await db.flush()
    if failures:
        await db.commit()
        message = "Alias konnte nicht von allen Hosts entfernt werden: " + ", ".join(failures)
        if refusals and len(refusals) == len(failures):
            # Only when EVERY failure is such a refusal: another kind of failure must stay visible (502 with all of them).
            raise AliasUsedOnFirewall(message, alias=refused_alias or alias.name, refusals=sorted(refusals))
        raise OpnsenseAPIError(message)


@tracked_rollback("alias")
async def revert_alias_deployment(db: AsyncSession, deployment: AliasDeployment) -> bool:
    host = await db.get(OpnsenseHost, deployment.host_id)
    if host is None:
        await db.delete(deployment)
        return True
    try:
        if deployment.previous_payload is None:
            if deployment.opnsense_alias_uuid:
                await opnsense_client.del_alias_item(host, deployment.opnsense_alias_uuid)
                await opnsense_client.reconfigure_aliases(host)
            await db.delete(deployment)
        else:
            # A category that has gone from the firewall since is left out (a label never fails a rollback) and named in the message.
            wire, missing = await category_wire.wire_payload(db, host, deployment.previous_payload, lenient=True)
            await opnsense_client.set_alias_item(host, deployment.opnsense_alias_uuid, wire)
            await opnsense_client.reconfigure_aliases(host)
            deployment.last_payload = deployment.previous_payload
            deployment.status = "reverted"
            deployment.message = f"Zurückgenommen ohne die Kategorie {', '.join(missing)} (nicht mehr auf der Firewall)" if missing else None
            deployment.revert_deadline = None
        return True
    except OpnsenseAPIError as exc:
        deployment.status = "revert_failed"
        deployment.message = str(exc)
        deployment.revert_deadline = None
        return False
