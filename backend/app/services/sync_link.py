"""Find the object of a firewall again after OPNsense's HA config sync replaced it (NPTv6 1.47, B-6; 1:1 NAT, outbound NAT, port forwards and
aliases 1.48).

The sync of an item copies the whole section from the source node to the receiver: afterwards the receiver holds the object under the UUID of the
SOURCE. The deployment row of the receiver still names the UUID the object had before, so a write by that UUID would fail ("not found") and a revert
would leave the copy behind. Before EVERY write to a node (deploy, revert, remove, delete) OPNexus therefore reads the list of that node once and
decides:

  * the stored UUID is on the node: use it;
  * it is not, but the node holds the UUID that the SAME central object has on a partner of its cluster: that is the sync copy; the deployment
    is moved to it (audited as "relink") and written like any other;
  * neither: the object is gone from the node (a deploy creates it again, a revert, remove or delete counts as done).

A list that cannot be read changes nothing: the stored UUID is used as it is (the write then reports its own error). A firewall without a cluster
has no sync partner and is not read (NPTv6 reads it anyway, as it did in 1.47)."""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.host import OpnsenseHost
from app.models.npt import NptDeployment, NptRule
from app.models.one_to_one import OneToOneRule
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat import OutboundNatRule
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.port_forward import PortForwardRule
from app.models.port_forward_deployment import PortForwardDeployment
from app.services import audit_service, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError


@dataclass(frozen=True)
class Kind:
    audit: str          # audit kind
    model: type         # the central object
    deployment: type
    object_column: str  # column of the deployment that names the central object
    uuid_column: str    # column of the deployment that holds the UUID on the firewall
    search: str         # function of opnsense_client that lists ALL objects of this kind
    name: str           # attribute of the central object shown in the audit log
    always_read: bool = False


NPT = Kind("npt", NptRule, NptDeployment, "npt_id", "opnsense_npt_uuid", "search_npt_rules", "description", always_read=True)
ONE_TO_ONE = Kind("one_to_one", OneToOneRule, OneToOneDeployment, "one_to_one_id", "opnsense_one_to_one_uuid", "search_one_to_one_rules", "description")
OUTBOUND_NAT = Kind("outbound_nat", OutboundNatRule, OutboundNatDeployment, "outbound_nat_id", "opnsense_outbound_nat_uuid",
                    "search_outbound_nat_rules", "description")
PORT_FORWARD = Kind("port_forward", PortForwardRule, PortForwardDeployment, "port_forward_id", "opnsense_port_forward_uuid",
                    "search_port_forward_rules", "description")
ALIAS = Kind("alias", FirewallAlias, AliasDeployment, "alias_id", "opnsense_alias_uuid", "search_all_aliases", "name")


@dataclass(frozen=True)
class Resolved:
    uuid: str | None                  # the UUID to write to; None (with ``verified``): the object is not on the firewall
    verified: bool                    # False: not checked (no partner, or the list could not be read), ``uuid`` is the stored one
    relinked_from: str | None = None  # name of the partner whose deployment gave the UUID (the sync copy)

    @property
    def gone(self) -> bool:
        return self.verified and self.uuid is None


async def _uuids(kind: Kind, host: OpnsenseHost) -> set[str] | None:
    try:
        data = await getattr(opnsense_client, kind.search)(host)
    except OpnsenseAPIError:
        return None
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return None
    return {str(r["uuid"]) for r in rows if isinstance(r, dict) and r.get("uuid")}


async def _partner_uuids(db: AsyncSession, kind: Kind, object_id, host: OpnsenseHost) -> list[tuple[str, str]]:
    """(uuid, partner name) of the same central object on the other nodes of the cluster. Remembered for the life of the session: a loop that removes
    or reverts node after node deletes the partner's row before it reaches this node, whose copy still carries that UUID."""
    seen: dict = db.info.setdefault(("sync_link", kind.audit, str(object_id)), {})
    if host.cluster_name:
        uuid_column = getattr(kind.deployment, kind.uuid_column)
        rows = (await db.execute(
            select(uuid_column, OpnsenseHost.name, OpnsenseHost.id)
            .join(OpnsenseHost, OpnsenseHost.id == kind.deployment.host_id)
            .where(getattr(kind.deployment, kind.object_column) == object_id, uuid_column.is_not(None),
                   OpnsenseHost.cluster_name == host.cluster_name)
        )).all()
        for uuid_, name, host_id in rows:
            seen[(name, uuid_)] = (host.cluster_name, host_id)
    return [(uuid_, name) for (name, uuid_), (cluster, host_id) in sorted(seen.items(), key=lambda item: item[0])
            if cluster == host.cluster_name and host_id != host.id]


async def resolve_uuid(db: AsyncSession, kind: Kind, object_id, host: OpnsenseHost, stored_uuid: str | None) -> Resolved:
    if not host.cluster_name and not kind.always_read:
        return Resolved(stored_uuid, False)
    partners = await _partner_uuids(db, kind, object_id, host)
    if not stored_uuid and not partners and not kind.always_read:
        return Resolved(None, False)
    live = await _uuids(kind, host)
    if live is None:
        return Resolved(stored_uuid, False)
    if stored_uuid and stored_uuid in live:
        return Resolved(stored_uuid, True)
    for uuid_, name in partners:
        if uuid_ in live:
            return Resolved(uuid_, True, name)
    return Resolved(None, True)


async def relink(db: AsyncSession, kind: Kind, obj, host: OpnsenseHost, existing, resolved: Resolved):
    """Move the deployment of ``host`` to the UUID of the sync copy (or create the row when the node never had one): the object is known there
    now, its content is that of the partner's last write. Written to the audit log as the action "relink"."""
    partner = await db.scalar(
        select(kind.deployment).where(getattr(kind.deployment, kind.object_column) == obj.id,
                                      getattr(kind.deployment, kind.uuid_column) == resolved.uuid, kind.deployment.host_id != host.id))
    old = getattr(existing, kind.uuid_column) if existing is not None else None
    if existing is None:
        existing = kind.deployment(**{kind.object_column: obj.id, kind.uuid_column: resolved.uuid}, host_id=host.id, status="success", message=None,
                                   last_payload=partner.last_payload if partner is not None else None, previous_payload=None)
        db.add(existing)
    else:
        setattr(existing, kind.uuid_column, resolved.uuid)
    existing._skip_audit = True       # the change of the UUID is recorded by the entry below, not as a state change
    await db.flush()
    existing._skip_audit = False
    await audit_service.persist_planned(db, kind=kind.audit, action="relink", status="accepted", entity_id=str(obj.id), entity_name=getattr(obj, kind.name),
                                host_id=str(host.id), host_name=host.name,
                                details={"remote_uuid": resolved.uuid, "before_uuid": old, "source": resolved.relinked_from})
    return existing


async def follow(db: AsyncSession, kind: Kind, deployment, host: OpnsenseHost) -> Resolved:
    """For an existing deployment about to be reverted or removed: resolve, and move the row when the sync copy is the one to write."""
    object_id = getattr(deployment, kind.object_column)
    resolved = await resolve_uuid(db, kind, object_id, host, getattr(deployment, kind.uuid_column))
    if resolved.relinked_from:
        await relink(db, kind, await db.get(kind.model, object_id), host, deployment, resolved)
    return resolved
