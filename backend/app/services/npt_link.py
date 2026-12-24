"""Find the NPTv6 rule of a firewall again after OPNsense's HA config sync replaced it (1.47, B-6, design 3.6).

The sync of the item "NAT" copies the whole NPT section from the source node to the receiver: afterwards the receiver holds the rule under
the UUID of the SOURCE. The deployment row of the receiver still names the UUID the rule had before, so a write by that UUID would fail
("not found") and a revert would leave the copy behind. Before EVERY write to a node (deploy, revert, remove, delete) OPNexus therefore reads the
rule list of that node once and decides:

  * the stored UUID is on the node: use it;
  * it is not, but the node holds the UUID that the SAME central rule has on a partner of its cluster: that is the sync copy; the deployment
    is moved to it (audited as "relink") and written like any other;
  * neither: the rule is gone from the node (a deploy creates it again, a revert, remove or delete counts as done).

A list that cannot be read changes nothing: the stored UUID is used as it is (the write then reports its own error). Only NPT uses this in
1.47; the other NAT kinds and the aliases have the same gap and follow in 1.48 (docs/BACKLOG.md)."""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.models.npt import NptDeployment
from app.services import audit_service, opnsense_client
from app.services.opnsense_client import OpnsenseAPIError


@dataclass(frozen=True)
class Resolved:
    uuid: str | None                  # the UUID to write to; None: the rule is not on the firewall
    verified: bool                    # False: the list could not be read, ``uuid`` is the stored one, unchecked
    relinked_from: str | None = None  # name of the partner whose deployment gave the UUID (the sync copy)


async def _uuids(host: OpnsenseHost) -> set[str] | None:
    try:
        data = await opnsense_client.search_npt_rules(host)
    except OpnsenseAPIError:
        return None
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return None
    return {str(r["uuid"]) for r in rows if isinstance(r, dict) and r.get("uuid")}


async def resolve_uuid(db: AsyncSession, npt_id, host: OpnsenseHost, stored_uuid: str | None) -> Resolved:
    live = await _uuids(host)
    if live is None:
        return Resolved(stored_uuid, False)
    if stored_uuid and stored_uuid in live:
        return Resolved(stored_uuid, True)
    if host.cluster_name:
        rows = (await db.execute(
            select(NptDeployment.opnsense_npt_uuid, OpnsenseHost.name)
            .join(OpnsenseHost, OpnsenseHost.id == NptDeployment.host_id)
            .where(NptDeployment.npt_id == npt_id, NptDeployment.host_id != host.id, NptDeployment.opnsense_npt_uuid.is_not(None),
                   OpnsenseHost.cluster_name == host.cluster_name)
            .order_by(OpnsenseHost.name)
        )).all()
        for uuid_, name in rows:
            if uuid_ in live:
                return Resolved(uuid_, True, name)
    return Resolved(None, True)


async def relink(db: AsyncSession, rule, host: OpnsenseHost, existing: NptDeployment | None, resolved: Resolved) -> NptDeployment:
    """Move the deployment of ``host`` to the UUID of the sync copy (or create the row when the node never had one): the rule is known there
    now, its content is that of the partner's last write. Written to the audit log as the action "relink"."""
    partner = (await db.scalar(
        select(NptDeployment).where(NptDeployment.npt_id == rule.id, NptDeployment.opnsense_npt_uuid == resolved.uuid,
                                    NptDeployment.host_id != host.id)))
    old = existing.opnsense_npt_uuid if existing is not None else None
    if existing is None:
        existing = NptDeployment(npt_id=rule.id, host_id=host.id, status="success", message=None, opnsense_npt_uuid=resolved.uuid,
                                 last_payload=partner.last_payload if partner is not None else None, previous_payload=None)
        db.add(existing)
    else:
        existing.opnsense_npt_uuid = resolved.uuid
    existing._skip_audit = True       # the change of the UUID is recorded by the entry below, not as a state change
    await db.flush()
    existing._skip_audit = False
    await audit_service.persist(kind="npt", action="relink", status="accepted", entity_id=str(rule.id), entity_name=rule.description,
                                host_id=str(host.id), host_name=host.name,
                                details={"remote_uuid": resolved.uuid, "before_uuid": old, "source": resolved.relinked_from})
    return existing
