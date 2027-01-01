"""Routes of the block list (1.48, N2). Entries change drafts only; the rollout goes through the alias and rule routes (with their
approval duty and checks). ``end-connections`` is the one call here that writes to firewalls."""
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.errors import ErrorCode, api_error
from app.models.alias import FirewallAlias
from app.models.blocklist import BlocklistSettings
from app.routers.auth import client_ip
from app.schemas.blocklist import BlocklistAddress, BlocklistEntryCreate, BlocklistSetup
from app.services import audit_service, blocklist_service, category_assign_service, checked_deploy
from app.services.alias_policy_service import revision as alias_revision
from app.services.policy_service import effective_hosts, policy_lock
from app.services.policy_service import revision as rule_revision
from app.routers.aliases import resolve_targets
from app.models.rule import FirewallRule

router = APIRouter(prefix="/blocklist", tags=["blocklist"])


def _actor() -> str:
    return str((audit_service.context.get() or {}).get("actor") or "")[:128]


def _deployments(entity) -> list[dict]:
    return [{"host_id": str(d.host_id), "host_name": d.host.name if d.host else "", "status": d.status,
             "revert_deadline": d.revert_deadline, "message": d.message} for d in entity.deployments]


@router.get("")
async def overview(db: AsyncSession = Depends(get_db)):
    """The list, and per firewall whether it holds it (database only, reads no firewall)."""
    row = await blocklist_service.get_settings_row(db)
    if row is None:
        return {"configured": False, "entries": [], "hosts": [], "rules": [], "alias": None, "max_entries": blocklist_service.MAX_ENTRIES}
    alias = await checked_deploy.load_alias(db, row.alias_id)
    entries = await blocklist_service.entries(db)
    desired = {e.address for e in entries}
    deployed = {d.host_id: d for d in alias.deployments}
    hosts = []
    for host in sorted(effective_hosts(alias), key=lambda h: h.name):
        d = deployed.get(host.id)
        held = blocklist_service.addresses_of(d) if d and blocklist_service.is_live(d) else set()
        hosts.append({"host_id": str(host.id), "host_name": host.name, "enabled": host.enabled, "status": d.status if d else None,
                      "revert_deadline": d.revert_deadline if d else None, "message": d.message if d else None,
                      "missing": sorted(desired - held), "extra": sorted(held - desired)})
    rules = []
    for rule_id in (row.rule4_id, row.rule6_id):
        if rule_id is None:
            continue
        rule = await checked_deploy.load_rule(db, rule_id)
        rules.append({"id": str(rule.id), "ipprotocol": rule.ipprotocol, "interface": rule.interface, "enabled": rule.enabled,
                      "description": rule.description, "deployments": _deployments(rule)})
    active = {}
    for e in entries:
        active[e.address] = sum(1 for d in alias.deployments if blocklist_service.is_live(d) and e.address in blocklist_service.addresses_of(d))
    return {
        "configured": True, "max_entries": blocklist_service.MAX_ENTRIES,
        "alias": {"id": str(alias.id), "name": alias.name}, "rules": rules, "hosts": hosts,
        "entries": [{"id": str(e.id), "address": e.address, "reason": e.reason, "created_by": e.created_by, "created_at": e.created_at,
                     "expires_at": e.expires_at, "active_on": active[e.address]} for e in entries],
    }


@router.post("/setup", status_code=201)
async def setup(payload: BlocklistSetup, db: AsyncSession = Depends(get_db)):
    """Creates the alias and the two block rules (database only; rolling them out is the next step)."""
    await policy_lock(db)
    if await blocklist_service.get_settings_row(db) is not None:
        raise api_error(409, ErrorCode.BLOCKLIST_ALREADY_SET_UP)
    name = blocklist_service.ALIAS_NAME
    if await db.scalar(select(FirewallAlias.id).where(FirewallAlias.name == name)):
        raise api_error(409, ErrorCode.ALIAS_MIT_DIESEM_NAMEN_EXISTIERT_BEREITS)
    hosts, groups = await resolve_targets(db, payload)
    if not effective_hosts(FirewallAlias(targets=hosts, groups=groups)):
        raise api_error(400, ErrorCode.ALIAS_HAT_KEINE_ZIEL_HOSTS)
    alias = FirewallAlias(name=name, type="network", content="", description="OPNexus block list", enabled=True, targets=hosts, groups=groups)
    category_assign_service.assign(alias, None)
    db.add(alias)
    await db.flush()
    alias_revision(db, alias, "Alias angelegt")
    rules = []
    for ipprotocol, description in blocklist_service.RULE_DESCRIPTIONS.items():
        rule = FirewallRule(description=description, interface=payload.interface, direction="in", ipprotocol=ipprotocol, protocol="any",
                            action="block", source_net=name, destination_net="any", enabled=True, log=True, placement="top",
                            targets=list(hosts), groups=list(groups))
        category_assign_service.assign(rule, None)
        db.add(rule)
        await db.flush()
        rule_revision(db, rule, "Regel angelegt")
        rules.append(rule)
    db.add(BlocklistSettings(id=1, alias_id=alias.id, rule4_id=rules[0].id, rule6_id=rules[1].id, expired=[]))
    db.add(audit_service.make_event(kind="blocklist", action="setup", status="success", entity_id=str(alias.id), entity_name=name,
                                    details={"interface": payload.interface, "hosts": sorted(h.name for h in hosts),
                                             "groups": sorted(g.name for g in groups)}))
    await db.commit()
    return {"alias_id": str(alias.id), "rule_ids": [str(r.id) for r in rules]}


@router.post("/release", status_code=204)
async def release(db: AsyncSession = Depends(get_db)):
    """Ends the block list: the entries are forgotten, alias and rules stay as ordinary objects (nothing is written to a firewall;
    remove them on their own pages)."""
    await policy_lock(db)
    row = await blocklist_service.require_settings(db)
    for entry in await blocklist_service.entries(db):
        await db.delete(entry)
    alias_id = row.alias_id
    await db.delete(row)
    db.add(audit_service.make_event(kind="blocklist", action="release", status="success", entity_id=str(alias_id),
                                    entity_name=blocklist_service.ALIAS_NAME, details={}))
    await db.commit()


@router.post("/check")
async def check(payload: BlocklistAddress, request: Request, db: AsyncSession = Depends(get_db)):
    """Would this address be accepted? Refusals as errors, warnings to accept in the answer. Reads the firewalls, changes nothing."""
    row = await blocklist_service.require_settings(db)
    alias = await checked_deploy.load_alias(db, row.alias_id)
    network = blocklist_service.normalise(payload.address)
    warnings = await blocklist_service.check_address(db, network, [h for h in effective_hosts(alias) if h.enabled], client_ip(request))
    return {"address": blocklist_service.as_text(network), "warnings": warnings}


@router.post("/entries", status_code=201)
async def add_entry(payload: BlocklistEntryCreate, request: Request, db: AsyncSession = Depends(get_db)):
    entry = await blocklist_service.add(db, address=payload.address, reason=payload.reason, hours=payload.hours,
                                        acknowledge=payload.acknowledge, requester=client_ip(request), actor=_actor())
    await db.commit()
    return {"id": str(entry.id), "address": entry.address, "expires_at": entry.expires_at}


@router.delete("/entries/{entry_id}", status_code=204)
async def delete_entry(entry_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    await blocklist_service.remove(db, entry_id)
    await db.commit()


@router.get("/shadowing")
async def shadowing(db: AsyncSession = Depends(get_db)):
    """Per firewall: pass rules evaluated before the block rule (reads the firewalls)."""
    row = await blocklist_service.require_settings(db)
    if row.rule4_id is None:
        return {"hosts": []}
    rule = await checked_deploy.load_rule(db, row.rule4_id)
    hosts = [h for h in effective_hosts(rule) if h.enabled]
    return {"hosts": [await blocklist_service.shadowing(rule, h) for h in hosts]}


@router.post("/end-connections")
async def end_connections(payload: BlocklistAddress, db: AsyncSession = Depends(get_db)):
    network = blocklist_service.normalise(payload.address)
    results = await blocklist_service.end_connections(db, blocklist_service.as_text(network))
    await db.commit()
    return {"hosts": results}
