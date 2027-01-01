"""What a firewall holds NOW for an object that was rolled out there: the hint next to a deploy preview (1.48).

The preview, its token and ``can_deploy`` stay the judgement of the STORED state. This is a separate, read-only look: for every enabled target with a settled
deployment the payload OPNexus rolled out last is compared with the live object, both normalised the way take-over does it (categories are not compared).

It also says what a roll-out would do THERE, the way ``_plan_host`` of the kind decides it:

* ``writes`` False: the definition is what was rolled out last, so nothing is sent to this firewall and a change made there stays.
* ``revert``: what the automatic revert of that write would restore. ``opnexus``: the state rolled out last (never the change made by hand, which only the
  firewall knows). ``firewall``: the state found now - only an alias with site variables whose definition is unchanged is written that way. ``delete``: the
  object would be created anew and the revert deletes it again.

Every target gets an entry: ``not_compared`` names those where there is nothing to compare (nothing rolled out, switched off, a roll-out open).
``synced``: OPNsense's HA sync put the partner's copy there (other identifier). ``guarded``: a Guarded Change is open there or left its marker.
"""
import asyncio
import logging
import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alias import FirewallAlias
from app.models.guarded_change import GuardedChangeOperation
from app.models.host import OpnsenseHost
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.rule import FirewallRule
from app.services import alias_content, alias_deploy_service, alias_secrets, object_adopt_service, opnsense_client, rule_adopt_service, variables_service
from app.services.adopt_common import clean, on
from app.services.bounded import PARALLEL
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_hierarchy_deploy_service import _build_payload as _hierarchy_payload
from app.services.rule_deploy_service import _build_payload as _rule_payload

logger = logging.getLogger(__name__)

READ_TIMEOUT = 8.0      # seconds per firewall: a hint, the dialog must not wait for a firewall that does not answer
OVERALL_TIMEOUT = 15.0  # seconds for the whole call, however many firewalls wait for their turn

SAME, CHANGED, MISSING, REPLACED, UNREADABLE = "same", "changed", "missing", "replaced", "unreadable"
SYNCED, GUARDED, NOT_COMPARED = "synced", "guarded", "not_compared"

# Settings of a rule OPNexus never sends: a roll-out leaves them as they are, but they turn the meaning of the rule around.
INVERSIONS = ("source_not", "destination_not", "interfacenot")
# The note Guarded Change keeps in a description while its window is open: not a change made by hand.
_GC_MARKER = re.compile(r"\s*\[gc:[0-9a-f]{8}\]")


def _settled(deployment) -> bool:
    """Is ``last_payload`` what the firewall is supposed to hold? Not while a roll-out is open, unclear, or about to be taken back."""
    if not deployment.last_payload:
        return False
    return deployment.status in ("success", "reverted") or (deployment.status == "error" and deployment.revert_deadline is None)


def _targets(entity, hosts: list[OpnsenseHost], comparable: list[OpnsenseHost], uuid_attr: str) -> list[tuple[OpnsenseHost, object]]:
    """(firewall, deployment) for every target; the deployment is None where there is nothing to compare: the object does not apply there,
    the firewall is switched off, or it has no settled deployment."""
    by_host = {d.host_id: d for d in entity.deployments}
    ids = {h.id for h in comparable}
    out = []
    for host in hosts:
        dep = by_host.get(host.id)
        ok = host.id in ids and host.enabled and dep is not None and getattr(dep, uuid_attr) and _settled(dep)
        out.append((host, dep if ok else None))
    return out


def _partner_uuids(entity, host: OpnsenseHost, uuid_attr: str) -> set[str]:
    """The identifiers the same object has on the other nodes of the cluster: what OPNsense's HA sync puts on this node."""
    if not host.cluster_name:
        return set()
    return {str(getattr(d, uuid_attr)).lower() for d in entity.deployments
            if d.host_id != host.id and getattr(d, uuid_attr) and d.host is not None and d.host.cluster_name == host.cluster_name}


async def _read_all(hosts: list[OpnsenseHost], search) -> dict:
    """host id -> the rows of the firewall, None when they cannot be read (in time). A few firewalls at a time, never two requests to one."""
    slots = asyncio.Semaphore(PARALLEL)

    async def one(host: OpnsenseHost):
        try:
            async with slots:
                data = await asyncio.wait_for(search(host), READ_TIMEOUT)
            rows = data.get("rows") if isinstance(data, dict) else None
            # an answer without a list says nothing: "not readable", never "missing"
            return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None
        except (OpnsenseAPIError, asyncio.TimeoutError):
            return None
        except Exception:      # one odd firewall must not take the hint about the others away
            logger.warning("live state: %s could not be read", host.name, exc_info=True)
            return None

    tasks = {host.id: asyncio.create_task(one(host)) for host in hosts}
    if not tasks:
        return {}
    try:
        _done, late = await asyncio.wait(tasks.values(), timeout=OVERALL_TIMEOUT)
    finally:
        for task in tasks.values():
            task.cancel()      # no effect on a finished one
    await asyncio.gather(*tasks.values(), return_exceptions=True)
    return {host_id: None if task in late else task.result() for host_id, task in tasks.items()}


async def _locked(db: AsyncSession, hosts: list[OpnsenseHost]) -> set:
    """The firewalls a Guarded Change operation holds (nothing else is written to them until it is finished)."""
    return set((await db.scalars(select(GuardedChangeOperation.host_id).where(
        GuardedChangeOperation.holds_lock.is_(True), GuardedChangeOperation.host_id.in_([h.id for h in hosts])))).all())


async def _compare(db: AsyncSession, targets: list, search, judge) -> list[dict]:
    """``judge(host, deployment, rows)`` for every comparable target, the others named as not compared."""
    hosts = [host for host, dep in targets if dep is not None]
    locked = await _locked(db, hosts)
    await db.commit()      # no database connection is held while the firewalls are read
    live = await _read_all(hosts, search)
    locked |= await _locked(db, hosts)      # also one that was started while we read
    out = []
    for host, dep in targets:
        if dep is None:
            out.append(_result(host, NOT_COMPARED, writes=None))
            continue
        try:
            out.append(judge(host, dep, live[host.id], host.id in locked))
        except Exception:
            logger.warning("live state: the answer of %s could not be compared", host.name, exc_info=True)
            out.append(_result(host, UNREADABLE, writes=None))
    return out


def _guarded(state: str, row: dict | None, locked: bool) -> str:
    """What differs while a Guarded Change is open is not reported as a change made by hand."""
    marked = row is not None and _GC_MARKER.search(str(row.get("description") or ""))
    return GUARDED if marked or (locked and state != SAME) else state


def _change(field: str, stored, live, *, kept: bool = False) -> dict:
    return {"field": field, "stored": stored, "live": live, "kept": kept}


def _result(host: OpnsenseHost, state: str, changes: list | None = None, *, writes: bool | None, revert: str | None = "opnexus",
            locked: bool = False) -> dict:
    return {"host_id": str(host.id), "host_name": host.name, "state": state, "writes": writes, "revert": revert if writes else None,
            "changes": changes or [], "locked": locked}


# ── rules and hierarchy rules ─────────────────────────────────────────────────────────────────────────────────

def rule_changes(stored: dict, row: dict) -> list[dict]:
    """The fields in which the live rule ``row`` differs from the payload rolled out last."""
    before, after = rule_adopt_service._values(stored), rule_adopt_service._values(row)      # noqa: SLF001
    for values in (before, after):
        values["description"] = _GC_MARKER.sub("", values["description"]).strip()
    out = []
    for field, value in before.items():
        live = after[field]
        if field == "protocol" and value.lower() == live.lower():      # OPNsense stores "TCP" for "tcp"
            continue
        if value != live:
            out.append(_change(field, value, live))
    if "quick" in row and on(row.get("quick")) != on(stored.get("quick", "1")):
        out.append(_change("quick", on(stored.get("quick", "1")), on(row.get("quick"))))
    out.extend(_change(flag, False, True, kept=True) for flag in INVERSIONS if on(row.get(flag)) and not on(stored.get(flag)))
    return out


async def _rule_states(db: AsyncSession, entity, hosts: list[OpnsenseHost], uuid_attr: str, builder) -> list[dict]:
    def judge(host, dep, rows, locked):
        current = variables_service.payload_or_none(builder, entity, host)
        # a missing variable refuses the whole roll-out: nothing to say about writing (the preview names it)
        writes = None if current is None else not (dep.status in ("success", "reverted") and dep.last_payload == current)
        if rows is None:
            return _result(host, UNREADABLE, writes=writes)
        by_uuid = {clean(r.get("uuid")).lower(): r for r in rows}
        row = by_uuid.get(str(getattr(dep, uuid_attr)).lower())
        synced = False
        if row is None:
            row = next((by_uuid[u] for u in sorted(_partner_uuids(entity, host, uuid_attr)) if u in by_uuid), None)
            synced = row is not None
        if row is None:
            return _result(host, _guarded(MISSING, None, locked), writes=writes, locked=locked)
        changes = rule_changes(dep.last_payload, row)
        state = SYNCED if synced else CHANGED if changes else SAME
        return _result(host, _guarded(state, row, locked), changes, writes=writes, locked=locked)

    targets = _targets(entity, hosts, variables_service.applicable_hosts(builder, entity, hosts), uuid_attr)
    return await _compare(db, targets, lambda host: opnsense_client.search_rules(host, all_rows=True), judge)


async def rule_state(db: AsyncSession, rule: FirewallRule, hosts: list[OpnsenseHost]) -> list[dict]:
    return await _rule_states(db, rule, hosts, "opnsense_rule_uuid", _rule_payload)


async def hierarchy_rule_state(db: AsyncSession, rule: PolicyHierarchyRule, hosts: list[OpnsenseHost]) -> list[dict]:
    return await _rule_states(db, rule, hosts, "opnsense_policy_hierarchy_uuid", _hierarchy_payload)


# ── aliases ───────────────────────────────────────────────────────────────────────────────────────────────────

def alias_changes(stored: dict, row: dict) -> list[dict]:
    """The fields in which the live alias ``row`` differs from the payload rolled out last (the order of the entries has no meaning)."""
    build = object_adopt_service.KINDS["alias"].build
    before, after = build(stored), build(row)
    for values in (before, after):
        values["description"] = _GC_MARKER.sub("", values["description"]).strip()
    out = []
    for field in dict.fromkeys([*before, *after]):
        value, live = before.get(field), after.get(field)
        if value == live or (field == "content" and alias_content.same(value, live)):
            continue
        if field == "content":      # compared as they are, shown with the access data of addresses masked
            value, live = alias_secrets.mask_content(value), alias_secrets.mask_content(live)
        out.append(_change(field, value, live))
    return out


async def alias_state(db: AsyncSession, alias: FirewallAlias, hosts: list[OpnsenseHost]) -> list[dict]:
    variable = alias_deploy_service.uses_site_variables(alias)

    def judge(host, dep, rows, locked):
        current = variables_service.payload_or_none(alias_deploy_service._build_payload, alias, host)      # noqa: SLF001
        unchanged = current is not None and dep.status in ("success", "reverted") and dep.last_payload == current
        writes = None if current is None else not unchanged
        if rows is None:
            # unreadable: an unchanged definition is not written (also with site variables, see NOT_COMPARED)
            return _result(host, UNREADABLE, writes=writes)
        name = dep.last_payload.get("name")
        by_uuid = next((r for r in rows if r.get("uuid") == dep.opnsense_alias_uuid), None)
        partners = _partner_uuids(alias, host, "opnsense_alias_uuid")
        synced = None if by_uuid else next((r for r in rows if str(r.get("uuid") or "").lower() in partners), None)
        namesake = next((r for r in rows if r.get("name") == name), None)
        row = by_uuid or synced or namesake
        revert = "opnexus"
        write_back = unchanged and variable
        if write_back and not alias_deploy_service.holds_definition(alias, host, rows):
            # the one case in which an unchanged definition is written; the way back is what the firewall holds now
            writes, revert = True, "firewall" if row is not None else "delete"
        if row is None:
            # in a cluster a vanished alias is added anew (no record of a state to go back to), else it is written under its old identifier
            if writes and host.cluster_name:
                revert = "delete"
            return _result(host, _guarded(MISSING, None, locked), writes=writes, revert=revert, locked=locked)
        changes = alias_changes(dep.last_payload, row)
        # Another object under this name (deleted and created again by hand): a write goes to the old identifier (in a cluster: adds
        # anew) and the firewall refuses the second name. Not the write-back of a variable alias (it goes by name) and not the copy the
        # HA sync put there under the partner's identifier (the deploy follows it, services/sync_link.py).
        replaced = by_uuid is None and synced is None and not write_back
        state = REPLACED if replaced else CHANGED if changes else SAME
        return _result(host, _guarded(state, row, locked), changes, writes=writes, revert=revert, locked=locked)

    targets = _targets(alias, hosts, hosts, "opnsense_alias_uuid")
    return await _compare(db, targets, opnsense_client.search_aliases, judge)
