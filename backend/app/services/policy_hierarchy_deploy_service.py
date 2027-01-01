"""1:1 port of rule_deploy_service.py for PolicyHierarchyRule, plus the
positioning step this entity needs and plain rules don't: OPNsense has no
concept of "this rule belongs to hierarchy group X" — every rule from
every level of the tree lands in the same flat per-interface rule list on
each host. Since every OPNexus-pushed rule sets "quick": "1" (strict
first-match), the actual ORDER those rules end up in on the firewall is
what makes the inheritance real, not just cosmetic — see
policy_hierarchy_service.ordered_hierarchy_rules() for the target order,
and reassert_ordering() below for how it's actually established via
`moveRuleBefore`.

Deploy lockout protection is identical to rule_deploy_service.py: a
successful deploy goes to "pending" with a revert_deadline, confirm_rule()
is the human "I still have access" signal, and
sweep_expired_hierarchy_deployments() (called from main.py's background
loop) reverts it if that doesn't happen in time.

One thing this entity does differently: if the rule content itself lands
successfully (addRule/setRule + apply all succeed) but the follow-up
`moveRuleBefore` positioning fails, the deployment goes straight to
"error", not "pending" — the rule is live on the firewall but not
necessarily in the position needed for other "quick" rules on that
interface to still mean what they're supposed to mean. That's a
security-relevant fact, not "unconfirmed", so it must not be reported as a
mere pending state.
"""
import asyncio
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import settings
from app.models.host import OpnsenseHost
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.services.audit_service import tracked_rollback
from app.services import opnsense_client, rule_family, variables_service
from app.services.deploy_flow import HostPush, parallel_limit, push_hosts
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError
from app.services.policy_hierarchy_service import ancestor_chain, descendants, ordered_hierarchy_rules


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _build_payload(rule: PolicyHierarchyRule, host: OpnsenseHost | None = None) -> dict:
    """The payload; with a host, its values fill every ``{{NAME}}`` placeholder and interface role (MissingVariables if one has none),
    exactly as in ``rule_deploy_service._build_payload``."""
    payload = _base_payload(rule)
    return variables_service.resolve(payload, host) if host is not None else payload


def _base_payload(rule: PolicyHierarchyRule) -> dict:
    return {
        "enabled": "1" if rule.enabled else "0",
        "action": rule.action,
        "quick": "1",
        "interface": rule.interface,
        "direction": rule.direction,
        "ipprotocol": rule.ipprotocol,
        "protocol": rule.protocol,
        "source_net": rule.source_net,
        "source_port": rule.source_port or "",
        "destination_net": rule.destination_net,
        "destination_port": rule.destination_port or "",
        "description": rule.description,
        "log": "0",
    }


async def _load_all_groups(db: AsyncSession) -> list[PolicyHierarchyGroup]:
    return list((await db.scalars(
        select(PolicyHierarchyGroup).options(selectinload(PolicyHierarchyGroup.hosts))
    )).all())


async def _load_all_rules(db: AsyncSession) -> list[PolicyHierarchyRule]:
    return list((await db.scalars(select(PolicyHierarchyRule))).all())


async def desired_order(db: AsyncSession, host: OpnsenseHost, interface: str,
                        draft: tuple[uuid.UUID, str] | None = None) -> dict[str, list[str]]:
    """The firewall UUIDs of the deployed hierarchy rules this host inherits on ``interface``, in the order they belong in:
    {"pre": [...], "post": [...]}. The one place that says what reassert_ordering aims at (the management check reads it too:
    ``draft`` = (rule id, uuid it has in the simulated list) puts a rule that is about to be deployed into its slot, whatever its row says)."""
    all_groups = await _load_all_groups(db)
    all_rules = await _load_all_rules(db)
    deployments_by_rule = {
        d.policy_hierarchy_id: d
        for d in (await db.scalars(
            select(PolicyHierarchyRuleDeployment).where(PolicyHierarchyRuleDeployment.host_id == host.id)
        )).all()
    }
    desired_by_rulebase: dict[str, list[str]] = {}
    for rulebase in ("pre", "post"):
        desired_by_rulebase[rulebase] = []
        for rule in ordered_hierarchy_rules(host, interface, rulebase, all_groups, all_rules):
            if draft is not None and rule.id == draft[0]:
                desired_by_rulebase[rulebase].append(draft[1])
                continue
            dep = deployments_by_rule.get(rule.id)
            if dep and dep.opnsense_policy_hierarchy_uuid and dep.status in ("pending", "success", "reverted"):
                desired_by_rulebase[rulebase].append(dep.opnsense_policy_hierarchy_uuid)
    return desired_by_rulebase


def _applies_to(row: dict, interface: str) -> bool:
    """Can this live rule match traffic on ``interface``? Unknown counts as yes."""
    names = {part.strip().lower() for part in str(row.get("interface") or "").split(",") if part.strip()}
    return not names or str(row.get("interfacenot") or "0") == "1" or interface.lower() in names


async def _chain(host: OpnsenseHost, live: list[str], target: list[str]) -> bool:
    """Brings ``target`` into this order; ``live`` is the current firewall order. Returns True if a rule was moved.

    Built from the FRONT, and that is a safety property, not a matter of taste (1.48 S1): every move can fail, and what is
    stored then is loaded by the next apply, the automatic rollback's too. Each rule in turn is moved in front of the first
    of the rules that belong behind it, so between two moves the list is always "a start of ``target``, then the rest as it
    was". With first-match rules every packet gets the answer of either the old or the wanted list in such a state: a pass
    rule that stands above a block rule both before and afterwards stays above it all the time. Chaining from the back
    could leave a block rule above its pass rule and cut off the way to the firewall.
    """
    order = list(live)
    moved = False
    if set(target) <= set(order):
        for i, selected in enumerate(target):
            later = set(target[i + 1:])
            anchor = next((uuid_ for uuid_ in order if uuid_ == selected or uuid_ in later), None)
            if anchor == selected:
                continue
            await opnsense_client.move_rule_before(host, selected, anchor)
            order.remove(selected)
            order.insert(order.index(anchor), selected)
            moved = True
        return moved
    # The search answer does not show every rule: positions are unknown, and pairwise moves give the wanted order for sure
    # only when chained from the back (each rule goes in front of one that is not touched again).
    for i in range(len(target) - 1, 0, -1):
        selected, anchor = target[i - 1], target[i]
        if selected in order and anchor in order:
            if order.index(selected) + 1 == order.index(anchor):
                continue
            order.remove(selected)
            order.insert(order.index(anchor), selected)
        await opnsense_client.move_rule_before(host, selected, anchor)
        moved = True
    return moved


async def reassert_ordering(db: AsyncSession, host: OpnsenseHost, interface: str) -> bool:
    """Re-establishes the correct pre- AND post-rulebase order for every
    currently-deployed hierarchy rule this host inherits on `interface`.

    Moves nothing when the live order already is the wanted one. Returns True if a rule was moved: moveRuleBefore only
    changes the configuration, so the CALLER must apply afterwards, or the running ruleset keeps the old order.

    Raises OpnsenseAPIError (uncaught) on the first failed move — callers
    either propagate that as a deploy error (see _deploy_to_host) or
    collect it per-host (see the group-wide reassert-ordering endpoint).
    """
    return await _reorder(host, interface, await desired_order(db, host, interface))


async def _reorder(host: OpnsenseHost, interface: str, desired_by_rulebase: dict[str, list[str]]) -> bool:
    """The firewall part of ``reassert_ordering`` (no database: the hosts of a parallel push are ordered at the same time)."""
    hierarchy_uuids = set(desired_by_rulebase["pre"] + desired_by_rulebase["post"])
    if not hierarchy_uuids:
        return False

    # searchRule is sorted by OPNsense's sort_order and returns MVC rules
    # with their prio_group. Preserve every non-hierarchy MVC rule in that
    # live order, then bracket it with inherited pre/post rules. Legacy and
    # automatic rules are not movable through moveRuleBefore and are left
    # untouched. Verified against FilterController::searchRuleAction and
    # moveRuleBeforeAction in opnsense/core.
    live = await opnsense_client.search_rules(host, all_rows=True)
    rows = live.get("rows", []) if isinstance(live, dict) else []
    uuid_to_group = {
        row.get("uuid"): row.get("prio_group")
        for row in rows
        if row.get("uuid") in hierarchy_uuids and row.get("prio_group")
    }
    moved = False

    # Compatibility fallback for an incomplete/older search response. It
    # still restores hierarchy-to-hierarchy ordering and avoids guessing
    # about external anchors that were not returned by the firewall.
    if set(uuid_to_group) != hierarchy_uuids:
        live_ids = [row.get("uuid") for row in rows if row.get("uuid")]
        for anchors in desired_by_rulebase.values():
            moved = await _chain(host, live_ids, anchors) or moved
        return moved

    for prio_group in sorted(set(uuid_to_group.values())):
        pre = [uuid for uuid in desired_by_rulebase["pre"] if uuid_to_group.get(uuid) == prio_group]
        post = [uuid for uuid in desired_by_rulebase["post"] if uuid_to_group.get(uuid) == prio_group]
        members = [
            row for row in rows
            if row.get("prio_group") == prio_group
            and row.get("uuid")
            and (row.get("uuid") in hierarchy_uuids or not row.get("legacy"))
        ]
        other = [row["uuid"] for row in members if row["uuid"] not in hierarchy_uuids]
        # All single-interface rules share one prio_group, but rules of other interfaces never meet this traffic: only the
        # order among the rules of this interface counts (otherwise two interfaces would displace each other every time).
        relevant = [row["uuid"] for row in members if row["uuid"] in hierarchy_uuids or _applies_to(row, interface)]
        if relevant == pre + [uuid for uuid in other if uuid in relevant] + post:
            continue
        moved = await _chain(host, [row["uuid"] for row in members], pre + other + post) or moved
    return moved


async def inherited_interfaces(db: AsyncSession, host: OpnsenseHost) -> set[str]:
    """Every interface of ``host`` that an inherited, enabled hierarchy rule is on."""
    all_groups = await _load_all_groups(db)
    all_rules = await _load_all_rules(db)
    chain_ids = {group.id for group in ancestor_chain(host, all_groups)}
    return {
        variables_service.interface_for(rule.interface, host) for rule in all_rules
        if rule.hierarchy_group_id in chain_ids and rule.enabled
    } - {None}


async def reassert_after_managed_change(
    db: AsyncSession,
    host: OpnsenseHost,
    interfaces: set[str] | None = None,
) -> None:
    """Repair hierarchy ordering after another managed feature reloads a host.

    Aliases can cause a broad filter reconfigure, so ``interfaces=None``
    discovers every inherited hierarchy interface. Rule and NAT deployers
    pass the affected interface to avoid unnecessary API calls.

    The caller has applied already, so a move made here is applied again; an OpnsenseAPIError (move or apply) means the
    order is not confirmed and the caller's revert deadline must stay armed.
    """
    if host.policy_hierarchy_group_id is None:
        return
    await db.execute(text("SELECT 1"))      # no move without the database, and so without the lock a parallel push holds on it
    if interfaces is None:
        interfaces = await inherited_interfaces(db, host)
    moved = False
    for interface in sorted(interfaces):
        moved = await reassert_ordering(db, host, interface) or moved
    if moved:
        await opnsense_client.apply(host)


async def reassert_targets(db: AsyncSession, group: PolicyHierarchyGroup) -> list[tuple[OpnsenseHost, list[str]]]:
    """The enabled firewalls in the group's subtree with the interfaces any rule of their ancestor chain uses (what "reassert
    ordering" for this group touches)."""
    all_groups = await _load_all_groups(db)
    all_rules = await _load_all_rules(db)
    hosts = {}
    for g in descendants(group.id, all_groups):
        for h in g.hosts:
            hosts[h.id] = h
    out = []
    for host in sorted(hosts.values(), key=lambda h: (h.name, str(h.id))):
        if not host.enabled:
            continue
        chain_ids = {g.id for g in ancestor_chain(host, all_groups)}
        out.append((host, sorted({variables_service.interface_for(r.interface, host) for r in all_rules if r.hierarchy_group_id in chain_ids} - {None})))
    return out


async def reassert_group_ordering(db: AsyncSession, group: PolicyHierarchyGroup) -> list[str]:
    """Explicit "Reassert ordering" action for a group. Reasserts every host in the group's own subtree,
    for every interface any rule in that host's ancestor chain uses.
    Returns a list of human-readable per-host/interface error strings
    (empty means every reassert succeeded)."""
    targets = await reassert_targets(db, group)
    errors: list[str] = []
    # moveRuleBefore changes rule positions: not while a rule cleanup (1.31) owns one of the firewalls.
    from app.services.host_maintenance_service import ensure_no_open_cleanup
    await ensure_no_open_cleanup(db, [host for host, _ in targets])
    for host, interfaces in targets:
        failed = False
        for interface in interfaces:
            try:
                await reassert_ordering(db, host, interface)
            except OpnsenseAPIError as exc:
                failed = True
                errors.append(f"{host.name} ({interface}): {exc}")
        # Always apply here, also when nothing had to move: the configuration can be in order while pf still runs the old
        # ruleset (a failed apply, or an order left by an older version). Not after a failed move: half-ordered rules.
        if interfaces and not failed:
            try:
                await opnsense_client.apply(host)
            except OpnsenseAPIError as exc:
                errors.append(f"{host.name}: {exc}")
    await db.commit()
    return errors


async def _plan_host(db: AsyncSession, rule: PolicyHierarchyRule, host: OpnsenseHost) -> PolicyHierarchyRuleDeployment | HostPush:
    """What has to happen on this firewall: the finished deployment when nothing is to be written, else the write and apply."""
    payload = _build_payload(rule, host)
    existing = await db.scalar(
        select(PolicyHierarchyRuleDeployment).where(
            PolicyHierarchyRuleDeployment.policy_hierarchy_id == rule.id,
            PolicyHierarchyRuleDeployment.host_id == host.id,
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

    prior_uuid = existing.opnsense_policy_hierarchy_uuid if existing else None
    prior_live_payload = existing.last_payload if existing else None

    async def write(uuid_, _wire):
        if uuid_:
            await opnsense_client.set_rule(host, uuid_, payload)
            return uuid_
        result = await opnsense_client.add_rule(host, payload)
        new_uuid = result.get("uuid") if isinstance(result, dict) else None
        if not new_uuid:
            raise OpnsenseAmbiguousError("Firewall hat keine Regel-UUID zurückgegeben; Stand manuell prüfen")
        return new_uuid

    async def prepare():
        return None

    rule_id, host_id = rule.id, host.id
    return HostPush(
        host=host, existing=existing, uuid_attr="opnsense_policy_hierarchy_uuid",
        make=lambda **fields: PolicyHierarchyRuleDeployment(policy_hierarchy_id=rule_id, host_id=host_id, **fields),
        prior_uuid=prior_uuid, prior_live_payload=prior_live_payload, payload=payload,
        prepare=prepare, write=write, apply=lambda: opnsense_client.apply(host),
    )


def _not_positioned(deployment: PolicyHierarchyRuleDeployment, exc: OpnsenseAPIError) -> None:
    # Live but not provably in the right position — this must not read
    # as a merely-unconfirmed pending change (see module docstring), yet
    # it stays recoverable: the deadline remains armed.
    deployment.status = "error"
    deployment.message = f"Regel wurde übernommen, Positionierung ('quick') aber nicht bestätigt: {exc}"
    deployment.deployed_at = _now()


async def _deploy_to_host(db: AsyncSession, rule: PolicyHierarchyRule, host: OpnsenseHost) -> PolicyHierarchyRuleDeployment:
    """Push and position on ONE firewall (the sequential way)."""
    planned = await _plan_host(db, rule, host)
    if not isinstance(planned, HostPush):
        return planned
    deployment = await planned.push(db)
    if deployment.status != "pending":
        return deployment
    try:
        # A move only changes the configuration: apply again, or the running ruleset keeps the old order.
        if await reassert_ordering(db, host, planned.payload["interface"]):
            await opnsense_client.apply(host)
    except OpnsenseAPIError as exc:
        _not_positioned(deployment, exc)
    return deployment


async def _position_together(db: AsyncSession, rule: PolicyHierarchyRule, hosts: list[OpnsenseHost], deployments: list) -> None:
    """After the parallel push: what the database knows first (one firewall after the other), then every firewall at the same time."""
    by_host = {host.id: host for host in hosts}
    await db.flush()
    work = []
    for deployment in deployments:
        if deployment.status == "pending":
            host = by_host[deployment.host_id]
            interface = _build_payload(rule, host)["interface"]
            work.append((deployment, host, interface, await desired_order(db, host, interface)))

    async def one(deployment, host, interface, desired):
        try:
            if await _reorder(host, interface, desired):
                await opnsense_client.apply(host)
        except OpnsenseAPIError as exc:
            _not_positioned(deployment, exc)

    # return_exceptions: a bug at one firewall must not leave the others moving rules after the write lock is gone
    for outcome in await asyncio.gather(*(one(*entry) for entry in work), return_exceptions=True):
        if isinstance(outcome, BaseException):
            raise outcome


async def deploy_hierarchy_rule(db: AsyncSession, rule: PolicyHierarchyRule, hosts: list[OpnsenseHost]) -> list[PolicyHierarchyRuleDeployment]:
    from app.services.host_maintenance_service import ensure_no_maintenance
    hosts = variables_service.applicable_hosts(_build_payload, rule, hosts)  # hosts without the interface role take no part
    await ensure_no_maintenance(db, hosts)
    variables_service.ensure_resolvable(_build_payload, rule, hosts)  # before anything is written
    if parallel_limit() <= 1 or len(hosts) < 2:
        deployments = [await _deploy_to_host(db, rule, host) for host in hosts]
        await db.commit()
        return deployments
    async with push_hosts(db, hosts, lambda host: _plan_host(db, rule, host)) as deployments:
        await _position_together(db, rule, hosts, deployments)
        await db.commit()
    return deployments


async def confirm_hierarchy_rule(db: AsyncSession, rule: PolicyHierarchyRule) -> list[PolicyHierarchyRuleDeployment]:
    result = await db.execute(
        select(PolicyHierarchyRuleDeployment).where(
            PolicyHierarchyRuleDeployment.policy_hierarchy_id == rule.id,
            PolicyHierarchyRuleDeployment.status == "pending",
            PolicyHierarchyRuleDeployment.revert_deadline > _now(),
        ).with_for_update()      # see confirm_rule: a revert that holds the row finishes first
    )
    deployments = list(result.scalars().all())
    for deployment in deployments:
        deployment.status = "success"
        deployment.revert_deadline = None
    await db.commit()
    return deployments


async def sweep_expired_hierarchy_deployments(db: AsyncSession) -> list[PolicyHierarchyRuleDeployment]:
    """Called periodically from main.py's background task — see
    rule_deploy_service.sweep_expired_deployments, which this mirrors."""
    from app.services.policy_service import policy_lock
    await policy_lock(db)
    result = await db.execute(
        select(PolicyHierarchyRuleDeployment).where(
            PolicyHierarchyRuleDeployment.status.in_(("pending", "error")),
            PolicyHierarchyRuleDeployment.revert_deadline <= _now(),
        )
    )
    from app.services.host_maintenance_service import without_held
    expired = await without_held(db, list(result.scalars().all()))
    touched: list[PolicyHierarchyRuleDeployment] = []

    for deployment in expired:
        await revert_hierarchy_deployment(db, deployment)
        touched.append(deployment)

    await db.commit()
    return touched


async def undeploy_hierarchy_rule(db: AsyncSession, rule: PolicyHierarchyRule) -> None:
    from app.services.host_maintenance_service import ensure_no_open_cleanup, ensure_nothing_held_back
    failures = []
    result = await db.execute(select(PolicyHierarchyRuleDeployment).where(PolicyHierarchyRuleDeployment.policy_hierarchy_id == rule.id))
    deployments = list(result.scalars().all())
    # Deleting writes to the firewalls: not while a rule cleanup (1.31) owns one of them.
    on = [h for h in [await db.get(OpnsenseHost, d.host_id) for d in deployments] if h]
    await ensure_no_open_cleanup(db, on)
    await ensure_nothing_held_back(db, on)
    for deployment in deployments:
        host = await db.get(OpnsenseHost, deployment.host_id)
        if host and deployment.opnsense_policy_hierarchy_uuid:
            try:
                await opnsense_client.del_rule(host, deployment.opnsense_policy_hierarchy_uuid)
                await opnsense_client.apply(host)
            except OpnsenseAPIError as exc:
                deployment.status = "error"
                deployment.message = str(exc)
                failures.append(f"{host.name} ({str(exc)[:200]})")
                continue
        await db.delete(deployment)
    await db.flush()
    if failures:
        await db.commit()
        raise OpnsenseAPIError("Regel konnte nicht von allen Hosts entfernt werden: " + ", ".join(failures))


@tracked_rollback("policy_hierarchy")
async def revert_hierarchy_deployment(db: AsyncSession, deployment: PolicyHierarchyRuleDeployment) -> bool:
    """Retryable rollback. Keep the original payload on failures. Restoring
    a previous payload (or deleting the rule) does not re-run positioning —
    moveRuleBefore only affects ordering, and OPNsense doesn't move rules
    around a firewall's rule list on its own as a side effect of
    setRule/delRule, so whatever order was last established stays valid
    for the rules that remain."""
    host = await db.get(OpnsenseHost, deployment.host_id)
    from app.services.rule_deploy_service import is_gone, set_existing_rule
    if host is None or is_gone(deployment):
        await db.delete(deployment)
        return True
    try:
        if deployment.previous_payload is None:
            if deployment.opnsense_policy_hierarchy_uuid:
                await opnsense_client.del_rule(host, deployment.opnsense_policy_hierarchy_uuid)
                await opnsense_client.apply(host)
            await db.delete(deployment)
        else:
            target, note = rule_family.loadable(deployment.previous_payload)
            await set_existing_rule(host, deployment.opnsense_policy_hierarchy_uuid, target)
            await opnsense_client.apply(host)
            deployment.last_payload = target
            deployment.status = "reverted"
            deployment.message = note
            deployment.revert_deadline = None
        return True
    except OpnsenseAPIError as exc:
        deployment.status = "revert_failed"
        deployment.message = str(exc)
        deployment.revert_deadline = None
        return False
