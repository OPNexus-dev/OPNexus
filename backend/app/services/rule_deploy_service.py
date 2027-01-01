"""Pushes a centrally-authored rule to its target hosts via the OPNsense
API, instead of relying on OPNsense's own HA config sync.

Each host is attempted independently and failures are caught per-host so
one unreachable firewall doesn't stop the rule from reaching the others.
The last result per (rule, host) is persisted in RuleDeployment, keyed by
the per-host OPNsense rule UUID so later updates/deletes target the right
copy on each box.

Deploy lockout protection: OPNsense's filter API has no native rollback/
confirm primitive (checked FilterController.php directly — nothing there),
so it's built here. A successful deploy doesn't go straight to "success" —
it goes to "pending" with a revert_deadline. confirm_rule() is the "I still
have access" signal a human gives by clicking Confirm; if that doesn't
happen before the deadline, sweep_expired_deployments() (called from a
background loop in main.py) rolls it back on its own: deletes the rule if
this was its first deploy to that host, or restores the previous payload
if it was a re-deploy.
"""
import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.host import OpnsenseHost
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.services.audit_service import announce_rollback, tracked_rollback
from app.services import audit_service, category_wire, opnsense_client, rule_family, variables_service, write_lock
from app.services.deploy_flow import (HELD_ORDER, HELD_PREFIX, HELD_WAY_OUT, RULE_GONE, is_order_held, releasing, HeldBack, HostChange, HostPush, Recheck, change_hosts, is_held_back, parallel_limit,
                                      push_hosts, push_jobs, reassert_push)
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError
from app.services.guarded_change import gate as guarded_change_gate


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _build_payload(rule: FirewallRule, host: OpnsenseHost | None = None) -> dict:
    payload = _base_payload(rule)
    return variables_service.resolve(payload, host) if host is not None else payload


def _base_payload(rule: FirewallRule) -> dict:
    payload = _wire_payload(rule)
    if rule.placement == "top":
        # Not sent to the firewall (opnsense_client strips it); part of the payload so that a changed placement shows up
        # in the preview, makes the deploy a real change and is remembered in last_payload.
        payload["placement"] = "top"
    payload.update(category_wire.payload_part(rule))   # only while the rule manages its categories; the central ids, translated per firewall when written
    return payload


def _wire_payload(rule: FirewallRule) -> dict:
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
        "log": "1" if rule.log else "0",
    }


def moves_to_top(payload: dict, deployment: RuleDeployment | None) -> bool:
    """Will deploying ``payload`` over ``deployment`` put the rule first? The ONE condition, for the deploy and for everything that judges
    it beforehand (management check, preview hint). Only when the position is asked for now (new rule, placement changed, or a retry after
    an error): a rule that was "top" already stays wherever it has been moved to since (the order view lets people move rules)."""
    if payload.get("placement") != "top":
        return False
    if deployment is None:
        return True
    if deployment.status == "pending":      # the push in progress has overwritten the row: what it decided at planning time
        return getattr(deployment, "_moves_to_top", False)
    return (not deployment.opnsense_rule_uuid or deployment.status == "error"
            or (deployment.last_payload or {}).get("placement") != "top")


async def _deploy_to_host(db: AsyncSession, rule: FirewallRule, host: OpnsenseHost) -> RuleDeployment:
    planned = await _plan_host(db, rule, host)
    return await planned.push(db) if isinstance(planned, HostPush) else planned


async def _plan_host(db: AsyncSession, rule: FirewallRule, host: OpnsenseHost) -> RuleDeployment | HostPush:
    """What has to happen on this firewall: the finished deployment when nothing is to be written, else the write and apply."""
    payload = _build_payload(rule, host)
    existing = await db.scalar(
        select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.host_id == host.id)
    )

    if existing and existing.status in ("success", "reverted") and existing.last_payload == payload:
        # Nothing actually changed on this host — re-affirm, but no new
        # risk was introduced, so no pending/confirm dance needed.
        existing.status = "success"
        existing.message = None
        existing.revert_deadline = None
        existing.deployed_at = _now()
        return existing

    if existing and existing.status in ("pending", "revert_failed"):
        return existing

    prior_uuid = existing.opnsense_rule_uuid if existing else None
    prior_live_payload = existing.last_payload if existing else None
    written: dict[str, str] = {}

    to_top = moves_to_top(payload, existing)      # read now: the intent step sets the row to "pending"
    if existing is not None:
        existing._moves_to_top = to_top      # for the second look at the management path, after the intent commit

    async def prepare():
        wire, _ = await category_wire.wire_payload(db, host, payload)      # the category UUIDs of THIS firewall; the payload itself stays central
        return wire

    moved: dict = {}

    async def write(uuid_, wire):
        if uuid_:
            await opnsense_client.set_rule(host, uuid_, wire)
            written["uuid"] = uuid_
            return uuid_
        result = await opnsense_client.add_rule(host, wire)
        new_uuid = result.get("uuid") if isinstance(result, dict) else None
        if not new_uuid:
            raise OpnsenseAmbiguousError("Firewall hat keine Regel-UUID zurückgegeben; Stand manuell prüfen")
        written["uuid"] = new_uuid
        return new_uuid

    async def position():
        # Positioning runs after the UUID is recorded (push_to_host), so a refused move leaves an armed "error" row that
        # the revert sweeper undoes - never an unplaced block rule that looks fine.
        if to_top:
            await place_on_top(host, written["uuid"], moved)

    async def unplace(known: set[str]):
        # Back in front of the first rule that followed it AND was there before the operation: a rule the same operation created is
        # deleted again right after, and "in front of it" would leave this rule wherever that one stood.
        if "after" in moved:
            await place_before(host, written["uuid"], next((u for u in moved["after"] if u in known), None))

    async def order() -> list[str]:
        """The movable rules in firewall order."""
        from app.services.rule_order_service import is_model_rule, live_rows, order_of
        return [str(r["uuid"]) for r in sorted(filter(is_model_rule, await live_rows(host)), key=order_of)]

    async def undo(previous):
        if previous is None:
            return lambda uuid_: opnsense_client.del_rule(host, uuid_)
        if rule_family.loadable(previous)[1]:
            # Not taken back here: the row is held and the sweeper's rollback writes it switched off and records that.
            raise OpnsenseAPIError(rule_family.ROLLBACK_OFF_TEXT)
        wire, _ = await category_wire.wire_payload(db, host, previous, lenient=True)
        return lambda uuid_: set_existing_rule(host, uuid_, wire)

    rule_id, host_id = rule.id, host.id
    return HostPush(
        host=host, existing=existing, uuid_attr="opnsense_rule_uuid",
        make=lambda **fields: RuleDeployment(rule_id=rule_id, host_id=host_id, **fields),
        prior_uuid=prior_uuid, prior_live_payload=prior_live_payload, payload=payload,
        prepare=prepare, write=write, apply=lambda: opnsense_client.apply(host), before_apply=position, unplace=unplace, tag=rule, undo=undo,
        order=order if existing is not None and to_top else None,
    )


def _truthy(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


class RuleGone(OpnsenseAPIError):
    """The rule to restore is not on the firewall any more."""


async def set_existing_rule(host: OpnsenseHost, uuid_: str, wire: dict):
    """setRule for a restore. On a deleted UUID setRule answers "saved" and CREATES the rule again at the end of the list (seen live on
    26.7): a rollback must never do that, so the rule is looked for first."""
    with opnsense_client.operation_reads(False):
        data = await opnsense_client.search_rules(host, all_rows=True)
    rows = (data or {}).get("rows") or []
    if not any(isinstance(r, dict) and str(r.get("uuid", "")).lower() == str(uuid_).lower() for r in rows):
        raise RuleGone(RULE_GONE)
    return await opnsense_client.set_rule(host, uuid_, wire)


def is_gone(row) -> bool:
    """A rollback found the rule deleted and said so: asking again only forgets the entry."""
    return row.status == "revert_failed" and RULE_GONE in str(row.message or "")


async def place_before(host: OpnsenseHost, rule_uuid: str, before: str | None) -> None:
    """Puts a rule back directly before ``before`` (None: at the end of its group) and reads the order back. No apply."""
    from app.services.rule_order_service import _next_sequence, group_of, is_directly_before, live_rows, members

    async def order():
        with opnsense_client.operation_reads(False):
            rows = await live_rows(host)
        own = next((r for r in rows if str(r["uuid"]) == rule_uuid), None)
        if own is None:
            raise OpnsenseAPIError(RULE_GONE)
        group = members(rows, group_of(own))
        return group, [str(r["uuid"]) for r in group]

    group, ids = await order()
    if is_directly_before(ids, rule_uuid, before):
        return
    if before is not None:
        await opnsense_client.move_rule_before(host, rule_uuid, before)
    else:
        await opnsense_client.set_rule(host, rule_uuid, {"sequence": str(_next_sequence([r for r in group if r["uuid"] != rule_uuid]))})
    if not is_directly_before((await order())[1], rule_uuid, before):
        raise OpnsenseAPIError("Regel konnte nicht an ihre Stelle zurückgesetzt werden")


async def place_on_top(host: OpnsenseHost, rule_uuid: str, was: dict | None = None) -> None:
    """Moves a rule in front of the first rule of its priority group (moveRuleBefore; OPNsense has no "to top" call).

    The prio_group is NOT the interface (every single-interface rule of every interface shares one group), which is
    harmless: pf evaluates per interface, so being first in the group means first on its own interface too. Rules that
    are not in the model (legacy, automatic) cannot be an anchor and are skipped. A rule that already is first is left
    alone. The move is read back (a refused moveRuleBefore is an HTTP 500 = ambiguous) and a rule that did not end up
    first raises, so the caller marks the deployment as failed instead of reporting success for a misplaced rule.
    """
    rows = [r for r in ((await opnsense_client.search_rules(host, all_rows=True)) or {}).get("rows") or []
            if isinstance(r, dict) and r.get("uuid")]
    own = next((r for r in rows if str(r["uuid"]).lower() == rule_uuid.lower()), None)
    if own is None:
        raise OpnsenseAPIError("Regel nach dem Anlegen nicht auffindbar, Position nicht gesetzt")

    def group(row) -> str:
        return str(row.get("prio_group") or str(row.get("sort_order") or "").partition(".")[0])

    def order(row) -> float:
        try:
            return float(row.get("sort_order"))
        except (TypeError, ValueError):
            return float("inf")

    movable = sorted((r for r in rows if group(r) == group(own) and not _truthy(r.get("legacy"))
                      and not _truthy(r.get("is_automatic"))), key=order)
    if not movable or str(movable[0]["uuid"]).lower() == rule_uuid.lower():
        return
    if was is not None:      # where it stood, noted before the move: the answer to the move may get lost
        ids = [str(r["uuid"]) for r in movable]
        at = ids.index(str(own["uuid"])) if str(own["uuid"]) in ids else len(ids) - 1
        was["after"] = ids[at + 1:]
    await opnsense_client.move_rule_before(host, rule_uuid, str(movable[0]["uuid"]))
    after = (await opnsense_client.search_rules(host, all_rows=True)) or {}
    rows = [r for r in after.get("rows") or [] if isinstance(r, dict) and r.get("uuid")]
    own = next((r for r in rows if str(r["uuid"]).lower() == rule_uuid.lower()), None)
    first = sorted((r for r in rows if own is not None and group(r) == group(own) and not _truthy(r.get("legacy"))
                    and not _truthy(r.get("is_automatic"))), key=order)
    if own is None or not first or str(first[0]["uuid"]).lower() != rule_uuid.lower():
        raise OpnsenseAPIError("Regel konnte nicht an die erste Stelle verschoben werden")



async def reassert_to_host(db: AsyncSession, obj: FirewallRule, host: OpnsenseHost) -> tuple[RuleDeployment, bool]:
    """1.47 A-12: puts the state OPNexus last rolled out back on THIS firewall after it was changed by hand there. ``(deployment, written)``; nothing is
    written when the firewall already says the same. Not ``_deploy_to_host``: that one skips the write when ``last_payload`` equals what it would send,
    and it would take a revert back to ``last_payload``; here the revert goes back to what the firewall had (see ``deploy_flow.reassert_push``).
    The checks in front of the push (maintenance, management path, sync receiver) are those of ``checked_deploy.reassert_checked``."""
    existing = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == obj.id, RuleDeployment.host_id == host.id))
    async def set_item(uuid_, payload):
        wire, _ = await category_wire.wire_payload(db, host, payload)      # B-1b: the central category ids become the UUIDs of THIS firewall (nothing changes without the key)
        return await opnsense_client.set_rule(host, uuid_, wire)

    return await reassert_push(
        db, kind="rule", existing=existing, uuid_attr="opnsense_rule_uuid", host=host, set_item=set_item, apply=lambda: opnsense_client.apply(host))


async def deploy_rule(db: AsyncSession, rule: FirewallRule, hosts: list[OpnsenseHost], *, reassert_hierarchy: bool = True) -> list[RuleDeployment]:
    """``reassert_hierarchy`` False: the order of the hierarchy rules is not re-asserted after the push (the rule expiry job writes only the
    switch of one rule and never an order nobody released, R22-3/F4)."""
    from app.services.host_maintenance_service import ensure_no_maintenance
    from app.services.policy_hierarchy_deploy_service import reassert_after_managed_change
    hosts = variables_service.applicable_hosts(_build_payload, rule, hosts)  # hosts without the interface role take no part
    await ensure_no_maintenance(db, hosts)
    variables_service.ensure_resolvable(_build_payload, rule, hosts)  # before anything is written
    async with push_hosts(db, hosts, lambda host: _plan_host(db, rule, host)) as deployments:
        await db.flush()
        by_host = {host.id: host for host in hosts}
        for deployment in deployments:
            host = by_host[deployment.host_id]
            if deployment.status != "pending" or not reassert_hierarchy:
                continue
            try:
                await reassert_after_managed_change(db, host, {_build_payload(rule, host)["interface"]})
            except OpnsenseAPIError as exc:
                deployment.status = "error"
                deployment.message = f"Regel wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: {exc}"
                # The change is live: keep the revert deadline so an unconfirmed result is still undone.
        await db.commit()
    return deployments


async def confirm_rule(db: AsyncSession, rule: FirewallRule) -> list[RuleDeployment]:
    """The human confirming "I still have access" — makes every currently
    pending deployment of this rule permanent."""
    result = await db.execute(
        select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.status == "pending", RuleDeployment.revert_deadline > _now())
        .with_for_update()      # a revert that holds the row (the abort of a blueprint run) finishes first: what it took back is not "confirmed" afterwards
    )
    deployments = list(result.scalars().all())
    for deployment in deployments:
        deployment.status = "success"
        deployment.revert_deadline = None
    await db.commit()
    return deployments


async def sweep_expired_deployments(db: AsyncSession) -> list[RuleDeployment]:
    """Reverts every deployment whose confirm window passed unconfirmed.
    Called periodically from main.py's background task, and directly by
    tests (after backdating revert_deadline) so this doesn't need a real
    timer in the test suite."""
    # The session lock, not the transaction lock: no transaction stays open while firewalls are written, and a lost lock is noticed.
    await db.commit()
    await db.pin()
    async with write_lock.held(db):
        return await _sweep(db)


async def _sweep(db: AsyncSession) -> list[RuleDeployment]:
    result = await db.execute(
        select(RuleDeployment).where(RuleDeployment.status.in_(("pending", "error")), RuleDeployment.revert_deadline <= _now())
        .order_by(RuleDeployment.deployed_at, RuleDeployment.id)
    )
    expired = list(result.scalars().all())

    # A revert ends with an apply, which loads everything stored on that firewall: not while a held-back change is there that this sweep
    # does not take back with it (a rollback that failed, or a wrong order only a person can correct). Those stay due.
    if expired:
        held = await db.execute(select(RuleDeployment.host_id, RuleDeployment.id).where(
            RuleDeployment.host_id.in_({d.host_id for d in expired}), RuleDeployment.status.in_(("error", "revert_failed")),
            RuleDeployment.message.startswith(HELD_PREFIX)))
        due = {d.id for d in expired}
        blocked = {host_id for host_id, row_id in held if row_id not in due}
        expired = [d for d in expired if d.host_id not in blocked]

    # Held-back changes of one firewall leave its configuration together, with one apply: never one of them live without the others.
    if len(expired) > 1 and (parallel_limit() > 1 or any(is_held_back(d) for d in expired)):
        await revert_together(db, expired)
    else:
        for deployment in expired:
            await revert_deployment(db, deployment)

    await db.commit()
    return expired


async def remove_rules(db: AsyncSession, rules: list[FirewallRule], *, recheck: Recheck | None = None) -> dict:
    """Take the deployed copies of ``rules`` off their firewalls (1.48): the firewalls work at the same time, per firewall every delete and
    then ONE apply. A deployment row is removed only when its firewall confirmed the delete AND the apply; else it stays, marked "error".
    ``{rule id: ["firewall (reason)", ...]}`` of what failed. The caller holds the policy lock and has checked everything.

    With ``recheck`` (bulk delete) a firewall that loses several rules does it reversibly: they are switched off first, ``recheck`` judges an
    incomplete set, and only then are they deleted. A refused set is switched on again. This COMMITS (the record a crash needs), so the caller
    holds the session lock (``write_lock.held``). Without ``recheck`` nothing is committed."""
    rows = list((await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id.in_([r.id for r in rules])))).all())
    order = {rule.id: position for position, rule in enumerate(rules)}
    rows.sort(key=lambda d: (order[d.rule_id], str(d.host_id)))
    changes: list[HostChange] = []
    for deployment in rows:
        host = await db.get(OpnsenseHost, deployment.host_id)
        if host and deployment.opnsense_rule_uuid:
            async def run(host=host, uuid_=deployment.opnsense_rule_uuid):
                await opnsense_client.del_rule(host, uuid_)

            changes.append(HostChange(host=host, run=run, apply=lambda host=host: opnsense_client.apply(host), tag=deployment))
    before: dict = {}
    if recheck is not None:
        await _make_reversible(db, changes, before)

    async def committed(host, done):
        """The set is accepted and about to be deleted: from here a crash must NOT switch the rules on again."""
        for change in done:
            _put_back(change.tag, before)
            change.tag._skip_audit = True      # the row is what it was before the delete began: no history entry
        await db.commit()
        for change in done:
            change.tag._skip_audit = False

    with opnsense_client.operation_reads(False), releasing({d.id for d in rows}):
        outcome = await change_hosts(changes, stop_on_lost=True, recheck=recheck, alive=lambda: db.execute(text("SELECT 1")), committed=committed)
    for deployment in rows:
        _put_back(deployment, before)
    failed = {id(change.tag): (change.host, outcome[id(change)]) for change in changes if outcome[id(change)] is not None}
    failures: dict = {}
    for deployment in rows:
        if id(deployment) in failed:
            host, exc = failed[id(deployment)]
            deployment.status = "error"
            deployment.message = str(exc)
            if isinstance(exc, HeldBack):      # still switched off in the configuration: the sweeper switches it on again
                _mark_switched_off(deployment, before)
                deployment._skip_audit = False
            failures.setdefault(deployment.rule_id, []).append(f"{host.name} ({str(exc)[:200]})")
        else:
            await db.delete(deployment)
    await db.flush()
    return failures


_REMOVE_FIELDS = ("status", "message", "previous_payload", "revert_deadline")


async def _make_reversible(db: AsyncSession, changes: list[HostChange], before: dict) -> None:
    """Give the changes of every firewall that loses several rules their ``prepare``/``undo`` (switch off / on) and commit, per row, what
    the sweeper needs to switch a rule on again should this process die half-way (``before[row.id]``: the row and the rule's switch)."""
    per_host: dict = {}
    for change in changes:
        per_host.setdefault(change.host.id, []).append(change)
    several = [items for items in per_host.values() if len(items) > 1]
    if not several:
        return

    async def switches(host) -> dict:
        try:
            data = await opnsense_client.search_rules(host, all_rows=True)
        except OpnsenseAPIError:
            return None
        return {str(r.get("uuid", "")).lower(): str(r.get("enabled", "1")) for r in (data or {}).get("rows") or [] if isinstance(r, dict)}

    with opnsense_client.operation_reads(False):
        read = await asyncio.gather(*(switches(items[0].host) for items in several))
    for items, live in zip(several, read):
        for change in items:
            row = change.tag
            uuid_ = row.opnsense_rule_uuid
            enabled = live.get(uuid_.lower()) if live is not None else str((row.last_payload or {}).get("enabled", "1"))
            was_on = enabled is not None and enabled != "0"      # not on the firewall, or already off: nothing to switch

            async def prepare(host=change.host, uuid_=uuid_, was_on=was_on):
                if was_on:
                    await opnsense_client.toggle_rule(host, uuid_, False)

            async def undo(host=change.host, uuid_=uuid_, was_on=was_on):
                if was_on:
                    await opnsense_client.toggle_rule(host, uuid_, True)
                    # no apply: the rule was never switched off in what is running

            change.prepare, change.undo = prepare, undo
            if was_on:
                before[row.id] = {"fields": {name: getattr(row, name) for name in _REMOVE_FIELDS}, "enabled": enabled, "marked": True}
                _mark_switched_off(row, before)
    await db.commit()
    for items in several:
        for change in items:
            change.tag._skip_audit = False


def _mark_switched_off(row: RuleDeployment, before: dict) -> None:
    """Due for the sweeper at once: it writes ``previous_payload`` (the rule, switched as it was) and applies."""
    entry = before.get(row.id)
    if entry is None:
        return
    row.status, row.message = "error", HELD_PREFIX + HELD_WAY_OUT
    row.previous_payload = {**(row.last_payload or {}), "enabled": entry["enabled"]}
    row.revert_deadline = _now()
    row._skip_audit = True


def _put_back(row: RuleDeployment, before: dict) -> None:
    """Take the crash record off a row again (once)."""
    entry = before.get(row.id)
    if entry is not None and entry["marked"]:
        for name, value in entry["fields"].items():
            setattr(row, name, value)
        row._skip_audit = False
        entry["marked"] = False


async def revert_together(db: AsyncSession, deployments: list[RuleDeployment]) -> None:
    """``revert_deployment`` for many rows at once (the sweeper, 1.48): what the database is needed for first, then the firewalls at the
    same time with ONE apply each, then the results. A firewall that had several rules taken back applies them together, so a half-reverted
    state never becomes live. A row stays as it is until its firewall confirmed (a crash in between: the next sweep does it again)."""
    changes: list[HostChange] = []
    held = {d.id for d in deployments if is_held_back(d)}
    ordered = {d.id for d in deployments if is_order_held(d)}

    async def only_whole(host, done, lost):
        """Asked when not everything due on a firewall was taken back: with a held-back change there, nothing is applied."""
        there = {c.tag.id for c in changes if c.host.id == host.id}
        return HELD_PREFIX + HELD_WAY_OUT if there & held else None

    announced: list[tuple[RuleDeployment, dict, dict, str, list]] = []
    try:
        for deployment in deployments:
            host = await db.get(OpnsenseHost, deployment.host_id)
            gone = is_gone(deployment)
            values, ctx = await announce_rollback("rule", db, deployment)
            if host is None or gone:
                announced.append((deployment, values, ctx, "forget", None))
                continue
            uuid_ = deployment.opnsense_rule_uuid
            wire, missing, refused, target, note = None, [], None, None, None
            if deployment.previous_payload is not None:
                target, note = rule_family.loadable(deployment.previous_payload)
                try:
                    wire, missing = await category_wire.wire_payload(db, host, target, lenient=True)
                except OpnsenseAPIError as exc:
                    refused = exc

            async def run(host=host, uuid_=uuid_, wire=wire, refused=refused, previous=deployment.previous_payload):
                if refused is not None:
                    raise refused
                if previous is None:
                    if not uuid_:
                        return False
                    await opnsense_client.del_rule(host, uuid_)
                else:
                    await set_existing_rule(host, uuid_, wire)

            announced.append((deployment, values, ctx, "delete" if deployment.previous_payload is None else "restore", (target, missing, note)))
            changes.append(HostChange(host=host, run=run, apply=lambda host=host: opnsense_client.apply(host), tag=deployment))
        with opnsense_client.operation_reads(False), releasing({d.id for d in deployments}), guarded_change_gate.reverting():
            outcome = await change_hosts(changes, recheck=only_whole, alive=lambda: db.execute(text("SELECT 1")))
    except BaseException:
        for _, values, _, _, _ in announced:
            await audit_service.persist(**values, status="interrupted", message=audit_service.INTERRUPTED)
        raise
    by_row = {id(change.tag): outcome[id(change)] for change in changes}
    for deployment, _values, ctx, action, restored in announced:
        token = audit_service.context.set(ctx)
        try:
            exc = by_row.get(id(deployment))
            if exc is not None:
                deployment.status = "revert_failed"
                deployment.message = _failure_message(deployment.id in held, exc, ordered=deployment.id in ordered)
                deployment.revert_deadline = None
            elif action == "restore":
                target, missing, note = restored
                deployment.last_payload = target
                deployment.status = "reverted"
                deployment.message = _rollback_message(missing, note)
                deployment.revert_deadline = None
            else:
                await db.delete(deployment)
            await db.flush()
        finally:
            audit_service.context.reset(token)


async def undeploy_rule(db: AsyncSession, rule: FirewallRule) -> None:
    from app.services.host_maintenance_service import ensure_no_open_cleanup, ensure_nothing_held_back
    failures = []
    result = await db.execute(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id))
    deployments = list(result.scalars().all())
    # Deleting writes to the firewalls: not while a rule cleanup (1.31) owns one of them.
    on = [h for h in [await db.get(OpnsenseHost, d.host_id) for d in deployments] if h]
    await ensure_no_open_cleanup(db, on)
    await ensure_nothing_held_back(db, on)
    if parallel_limit() > 1 and len(deployments) > 1:
        failures = (await remove_rules(db, [rule])).get(rule.id, [])
        deployments = []
    for deployment in deployments:
        host = await db.get(OpnsenseHost, deployment.host_id)
        if host and deployment.opnsense_rule_uuid:
            try:
                await opnsense_client.del_rule(host, deployment.opnsense_rule_uuid)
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


@tracked_rollback("rule")
async def revert_deployment(db: AsyncSession, deployment: RuleDeployment) -> bool:
    """Retryable rollback. Keep the original payload on failures."""
    host = await db.get(OpnsenseHost, deployment.host_id)
    if host is None:
        await db.delete(deployment)
        return True
    if is_gone(deployment):
        await db.delete(deployment)
        return True
    held, ordered = is_held_back(deployment), is_order_held(deployment)
    try:
        if deployment.previous_payload is None:
            if deployment.opnsense_rule_uuid:
                await opnsense_client.del_rule(host, deployment.opnsense_rule_uuid)
                with releasing({deployment.id}):
                    await opnsense_client.apply(host)
            await db.delete(deployment)
        else:
            # A category that has gone from the firewall since is left out (a label never fails a rollback) and named in the message.
            target, note = rule_family.loadable(deployment.previous_payload)
            wire, missing = await category_wire.wire_payload(db, host, target, lenient=True)
            await set_existing_rule(host, deployment.opnsense_rule_uuid, wire)
            with releasing({deployment.id}):
                await opnsense_client.apply(host)
            deployment.last_payload = target
            deployment.status = "reverted"
            deployment.message = _rollback_message(missing, note)
            deployment.revert_deadline = None
        return True
    except OpnsenseAPIError as exc:
        deployment.status = "revert_failed"
        deployment.message = _failure_message(held, exc, ordered=ordered)
        deployment.revert_deadline = None
        return False


def _rollback_message(missing: list[str], note: str | None) -> str | None:
    """What a successful rollback has to say: switched off instead of restored as it was, categories left out. Sentences are translated one by one."""
    left_out = f"Zurückgenommen ohne die Kategorie {', '.join(missing)} (nicht mehr auf der Firewall)" if missing else None
    return " ".join(filter(None, (note, left_out))) or None


def _failure_message(held: bool, exc: Exception, *, ordered: bool = False) -> str:
    """A rollback that fails on a held-back change keeps the mark: the change is still in the configuration."""
    if ordered and not isinstance(exc, RuleGone):
        return f"{HELD_PREFIX}{HELD_ORDER}"
    return f"{HELD_PREFIX}{exc}" if held and not str(exc).startswith(HELD_PREFIX) else str(exc)


async def held_back_on(db: AsyncSession, host_id) -> list[RuleDeployment]:
    rows = await db.scalars(select(RuleDeployment).where(RuleDeployment.host_id == host_id, RuleDeployment.message.startswith(HELD_PREFIX),
                                                         RuleDeployment.status.in_(("error", "revert_failed"))))
    return list(rows.all())


async def deploy_rules(db: AsyncSession, selected: list[tuple[FirewallRule, list[OpnsenseHost]]], *, recheck: Recheck | None = None) -> None:
    """The push of SEVERAL checked rules as one operation (1.48, bulk rollout): per firewall the rules are written one after the other and
    applied ONCE, the firewalls work at the same time. Every check has run before (``bulk_rule_service``); ``recheck`` is asked when not
    every write of a firewall went through. The order of the hierarchy rules is re-asserted once per firewall."""
    from app.services.policy_hierarchy_deploy_service import reassert_after_managed_change
    jobs: list[HostPush] = []
    pushed: list[tuple[FirewallRule, OpnsenseHost, Any]] = []       # the finished row, or the job whose row it will be
    for rule, hosts in selected:
        for host in hosts:
            planned = await _plan_host(db, rule, host)
            if isinstance(planned, HostPush):
                jobs.append(planned)
            pushed.append((rule, host, planned))

    async def after(rows: dict) -> None:
        await db.flush()
        per_host: dict = {}
        for rule, host, planned in pushed:
            row = rows.get(id(planned)) if isinstance(planned, HostPush) else planned
            if row is None or row.status != "pending":
                continue
            entry = per_host.setdefault(host.id, (host, set(), []))
            entry[1].add(_build_payload(rule, host)["interface"])
            entry[2].append(row)
        for host, interfaces, pending in per_host.values():
            try:
                await reassert_after_managed_change(db, host, interfaces)
            except OpnsenseAPIError as exc:
                for row in pending:
                    row.status = "error"
                    row.message = f"Regel wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: {exc}"
                    # The change is live: keep the revert deadline so an unconfirmed result is still undone.
        await db.commit()

    if not jobs:
        await after({})
        return
    async with push_jobs(db, jobs, recheck=recheck) as rows:
        await after(rows)
