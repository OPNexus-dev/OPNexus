"""Would this rule cut OPNexus (or an admin) off the firewall? (checked before the push, R11)

The rule's part of the management check: it describes the firewall's picture before and after the rule is deployed
(the draft sits where it would land, like the overlap check). The question itself and everything it shares with the
other write paths is in ``management_guard``. Nothing is written to a firewall.
"""
from __future__ import annotations

import copy
import logging
import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.models.rule import FirewallRule
from app.services.opnsense_client import OpnsenseAPIError
from app.services import management_guard, nat_management_guard, variables_service
from app.services.alias_deploy_service import _build_payload as _alias_payload, holds_definition, uses_site_variables
from app.services.one_to_one_deploy_service import _build_payload as _one_to_one_payload
from app.services.npt_deploy_service import _build_payload as _npt_payload
from app.services.port_forward_deploy_service import _build_payload as _port_forward_payload
from app.services.outbound_nat_deploy_service import _build_payload as _outbound_nat_payload
from app.services.rule_analysis import context as ctx_mod, coverage
from app.services.rule_analysis.engine import SURE, UNKNOWN, Verdicts
from app.services.rule_analysis.normalize import normalize
from app.services.policy_hierarchy_deploy_service import _build_payload as _hierarchy_payload
from app.services.rule_deploy_service import _build_payload, moves_to_top
from app.services.rule_overlap_service import DRAFT_UUID, _new_sort_order, _row_from_payload, _tail

logger = logging.getLogger(__name__)


def _make_room(rows: list[dict], sort_order: str) -> None:
    """Two rules that both go to the front would get the same number, and the order between equal numbers is not the order they are written
    in: the one written later is in front, so the others move back by one."""
    head, _, tail = sort_order.partition(".")
    group = [r for r in rows if str(r.get("sort_order") or "").partition(".")[0] == head and _tail(r) is not None]
    if any(_tail(r) == int(tail) for r in group):
        for r in group:
            if _tail(r) >= int(tail):
                r["sort_order"] = f"{head}.{_tail(r) + 1:0{len(tail)}d}"


def _apply(rows: list[dict], payload: dict, deployed_uuid: str | None, ctx: ctx_mod.Context, draft_uuid: str,
           moves: bool = False) -> tuple[list[dict], bool]:
    """The rule list after this rule is deployed: the draft takes the place of the deployed copy, or the end/front of
    its group when it is new or the deploy moves it there (``moves``). Returns the new list and whether it replaced a deployed copy."""
    existing = next((r for r in rows if deployed_uuid and str(r.get("uuid", "")).lower() == deployed_uuid.lower()), None)
    in_place = existing is not None and _tail(existing) is not None
    if in_place:
        rows = [r for r in rows if r is not existing]
    if in_place and not moves:
        sort_order = str(existing["sort_order"])
    else:
        sort_order = _new_sort_order(rows, payload, ctx)
        if payload.get("placement") == "top":
            _make_room(rows, sort_order)
    return [*rows, _row_from_payload(payload, sort_order, draft_uuid)], in_place


_BLOCK_ACTIONS = ("block", "reject")


def _action_of(rows: list[dict], deployed_uuid: str | None) -> str | None:
    """The action of the deployed copy of the rule in the firewall's rule list (None: not there)."""
    row = next((r for r in rows if deployed_uuid and str(r.get("uuid", "")).lower() == deployed_uuid.lower()), None)
    return str(row.get("action") or "").lower() if row else None


def _mark_drafts(after) -> None:
    for rule in after:
        if rule.uuid.startswith(DRAFT_UUID):
            rule.loaded, rule.pf_numbers = None, []   # not deployed (yet): nothing is "sure" about its position


def _draft(number: int, total: int) -> str:
    return DRAFT_UUID if total == 1 else f"{DRAFT_UUID}-{number}"


def _scenario(steps: list[tuple[dict, str | None]], ctx: ctx_mod.Context) -> management_guard.Scenario:
    """The picture before and after deploying ``steps`` (payload, uuid of the deployed copy[, the deploy moves it]) one after the other."""
    before_rows = copy.deepcopy(ctx.rows)
    rows, can_only_add = copy.deepcopy(ctx.rows), True
    for number, (payload, deployed_uuid, *moves) in enumerate(steps):
        before_action = _action_of(rows, deployed_uuid)
        rows, in_place = _apply(rows, payload, deployed_uuid, ctx, _draft(number, len(steps)), any(moves))
        # A new pass rule cannot take away a pass; only a blocking rule or the change of an existing one can. Switching a blocking rule
        # off (it stays a blocking rule, only ``enabled`` goes to 0: the expiry of a block, DESIGN-CAPACITY-LIFECYCLE B4.7) only adds permission too.
        adds_only = (payload.get("action") == "pass" and not in_place) or (
            in_place and payload.get("enabled") == "0" and payload.get("action") in _BLOCK_ACTIONS and before_action in _BLOCK_ACTIONS)
        can_only_add = can_only_add and adds_only
    return management_guard.Scenario(before=replace(ctx, rows=before_rows), after=replace(ctx, rows=rows),
                                     adjust=_mark_drafts, cannot_block=can_only_add)


def _payload_or_none(rule, host: OpnsenseHost, build=_build_payload) -> dict | None:
    try:
        return build(rule, host)
    except variables_service.MissingVariables:
        return None


def _live_uuid(deployment) -> str | None:
    """The rule's uuid on the firewall: rules and hierarchy rules keep it in differently named columns."""
    for column in ("opnsense_rule_uuid", "opnsense_policy_hierarchy_uuid", "opnsense_port_forward_uuid", "opnsense_one_to_one_uuid", "opnsense_npt_uuid"):
        if getattr(deployment, column, None):
            return getattr(deployment, column)
    return None


def _deployment(rule, host: OpnsenseHost):
    """The deployment row of ``rule`` on ``host`` that has a rule on the firewall, else any."""
    there = [d for d in rule.deployments if d.host_id == host.id]
    return next((d for d in there if _live_uuid(d)), there[0] if there else None)


def _deployed_uuid(rule, host: OpnsenseHost) -> str | None:
    return next((u for d in rule.deployments if d.host_id == host.id and (u := _live_uuid(d))), None)


def _step(rule, host: OpnsenseHost, payload: dict) -> tuple[dict, str | None, bool]:
    return payload, _deployed_uuid(rule, host), moves_to_top(payload, _deployment(rule, host))


def _rollback_payload(deployment) -> dict | None:
    """What a rollback of the push writes back (``deploy_flow._record_intent``); None: the rule was not there, a rollback deletes it."""
    if deployment is None:
        return None
    armed = deployment.status == "pending" or (deployment.status == "error" and deployment.revert_deadline is not None)
    return deployment.previous_payload if armed else deployment.last_payload


def _rollback_step(rule, host: OpnsenseHost, step: tuple) -> tuple[dict, str, bool] | None:
    """For a deployed rule that the deploy moves to the top: the state a rollback leaves. It restores the old content but not the old
    place, so the OLD content at the top must not cut off the way either."""
    _, uuid_, moves = step
    old = _rollback_payload(_deployment(rule, host)) if moves and uuid_ else None
    return ({**old, "placement": "top"}, uuid_, True) if old else None


# ── The order of the hierarchy rules, which a deploy re-asserts (review J1-J4) ────────────────────────────────
# A deploy writes and applies, THEN moves the inherited hierarchy rules into their order and applies again (hierarchy rules:
# ``_deploy_to_host``; rules, aliases and NAT: ``reassert_after_managed_change``). Three states can cut off the way, each one
# for good, because the rollback travels over the same way: (1) the change where it is written, (2) the re-ordered list,
# (3) the re-ordered list after a rollback, which restores content and moves nothing back. (1) is the normal question of each
# kind; (2) and (3) are asked here, from the same reading, only where the order actually moves something.

# The deploy puts the last rolled-out state back on a firewall that was changed by hand (``checked_deploy.reassert_checked``):
# it writes although the central object is unchanged, and its rollback restores what the firewall has now.
REASSERTING: ContextVar[bool] = ContextVar("reasserting_a_hand_change", default=False)


_REORDERS: ContextVar[bool] = ContextVar("deploy_reorders_the_hierarchy", default=True)


@contextmanager
def without_reorder():
    """For a push that does not re-assert the order of the hierarchy rules (``deploy_rule(reassert_hierarchy=False)``)."""
    token = _REORDERS.set(False)
    try:
        yield
    finally:
        _REORDERS.reset(token)


def _writes(deployment, payload: dict) -> bool:
    """False: the same as deployed and confirmed. Such a deploy writes nothing, so it orders nothing either."""
    return REASSERTING.get() or not (
        deployment is not None and deployment.status in ("success", "reverted") and deployment.last_payload == payload)


async def _orders(db: AsyncSession, host: OpnsenseHost, interfaces: set[str] | None, draft: tuple | None = None) -> list[dict]:
    """The hierarchy order the deploy will re-assert, per interface (``interfaces`` None: every inherited one, as an alias deploy does).
    Empty for a firewall without hierarchy rules: nothing more is asked there."""
    from app.services.policy_hierarchy_deploy_service import desired_order, inherited_interfaces
    if draft is None and host.policy_hierarchy_group_id is None:
        return []
    if interfaces is None:
        interfaces = await inherited_interfaces(db, host)
    orders = [await desired_order(db, host, interface, draft) for interface in sorted(i for i in interfaces if i)]
    return [o for o in orders if o["pre"] or o["post"]]


async def _asked(db: AsyncSession, host: OpnsenseHost, build, *, fresh: bool, contexts: dict | None = None) -> tuple[dict, ctx_mod.Context | None]:
    """``management_guard.assess``, and the reading it used (None: not readable)."""
    read: dict = {}

    def seen(ctx):
        read["ctx"] = ctx
        return build(ctx)

    result = await management_guard.assess(db, host, seen, fresh=fresh, **_given(contexts, host))
    return result, read.get("ctx")


def _live_order(rows: list[dict]) -> list[str]:
    ordered = sorted((r for r in rows if _tail(r) is not None), key=lambda r: (str(r["sort_order"]).partition(".")[0], _tail(r)))
    return [str(r.get("uuid", "")).lower() for r in ordered]


async def _after_reorder(db: AsyncSession, host: OpnsenseHost, result: dict, ctx: ctx_mod.Context | None, orders: list[dict],
                         changed=lambda ctx: ctx, rolled_back=None) -> dict:
    """``result`` merged with the answers for states (2) and (3). ``changed(ctx)``: the picture with the change in place;
    ``rolled_back(ctx, rows)``: the picture after a rollback, ``rows`` being the re-ordered list (None: nothing of it is in the filter)."""
    if not orders or ctx is None:
        return result
    new = changed(ctx)
    rows = _reordered(new.rows, orders)
    if _live_order(rows) == _live_order(new.rows):
        return result
    pictures = [replace(new, rows=rows)]
    if REASSERTING.get():
        pictures.append(replace(ctx, rows=_reordered(ctx.rows, orders)))
    elif rolled_back is not None:
        pictures.append(rolled_back(ctx, rows))
    for after in pictures:
        # Rules move: what pf has loaded is the OLD order, so neither side uses it (see ``_move_scenario``).
        result = management_guard.merge(result, await management_guard.assess(
            db, host, lambda c, a=after: management_guard.Scenario(
                before=replace(c, rows=copy.deepcopy(c.rows), pf=None), after=replace(a, pf=None), adjust=_mark_drafts), context=ctx))
    return result


async def _assess_deploy(db: AsyncSession, host: OpnsenseHost, steps: list, rollback: list, *, fresh: bool, contexts: dict | None = None,
                         orders: list[dict] | None = None, old: list[dict | None] | None = None) -> dict:
    """The picture after the deploy, after a rollback of the rules it moves to the top, and around the re-ordering of the hierarchy
    rules: all from one reading. ``old``: per step, what a rollback writes."""
    result, ctx = await _asked(db, host, lambda c: _scenario(steps, c), fresh=fresh, contexts=contexts)
    if ctx is None:
        return result
    if rollback:
        # A rule that is not on the firewall any more is not rolled back.
        result = management_guard.merge(result, await management_guard.assess(
            db, host, lambda c: _scenario([s for s in rollback if _action_of(c.rows, s[1]) is not None], c), context=ctx))

    def rolled_back(c, rows):
        back = {_draft(n, len(steps)): (payload if _action_of(c.rows, steps[n][1]) is not None else None)
                for n, payload in enumerate(old)}
        out = []
        for row in rows:
            if row.get("uuid") not in back:
                out.append(row)
            elif back[row["uuid"]]:
                out.append(_row_from_payload(back[row["uuid"]], row["sort_order"], row["uuid"]))
        return replace(c, rows=out)

    return await _after_reorder(db, host, result, ctx, orders or [], lambda c: _scenario(steps, c).after, rolled_back)


def _given(contexts: dict | None, host: OpnsenseHost) -> dict:
    """The picture of ``host`` to judge instead of reading one, when the caller has it (``management_guard.assess``)."""
    return {"context": contexts[host.id]} if contexts and host.id in contexts else {}


async def _assess_rules(db: AsyncSession, host: OpnsenseHost, pairs: list[tuple[FirewallRule, dict]], *, fresh: bool,
                        contexts: dict | None = None) -> dict:
    """The central rules of one operation on one firewall, (rule, payload) in the order they are written."""
    steps = [_step(rule, host, payload) for rule, payload in pairs]
    rows = [_deployment(rule, host) for rule, _ in pairs]
    rollback = [back for (rule, _), step in zip(pairs, steps) if (back := _rollback_step(rule, host, step))]
    written = {payload.get("interface") for (_, payload), row in zip(pairs, rows) if _writes(row, payload)}
    orders = await _orders(db, host, written) if _REORDERS.get() and written else []
    return await _assess_deploy(db, host, steps, rollback, fresh=fresh, contexts=contexts, orders=orders,
                                old=[_rollback_payload(row) for row in rows])


async def check_rule(db: AsyncSession, rule: FirewallRule, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    results = []
    for host in hosts:
        payload = _payload_or_none(rule, host)
        if payload is None:
            results.append(management_guard.skipped(host))
            continue
        results.append(await _assess_rules(db, host, [(rule, payload)], fresh=fresh))
    return management_guard.combine(results)


async def check_rules(db: AsyncSession, rules: list[tuple[FirewallRule, list[OpnsenseHost]]], *, fresh: bool = False,
                      contexts: dict | None = None) -> dict:
    """All of them together (bulk deploy, R12 L-b): per host, the rules that target it are applied to the firewall's
    picture one after the other, in the order given, like the bulk deploy writes them. Every rule on its own can look
    harmless and still be a problem in combination (an allow rule switched off, a block rule behind it)."""
    per_host: dict[str, tuple[OpnsenseHost, list]] = {}
    for rule, hosts in rules:
        for host in hosts:
            payload = _payload_or_none(rule, host)
            if payload is not None:
                per_host.setdefault(str(host.id), (host, []))[1].append((rule, payload))
    results = [await _assess_rules(db, host, pairs, fresh=fresh, contexts=contexts) for host, pairs in per_host.values()]
    return management_guard.combine(results)


# ── Taking a rule off a firewall (R12, G2) ───────────────────────────────────────────────────────────────────
# Removing a rule from a firewall (one target, or every target when the central rule is deleted) cannot be taken back
# by the automatic revert: gone is gone. So the same question is asked before it happens: does a management packet
# that passes today get blocked once the rule is no longer there (a default-deny behind it, a later block rule)?

def _removal_scenario(uuids: set[str], ctx: ctx_mod.Context) -> management_guard.Scenario:
    gone = {u.lower() for u in uuids}
    rows = copy.deepcopy(ctx.rows)
    return management_guard.Scenario(
        before=replace(ctx, rows=rows),
        after=replace(ctx, rows=[r for r in copy.deepcopy(rows) if str(r.get("uuid", "")).lower() not in gone]))


async def check_removal(db: AsyncSession, rule, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    """What happens on each of ``hosts`` when this rule's deployed copy is removed (hosts it was never deployed to are left out)."""
    results = []
    for host in hosts:
        uuid_ = _deployed_uuid(rule, host)
        if uuid_ is None:
            continue
        results.append(await management_guard.assess(db, host, lambda ctx, u=uuid_: _removal_scenario({u}, ctx), fresh=fresh))
    return management_guard.combine(results)


async def check_removals(db: AsyncSession, rules, host: OpnsenseHost, *, fresh: bool = False, contexts: dict | None = None) -> dict:
    """What happens on ``host`` when the deployed copies of ALL these rules go away together. One question, not one per rule: two rules that
    each cover for the other pass the check one by one and still cut the way in when both are gone (a delete cannot be rolled back)."""
    uuids = {u for rule in rules if (u := _deployed_uuid(rule, host))}
    if not uuids:
        return management_guard.combine([])
    return management_guard.combine([await management_guard.assess(db, host, lambda ctx: _removal_scenario(uuids, ctx), fresh=fresh,
                                                              **_given(contexts, host))])


# ── Moving a rule (R12, G3) ──────────────────────────────────────────────────────────────────────────────────
# A move is live at once (on probation, see rule_order_service) and its way back needs the management path too.
# The order inside a priority group is the order of the numbers behind the dot of ``sort_order``; moving a rule hands the
# same set of numbers to the rules in their new order, so nothing outside the group changes.

def _moved_rows(rows: list[dict], rule_uuid: str, before_uuid: str | None) -> list[dict]:
    rows = copy.deepcopy(rows)
    own = next((r for r in rows if str(r.get("uuid", "")).lower() == rule_uuid.lower()), None)
    head = str((own or {}).get("sort_order") or "").partition(".")[0]
    group = sorted((r for r in rows if _tail(r) is not None and str(r.get("sort_order")).partition(".")[0] == head), key=_tail)
    if own is None or own not in group:
        raise ValueError("rule not in an ordered group")
    width = len(str(own["sort_order"]).partition(".")[2])
    tails = [_tail(r) for r in group]
    order = [r for r in group if r is not own]
    target = next((i for i, r in enumerate(order) if before_uuid and str(r.get("uuid", "")).lower() == before_uuid.lower()), None)
    if before_uuid and target is None:
        raise ValueError("target not in the group")
    order.insert(len(order) if target is None else target, own)
    for tail, row in zip(tails, order):
        row["sort_order"] = f"{head}.{tail:0{width}d}"
    return rows


def _move_scenario(rule_uuid: str, before_uuid: str | None, ctx: ctx_mod.Context) -> management_guard.Scenario:
    """Both sides are read from the rule list alone, without what pf has loaded: the loaded order is the OLD order, and
    comparing a new order with it would report an order mismatch that only the simulation causes. Rules pf adds on its
    own (anti-spoofing lines) do not move with a rule and are left out of both sides alike."""
    after_rows = _moved_rows(ctx.rows, rule_uuid, before_uuid)
    return management_guard.Scenario(before=replace(ctx, rows=copy.deepcopy(ctx.rows), pf=None), after=replace(ctx, rows=after_rows, pf=None))


async def check_move(db: AsyncSession, host: OpnsenseHost, rule_uuid: str, before_uuid: str | None, *, fresh: bool = False) -> dict:
    return await management_guard.assess(db, host, lambda ctx: _move_scenario(rule_uuid, before_uuid, ctx), fresh=fresh)


# ── Hierarchy rules (R12, G4) ────────────────────────────────────────────────────────────────────────────────
# A hierarchy rule is a filter rule like any other; the group's "pre" rulebase is kept in front of the local rules and
# "post" behind them (reassert_ordering), so that is where the draft lands in the picture.

async def check_hierarchy_rule(db: AsyncSession, rule, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    """The deploy writes the rule where it is (a new one at the end) and then puts the hierarchy rules of its interface into their
    order, the draft in its slot (see ``_after_reorder``)."""
    results = []
    for host in hosts:
        payload = _payload_or_none(rule, host, _hierarchy_payload)
        if payload is None:
            results.append(management_guard.skipped(host))
            continue
        row = _deployment(rule, host)
        orders = await _orders(db, host, {payload["interface"]}, (rule.id, DRAFT_UUID)) if _writes(row, payload) else []
        results.append(await _assess_deploy(db, host, [(payload, _deployed_uuid(rule, host))], [], fresh=fresh, orders=orders,
                                            old=[_rollback_payload(row)]))
    return management_guard.combine(results)


# ── Reasserting the order of a group (R12, G4) ───────────────────────────────────────────────────────────────
# "Reassert ordering" moves the group's deployed rules back in front of (pre) and behind (post) the local rules of their
# priority group, one move at a time and with no way back of its own. The picture after is the live list with exactly that order.

def _reordered(rows: list[dict], orders: list[dict[str, list[str]]]) -> list[dict]:
    rows = copy.deepcopy(rows)
    for desired in orders:
        pre, post = [u.lower() for u in desired["pre"]], [u.lower() for u in desired["post"]]
        managed = set(pre) | set(post)
        heads = {str(r.get("sort_order") or "").partition(".")[0] for r in rows
                 if str(r.get("uuid", "")).lower() in managed and _tail(r) is not None}
        for head in heads:
            group = sorted((r for r in rows if _tail(r) is not None and str(r.get("sort_order")).partition(".")[0] == head
                            and not r.get("legacy")), key=_tail)
            by_uuid = {str(r.get("uuid", "")).lower(): r for r in group}
            others = [r for r in group if str(r.get("uuid", "")).lower() not in managed]
            target = [by_uuid[u] for u in pre if u in by_uuid] + others + [by_uuid[u] for u in post if u in by_uuid]
            width = len(str(group[0]["sort_order"]).partition(".")[2])
            for tail, row in zip([_tail(r) for r in group], target):
                row["sort_order"] = f"{head}.{tail:0{width}d}"
    return rows


def _reassert_scenario(orders: list[dict[str, list[str]]], ctx: ctx_mod.Context) -> management_guard.Scenario:
    return management_guard.Scenario(before=replace(ctx, rows=copy.deepcopy(ctx.rows), pf=None),
                                     after=replace(ctx, rows=_reordered(ctx.rows, orders), pf=None))


async def check_reassert(db: AsyncSession, targets: list[tuple[OpnsenseHost, list[str]]], *, fresh: bool = False) -> dict:
    """``targets``: [(firewall, interfaces)] as ``reassert_targets`` gives them."""
    from app.services.policy_hierarchy_deploy_service import desired_order
    results = []
    for host, interfaces in targets:
        orders = [await desired_order(db, host, interface) for interface in interfaces]
        if not any(o["pre"] or o["post"] for o in orders):
            continue
        results.append(await management_guard.assess(db, host, lambda ctx, o=orders: _reassert_scenario(o, ctx), fresh=fresh))
    return management_guard.combine(results)


# ── Aliases (R12, G6) ────────────────────────────────────────────────────────────────────────────────────────
# Changing an alias changes every rule that names it, also rules OPNexus does not manage: a management source that
# leaves the alias a pass rule uses is locked out. The question is the same, only that the "after" picture is the alias
# with its new content. What pf says about table membership is left out on both sides (it describes the OLD content);
# both sides resolve the alias from its content, so the comparison is fair. Content that cannot be resolved without pf
# (URL tables, GeoIP, dynamic names) shows up as "unknown", never as a sure finding.

_ALIAS_FIELDS = ("source_net", "destination_net", "source_port", "destination_port")


def _names_in(value) -> set[str]:
    return {part.strip().lstrip("!") for part in re.split(r"[\s,]+", str(value or "")) if part.strip()}


def _affected_aliases(name: str, aliases: dict[str, dict]) -> set[str]:
    """The alias and every alias that (directly or through others) contains it."""
    affected = {name}
    changed = True
    while changed:
        changed = False
        for other, row in aliases.items():
            if other not in affected and _names_in((row.get("content") or "").replace("\n", ",")) & affected:
                affected.add(other)
                changed = True
    return affected


def _alias_scenario(payload: dict, ctx: ctx_mod.Context) -> management_guard.Scenario:
    name = str(payload.get("name") or "")
    before = replace(ctx, refs={})
    affected = _affected_aliases(name, ctx.aliases)
    used = any(_names_in(row.get(field)) & affected for row in ctx.rows for field in _ALIAS_FIELDS)
    row = {**ctx.aliases.get(name, {}), "name": name, "type": payload.get("type") or ctx.aliases.get(name, {}).get("type", ""),
           "content": payload.get("content") if str(payload.get("enabled", "1")) == "1" else ""}
    after = replace(ctx, aliases={**ctx.aliases, name: row}, refs={})
    # No rule on this firewall names the alias (nor an alias that holds it): nothing it does can matter here.
    return management_guard.Scenario(before=before, after=after, cannot_block=not used)


async def check_alias(db: AsyncSession, alias, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    results = []
    for host in hosts:
        payload = _payload_or_none(alias, host, _alias_payload)
        if payload is None:
            results.append(management_guard.skipped(host))
            continue
        result, ctx = await _asked(db, host, lambda c, p=payload: _alias_scenario(p, c), fresh=fresh)
        # An alias with site variables that the firewall no longer holds is written too, although the record says "unchanged".
        by_hand = ctx is not None and uses_site_variables(alias) and not holds_definition(alias, host, list(ctx.aliases.values()))
        orders = await _orders(db, host, None) if by_hand or _writes(_deployment(alias, host), payload) else []
        # A rollback restores the alias (the content read now) and leaves the rules where the re-ordering put them.
        results.append(await _after_reorder(db, host, result, ctx, orders, lambda c, p=payload: _alias_scenario(p, c).after,
                                            lambda c, rows: replace(c, rows=rows, refs={})))
    return management_guard.combine(results)


# ── Destination NAT (R12, G7 and G8) ─────────────────────────────────────────────────────────────────────────

async def _check_nat(db: AsyncSession, entity, hosts: list[OpnsenseHost], build, scenario, *, fresh: bool) -> dict:
    results = []
    for host in hosts:
        payload = _payload_or_none(entity, host, build)
        if payload is None:
            results.append(management_guard.skipped(host))
            continue
        existing = _deployed_uuid(entity, host)
        result, ctx = await _asked(db, host, lambda c, p=payload, u=existing: scenario(p, u, c), fresh=fresh)
        results.append(await _after_reorder(db, host, result, ctx, await _nat_orders(db, host, entity, payload)))
    return management_guard.combine(results)


async def _nat_orders(db: AsyncSession, host: OpnsenseHost, entity, payload: dict) -> list[dict]:
    """A NAT deploy re-asserts the hierarchy order of its interface; the NAT entry itself is no part of the filter."""
    return await _orders(db, host, {payload.get("interface")}) if _writes(_deployment(entity, host), payload) else []


async def check_port_forward(db: AsyncSession, rule, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    return await _check_nat(db, rule, hosts, _port_forward_payload, nat_management_guard.port_forward_scenario, fresh=fresh)


async def check_one_to_one(db: AsyncSession, rule, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    return await _check_nat(db, rule, hosts, _one_to_one_payload, nat_management_guard.one_to_one_scenario, fresh=fresh)


async def check_npt(db: AsyncSession, rule, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    """NPTv6 (1.47, B-6): a prefix translation takes the packets for the EXTERNAL prefix of its interface away from the firewall's own address
    (nat_management_guard.npt_scenario). Needs the rules that are on the firewall now, so they are read here (one extra GET per firewall)."""
    from app.services import npt_service
    results = []
    for host in hosts:
        payload = _payload_or_none(rule, host, _npt_payload)
        if payload is None:
            results.append(management_guard.skipped(host))
            continue
        try:
            live = await npt_service.list_rules(host)
        except OpnsenseAPIError:
            live = None      # the version has no NPTv6 or the list cannot be read: "unknown", never a sure finding
        existing = _deployed_uuid(rule, host)
        result, ctx = await _asked(db, host, lambda c, p=payload, u=existing, rows=live: nat_management_guard.npt_scenario(p, u, rows, c), fresh=fresh)
        results.append(await _after_reorder(db, host, result, ctx, await _nat_orders(db, host, rule, payload)))
    return management_guard.combine(results)


async def check_outbound_nat(db: AsyncSession, rule, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    """An outbound NAT rule cannot take the way in away, but its deploy re-asserts the hierarchy order like every other: only that is
    asked, and nothing is read from a firewall where it does not apply."""
    results = []
    for host in hosts:
        payload = _payload_or_none(rule, host, _outbound_nat_payload)
        orders = [] if payload is None else await _nat_orders(db, host, rule, payload)
        if not orders:
            results.append(management_guard.skipped(host) if payload is None else management_guard.new_result(host))
            continue
        result, ctx = await _asked(db, host, lambda c: management_guard.Scenario(before=c, after=c, cannot_block=True), fresh=fresh)
        results.append(await _after_reorder(db, host, result, ctx, orders))
    return management_guard.combine(results)


# ── A whole set-up at once (R20, G-BP) ───────────────────────────────────────────────────────────────────────────
# A blueprint puts aliases, destination NAT, rules and hierarchy rules on a new firewall in one go. Each object on its own can look
# harmless (an alias nobody uses, a block rule that names an alias which does not exist yet) and still lock the management path out
# together. So the question is asked ONCE about the end state: the existing builders are chained, each one applied to the picture the
# one before it left (aliases, then the destination NAT entries, the rules in the order they are pushed). The result has the usual
# shape; it is an additional check, every single push is still checked on its own, fresh.

@dataclass
class BundlePlan:
    """What a set-up would put on one firewall, as the payloads OPNexus would send, each list in the order it is pushed.

    ``rules`` holds the ordinary rules and then the hierarchy rules; a payload with ``"placement": "top"`` goes in front of its
    group, the others behind it (the same convention as a single deploy, so the simulated order is the order the run produces)."""
    aliases: list[dict] = field(default_factory=list)
    port_forwards: list[dict] = field(default_factory=list)
    one_to_ones: list[dict] = field(default_factory=list)
    rules: list[dict] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.aliases or self.port_forwards or self.one_to_ones or self.rules)


def _bundle_verdict(after: ctx_mod.Context, adjust, *, forwards: bool, binat: bool):
    """The verdict of a packet with destination NAT in the picture: NAT decides first (a redirect takes the packet away from the
    firewall), then the filter rules. What the NAT lists cannot settle makes a "pass" an "unknown", never a "block"."""
    cache: dict[int, Verdicts] = {}

    def rules_of(ctx: ctx_mod.Context):
        if id(ctx) not in cache:
            rules, _ = normalize(ctx)
            if ctx is after and adjust is not None:
                adjust(rules)
            cache[id(ctx)] = Verdicts(rules, ctx)
        return cache[id(ctx)]

    def verdict(ctx: ctx_mod.Context, q, iface: str) -> tuple[str | None, str]:
        unclear = False
        for wanted, ask in ((forwards, nat_management_guard.forward_verdict), (binat, nat_management_guard.one_to_one_verdict)):
            if not wanted:
                continue
            nat, _ = ask(ctx, q, iface)
            if nat == "redirect":
                return nat, SURE
            unclear = unclear or nat is None
        action, confidence, _ = rules_of(ctx).leg(q, "in", iface)
        if unclear and action == "pass":
            return None, UNKNOWN
        return action, confidence
    return verdict


def _bundle_scenario(plan: BundlePlan, ctx: ctx_mod.Context) -> management_guard.Scenario:
    if plan.rules:
        base = _scenario([(payload, None) for payload in plan.rules], ctx)
        before, after, adjust, cannot_block = base.before, base.after, base.adjust, base.cannot_block
    else:
        before, after, adjust, cannot_block = replace(ctx, rows=copy.deepcopy(ctx.rows)), replace(ctx, rows=copy.deepcopy(ctx.rows)), None, True
    for payload in plan.aliases:
        step = _alias_scenario(payload, after)       # asked against the picture that already holds the new rules
        after, cannot_block = step.after, cannot_block and step.cannot_block
    if plan.aliases:
        before = replace(before, refs={})            # what pf says about table membership describes the OLD content: left out on both sides
    for payload in plan.port_forwards:
        after = nat_management_guard.port_forward_scenario(payload, None, after).after
    for payload in plan.one_to_ones:
        after = nat_management_guard.one_to_one_scenario(payload, None, after).after
    nat = bool(plan.port_forwards or plan.one_to_ones)
    scenario = management_guard.Scenario(before=before, after=after, adjust=adjust, cannot_block=cannot_block and not nat)
    if nat:
        scenario.verdict = _bundle_verdict(after, adjust, forwards=bool(plan.port_forwards), binat=bool(plan.one_to_ones))
        scenario.unreadable = (bool(plan.port_forwards) and ctx.port_forwards is None) or (bool(plan.one_to_ones) and ctx.one_to_one is None)
    return scenario


async def check_bundle(db: AsyncSession, host: OpnsenseHost, plan: BundlePlan, *, fresh: bool = False) -> dict:
    """Would the finished set-up (everything in ``plan`` together) cut OPNexus or an admin off ``host``? Same answer shape as the
    single checks (``management_guard.combine``). An empty plan has nothing to lose."""
    if plan.empty:
        return management_guard.combine([management_guard.new_result(host)])
    return management_guard.combine([await management_guard.assess(db, host, lambda ctx: _bundle_scenario(plan, ctx), fresh=fresh)])


async def bundle_overlaps(db: AsyncSession, host: OpnsenseHost, plan: BundlePlan, *, fresh: bool = False) -> list[dict]:
    """The rules of the plan that something already on the firewall (not part of the plan) makes pointless: the typical case is a
    block rule behind "Default allow LAN to any". ``index`` is the position in ``plan.rules``. A hint only: where a new rule lands
    is OPNsense's decision, so no finding is ever "sure". An unreadable firewall gives no hints."""
    if not plan.rules:
        return []
    try:
        ctx = await ctx_mod.load_context(host, use_cache=not fresh)
        scenario = _bundle_scenario(plan, ctx)
        rules, notes = normalize(scenario.after)
        if scenario.adjust is not None:
            scenario.adjust(rules)
        overlaps = coverage.analyse(rules, scenario.after, order_guessed=coverage.order_doubtful(notes))
    except Exception as exc:  # noqa: BLE001 - a hint must never fail the preview
        logger.info("Overlap check of the set-up on %s not possible: %s", host.name, exc)
        return []
    found = []
    for overlap in overlaps:
        if not overlap.rule.uuid.startswith(DRAFT_UUID) or overlap.by.uuid.startswith(DRAFT_UUID):
            continue
        suffix = overlap.rule.uuid[len(DRAFT_UUID) + 1:]
        found.append({"index": int(suffix) if suffix.isdigit() else 0, "kind": overlap.kind,
                      "confidence": coverage.weakest(overlap.confidence, coverage.PROBABLE) or coverage.PROBABLE,
                      "by": {"uuid": overlap.by.uuid, "description": overlap.by.description, "automatic": bool(overlap.by.automatic)}})
    return sorted(found, key=lambda f: f["index"])
