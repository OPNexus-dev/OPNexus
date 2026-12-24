"""Would this rule cut OPNexus (or an admin) off the firewall? (checked before the push, R11)

The rule's part of the management check: it describes the firewall's picture before and after the rule is deployed
(the draft sits where it would land, like the overlap check). The question itself and everything it shares with the
other write paths is in ``management_guard``. Nothing is written to a firewall.
"""
from __future__ import annotations

import copy
import logging
import re
from dataclasses import dataclass, field, replace

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.models.rule import FirewallRule
from app.services.opnsense_client import OpnsenseAPIError
from app.services import management_guard, nat_management_guard, variables_service
from app.services.alias_deploy_service import _build_payload as _alias_payload
from app.services.one_to_one_deploy_service import _build_payload as _one_to_one_payload
from app.services.npt_deploy_service import _build_payload as _npt_payload
from app.services.port_forward_deploy_service import _build_payload as _port_forward_payload
from app.services.rule_analysis import context as ctx_mod, coverage
from app.services.rule_analysis.engine import SURE, UNKNOWN, eval_leg
from app.services.rule_analysis.normalize import normalize
from app.services.policy_hierarchy_deploy_service import _build_payload as _hierarchy_payload
from app.services.rule_deploy_service import _build_payload
from app.services.rule_overlap_service import DRAFT_UUID, _new_sort_order, _row_from_payload, _tail

logger = logging.getLogger(__name__)


def _apply(rows: list[dict], payload: dict, deployed_uuid: str | None, ctx: ctx_mod.Context, draft_uuid: str) -> tuple[list[dict], bool]:
    """The rule list after this rule is deployed: the draft takes the place of the deployed copy, or the end/front of
    its group when it is new. Returns the new list and whether it replaced a deployed copy."""
    existing = next((r for r in rows if deployed_uuid and str(r.get("uuid", "")).lower() == deployed_uuid.lower()), None)
    in_place = existing is not None and _tail(existing) is not None
    if in_place:
        sort_order = str(existing["sort_order"])
        rows = [r for r in rows if r is not existing]
    else:
        sort_order = _new_sort_order(rows, payload, ctx)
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


def _scenario(steps: list[tuple[dict, str | None]], ctx: ctx_mod.Context) -> management_guard.Scenario:
    """The picture before and after deploying ``steps`` (payload, uuid of the deployed copy) one after the other."""
    before_rows = copy.deepcopy(ctx.rows)
    rows, can_only_add = copy.deepcopy(ctx.rows), True
    for number, (payload, deployed_uuid) in enumerate(steps):
        before_action = _action_of(rows, deployed_uuid)
        rows, in_place = _apply(rows, payload, deployed_uuid, ctx, DRAFT_UUID if len(steps) == 1 else f"{DRAFT_UUID}-{number}")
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


def _deployed_uuid(rule, host: OpnsenseHost) -> str | None:
    return next((u for d in rule.deployments if d.host_id == host.id and (u := _live_uuid(d))), None)


async def check_rule(db: AsyncSession, rule: FirewallRule, hosts: list[OpnsenseHost], *, fresh: bool = False) -> dict:
    results = []
    for host in hosts:
        payload = _payload_or_none(rule, host)
        if payload is None:
            results.append(management_guard.skipped(host))
            continue
        steps = [(payload, _deployed_uuid(rule, host))]
        results.append(await management_guard.assess(db, host, lambda ctx, steps=steps: _scenario(steps, ctx), fresh=fresh))
    return management_guard.combine(results)


async def check_rules(db: AsyncSession, rules: list[tuple[FirewallRule, list[OpnsenseHost]]], *, fresh: bool = False) -> dict:
    """All of them together (bulk deploy, R12 L-b): per host, the rules that target it are applied to the firewall's
    picture one after the other, in the order given, like the bulk deploy writes them. Every rule on its own can look
    harmless and still be a problem in combination (an allow rule switched off, a block rule behind it)."""
    per_host: dict[str, tuple[OpnsenseHost, list[tuple[dict, str | None]]]] = {}
    for rule, hosts in rules:
        for host in hosts:
            payload = _payload_or_none(rule, host)
            if payload is not None:
                per_host.setdefault(str(host.id), (host, []))[1].append((payload, _deployed_uuid(rule, host)))
    results = [await management_guard.assess(db, host, lambda ctx, steps=steps: _scenario(steps, ctx), fresh=fresh)
               for host, steps in per_host.values()]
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


async def check_removals(db: AsyncSession, rules, host: OpnsenseHost, *, fresh: bool = False) -> dict:
    """What happens on ``host`` when the deployed copies of ALL these rules go away together. One question, not one per rule: two rules that
    each cover for the other pass the check one by one and still cut the way in when both are gone (a delete cannot be rolled back)."""
    uuids = {u for rule in rules if (u := _deployed_uuid(rule, host))}
    if not uuids:
        return management_guard.combine([])
    return management_guard.combine([await management_guard.assess(db, host, lambda ctx: _removal_scenario(uuids, ctx), fresh=fresh)])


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
    results = []
    for host in hosts:
        payload = _payload_or_none(rule, host, _hierarchy_payload)
        if payload is None:
            results.append(management_guard.skipped(host))
            continue
        steps = [({**payload, "placement": "top" if rule.rulebase == "pre" else "end"}, _deployed_uuid(rule, host))]
        results.append(await management_guard.assess(db, host, lambda ctx, steps=steps: _scenario(steps, ctx), fresh=fresh))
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
        results.append(await management_guard.assess(db, host, lambda ctx, p=payload: _alias_scenario(p, ctx), fresh=fresh))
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
        results.append(await management_guard.assess(db, host, lambda ctx, p=payload, u=existing: scenario(p, u, ctx), fresh=fresh))
    return management_guard.combine(results)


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
        results.append(await management_guard.assess(
            db, host, lambda ctx, p=payload, u=existing, rows=live: nat_management_guard.npt_scenario(p, u, rows, ctx), fresh=fresh))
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
    cache: dict[int, list] = {}

    def rules_of(ctx: ctx_mod.Context):
        if id(ctx) not in cache:
            rules, _ = normalize(ctx)
            if ctx is after and adjust is not None:
                adjust(rules)
            cache[id(ctx)] = rules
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
        leg = eval_leg(rules_of(ctx), q, ctx, "in", iface)
        if unclear and leg.action == "pass":
            return None, UNKNOWN
        return leg.action, leg.confidence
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
