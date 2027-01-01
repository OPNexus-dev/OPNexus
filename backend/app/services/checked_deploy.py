"""The checked deploy of ONE object: the one write path every caller goes through (R22-0, R20 WP3).

"Deploy this rule / alias / NAT rule / hierarchy rule" is a chain of checks in front of a push. The chain used to be copied into
each of the six routers; now it is written once, here, and the routers (and later the expiry job of the rule lifecycle and the
blueprint run) call it. A caller cannot leave a check out, and the order is the order the routers always had:

    comment duty (rules)  ->  load  ->  preview  ->  R18 approval gate  ->  preview token  ->  an open deployment  ->  target firewalls
    ->  interface roles  ->  outbound NAT mode  ->  interface and alias equality  ->  aliases settled  ->  R19 capacity (aliases)
    ->  R12 management-path guard  ->  comment into the audit context (rules)  ->  push (``deploy_*``: maintenance lock, variables,
    savepoint, push, confirmation window).

Which of these a kind has is stated in its :class:`Kind` and nowhere else.

The R18 gate belongs to the *request*: the route hands it in as ``gate`` and it runs at its place in the chain, right after the
preview the approval is bound to. The callers without a person behind them (the expiry job, a blueprint run) say so with
``origin`` and pass no gate; a request without a gate is refused here, so no route can forget it.

``strict_guard`` makes the R12 guard count a doubtful answer ("unknown") and a firewall that cannot be read as a finding too - for the
callers where nobody is there to acknowledge one. The default is the behaviour of the routers: only a sure finding stops the push.

Nothing here writes to a firewall itself; every write is one of the functions named above. It reads ahead (``_read_ahead``):
the lists the checks are about to ask for, from all firewalls at once, shared for this one operation."""
import asyncio
import functools
import uuid
from dataclasses import dataclass, replace
from typing import Any, Awaitable, Callable, Literal, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.errors import ErrorCode, api_error
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.host import OpnsenseHost
from app.models.one_to_one import OneToOneRule
from app.models.category import CategoryDeployment, FirewallCategory
from app.models.npt import NptDeployment, NptRule
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat import OutboundNatRule
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.policy import DeviceGroup
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.port_forward import PortForwardRule
from app.models.port_forward_deployment import PortForwardDeployment
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.services import alias_content, alias_policy_service, alias_source_check, audit_service, capacity_check, category_policy_service, category_wire, ha_sync_service, management_guard, npt_policy_service, one_to_one_policy_service
from app.services import firewall_twin_service, outbound_nat_policy_service, policy_service, port_forward_policy_service, rule_management_guard_service
from app.services import deploy_flow, interface_service, object_adopt_service, opnsense_client, rule_family, variables_service, write_lock
from app.services.rule_analysis import context as analysis_context
from app.services import alias_deploy_service, npt_deploy_service, one_to_one_deploy_service, outbound_nat_deploy_service, port_forward_deploy_service, rule_deploy_service
from app.services.alias_deploy_service import deploy_alias
from app.services.category_deploy_service import deploy_category
from app.services.opnsense_client import OpnsenseAPIError
from app.services.alias_service import alias_rows, check_alias_consistency, describe_alias_contents, ensure_aliases_settled
from app.services.interface_service import check_interface_consistency, role_targets
from app.services.npt_deploy_service import _build_payload as _npt_payload, deploy_npt
from app.services.one_to_one_deploy_service import _build_payload as _one_to_one_payload, deploy_one_to_one
from app.services.outbound_nat_deploy_service import _build_payload as _outbound_nat_payload, deploy_outbound_nat
from app.services.outbound_nat_mode import require_manual_mode
from app.services.policy_hierarchy_deploy_service import _build_payload as _hierarchy_payload, deploy_hierarchy_rule
from app.services.policy_hierarchy_service import effective_hosts as hierarchy_effective_hosts, preview as hierarchy_preview
from app.services.policy_hierarchy_target_service import hydrate_hierarchy_targets
from app.services.policy_service import effective_hosts, policy_lock
from app.services.port_forward_deploy_service import _build_payload as _port_forward_payload, deploy_port_forward
from app.services.rule_deploy_service import _build_payload as _rule_payload, deploy_rule

Origin = Literal["request", "job", "run"]
ORIGINS: tuple[str, ...] = ("request", "job", "run")
Gate = Callable[[Any], Awaitable[None]]


# ── Loading: what the routers' ``_load_*`` always did, now shared with the callers that have no route ──────────────────────────

def _options(model, deployment_model) -> list:
    return [
        selectinload(model.targets),
        selectinload(model.groups).selectinload(DeviceGroup.hosts),
        selectinload(model.deployments).selectinload(deployment_model.host),
    ]


def rule_load_options() -> list:
    return _options(FirewallRule, RuleDeployment)


def alias_load_options() -> list:
    return _options(FirewallAlias, AliasDeployment)


def port_forward_load_options() -> list:
    return _options(PortForwardRule, PortForwardDeployment)


def one_to_one_load_options() -> list:
    return _options(OneToOneRule, OneToOneDeployment)


def npt_load_options() -> list:
    return _options(NptRule, NptDeployment)


def category_load_options() -> list:
    return _options(FirewallCategory, CategoryDeployment)


def outbound_nat_load_options() -> list:
    return _options(OutboundNatRule, OutboundNatDeployment)


def hierarchy_rule_load_options() -> list:
    return [selectinload(PolicyHierarchyRule.deployments).selectinload(PolicyHierarchyRuleDeployment.host)]


async def load_rule(db: AsyncSession, rule_id: uuid.UUID) -> FirewallRule:
    await policy_lock(db)
    rule = await db.get(FirewallRule, rule_id, options=rule_load_options())
    if not rule:
        raise api_error(404, ErrorCode.REGEL_NICHT_GEFUNDEN)
    return rule


async def load_alias(db: AsyncSession, alias_id: uuid.UUID) -> FirewallAlias:
    await policy_lock(db)
    alias = await db.get(FirewallAlias, alias_id, options=alias_load_options())
    if not alias:
        raise api_error(404, ErrorCode.ALIAS_NICHT_GEFUNDEN)
    await hydrate_hierarchy_targets(db, [alias])
    return alias


async def load_port_forward(db: AsyncSession, rule_id: uuid.UUID) -> PortForwardRule:
    await policy_lock(db)
    rule = await db.get(PortForwardRule, rule_id, options=port_forward_load_options())
    if not rule:
        raise api_error(404, ErrorCode.PORT_FORWARD_REGEL_NICHT_GEFUNDEN)
    await hydrate_hierarchy_targets(db, [rule])
    return rule


async def load_one_to_one(db: AsyncSession, rule_id: uuid.UUID) -> OneToOneRule:
    await policy_lock(db)
    rule = await db.get(OneToOneRule, rule_id, options=one_to_one_load_options())
    if not rule:
        raise api_error(404, ErrorCode.ERROR_1_1_NAT_REGEL_NICHT_GEFUNDEN)
    await hydrate_hierarchy_targets(db, [rule])
    return rule


async def load_npt(db: AsyncSession, rule_id: uuid.UUID) -> NptRule:
    await policy_lock(db)
    rule = await db.get(NptRule, rule_id, options=npt_load_options())
    if not rule:
        raise api_error(404, ErrorCode.NPT_NOT_FOUND)
    await hydrate_hierarchy_targets(db, [rule])
    return rule


async def load_category(db: AsyncSession, category_id: uuid.UUID) -> FirewallCategory:
    await policy_lock(db)
    category = await db.get(FirewallCategory, category_id, options=category_load_options())
    if not category:
        raise api_error(404, ErrorCode.CATEGORY_NOT_FOUND)
    return category


async def load_outbound_nat(db: AsyncSession, rule_id: uuid.UUID) -> OutboundNatRule:
    await policy_lock(db)
    rule = await db.get(OutboundNatRule, rule_id, options=outbound_nat_load_options())
    if not rule:
        raise api_error(404, ErrorCode.OUTBOUND_NAT_REGEL_NICHT_GEFUNDEN)
    await hydrate_hierarchy_targets(db, [rule])
    return rule


async def load_all_hierarchy_groups(db: AsyncSession) -> list[PolicyHierarchyGroup]:
    return list((await db.scalars(
        select(PolicyHierarchyGroup).options(selectinload(PolicyHierarchyGroup.hosts))
    )).all())


async def load_hierarchy_rule(db: AsyncSession, rule_id: uuid.UUID) -> PolicyHierarchyRule:
    await policy_lock(db)
    # populate_existing=True: without it, a rule already in this request's
    # identity map (e.g. right after create_rule's db.add()+commit(), or a
    # second _load_rule call later in the same request) is returned as-is
    # by db.get() and the selectinload(deployments) option is silently
    # skipped — leaving `.deployments` unloaded and triggering a
    # synchronous lazy-load attempt outside any greenlet context later.
    rule = await db.get(PolicyHierarchyRule, rule_id, options=hierarchy_rule_load_options(), populate_existing=True)
    if not rule:
        raise api_error(404, ErrorCode.REGEL_NICHT_GEFUNDEN)
    return rule


# ── What differs between the kinds ───────────────────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Kind:
    """The facts of one kind of object. Everything else about the deploy is the same for all of them and lives in ``deploy_checked``.

    The callables are looked up when they are called (lambdas over module names), so a test can replace a function of a service."""
    name: str
    load: Callable[[AsyncSession, uuid.UUID], Awaitable[Any]]
    preview: Callable[[Any, Any], dict]
    hosts_of: Callable[[Any, Any], list]
    deploy: Callable[[AsyncSession, Any, list], Awaitable[Any]]
    no_hosts: ErrorCode
    load_groups: Callable[[AsyncSession], Awaitable[Any]] | None = None     # the hierarchy: every group, for the inherited targets
    payload_builder: Callable | None = None                                  # kinds whose interface may be a role ({{IF_NAME}}, B21)
    manual_mode: bool = False                                                # outbound NAT: only on a firewall in manual mode
    fields: tuple[tuple[str, str], ...] = ()                                 # (label, attribute): checked for equality on every target, aliases settled
    capacity: bool = False                                                   # R19, aliases
    guard: Callable[[AsyncSession, Any, list], Awaitable[dict]] | None = None  # R12, the answer of the management-path check (fresh)
    takes_comment: bool = False                                              # R4: the comment of the deploy, mandatory when the admin says so
    clears_ack: bool = False                                                 # the acknowledgement is spent after the push (the next rule of a bulk run)
    extra_interfaces: tuple[str, ...] = ()                                   # further attributes that name an interface: must mean the same on every target (NPT: trackif)
    ha_sync_item: str | None = None                                          # the HA sync item that copies this kind: a target that only RECEIVES it is refused (NPT: "nat")
    guard_needs_hierarchy: bool = False                                      # the guard reads a firewall only where hierarchy rules get re-ordered
    categories: bool = False                                                 # may carry categories (1.47 B-1b): each must be rolled out (and confirmed) on every firewall pushed to


RULE = Kind(
    "rule", lambda db, i: load_rule(db, i), lambda e, g: policy_service.preview(e), lambda e, g: effective_hosts(e),
    lambda db, e, hosts: deploy_rule(db, e, hosts), ErrorCode.REGEL_HAT_KEINE_ZIEL_HOSTS,
    payload_builder=_rule_payload,
    fields=(("Source", "source_net"), ("Destination", "destination_net"), ("Source-Port", "source_port"), ("Destination-Port", "destination_port")),
    guard=lambda db, e, hosts: rule_management_guard_service.check_rule(db, e, hosts, fresh=True), takes_comment=True, clears_ack=True, categories=True)

ALIAS = Kind(
    "alias", lambda db, i: load_alias(db, i), lambda e, g: alias_policy_service.preview(e), lambda e, g: effective_hosts(e),
    lambda db, e, hosts: deploy_alias(db, e, hosts), ErrorCode.ALIAS_HAT_KEINE_ZIEL_HOSTS,
    capacity=True, guard=lambda db, e, hosts: rule_management_guard_service.check_alias(db, e, hosts, fresh=True), categories=True)

PORT_FORWARD = Kind(
    "port_forward", lambda db, i: load_port_forward(db, i), lambda e, g: port_forward_policy_service.preview(e), lambda e, g: effective_hosts(e),
    lambda db, e, hosts: deploy_port_forward(db, e, hosts), ErrorCode.REGEL_HAT_KEINE_ZIEL_HOSTS,
    payload_builder=_port_forward_payload,
    fields=(("Source", "source_net"), ("Destination", "destination_net"), ("Ziel (Target)", "target")),
    guard=lambda db, e, hosts: rule_management_guard_service.check_port_forward(db, e, hosts, fresh=True))

ONE_TO_ONE = Kind(
    "one_to_one", lambda db, i: load_one_to_one(db, i), lambda e, g: one_to_one_policy_service.preview(e), lambda e, g: effective_hosts(e),
    lambda db, e, hosts: deploy_one_to_one(db, e, hosts), ErrorCode.REGEL_HAT_KEINE_ZIEL_HOSTS,
    payload_builder=_one_to_one_payload,
    fields=(("Source", "source_net"), ("Destination", "destination_net"), ("Externes Netz", "external")),
    guard=lambda db, e, hosts: rule_management_guard_service.check_one_to_one(db, e, hosts, fresh=True))

NPT = Kind(
    "npt", lambda db, i: load_npt(db, i), lambda e, g: npt_policy_service.preview(e), lambda e, g: effective_hosts(e),
    lambda db, e, hosts: deploy_npt(db, e, hosts), ErrorCode.REGEL_HAT_KEINE_ZIEL_HOSTS,
    payload_builder=_npt_payload,
    fields=(("Internes Präfix", "source_net"), ("Externes Präfix", "destination_net")),
    guard=lambda db, e, hosts: rule_management_guard_service.check_npt(db, e, hosts, fresh=True),
    extra_interfaces=("trackif",), ha_sync_item=ha_sync_service.NAT)

CATEGORY = Kind(
    "category", lambda db, i: load_category(db, i), lambda e, g: category_policy_service.preview(e), lambda e, g: effective_hosts(e),
    lambda db, e, hosts: deploy_category(db, e, hosts), ErrorCode.CATEGORY_NO_TARGETS,
    ha_sync_item=ha_sync_service.CATEGORIES)

OUTBOUND_NAT = Kind(
    "outbound_nat", lambda db, i: load_outbound_nat(db, i), lambda e, g: outbound_nat_policy_service.preview(e), lambda e, g: effective_hosts(e),
    lambda db, e, hosts: deploy_outbound_nat(db, e, hosts), ErrorCode.REGEL_HAT_KEINE_ZIEL_HOSTS,
    payload_builder=_outbound_nat_payload, manual_mode=True,
    fields=(("Source", "source_net"), ("Destination", "destination_net"), ("Ziel (Target)", "target")),
    guard=lambda db, e, hosts: rule_management_guard_service.check_outbound_nat(db, e, hosts, fresh=True), guard_needs_hierarchy=True)

HIERARCHY_RULE = Kind(
    "hierarchy_rule", lambda db, i: load_hierarchy_rule(db, i), lambda e, g: _hierarchy_preview(e, g), lambda e, g: hierarchy_effective_hosts(e, g),
    lambda db, e, hosts: deploy_hierarchy_rule(db, e, hosts), ErrorCode.REGEL_HAT_KEINE_ZIEL_HOSTS,
    load_groups=lambda db: load_all_hierarchy_groups(db), payload_builder=_hierarchy_payload,
    fields=(("Source", "source_net"), ("Destination", "destination_net"), ("Source-Port", "source_port"), ("Destination-Port", "destination_port")),
    guard=lambda db, e, hosts: rule_management_guard_service.check_hierarchy_rule(db, e, hosts, fresh=True))

KINDS: dict[str, Kind] = {k.name: k for k in (RULE, ALIAS, PORT_FORWARD, ONE_TO_ONE, NPT, CATEGORY, OUTBOUND_NAT, HIERARCHY_RULE)}


def _hierarchy_preview(rule, groups):
    return hierarchy_preview(rule, groups)


HYBRID_KINDS = ("rule", "hierarchy_rule")      # the kinds that can be IPv4+IPv6


_RULE_TEXTS = ("description", "protocol", "source_net", "source_port", "destination_net", "destination_port")


def _ensure_placeholders_valid(kind: Kind, entity) -> None:
    """A ``{{...}}`` that is no placeholder (stored before the form refused it) is filled by nothing: an active rule with one is not written."""
    if kind.name in HYBRID_KINDS:
        bad = variables_service.malformed_placeholders(*(getattr(entity, name, None) for name in _RULE_TEXTS))
        if bad and entity.enabled:
            raise api_error(409, ErrorCode.RULE_PLACEHOLDER_INVALID, text=bad[0][:60])


def _static_refusal(entity, hosts: list) -> dict | None:
    """What the stored rule itself says, whatever a firewall fills in: IPV6-ICMP outside IPv6, or a ``{{...}}`` that is no placeholder (both stored before the
    form refused them; nothing of such a rule is written). ``{code, params}``."""
    if rule_family.icmp6_conflict(entity.ipprotocol, entity.protocol) and entity.enabled:
        return {"code": ErrorCode.RULE_ICMP6_FAMILY.value, "params": {"host": ", ".join(h.name for h in hosts)}}
    bad = variables_service.malformed_placeholders(*(getattr(entity, name, None) for name in _RULE_TEXTS))
    return {"code": ErrorCode.RULE_PLACEHOLDER_INVALID.value, "params": {"text": bad[0][:60]}} if bad and entity.enabled else None


def filled_refusals(builder: Callable, entity, hosts: list) -> list[dict]:
    """A site variable can turn into a fixed address on one firewall, which a rule for both IP versions must not hold, or into IPV6-ICMP in a rule that
    is not IPv6 only (``rule_family``): judge what would be written there, ``{code, params}`` per finding. A firewall that lacks a variable is left to the
    deploy, which names it. Only an active rule that is IPv4+IPv6 or has a placeholder as protocol is judged."""
    if not ((entity.ipprotocol == rule_family.HYBRID or variables_service.names_in(entity.protocol)) and entity.enabled):
        return []
    out = []
    for host in hosts:
        try:
            payload = builder(entity, host)
        except variables_service.MissingVariables:
            continue
        if rule_family.icmp6_conflict(payload.get("ipprotocol"), payload.get("protocol")):
            out.append({"code": ErrorCode.RULE_ICMP6_FAMILY.value, "params": {"host": host.name}})
        found = rule_family.hybrid_literal(payload)
        if found:
            out.append({"code": ErrorCode.RULE_HYBRID_LITERAL.value, "params": {"host": host.name, "field": found[0], "value": found[1]}})
    return out


def _refuse(finding: dict):
    raise api_error(409, ErrorCode(finding["code"]), **finding["params"])


def add_deploy_blocks(plan: dict, builder: Callable, entity, hosts: list) -> None:
    """For a rule preview: what the deploy would refuse about the rule, as ``deploy_blocks`` (error code and parameters), judged as ``prepare_checked`` does.
    Only there when something blocks; the preview token is not touched. ``hosts``: the enabled targets."""
    hosts = variables_service.applicable_hosts(builder, entity, hosts)      # without the firewalls that lack an interface role of the rule
    static = _static_refusal(entity, hosts) if hosts else None
    blocks = [static] if static else filled_refusals(builder, entity, hosts)
    if blocks:
        plan["deploy_blocks"] = blocks
        plan["can_deploy"] = False


# ── The path ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass
class CheckedDeploy:
    """What the callers need to answer with: the loaded object (its deployments refreshed) and the firewalls it was pushed to."""
    entity: Any
    hosts: list


async def _comment_required(db: AsyncSession) -> bool:
    from app.routers.governance import get_settings as get_governance_settings     # lazily: the settings live with their router
    return (await get_governance_settings(db)).require_deploy_comment


async def checked_comment(db: AsyncSession, comment: str | None) -> str | None:
    """The comment of a rule deploy, trimmed; refused when the administrator made it mandatory and there is none (R4)."""
    comment = (comment or "").strip() or None
    if comment is None and await _comment_required(db):
        raise api_error(422, ErrorCode.DEPLOY_COMMENT_REQUIRED)
    return comment


# ── Reading the firewalls once, and all at once (1.48; VPN is not a kind of this module) ─────────────────────────

FAST_KINDS = ("rule", "alias", "port_forward", "one_to_one", "outbound_nat", "npt", "category", "hierarchy_rule")


def _fast(kind: Kind) -> bool:
    return kind.name in FAST_KINDS and deploy_flow.parallel_limit() > 1


def _share_reads(function):
    """One operation reads every list of a firewall once (``opnsense_client.operation_reads``)."""
    @functools.wraps(function)
    async def wrapped(db, kind, *args, **kwargs):
        if not _fast(kind):
            return await function(db, kind, *args, **kwargs)
        with opnsense_client.operation_reads():
            return await function(db, kind, *args, **kwargs)
    return wrapped


async def guard_reads(host) -> None:
    """What the management-path guard reads of one firewall (to read several firewalls at once, ``deploy_flow.guard_before_write``)."""
    await asyncio.gather(analysis_context.load_context(host, use_cache=False), opnsense_client.own_source_address(host),
                         return_exceptions=True)


async def _read_ahead(kind: Kind, entity, targets: list, pushed: list) -> None:
    """Fetch, all firewalls at once, the lists the checks below ask for one firewall after the other. Only reads, only what a check
    would read anyway; the checks themselves are unchanged and judge the answers. A failure here says nothing: the check that
    needs the list asks again and reports it its own way."""
    if not _fast(kind):
        return
    slots = asyncio.Semaphore(deploy_flow.parallel_limit())
    role = bool(variables_service.names_in(getattr(entity, "interface", "") or ""))
    many = len(targets) > 1
    value_fields = [getattr(entity, attr) for _label, attr in kind.fields]

    async def one(host) -> None:
        reads = []
        if kind.payload_builder is not None and (role or (many and getattr(entity, "interface", None))):
            reads.append(interface_service.get_interfaces(host))
        if many and any(value_fields):
            reads.append(opnsense_client.search_aliases(host))
        if host in pushed and kind.manual_mode:
            reads.append(require_manual_mode(host))
        if host in pushed:
            if kind.capacity:
                reads += [opnsense_client.get_table_size(host), opnsense_client.get_pf_states(host), opnsense_client.search_all_aliases(host)]
            if kind.guard is not None and not (kind.guard_needs_hierarchy and getattr(host, "policy_hierarchy_group_id", None) is None):
                reads += [analysis_context.load_context(host, use_cache=False), opnsense_client.own_source_address(host)]
        async with slots:
            await asyncio.gather(*reads, return_exceptions=True)

    await asyncio.gather(*(one(host) for host in targets))


@dataclass
class Prepared:
    """An object that passed every check in front of the push but the capacity and management-path ones."""
    entity: Any
    targets: list
    pushed: list
    comment: str | None


async def prepare_checked(db: AsyncSession, kind: Kind, object_id: uuid.UUID, *, preview_token: str | None = None,
                          comment: str | None = None, gate: Gate | None = None, origin: Origin = "request",
                          hosts: Sequence[OpnsenseHost] | None = None) -> Prepared:
    """The checks of ``deploy_checked`` up to the capacity and management-path guards (same arguments). Writes nothing."""
    if origin not in ORIGINS:
        raise ValueError(f"origin must be one of {ORIGINS}, not {origin!r}")
    if origin == "request" and gate is None:
        raise ValueError("a request needs the approval gate (R18): pass gate=")
    if origin != "request" and gate is not None:
        raise ValueError("only a request goes through the approval gate")
    if kind.takes_comment:
        comment = await checked_comment(db, comment)
    entity = await kind.load(db, object_id)
    groups = await kind.load_groups(db) if kind.load_groups is not None else None
    plan = kind.preview(entity, groups)
    if gate is not None:
        await gate(entity)
    if preview_token is not None and preview_token != plan["token"]:
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    if any(d.status in ("pending", "revert_failed") for d in entity.deployments):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN)
    targets = [h for h in kind.hosts_of(entity, groups) if h.enabled]
    if not targets:
        raise api_error(400, kind.no_hosts)
    wanted = {h.id for h in hosts or ()}
    if hosts is not None and not wanted <= {h.id for h in targets}:
        raise ValueError("hosts must be enabled targets of the object")
    await _read_ahead(kind, entity, targets, [h for h in targets if hosts is None or h.id in wanted])
    if kind.payload_builder is not None:
        targets = await role_targets(kind.payload_builder, entity, targets)
    pushed = targets if hosts is None else [h for h in targets if h.id in wanted]
    if not pushed:
        raise api_error(400, kind.no_hosts)
    # Only an active rule matches traffic; a switched-off one must stay writable (the expiry job switches a rule off while its variables may have changed).
    if kind.name in HYBRID_KINDS:      # what the preview shows as ``deploy_blocks``; the first finding refuses, nothing is written
        static = _static_refusal(entity, pushed)
        for finding in [static] if static else filled_refusals(kind.payload_builder, entity, pushed):
            _refuse(finding)
    if kind.manual_mode:
        for host in pushed:
            await require_manual_mode(host)
    if kind.name == "alias" and entity.type == "geoip":
        await alias_source_check.require_geoip(pushed)      # N1: without a GeoIP database the alias would load empty
    if kind.fields:
        if len(targets) > 1:
            await _ensure_equal_on_all(targets, entity, kind.fields, kind.extra_interfaces, db=db)
        await ensure_aliases_settled(db, pushed, [getattr(entity, attr) for _label, attr in kind.fields])
    if kind.categories:
        await category_wire.ensure_settled(db, entity, pushed)      # every category of the object is on every firewall it is written to (no read, no write)
    if kind.ha_sync_item:
        await _ensure_no_sync_receiver(db, kind.ha_sync_item, pushed, targets)
    return Prepared(entity=entity, targets=targets, pushed=pushed, comment=comment)


@_share_reads
async def ensure_rule_fits_target(db: AsyncSession, kind: Kind, rule_id: uuid.UUID, host_id: uuid.UUID) -> None:
    """For Guarded Change, which writes a rule to ONE firewall without ``deploy_checked``: what ``prepare_checked`` demands of the rule and its
    targets holds there too. The firewall is an enabled target of the rule, the interface role exists, interface and aliases mean the same on all
    targets and the aliases are confirmed on this firewall. ``kind`` is ``RULE``. Takes no lock, writes nothing; raises the 4xx of the check."""
    rule = await db.get(FirewallRule, rule_id, options=rule_load_options(), populate_existing=True)
    if rule is None:
        raise api_error(404, ErrorCode.REGEL_NICHT_GEFUNDEN)
    targets = [h for h in kind.hosts_of(rule, None) if h.enabled]
    if not targets:
        raise api_error(400, kind.no_hosts)
    host = next((h for h in targets if h.id == host_id), None)
    if host is None:
        raise api_error(422, ErrorCode.GUARDED_CHANGE_INVALID, detail="Diese Firewall ist kein aktives Ziel der Regel: dort wird sie nicht ausgerollt")
    _ensure_placeholders_valid(kind, rule)
    await _read_ahead(replace(kind, guard=None), rule, targets, [host])      # Guarded Change has its own management-path protection
    targets = await role_targets(kind.payload_builder, rule, targets)
    if len(targets) > 1:
        await _ensure_equal_on_all(targets, rule, kind.fields, kind.extra_interfaces, db=db)
    await ensure_aliases_settled(db, [host], [getattr(rule, attr) for _label, attr in kind.fields])


@write_lock.watched
@_share_reads
async def deploy_checked(db: AsyncSession, kind: Kind, object_id: uuid.UUID, *, preview_token: str | None = None, acknowledge: bool = False,
                         comment: str | None = None, gate: Gate | None = None, strict_guard: bool = False,
                         origin: Origin = "request", hosts: Sequence[OpnsenseHost] | None = None) -> CheckedDeploy:
    """Run every check in front of the push of ``object_id`` to all its target firewalls, then push.

    ``preview_token``: the token of the preview the person looked at (None: no preview was shown, nothing to compare).
    ``acknowledge``: "I know this blocks the way OPNexus reaches the firewall" (R12).
    ``gate``: the R18 approval check of the route, called with the loaded object; required for ``origin="request"``, forbidden otherwise.
    ``strict_guard``: R12 also refuses on a doubtful answer.
    ``hosts``: push to these firewalls only (a blueprint run goes one firewall at a time). They must be among the enabled targets of
    the object. What has to hold for the object as a whole - the interface and every alias meaning the same on ALL its targets - is still
    checked against all of them; the rest (aliases settled, capacity, management-path guard, mode, push) concerns the firewalls pushed to.
    Left out, the object goes to all its enabled targets, as the routes always did.
    Raises the 4xx of the check that refused; nothing has been written to a firewall before the push itself."""
    prepared = await prepare_checked(db, kind, object_id, preview_token=preview_token, comment=comment, gate=gate, origin=origin, hosts=hosts)
    entity, pushed, comment = prepared.entity, prepared.pushed, prepared.comment
    kind = _as_checked(kind, pushed)
    if kind.capacity:
        # The tables of a firewall hold a limited number of entries: a sure overflow is refused (R19, no override). Read again.
        await capacity_check.enforce_alias(db, entity, pushed)
    if kind.guard is not None:
        # The automatic revert needs the way OPNexus -> firewall, and a rule may take the management traffic away: only a SURE finding
        # stops the deploy (R11/R12; ``strict_guard``: a doubtful one too). Read the firewall again - this guards a real push.
        # An acknowledged sure finding goes into the audit entries of the push (R12b-2).
        await management_guard.checked(lambda: kind.guard(db, entity, pushed), acknowledge, strict=strict_guard, unavailable_is_risky=strict_guard)
    if kind.takes_comment:
        audit_ctx = audit_service.context.get()
        if audit_ctx is not None:
            audit_ctx["comment"] = comment   # picked up by the deployment audit entries written by the push
    # RV30: a firewall that already holds the same object (made by hand) gets it LINKED instead of a second copy; one that would refuse the name is refused here, before any write
    to_push = await firewall_twin_service.link_or_refuse(db, kind.name, entity, pushed)
    if len(to_push) != len(pushed):
        await db.commit()      # the links are saved even when nothing is left to push
        if _fast(kind):
            await db.pin()             # waiters keep their pool connections: ours must not depend on one
            await policy_lock(db)      # the commit gave the lock up; the push below reads and plans under it
    try:
        if to_push:
            # The shared reads end here: what was read before a write must not be read again from memory after it (the workers of a
            # parallel push cannot tell this block about their writes, and the order of the hierarchy rules is checked after it).
            with opnsense_client.operation_reads(False), deploy_flow.guard_before_write(
                    _second_look(db, kind, entity, acknowledge, strict_guard), guard_reads):
                await kind.deploy(db, entity, to_push)
    finally:
        if kind.clears_ack:
            management_guard.clear_ack()
    await db.refresh(entity, attribute_names=["deployments"])
    for d in entity.deployments:
        await db.refresh(d, attribute_names=["host"])
    return CheckedDeploy(entity=entity, hosts=pushed)


def _as_checked(kind: Kind, hosts: list) -> Kind:
    """A guard that only looks at the re-ordering of hierarchy rules is no step at all where there are none."""
    if kind.guard_needs_hierarchy and not any(getattr(h, "policy_hierarchy_group_id", None) for h in hosts):
        return replace(kind, guard=None)
    return kind


def _second_look(db: AsyncSession, kind: Kind, entity, acknowledge: bool, strict: bool):
    """The management-path guard once more, under the lock, right before the first write (``deploy_flow.guard_before_write``). Not with an
    acknowledgement: the person has said yes to this change."""
    if kind.guard is None or acknowledge:
        return None

    async def look(hosts: list) -> None:
        await management_guard.checked(lambda: kind.guard(db, entity, hosts), False, strict=strict, unavailable_is_risky=strict)

    return look


async def _ensure_no_sync_receiver(db: AsyncSession, item: str, pushed: list, targets: list) -> None:
    """The object is copied by OPNsense's own HA config sync (``item``): writing to the node that only RECEIVES it is overwritten by the next
    sync, so it is refused unless the node it receives from is a target too (then that node's write wins and this one is just the same).
    An unreadable HA state ("unknown") is only a warning of the target check, never a refusal."""
    names = {h.name for h in targets}
    for host in pushed:
        sync = await ha_sync_service.sync_role(db, host, item)
        if sync.role == "receiver" and sync.source_host not in names:
            code = ErrorCode.CATEGORY_HA_SYNC_RECEIVER if item == ha_sync_service.CATEGORIES else ErrorCode.NPT_HA_SYNC_RECEIVER
            raise api_error(409, code, host=host.name, source=sync.source_host)


async def _ensure_equal_on_all(hosts: list, entity, fields: tuple[tuple[str, str], ...], extra_interfaces: tuple[str, ...] = (), *,
                               db: AsyncSession) -> None:
    """More than one target: the interface must mean the same on all of them, and so must every alias the object names (``_AliasEquality``).
    Not the aliases for an object that is switched off: it matches no traffic, so writing it does not depend on what an alias means - and a rule
    has to be switched off (the expiry job) also while a changed variable or alias is not rolled out yet."""
    for interface in ("interface", *extra_interfaces):
        value = getattr(entity, interface)
        if not value:
            continue
        labels = await check_interface_consistency(hosts, value)
        distinct = set(labels.values())
        if len(distinct) > 1:
            detail = ", ".join(f"{name}={label}" for name, label in sorted(labels.items()))
            raise api_error(409, ErrorCode.INTERFACE_MEANING_DIFFERS, interface=value, detail=detail)
    if not entity.enabled:
        return
    aliases = None
    for field_label, attr in fields:
        value = getattr(entity, attr)
        if not value:
            continue
        contents = await check_alias_consistency(hosts, value)
        aliases = aliases or await _AliasEquality.of(db, hosts)
        if contents or value in aliases.variable:      # else: "any", an address, a name no firewall and no variable definition knows
            await aliases.ensure(field_label, value, contents)


class _AliasEquality:
    """Does an alias mean on every one of ``hosts`` what the object expects, together with the aliases its content names (nesting)?

    * The alias the object names must have the same content on all targets. One that OPNexus keeps with a site variable may differ, but only as
      ``_differs_by_site_variables`` says.
    * A central alias with a site variable, at whatever depth, must hold its current resolved definition on every target that was read - also
      when all targets look equal (one site can hold the entries of another, by hand or by an HA sync).
    * Everything nested inside such a variable alias is held to the same rules as the alias the object names. Aliases nested only in aliases
      without a variable are not compared with each other (as before); they are walked to find variable aliases below them.

    The alias list of a firewall is read once per instance (and once per operation where ``opnsense_client.operation_reads`` is on)."""

    def __init__(self, db: AsyncSession, hosts: list, variable: dict[str, list[FirewallAlias]]):
        self.db, self.hosts, self.variable = db, hosts, variable
        self._lists: dict = {}          # host id -> its alias rows; None: the firewall cannot be read

    @classmethod
    async def of(cls, db: AsyncSession, hosts: list) -> "_AliasEquality":
        variable: dict[str, list[FirewallAlias]] = {}
        for alias in (await db.scalars(select(FirewallAlias).where(FirewallAlias.content.contains("{{")))).all():
            if variables_service.names_in(alias.content):
                variable.setdefault(alias.name, []).append(alias)
        return cls(db, hosts, variable)

    async def rows(self, host) -> list[dict] | None:
        if host.id not in self._lists:
            try:
                self._lists[host.id] = await alias_rows(host)
            except OpnsenseAPIError:
                self._lists[host.id] = None
        return self._lists[host.id]

    async def ensure(self, field_label: str, value: str, of_value: dict[str, str]) -> None:
        """``of_value``: the content of the alias ``value`` per firewall name (``check_alias_consistency``)."""
        live_alias = object_adopt_service.KINDS["alias"]
        queue: list[tuple[tuple[str, ...], bool]] = [((value,), False)]     # (the way to the alias, is it inside a variable alias)
        seen: set[tuple[str, bool]] = set()
        while queue:
            path, inside = queue.pop(0)
            name = path[-1]
            if (name, inside) in seen:      # an alias that names itself, directly or through others
                continue
            seen.add((name, inside))
            shown = " → ".join(path)
            if len(path) == 1 and _differs(of_value) and name not in self.variable:      # no definition could explain it
                raise api_error(409, ErrorCode.ALIAS_CONTENT_DIFFERS, field_label=field_label, alias=shown, detail=describe_alias_contents(of_value))
            present = []
            for host in self.hosts:
                row = next((r for r in await self.rows(host) or () if r.get("name") == name), None)
                if row is not None:
                    present.append((host, row))
            contents = of_value if len(path) == 1 else {host.name: row.get("content") or "" for host, row in present}
            compared = len(path) == 1 or inside or name in self.variable
            differ = compared and _differs(contents)
            if differ and await _differs_by_site_variables(self.db, self.hosts, name, self.rows):
                pass
            elif differ or name in self.variable:
                off = await self._off_definition(name)
                if off:       # names the firewalls that have to be written; two that differ by design are not listed
                    raise api_error(409, ErrorCode.ALIAS_NOT_AS_DEFINED, field_label=field_label, alias=shown,
                                    hosts=", ".join(sorted(off)), detail=describe_alias_contents(off))
                if differ:
                    raise api_error(409, ErrorCode.ALIAS_CONTENT_DIFFERS, field_label=field_label, alias=shown,
                                    detail=describe_alias_contents(contents))
            named: set[str] = set()
            for _host, row in present:
                if row.get("type") not in _NO_NESTING:
                    named |= live_alias.refs(row)
            for child in sorted(named):
                if child in self.variable or any(r.get("name") == child for rows in self._lists.values() for r in rows or ()):
                    queue.append(((*path, child), inside or name in self.variable))

    async def _off_definition(self, name: str) -> dict[str, str]:
        """For a variable alias: the content per firewall name that was read and does not hold the definition."""
        off: dict[str, str] = {}
        for host in self.hosts if name in self.variable else ():
            rows = await self.rows(host)
            if rows is not None and not _holds_definition(self.variable[name], host, rows):
                off[host.name] = next((r.get("content") or "" for r in rows if r.get("name") == name), "")
        return off


# Alias types whose entries are never names of other aliases (a country code must not be read as the alias of the same name).
_NO_NESTING = frozenset({"url", "urltable", "urljson", "geoip", "asn", "mac", "dynipv6host", "authgroup"})


def _differs(contents: dict[str, str]) -> bool:
    """Do the firewalls hold different entries (``alias_content``: their order has no meaning)?"""
    return len({alias_content.key(content) for content in contents.values()}) > 1


def _holds_definition(found: Sequence[FirewallAlias], host, rows: list[dict]) -> bool:
    """``alias_deploy_service.holds_definition`` for the central aliases ``found`` of one name (more than one says nothing)."""
    return len(found) == 1 and alias_deploy_service.holds_definition(found[0], host, rows)


async def _differs_by_site_variables(db: AsyncSession, hosts: list, name: str, rows_of: Callable[[Any], Awaitable[list[dict] | None]]) -> bool:
    """Is the alias ``name`` MEANT to differ between these firewalls (GitHub issue #9)? Only when all of this holds, on every one of ``hosts``:
    OPNexus manages the alias, its content has a site variable, its deployment there is confirmed, and the firewall - read successfully - holds
    exactly what the current central definition gives for that firewall (``_holds_definition``). So a change by hand, a changed variable or central
    content that was not rolled out, a missing value and a firewall that cannot be read are all refused as any other difference is."""
    found = (await db.scalars(select(FirewallAlias).where(FirewallAlias.name == name))).all()
    if len(found) != 1 or not variables_service.names_in(found[0].content):
        return False
    states = dict((await db.execute(select(AliasDeployment.host_id, AliasDeployment.status).where(AliasDeployment.alias_id == found[0].id))).all())
    if any(states.get(host.id) != "success" for host in hosts):
        return False
    for host in hosts:
        rows = await rows_of(host)
        if rows is None or not _holds_definition(found, host, rows):
            return False
    return True


# ── 1.47 A-12: put the rolled-out state back on ONE firewall (the repair of a deviation from the baseline) ───────────────────────

# The kinds a repair of a deployed object works for, with the HA sync item that copies them and the function that writes. Looked up when called (tests replace them).
REASSERT_KINDS: dict[str, tuple[str, Callable[..., Awaitable[Any]]]] = {
    "rule": (ha_sync_service.RULES, lambda *a: rule_deploy_service.reassert_to_host(*a)),
    "alias": (ha_sync_service.ALIASES, lambda *a: alias_deploy_service.reassert_to_host(*a)),
    "port_forward": (ha_sync_service.NAT, lambda *a: port_forward_deploy_service.reassert_to_host(*a)),
    "one_to_one": (ha_sync_service.NAT, lambda *a: one_to_one_deploy_service.reassert_to_host(*a)),
    "outbound_nat": (ha_sync_service.NAT, lambda *a: outbound_nat_deploy_service.reassert_to_host(*a)),
    "npt": (ha_sync_service.NAT, lambda *a: npt_deploy_service.reassert_to_host(*a)),
}


@dataclass
class Reasserted:
    entity: Any
    host: OpnsenseHost
    deployment: Any
    written: bool           # False: the firewall already had this state, nothing was sent


def _payload_of(kind: Kind, entity, host: OpnsenseHost) -> dict:
    return kind.payload_builder(entity, host) if kind.payload_builder is not None else alias_deploy_service._build_payload(entity, host)     # noqa: SLF001


_UNCONFIRMED = {
    "rule": "Regel wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: ",
    "alias": "Alias wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: ",
    "port_forward": "Port Forward wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: ",
    "outbound_nat": "Outbound NAT wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: ",
    "one_to_one": "1:1 NAT wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: ",
    "npt": "NPTv6 wurde übernommen, Hierarchie-Reihenfolge aber nicht bestätigt: ",
}


@write_lock.watched
async def reassert_checked(db: AsyncSession, kind_name: str, object_id: uuid.UUID, host: OpnsenseHost, *, acknowledge: bool = False,
                           strict_guard: bool = False, dry_run: bool = False) -> Reasserted:
    """Writes what OPNexus last rolled out for ``object_id`` back onto ``host`` (repairs a hand change there), through the checks of a deploy.

    The order is that of ``deploy_checked`` where a step applies: load, the object is still a target of this firewall, no open deployment of the object,
    the object in OPNexus is still what was rolled out (a draft that was never rolled out would make the management-path check answer for something that is
    not written: such an object is refused, ``BASELINE_FIX_CENTRAL_CHANGED``), maintenance and cleanup locks, outbound NAT mode, the HA sync receiver block,
    the R12 management-path guard (``acknowledge``), then the write (``<kind>_deploy_service.reassert_to_host``: reads the firewall, writes only when it
    differs, confirmation window, revert target = what the firewall had). The caller owns the approval gate and the audit entry.
    ``dry_run`` runs every check up to and including the management-path guard and stops before the write (the preview of the fix): ``deployment`` is None.
    Raises the 4xx of the check that refused (nothing written) or ``deploy_flow.ReassertRefused``."""
    from app.services.deploy_flow import ReassertRefused
    from app.services.host_maintenance_service import ensure_no_maintenance
    from app.services.policy_hierarchy_deploy_service import reassert_after_managed_change
    sync_item, write = REASSERT_KINDS[kind_name]
    kind = _as_checked(KINDS[kind_name], [host])
    entity = await kind.load(db, object_id)
    targets = [h for h in kind.hosts_of(entity, None) if h.enabled]
    if host.id not in {h.id for h in targets}:
        raise api_error(409, ErrorCode.BASELINE_FIX_NOT_TARGET, host=host.name)
    if any(d.status in ("pending", "revert_failed") for d in entity.deployments):
        raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN)
    deployment = next((d for d in entity.deployments if d.host_id == host.id), None)
    if deployment is None or not isinstance(deployment.last_payload, dict):
        raise ReassertRefused("not_deployed")
    if _payload_of(kind, entity, host) != deployment.last_payload:
        raise api_error(409, ErrorCode.BASELINE_FIX_CENTRAL_CHANGED, host=host.name)
    written = deployment.last_payload      # what goes to the firewall: a variable is filled in there
    if (kind.name in HYBRID_KINDS and str(written.get("enabled", "1")) != "0"
            and rule_family.icmp6_conflict(written.get("ipprotocol"), written.get("protocol"))):
        raise api_error(409, ErrorCode.RULE_ICMP6_FAMILY, host=host.name)
    await ensure_no_maintenance(db, [host])
    if kind.manual_mode:
        await require_manual_mode(host)
    await _ensure_no_sync_receiver_of(db, sync_item, host, targets)
    # The guard is told that this writes although the central object is unchanged (the hierarchy order is re-asserted after it).
    reasserting = rule_management_guard_service.REASSERTING.set(True)
    try:
        if kind.guard is not None:
            try:
                await management_guard.checked(lambda: kind.guard(db, entity, [host]), acknowledge, strict=strict_guard, unavailable_is_risky=strict_guard)
            finally:
                if dry_run and kind.clears_ack:
                    management_guard.clear_ack()
        if dry_run:
            return Reasserted(entity=entity, host=host, deployment=None, written=False)
        try:
            with deploy_flow.guard_before_write(_second_look(db, kind, entity, acknowledge, strict_guard)):
                row, written = await write(db, entity, host)
        finally:
            if kind.clears_ack:
                management_guard.clear_ack()
    finally:
        rule_management_guard_service.REASSERTING.reset(reasserting)
    if written and row.status == "pending":
        try:
            await reassert_after_managed_change(db, host, {_payload_of(kind, entity, host)["interface"]} if kind_name != "alias" else None)
        except OpnsenseAPIError as exc:
            row.status = "error"
            row.message = _UNCONFIRMED[kind_name] + str(exc)          # the change is live: the revert deadline stays armed
    await db.commit()
    return Reasserted(entity=entity, host=host, deployment=row, written=written)


async def _ensure_no_sync_receiver_of(db: AsyncSession, item: str, host: OpnsenseHost, targets: list) -> None:
    """The firewall only RECEIVES this kind of object by OPNsense's own HA sync: a write here is overwritten by the next sync, so the repair belongs on the source."""
    sync = await ha_sync_service.sync_role(db, host, item)
    if sync.role == "receiver" and sync.source_host not in {h.name for h in targets}:
        raise api_error(409, ErrorCode.BASELINE_FIX_HA_SYNC_RECEIVER, host=host.name, source=sync.source_host)
