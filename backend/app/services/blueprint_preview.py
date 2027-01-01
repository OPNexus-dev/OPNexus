"""The overall preview of setting up a new firewall from a blueprint (R20, docs/DESIGN-BLUEPRINT.md sections 6, 7, 9 and 11).

Everything here is read only: it reads the database and the new firewall and writes nothing to either. The answer says, for ONE host
and ONE blueprint, what the set-up would do:

* a **verdict per object** (7.2): ``create`` (rolled out), ``link`` (an exactly equal object is already on the firewall: adopted, nothing is
  written), ``conflict`` (something of the same name differs), ``not_applicable`` (an optional interface role is missing), ``missing_variable``
  (a value is missing: nothing is guessed, the host is skipped), ``draft_not_deployed`` (the object has an unchecked draft at the targets it
  already has: a blueprint never rolls out a draft as a side effect), ``busy`` (an open deployment elsewhere), ``alias_missing``, ``outbound_mode``,
  ``interface_differs`` (all blockers) and ``manual`` (VPN: not part of the set-up);
* the **order** (7.3): stages (aliases, NAT, rules, hierarchy rules), aliases nested-first, rules in the order they have on a reference host;
* the **preconditions**, the **blockers**, and the **management check of the finished set-up** (G-BP, ``check_bundle``): the end state of all
  stages asked once, with the rule that carries the way in today, and the rules something already on the firewall would make pointless;
* a **token**: a hash of the selection, the host and its variables, and the ordered list of objects with their resolved payload and verdict.
  It changes with every input; what the firewall looks like right now is not in it (every push checks that again, fresh).

It reuses what each object kind already does: the payload builders and the per-kind previews (``*_policy_service.preview``), the way
variables are resolved (``variables_service``), the link comparison of ``adopt_link_service``, the live readers of the adopt services, the
rule analysis for the overlap hints. A missing variable is never replaced by a guess; an example of an annotation is never a value.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import uuid
from dataclasses import dataclass
from typing import Any, Callable

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.errors import ErrorCode
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.blueprint import Blueprint, BlueprintRun
from app.models.host import OpnsenseHost
from app.models.ipsec_tunnel_deployment import IpsecTunnelDeployment
from app.models.one_to_one import OneToOneRule
from app.models.category import CategoryDeployment
from app.models.npt import NptDeployment
from app.models.ids_profile import IdsProfileDeployment
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.openvpn_instance_deployment import OpenVpnInstanceDeployment
from app.models.outbound_nat import OutboundNatRule
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.policy import DeviceGroup
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.port_forward import PortForwardRule
from app.models.port_forward_deployment import PortForwardDeployment
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.models.wireguard_tunnel_deployment import WireguardTunnelDeployment
from app.services import (adopt_link_service, firewall_twin_service, alias_deploy_service, alias_policy_service, approval_gate, approval_policy, blueprint_service, edit_version, interface_service,
                          management_guard, object_adopt_service, one_to_one_deploy_service, one_to_one_policy_service, opnsense_client,
                          outbound_nat_deploy_service, outbound_nat_policy_service, policy_hierarchy_deploy_service, policy_hierarchy_service,
                          policy_service, port_forward_deploy_service, port_forward_policy_service, rule_adopt_service, rule_deploy_service,
                          rule_management_guard_service, rule_order_service, variables_service)
from app.services import approval_registry
from app.services.adopt_common import clean
from app.services.host_maintenance_service import ensure_no_maintenance
from app.services.outbound_nat_mode import host_mode
from app.services.policy_hierarchy_target_service import hydrate_hierarchy_targets

logger = logging.getLogger(__name__)

# ── Verdicts ─────────────────────────────────────────────────────────────────────────────────────────────────────
CREATE, LINK, CONFLICT = "create", "link", "conflict"
NOT_APPLICABLE, MISSING_VARIABLE, DRAFT_NOT_DEPLOYED, BUSY = "not_applicable", "missing_variable", "draft_not_deployed", "busy"
ALIAS_MISSING, OUTBOUND_MODE, INTERFACE_DIFFERS, MANUAL = "alias_missing", "outbound_mode", "interface_differs", "manual"
# These stop the set-up. ``missing_variable`` is also a blocker; it is reported per variable (BLUEPRINT_VARIABLE_MISSING / _ROLE_MISSING).
BLOCKING = frozenset({CONFLICT, MISSING_VARIABLE, BUSY, ALIAS_MISSING, OUTBOUND_MODE, INTERFACE_DIFFERS})
SKIPPED = frozenset({NOT_APPLICABLE, DRAFT_NOT_DEPLOYED, MANUAL})

# Stages of the run (docs/DESIGN-BLUEPRINT.md 10.1); an empty stage simply has no items. VPN objects belong to none.
STAGE_ALIAS, STAGE_NAT, STAGE_RULE, STAGE_HIERARCHY = 1, 2, 3, 4
MAX_FOLLOWED_MEMBERS = 4        # other members whose rule order is read to see whether the members agree

_VPN_KINDS = ("ipsec_tunnel", "openvpn_instance", "wireguard_tunnel")


@dataclass(frozen=True)
class _Spec:
    """What the preview needs to know about one object kind."""
    model: type
    service: Any                       # module with ``_build_payload(entity, host)``
    preview: Callable | None           # the per-object database preview of the kind (rows per target host)
    stage: int
    adopt: str | None = None           # key in ``object_adopt_service.KINDS`` (aliases and NAT); rules have their own adopt service


_SPECS: dict[str, _Spec] = {
    "alias": _Spec(FirewallAlias, alias_deploy_service, alias_policy_service.preview, STAGE_ALIAS, "alias"),
    "port_forward": _Spec(PortForwardRule, port_forward_deploy_service, port_forward_policy_service.preview, STAGE_NAT, "port_forward"),
    "one_to_one": _Spec(OneToOneRule, one_to_one_deploy_service, one_to_one_policy_service.preview, STAGE_NAT, "one_to_one"),
    "outbound_nat": _Spec(OutboundNatRule, outbound_nat_deploy_service, outbound_nat_policy_service.preview, STAGE_NAT, "outbound_nat"),
    "rule": _Spec(FirewallRule, rule_deploy_service, policy_service.preview, STAGE_RULE),
    blueprint_service.HIERARCHY_RULE: _Spec(PolicyHierarchyRule, policy_hierarchy_deploy_service, None, STAGE_HIERARCHY),
}

# Every deployment table: a host is "new" when none of them holds a row for it.
_DEPLOYMENTS = (RuleDeployment, AliasDeployment, PortForwardDeployment, OneToOneDeployment, OutboundNatDeployment, PolicyHierarchyRuleDeployment, NptDeployment, CategoryDeployment,
                IpsecTunnelDeployment, OpenVpnInstanceDeployment, WireguardTunnelDeployment, IdsProfileDeployment)


def push_order_of(kind: str) -> int:
    return {"alias": 0, "port_forward": 1, "one_to_one": 2, "outbound_nat": 3, "rule": 4, blueprint_service.HIERARCHY_RULE: 5}.get(kind, 9)


# ── What is read from the new firewall ───────────────────────────────────────────────────────────────────────────

@dataclass
class _Live:
    """The new firewall as it is right now. ``error`` is set when something needed could not be read: then no verdict that depends on the
    firewall's content can be trusted, and the preview says so as a blocker."""
    error: str | None = None
    version: str | None = None
    interfaces: dict[str, str] | None = None       # identifier -> label
    aliases: list[dict] | None = None
    rules: list[dict] | None = None
    forwards: list[dict] | None = None
    binat: list[dict] | None = None
    outbound: list[dict] | None = None
    outbound_mode: dict | None = None


def _why(exc: BaseException) -> str:
    if isinstance(exc, HTTPException) and isinstance(exc.detail, dict):
        return str(exc.detail.get("code") or exc.detail)[:200]
    return (str(exc) or type(exc).__name__)[:200]


async def _read_live(host: OpnsenseHost, kinds: set[str]) -> _Live:
    live = _Live()
    # The aliases are always read: a rule or NAT entry may name one that was made by hand (or a system alias such as __lan_network).
    jobs: dict[str, Any] = {"firmware": opnsense_client.get_firmware_info(host), "interfaces": interface_service.get_interfaces(host),
                            "aliases": object_adopt_service.KINDS["alias"].fetch(host)}
    if kinds & {"rule", blueprint_service.HIERARCHY_RULE}:
        jobs["rules"] = rule_adopt_service._live_rows(host)  # noqa: SLF001 - the same reader the adopt page uses
    if "port_forward" in kinds:
        jobs["forwards"] = object_adopt_service.KINDS["port_forward"].fetch(host)
    if "one_to_one" in kinds:
        jobs["binat"] = object_adopt_service.KINDS["one_to_one"].fetch(host)
    if "outbound_nat" in kinds:
        jobs["mode"] = host_mode(host)
    names = list(jobs)
    results = await asyncio.gather(*jobs.values(), return_exceptions=True)
    got = dict(zip(names, results))
    for name, value in got.items():
        if isinstance(value, BaseException):
            live.error = live.error or f"{name}: {_why(value)}"
    if not isinstance(got["firmware"], BaseException):
        info = got["firmware"] if isinstance(got["firmware"], dict) else {}
        live.version = str(info.get("product_version") or "") or None
    if not isinstance(got["interfaces"], BaseException):
        live.interfaces = {o.name: o.label for o in got["interfaces"]}
    for name, attr in (("aliases", "aliases"), ("rules", "rules"), ("forwards", "forwards"), ("binat", "binat")):
        if name in got and not isinstance(got[name], BaseException):
            setattr(live, attr, got[name])
    if "mode" in got and not isinstance(got["mode"], BaseException):
        live.outbound_mode = got["mode"]
        if got["mode"].get("can_deploy"):
            try:
                live.outbound = await object_adopt_service.KINDS["outbound_nat"].fetch(host)
            except Exception as exc:  # noqa: BLE001
                live.error = live.error or f"outbound_nat: {_why(exc)}"
    return live


# ── Variable values ──────────────────────────────────────────────────────────────────────────────────────────────

_HOSTNAME_RE = re.compile(r"^(?=.*[A-Za-z])[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
_PORT_ITEM_RE = re.compile(r"^(\d{1,5})(?:[-:](\d{1,5}))?\Z")


def _items(value: str) -> list[str]:
    return [item for item in re.split(r"[,\s]+", value.strip()) if item]


def value_fits_kind(kind: str | None, value: str) -> bool:
    """The check the preview adds to the saving rule of a value (``VALUE_RE``): does the value fit the ``kind`` the blueprint's author gave
    the variable? ``network`` is a network or a list of them (a single address counts), ``address`` an address or a host name, ``port`` a port,
    a range or a list. Any other kind (and none) accepts every value that could be saved."""
    items = _items(value)
    if kind not in ("network", "address", "port"):
        return True
    if not items:
        return False
    for item in items:
        if kind == "network":
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError:
                return False
        elif kind == "address":
            try:
                ipaddress.ip_address(item)
            except ValueError:
                if not _HOSTNAME_RE.fullmatch(item):
                    return False
        else:
            match = _PORT_ITEM_RE.fullmatch(item)
            if not match or not all(0 < int(part) <= 65535 for part in match.groups() if part is not None):
                return False
    if kind == "address" and len(items) != 1:
        return False
    return True


# ── Aliases named in an object ───────────────────────────────────────────────────────────────────────────────────

_ALIAS_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
_SPECIAL_TOKENS = frozenset({"any", "(self)"})
_INTERFACE_WORD_RE = re.compile(r"^(?:lan|wan|opt\d+)(?:ip|net|_address)?\Z", re.IGNORECASE)


def _flat(value) -> list[str]:
    if isinstance(value, dict):
        return [t for sub in value.values() for t in _flat(sub)]
    return [part.lstrip("!").strip() for part in re.split(r"[,\s]+", str(value or "")) if part.strip().lstrip("!").strip()]


def _alias_references(kind: str, payload: dict) -> list[tuple[str, str]]:
    """[(field, token)] for every place of a rule or NAT payload that can name an alias (networks, ports, a NAT target)."""
    if kind == "port_forward":
        fields = {"source": payload.get("source"), "destination": payload.get("destination"), "target": payload.get("target"),
                  "local-port": payload.get("local-port")}
    elif kind == "one_to_one":
        fields = {name: payload.get(name) for name in ("source_net", "destination_net", "external")}
    elif kind == "outbound_nat":
        fields = {name: payload.get(name) for name in ("source_net", "destination_net", "source_port", "destination_port", "target", "target_port")}
    else:
        fields = {name: payload.get(name) for name in ("source_net", "destination_net", "source_port", "destination_port")}
    return [(name, token) for name, value in fields.items() for token in _flat(value)]


def _is_alias_name(token: str, interfaces: set[str]) -> bool:
    """Could this token be the name of an alias (and not an address, a port, "any", or an interface or its address/network)?"""
    if token.lower() in _SPECIAL_TOKENS or not _ALIAS_TOKEN_RE.fullmatch(token) or _INTERFACE_WORD_RE.fullmatch(token):
        return False
    lowered = token.lower()
    return not any(lowered in (name.lower(), f"{name.lower()}ip", f"{name.lower()}net", f"{name.lower()}_address") for name in interfaces)


def _alias_content_references(payload: dict) -> set[str]:
    """The alias names an alias's own content names (a nested alias must be there first)."""
    return {token for token in _flat((payload.get("content") or "").replace("\n", ",")) if _ALIAS_TOKEN_RE.fullmatch(token)}


# ── The preview ──────────────────────────────────────────────────────────────────────────────────────────────────

def _reason(code: str, **params) -> dict:
    return {"code": code, "params": params}


def _changes(payload: dict) -> list[dict]:
    return [{"field": key, "before": None, "after": value} for key, value in payload.items()]


def run_areas(items) -> frozenset | None:
    """The areas (Q-1) of the objects of a run: the run is under the four-eyes duty when any of them is. None when there is nothing to judge (strict)."""
    return approval_registry.run_areas(i["kind"] for i in items)


async def unproven_labels(db: AsyncSession, items) -> list[str]:
    """The objects a first run would create that nobody else has seen live (R18) AND that belong to an area under the duty: an object of an exempt
    area needs no proof (Q-1). An object of an unknown kind is strict."""
    settings = await approval_policy.read_settings(db)
    return sorted({i["label"] for i in items if i["verdict"] == CREATE and not i["approved_elsewhere"]
                   and approval_policy.covers_area(settings, approval_registry.BLUEPRINT_KIND_AREA.get(i["kind"]))})


class _Builder:
    def __init__(self, db: AsyncSession, run: BlueprintRun, blueprint: Blueprint, host: OpnsenseHost, *, fresh: bool = False):
        self.db, self.run, self.blueprint, self.host = db, run, blueprint, host
        self.fresh = fresh      # the start of a run asks the management check again, without the 60 s cache (docs/DESIGN-BLUEPRINT.md 10.1, S0)
        self.annotations = blueprint.annotations or {}
        self.options = blueprint.options or {}
        self.hints: list[dict] = []
        self.blockers: list[dict] = []
        self.live = _Live()
        self.entities: dict[tuple[str, str], Any] = {}
        self.hierarchy_groups: list = []
        self._interfaces_of: dict[str, dict[str, str] | None] = {}

    # ── loading ──
    async def _load(self, objects: list[blueprint_service.BlueprintObject]) -> None:
        """The objects again with everything the per-kind previews read (targets, groups with their hosts, deployments with their host)."""
        by_kind: dict[str, list] = {}
        for obj in objects:
            if obj.kind in _SPECS:
                by_kind.setdefault(obj.kind, []).append(obj.id)
        for kind, ids in by_kind.items():
            model = _SPECS[kind].model
            options = [selectinload(model.deployments).selectinload(model.deployments.property.mapper.class_.host)]
            if kind != blueprint_service.HIERARCHY_RULE:
                options += [selectinload(model.targets), selectinload(model.groups).selectinload(DeviceGroup.hosts)]
            rows = (await self.db.execute(select(model).where(model.id.in_(ids)).options(*options)
                                          .execution_options(populate_existing=True))).unique().scalars().all()
            if kind != blueprint_service.HIERARCHY_RULE:
                await hydrate_hierarchy_targets(self.db, rows)
            for row in rows:
                self.entities[(kind, str(row.id))] = row
        if blueprint_service.HIERARCHY_RULE in by_kind:
            self.hierarchy_groups = await policy_hierarchy_deploy_service._load_all_groups(self.db)  # noqa: SLF001

    # ── what the objects already have as targets ──
    def _other_hosts(self, kind: str, entity) -> list[OpnsenseHost]:
        hosts = (policy_hierarchy_service.effective_hosts(entity, self.hierarchy_groups) if kind == blueprint_service.HIERARCHY_RULE
                 else policy_service.effective_hosts(entity))
        return [h for h in hosts if h.id != self.host.id and h.enabled]

    def _preview_rows(self, kind: str, entity) -> list[dict]:
        if kind == blueprint_service.HIERARCHY_RULE:
            return policy_hierarchy_service.preview(entity, self.hierarchy_groups)["hosts"]
        return _SPECS[kind].preview(entity)["hosts"]

    async def _interface_labels(self, host: OpnsenseHost) -> dict[str, str] | None:
        key = str(host.id)
        if key not in self._interfaces_of:
            if host.id == self.host.id:
                self._interfaces_of[key] = self.live.interfaces
            else:
                try:
                    self._interfaces_of[key] = {o.name: o.label for o in await interface_service.get_interfaces(host)}
                except Exception:  # noqa: BLE001 - a host that does not answer is left out, like check_interface_consistency does
                    self._interfaces_of[key] = None
        return self._interfaces_of[key]

    async def _interface_problem(self, kind: str, entity, payload: dict, others: list[OpnsenseHost]) -> dict | None:
        """A plain interface identifier ("opt2") has to mean the same on the new firewall as on the targets the object already has; a role
        deliberately means a different interface per host and is checked as a role. Only what can be read is compared."""
        interface = str(payload.get("interface") or "")
        if not interface or variables_service.names_in(getattr(entity, "interface", "") or ""):
            return None
        new_labels = self.live.interfaces
        if new_labels is None:
            return None
        for identifier in [i.strip() for i in interface.split(",") if i.strip()]:
            if identifier not in new_labels:
                return _reason("interface_differs", interface=identifier, detail=f"{self.host.name}=-")
            labels = {self.host.name: new_labels[identifier]}
            for other in others:
                known = await self._interface_labels(other)
                if known is not None and identifier in known:
                    labels[other.name] = known[identifier]
            if len(set(labels.values())) > 1:
                return _reason("interface_differs", interface=identifier, detail=", ".join(f"{n}={l}" for n, l in sorted(labels.items())))
        return None

    # ── the verdict of one object ──
    async def _judge(self, obj: blueprint_service.BlueprintObject) -> dict:
        item = {"kind": obj.kind, "id": str(obj.id), "label": obj.label, "stage": None, "position": 0, "verdict": CREATE, "reason": None,
                "payload": None, "changes": [], "live_uuid": None, "diff": [], "placement": None, "rulebase": None,
                "approved_elsewhere": False}
        if obj.kind in _VPN_KINDS:
            return {**item, "verdict": MANUAL, "reason": _reason("vpn_manual")}
        spec = _SPECS[obj.kind]
        entity = self.entities.get((obj.kind, str(obj.id)), obj.entity)
        item["stage"] = spec.stage
        if obj.kind == "rule":
            item["placement"] = "top" if entity.placement == "top" else "end"
        if obj.kind == blueprint_service.HIERARCHY_RULE:
            item["rulebase"] = entity.rulebase
        try:
            payload = spec.service._build_payload(entity, self.host)
        except variables_service.ListConflict as exc:      # every value is there, but the object cannot be built from them
            return {**item, "verdict": CONFLICT, "reason": _reason("list_conflict", names=sorted(exc.missing[self.host.name]))}
        except variables_service.MissingVariables as exc:
            names = exc.missing.get(self.host.name, [])
            roles = [n for n in names if variables_service.is_role(n)]
            required = [n for n in roles if (self.annotations.get(n) or {}).get("required")]
            if required:
                return {**item, "verdict": MISSING_VARIABLE, "reason": _reason("role_missing", names=sorted(names), roles=sorted(required))}
            if roles:
                return {**item, "verdict": NOT_APPLICABLE, "reason": _reason("role_not_assigned", roles=sorted(roles))}
            return {**item, "verdict": MISSING_VARIABLE, "reason": _reason("variable_missing", names=sorted(names))}
        item["payload"] = payload
        item["changes"] = _changes(payload)
        others = self._other_hosts(obj.kind, entity)
        busy = sorted({d.host.name for d in entity.deployments if d.host_id != self.host.id and d.status in ("pending", "revert_failed")})
        if busy:
            return {**item, "verdict": BUSY, "reason": _reason("busy", hosts=busy)}
        drafts = sorted({r["host_name"] for r in self._preview_rows(obj.kind, entity)
                         if r["host_id"] != str(self.host.id) and r["action"] in ("create", "update")})
        if drafts:    # a draft at targets that exist already: not checked there, so a blueprint does not roll it out as a side effect
            return {**item, "verdict": DRAFT_NOT_DEPLOYED, "reason": _reason("draft_not_deployed", hosts=drafts)}
        if obj.kind == "outbound_nat" and self.live.outbound_mode is not None and not self.live.outbound_mode.get("can_deploy"):
            return {**item, "verdict": OUTBOUND_MODE, "reason": _reason("outbound_mode", mode=self.live.outbound_mode.get("mode"))}
        problem = await self._interface_problem(obj.kind, entity, payload, others)
        if problem:
            return {**item, "verdict": INTERFACE_DIFFERS, "reason": problem}
        judged = {**item, **self._against_firewall(obj.kind, entity)}
        if judged["verdict"] == CREATE:
            judged["approved_elsewhere"] = await self._approved_elsewhere(obj.kind, entity)
        return judged

    async def _approved_elsewhere(self, kind: str, entity) -> bool:
        """Is this object active and confirmed on ANOTHER firewall with exactly the content it has now, and does that firewall stand under
        the approval duty TODAY? Only then can a second person have seen it where it is live (R18: the first run on a new firewall is exempt
        for that, and for that only). A firewall the duty does not cover (a lab firewall while only some are picked) proves nothing: there
        nobody had to look at it, so it counts as unproven (better a blocker than a way around the second pair of eyes). No other target at
        all proves nothing either: an object nobody rolled out anywhere has never been looked at, whatever its targets are (the group may be
        empty).

        Known residual risk: the check is "under the duty today", not "was under the duty when it was rolled out". A proof from a firewall
        the duty came to LATER (picked, or the mode raised, after the object went live there) still counts, because neither the deployment
        nor the duty keeps a point in time that could be compared (the settings only know their last edit, which any other change moves, and
        a cluster partner is covered without a row of its own). Closing it needs such a timestamp (a schema change)."""
        settings = await approval_policy.read_settings(self.db)
        if not approval_policy.is_on(settings):
            return False
        proven = [uuid.UUID(row["host_id"]) for row in self._preview_rows(kind, entity)
                  if row["host_id"] != str(self.host.id) and row["action"] == "unchanged" and row["status"] == "success"]
        if not proven:
            return False
        selected = await approval_policy.selected_host_ids(self.db)
        for other in (await self.db.scalars(select(OpnsenseHost).where(OpnsenseHost.id.in_(proven)))).all():     # one read each, not one per row
            if await approval_policy.requires(self.db, other, settings, selected, approval_area=approval_registry.BLUEPRINT_KIND_AREA.get(kind)):
                return True
        return False

    def _against_firewall(self, kind: str, entity) -> dict:
        """create / link / conflict: what is on the firewall under the object's name, compared field by field after the host's values are in. The judgement is
        ``firewall_twin_service.judge`` (RV30: the plain deploy of an object to a firewall that holds it already uses the same one, ``strict`` is the blueprint's)."""
        live = self.live
        if kind == "rule":
            rows, build, identity = [r for r in (live.rules or []) if not r.get("is_automatic")], rule_adopt_service._values, "description"  # noqa: SLF001
            wanted = adopt_link_service._norm(getattr(entity, identity))  # noqa: SLF001
            candidates = [(row, build(row)) for row in rows]
            candidates = [(row, values) for row, values in candidates if adopt_link_service._norm(values[identity]) == wanted]  # noqa: SLF001
            if not candidates:
                return {}
            if len(candidates) > 1:
                return {"verdict": CONFLICT, "reason": _reason("ambiguous", name=str(getattr(entity, identity)), count=len(candidates))}
            row, values = candidates[0]
            diff = adopt_link_service.diff_fields(entity, values, self.host)
            if diff:
                return {"verdict": CONFLICT, "reason": _reason("differs", name=str(getattr(entity, identity)), fields=[d["field"] for d in diff]), "diff": diff}
            return {"verdict": LINK, "reason": None, "live_uuid": clean(row.get("uuid")), "changes": []}
        rows = {blueprint_service.HIERARCHY_RULE: live.rules, "alias": live.aliases, "port_forward": live.forwards, "one_to_one": live.binat,
                "outbound_nat": live.outbound}[kind] or []
        judged = firewall_twin_service.judge(kind, entity, self.host, rows, strict=True)
        if judged["state"] == firewall_twin_service.CREATE:
            return {}
        if judged["state"] == firewall_twin_service.CONFLICT:
            return {"verdict": CONFLICT, "reason": _reason(judged["code"], **judged["params"]), **({"diff": judged["diff"]} if "diff" in judged else {})}
        return {"verdict": LINK, "reason": None, "live_uuid": judged["live_uuid"], "changes": []}

    # ── order ──
    async def _member_hosts(self) -> list[OpnsenseHost]:
        seen: dict = {}
        for group in self.blueprint.groups:
            full = await self.db.get(DeviceGroup, group.id, options=[selectinload(DeviceGroup.hosts)], populate_existing=True)
            for member in (full.hosts if full else []):
                if member.id != self.host.id:
                    seen[member.id] = member
        return sorted(seen.values(), key=lambda h: (h.name, str(h.id)))

    async def _rule_order(self, rule_items: list[dict]) -> dict:
        """Orders the ordinary rules (7.3): the order they have on a reference host, else by age. ``meta`` says which one was used."""
        entities = {i["id"]: self.entities[("rule", i["id"])] for i in rule_items}
        meta: dict = {"source": "created_at", "reference_host_id": None, "reference_host_name": None, "differs": []}
        if not rule_items:
            return meta
        members = await self._member_hosts()

        def uuids_on(host: OpnsenseHost) -> dict[str, str]:
            return {i["id"]: u for i in rule_items if (u := next((d.opnsense_rule_uuid for d in entities[i["id"]].deployments
                                                                  if d.host_id == host.id and d.opnsense_rule_uuid), None))}

        needed = [i for i in rule_items if i["verdict"] in (CREATE, LINK)]
        reference, source = None, None
        configured = self.options.get("reference_host_id")
        if configured:
            reference = await self.db.get(OpnsenseHost, configured) if _is_uuid(configured) else None
            if reference is None or reference.id == self.host.id:
                reference = None
                self.hints.append(_reason("reference_host_dead"))        # deleted: back to the default, no error
            else:
                source = "configured"
        if reference is None:
            reference = next((m for m in members if needed and all(i["id"] in uuids_on(m) for i in needed)), None)
            source = "default" if reference else None
        position: dict[str, float] = {}
        if reference is not None:
            try:
                live_rows = await rule_order_service.live_rows(reference)
            except Exception as exc:  # noqa: BLE001
                logger.info("Rule order of %s not readable: %s", reference.name, exc)
                self.hints.append(_reason("reference_host_unreadable", host=reference.name))
                reference, source = None, None
            else:
                order = {str(r["uuid"]).lower(): rule_order_service.order_of(r) for r in live_rows}
                position = {rid: order[u.lower()] for rid, u in uuids_on(reference).items() if u.lower() in order}
                meta.update(source=source, reference_host_id=str(reference.id), reference_host_name=reference.name)
        inf = float("inf")
        rule_items.sort(key=lambda i: (0 if i["placement"] == "top" else 1, position.get(i["id"], inf),
                                       entities[i["id"]].created_at, i["id"]))
        if reference is not None:
            # Do the other members agree with the chosen order? (a few of them, read live; the ones that cannot be read are left out)
            chosen = [i["id"] for i in rule_items if i["id"] in position]
            for member in [m for m in members if m.id != reference.id][:MAX_FOLLOWED_MEMBERS]:
                theirs = uuids_on(member)
                if len(theirs) < 2:
                    continue
                try:
                    rows = await rule_order_service.live_rows(member)
                except Exception:  # noqa: BLE001
                    continue
                order = {str(r["uuid"]).lower(): rule_order_service.order_of(r) for r in rows}
                there = sorted((rid for rid, u in theirs.items() if u.lower() in order and rid in chosen), key=lambda rid: order[theirs[rid].lower()])
                if there != [rid for rid in chosen if rid in there]:
                    meta["differs"].append(member.name)
            if meta["differs"]:
                self.hints.append(_reason("order_differs", hosts=meta["differs"], reference=reference.name))
        elif rule_items:
            self.hints.append(_reason("order_by_age"))
        return meta

    def _hierarchy_order(self, items: list[dict]) -> None:
        """Pre-rules root-most group first, post-rules leaf-most group first, inside a group by ``sequence`` (as ``ordered_hierarchy_rules``)."""
        chain = {g.id: n for n, g in enumerate(reversed(self._chain))}      # root = 0
        def key(item):
            entity = self.entities[(blueprint_service.HIERARCHY_RULE, item["id"])]
            depth = chain.get(entity.hierarchy_group_id, 0)
            return (0 if entity.rulebase == "pre" else 1, depth if entity.rulebase == "pre" else -depth, entity.sequence, item["id"])
        items.sort(key=key)

    @staticmethod
    def _topological(aliases: list[dict]) -> list[dict]:
        """Nested aliases first (an alias that names another one of the set-up comes after it), otherwise by name. A cycle cannot be sorted:
        it is broken by name (the firewall refuses it then, which the push reports)."""
        names = {i["label"] for i in aliases}
        order, done, pending = [], set(), sorted(aliases, key=lambda i: (i["label"], i["id"]))
        while pending:
            ready = [i for i in pending if not ((_alias_content_references(i["payload"] or {}) & names) - done - {i["label"]})]
            pick = (ready or pending)[0]
            order.append(pick)
            done.add(pick["label"])
            pending.remove(pick)
        return order

    # ── the whole thing ──
    async def build(self) -> dict:
        blueprint, host = self.blueprint, self.host
        objects = await blueprint_service.blueprint_objects(self.db, blueprint)
        schema = await blueprint_service.derived_schema(self.db, blueprint, objects)
        self._chain = await blueprint_service.hierarchy_chain(self.db, blueprint.hierarchy_group_id)
        await self._load(objects)
        self.live = await _read_live(host, {o.kind for o in objects})
        self._interfaces_of[str(host.id)] = self.live.interfaces
        preconditions = await self._preconditions(objects)

        items = [await self._judge(obj) for obj in objects]

        # aliases a rule or NAT entry names must be there: made by this set-up, or already on the firewall (system aliases included)
        will_exist = {i["label"] for i in items if i["kind"] == "alias" and i["verdict"] in (CREATE, LINK)}
        on_firewall = {clean(r.get("name")) for r in (self.live.aliases or [])}
        interfaces = set(self.live.interfaces or {})
        for item in items if self.live.error is None else []:     # unreadable: no verdict that depends on the firewall's content
            if item["kind"] in ("rule", "port_forward", "one_to_one", "outbound_nat", blueprint_service.HIERARCHY_RULE) and item["verdict"] == CREATE:
                for field_name, token in _alias_references(item["kind"], item["payload"]):
                    if _is_alias_name(token, interfaces) and token not in will_exist and token not in on_firewall:
                        item.update(verdict=ALIAS_MISSING, reason=_reason("alias_missing", alias=token, field=field_name))
                        break

        meta = await self._order(items)
        self._variable_blockers(items, schema)
        self._schema_blockers(schema, items)
        if await self._has_deployments():
            self.blockers.append({"code": ErrorCode.BLUEPRINT_HOST_NOT_NEW.value, "params": {"host": host.name}})
        if blueprint.hierarchy_group_id is not None and host.policy_hierarchy_group_id not in (None, blueprint.hierarchy_group_id):
            # a firewall is in at most one hierarchy group: joining the blueprint's would silently take it out of its own
            self.blockers.append({"code": ErrorCode.BLUEPRINT_HIERARCHY_GROUP_TAKEN.value, "params": {"host": host.name}})
        unproven = await unproven_labels(self.db, items)
        if unproven and await approval_gate.initial_run_needs_proof(self.db, host, run_areas(items)):
            # R18: a run is exempt from a request only for objects that are confirmed active elsewhere (approval_gate.initial_run)
            self.blockers.append({"code": ErrorCode.BLUEPRINT_OBJECT_NEVER_APPROVED.value,
                                  "params": {"host": host.name, "objects": ", ".join(unproven)[:300]}})
        if not objects:
            self.hints.append(_reason("no_objects"))

        plan, plan_items = self._plan(items)
        management = await self._management(plan, plan_items)
        counters = self._counters(items)
        blocked_items = [i for i in items if i["verdict"] in BLOCKING and i["verdict"] != MISSING_VARIABLE]
        can_start = not self.blockers and not blocked_items and not any(p["status"] == "blocked" for p in preconditions)
        return {
            "run_id": str(self.run.id), "blueprint": {"id": str(blueprint.id), "name": blueprint.name},
            "host": {"id": str(host.id), "name": host.name}, "token": self._token(items), "can_start": can_start,
            "host_skipped": any(i["verdict"] == MISSING_VARIABLE for i in items),
            "preconditions": preconditions, "blockers": self.blockers, "hints": self.hints,
            "counters": counters, "objects": {k: v for k, v in schema["objects"].items()},
            "items": items, "order": meta, "management": management,
        }

    async def _order(self, items: list[dict]) -> dict:
        by_stage: dict[int, list[dict]] = {}
        for item in items:
            if item["stage"] is not None:
                by_stage.setdefault(item["stage"], []).append(item)
        meta: dict = {"source": None, "reference_host_id": None, "reference_host_name": None, "differs": []}
        if STAGE_ALIAS in by_stage:
            by_stage[STAGE_ALIAS] = self._topological(by_stage[STAGE_ALIAS])
        if STAGE_NAT in by_stage:
            by_stage[STAGE_NAT].sort(key=lambda i: (push_order_of(i["kind"]), i["label"], i["id"]))
        if STAGE_RULE in by_stage:
            meta = await self._rule_order(by_stage[STAGE_RULE])
        if STAGE_HIERARCHY in by_stage:
            self._hierarchy_order(by_stage[STAGE_HIERARCHY])
        for stage_items in by_stage.values():
            for position, item in enumerate(stage_items, 1):
                item["position"] = position
        position = 0
        for item in items:
            if item["stage"] is None:
                position += 1
                item["position"] = position
        items.sort(key=lambda i: (i["stage"] if i["stage"] is not None else 99, i["position"]))
        return meta

    # ── blockers and preconditions ──
    async def _has_deployments(self) -> bool:
        for model in _DEPLOYMENTS:
            if await self.db.scalar(select(model.id).where(model.host_id == self.host.id).limit(1)):
                return True
        return False

    async def _preconditions(self, objects: list[blueprint_service.BlueprintObject]) -> list[dict]:
        live, host = self.live, self.host
        checks: list[dict] = []
        reachable = live.error is None
        checks.append({"id": "connection", "status": "ok" if reachable else "blocked",
                       "detail": {"version": live.version} if reachable else {"reason": live.error}})
        if not reachable:
            self.blockers.append({"code": ErrorCode.ANALYSE_FIREWALL_NICHT_LESBAR.value, "params": {}})
        try:
            await ensure_no_maintenance(self.db, [host])       # a question only: it raises, it never writes
            checks.append({"id": "maintenance", "status": "ok", "detail": {}})
        except HTTPException as exc:
            code = exc.detail.get("code") if isinstance(exc.detail, dict) else None
            checks.append({"id": "maintenance", "status": "blocked", "detail": {"code": code}})
            if code:
                self.blockers.append({"code": code, "params": (exc.detail.get("params") or {})})
        if any(o.kind == "outbound_nat" for o in objects):
            mode = live.outbound_mode
            if mode is None:
                checks.append({"id": "outbound_mode", "status": "blocked", "detail": {"reason": live.error}})
            elif not mode.get("can_deploy"):
                checks.append({"id": "outbound_mode", "status": "blocked", "detail": {"mode": mode.get("mode")}})
                self.blockers.append({"code": ErrorCode.OUTBOUND_MODE_BLOCKS_PUSH.value, "params": {"host": host.name, "mode": mode.get("mode")}})
            else:
                checks.append({"id": "outbound_mode", "status": "ok", "detail": {"mode": mode.get("mode")}})
        if not host.enabled:
            checks.append({"id": "host_enabled", "status": "blocked", "detail": {}})
        return checks

    def _variable_blockers(self, items: list[dict], schema: dict) -> None:
        """One blocker per missing variable or role, naming the objects that need it (BLUEPRINT_VARIABLE_MISSING / BLUEPRINT_ROLE_MISSING)."""
        needed: dict[str, list[str]] = {}
        for item in items:
            if item["verdict"] != MISSING_VARIABLE:
                continue
            for name in item["reason"]["params"].get("names", []):
                if variables_service.is_role(name) and not (self.annotations.get(name) or {}).get("required"):
                    continue
                needed.setdefault(name, []).append(item["label"])
        for name in sorted(needed):
            labels = ", ".join(sorted(set(needed[name])))
            if variables_service.is_role(name):
                self.blockers.append({"code": ErrorCode.BLUEPRINT_ROLE_MISSING.value, "params": {"role": name, "objects": labels}})
            else:
                self.blockers.append({"code": ErrorCode.BLUEPRINT_VARIABLE_MISSING.value, "params": {"variable": name, "objects": labels}})

    def _schema_blockers(self, schema: dict, items: list[dict]) -> None:
        """Values that are there but wrong: a role that points to an interface the firewall does not have, a value that does not fit its kind."""
        values = variables_service.host_values(self.host)
        applicable = {i["id"] for i in items if i["verdict"] not in (NOT_APPLICABLE, MANUAL)}
        for variable in schema["variables"]:
            name = variable["name"]
            if name not in values or not any(u["id"] in applicable for u in variable["used_by"]):
                continue
            if variable["role"]:
                if self.live.interfaces is not None and values[name] not in self.live.interfaces:
                    self.blockers.append({"code": ErrorCode.ROLE_INTERFACE_UNKNOWN.value,
                                          "params": {"interface": name, "detail": f"{name}={values[name]}"}})
            elif not value_fits_kind(variable["kind"], values[name]):
                self.blockers.append({"code": ErrorCode.BLUEPRINT_VARIABLE_KIND.value, "params": {"variable": name, "kind": variable["kind"]}})

    # ── the management check of the finished set-up ──
    def _plan(self, items: list[dict]) -> tuple[rule_management_guard_service.BundlePlan, list[dict]]:
        """What the run would push (verdict ``create`` only), in the order the stages push it. Rules with ``placement`` top are pushed last
        first (each one goes in front of its group, so the last one pushed ends up first); the hierarchy pre-rules likewise, after all
        others, because the group's pre rulebase is kept in front of the local rules."""
        made = [i for i in items if i["verdict"] == CREATE]
        plan = rule_management_guard_service.BundlePlan(
            aliases=[i["payload"] for i in made if i["kind"] == "alias"],
            port_forwards=[i["payload"] for i in made if i["kind"] == "port_forward"],
            one_to_ones=[i["payload"] for i in made if i["kind"] == "one_to_one"])
        rules = [i for i in made if i["kind"] == "rule"]
        hierarchy = [i for i in made if i["kind"] == blueprint_service.HIERARCHY_RULE]
        pushed = ([i for i in reversed(rules) if i["placement"] == "top"] + [i for i in rules if i["placement"] != "top"]
                  + [i for i in reversed(hierarchy) if i["rulebase"] == "pre"] + [i for i in hierarchy if i["rulebase"] != "pre"])
        for item in pushed:
            placement = item["placement"] if item["kind"] == "rule" else ("top" if item["rulebase"] == "pre" else "end")
            plan.rules.append({**item["payload"], "placement": placement} if placement == "top" else {k: v for k, v in item["payload"].items() if k != "placement"})
        return plan, pushed

    async def _management(self, plan, pushed: list[dict]) -> dict:
        """G-BP: the end state of the whole set-up asked once; a sure finding is acknowledged by the person who starts the run."""
        if self.live.version is None and self.live.interfaces is None:      # the firewall does not answer: nothing to ask
            return {"risk": "unknown", "status": "unavailable", "findings": [], "opnexus_address_known": None, "carrying": [], "effects": []}
        guard = await rule_management_guard_service.check_bundle(self.db, self.host, plan, fresh=self.fresh)
        result = guard["hosts"][0] if guard["hosts"] else {}
        carrying = await management_guard.carrying_rules(self.db, self.host, fresh=self.fresh)
        effects = []
        for found in await rule_management_guard_service.bundle_overlaps(self.db, self.host, plan, fresh=self.fresh):
            item = pushed[found["index"]] if found["index"] < len(pushed) else None
            if item is None:
                continue
            suggest = ["placement_top", "hierarchy_pre"] if item["kind"] == "rule" and item["placement"] != "top" else []
            effects.append({"kind": found["kind"], "confidence": found["confidence"], "object": {"kind": item["kind"], "id": item["id"], "label": item["label"]},
                            "by": found["by"], "suggest": suggest})
        answer = management_guard.HostAnswer({
            "risk": guard["risk"], "status": result.get("status", "ok"), "findings": result.get("findings", []),
            "opnexus_address_known": result.get("opnexus_address_known"), "carrying": carrying, "effects": effects})
        answer.sure = getattr(result, "sure", frozenset())      # all sure findings: the start of a run records what was acknowledged
        return answer

    # ── counters and token ──
    @staticmethod
    def _counters(items: list[dict]) -> dict:
        count = lambda *verdicts: sum(1 for i in items if i["verdict"] in verdicts)   # noqa: E731
        return {"create": count(CREATE), "link": count(LINK), "skipped": count(*SKIPPED), "conflicts": count(CONFLICT),
                "blockers": count(BUSY, ALIAS_MISSING, OUTBOUND_MODE, INTERFACE_DIFFERS, MISSING_VARIABLE)}

    def _token(self, items: list[dict]) -> str:
        """A hash over everything the answer is made of: the selection (the blueprint's version), the host and its values (their version), and
        the ordered objects with their resolved payload and verdict. The state of the firewall is not in it."""
        body = {
            "blueprint": blueprint_service.version_of(self.blueprint), "host": [str(self.host.id), self.host.base_url, self.host.enabled],
            "variables": edit_version.version_of(values=variables_service.host_values(self.host)),
            "items": [[i["stage"], i["position"], i["kind"], i["id"], i["verdict"], i["payload"], i["live_uuid"]] for i in items],
        }
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()


def _is_uuid(value) -> bool:
    import uuid
    try:
        uuid.UUID(str(value))
    except ValueError:
        return False
    return True


async def build_preview(db: AsyncSession, run: BlueprintRun, blueprint: Blueprint, host: OpnsenseHost, *, fresh: bool = False) -> dict:
    """The overall preview of ``run`` (``blueprint`` on ``host``). Reads, never writes. ``fresh``: the management check does not use the
    cached picture of the firewall (the start of a run asks again, 10.1 S0)."""
    return await _Builder(db, run, blueprint, host, fresh=fresh).build()
