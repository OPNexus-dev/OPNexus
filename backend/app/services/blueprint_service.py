"""Blueprints (R20, docs/DESIGN-BLUEPRINT.md sections 4 to 7): which objects a blueprint stands for, the variable and role schema
derived from them, and the delete guards that keep a blueprint's groups, hierarchy group and host from disappearing.

A blueprint copies nothing. What a host gets follows from its membership, exactly as it does without a blueprint:

* every rule, alias, port forward, 1:1 and outbound NAT entry and every VPN object that has one of the blueprint's device groups
  as a target;
* every alias and NAT entry that has the blueprint's hierarchy group, or one of its ancestors, as the authoring group (the subtree
  semantics of ``policy_hierarchy_target_service.hydrate_hierarchy_targets``: a host in group H is reached by a resource authored on H
  or on any ancestor of H);
* every hierarchy rule of the group chain (the group and its ancestors).

The test suite pins that equality against ``effective_hosts``: after a host is really assigned to the groups, exactly these objects list
it as a target and no others.

The schema is *derived*, never maintained: a variable exists because an object of the blueprint uses ``{{NAME}}`` in its payload. The
blueprint only stores annotations (label, help, kind, example, required). An example is placeholder text for a form field and is never
used as a value; the schema carries no value or default at all.
"""
import uuid
from dataclasses import dataclass

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.alias import FirewallAlias
from app.models.blueprint import OPEN_RUN_STATUSES, Blueprint, BlueprintRun, blueprint_groups
from app.models.ipsec_tunnel import IpsecTunnel
from app.models.one_to_one import OneToOneRule
from app.models.openvpn_instance import OpenVpnInstance
from app.models.outbound_nat import OutboundNatRule
from app.models.policy import DeviceGroup
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.port_forward import PortForwardRule
from app.models.rule import FirewallRule
from app.models.wireguard_tunnel import WireguardTunnel
from app.services import (alias_deploy_service, edit_version, one_to_one_deploy_service, outbound_nat_deploy_service, policy_hierarchy_deploy_service,
                          port_forward_deploy_service, rule_deploy_service, variables_service)

# Kind, model and the builder of the payload (None: the object has no variables; VPN objects know none). The order is the order the
# objects are listed in; the order they are rolled out in is the business of the run, not of this list.
_KINDS = (
    ("alias", FirewallAlias, alias_deploy_service),
    ("port_forward", PortForwardRule, port_forward_deploy_service),
    ("one_to_one", OneToOneRule, one_to_one_deploy_service),
    ("outbound_nat", OutboundNatRule, outbound_nat_deploy_service),
    ("rule", FirewallRule, rule_deploy_service),
    ("ipsec_tunnel", IpsecTunnel, None),
    ("openvpn_instance", OpenVpnInstance, None),
    ("wireguard_tunnel", WireguardTunnel, None),
)
HIERARCHY_RULE = "policy_hierarchy_rule"
OBJECT_KINDS = tuple(kind for kind, _, _ in _KINDS) + (HIERARCHY_RULE,)


@dataclass(frozen=True)
class BlueprintObject:
    kind: str
    id: uuid.UUID
    label: str
    entity: object


def _label(entity) -> str:
    """What a person calls the object: an alias by its name, a WireGuard tunnel by its server name, the rest by their description."""
    return (getattr(entity, "name", None) or getattr(entity, "description", None) or getattr(entity, "server_name", None) or str(entity.id))


async def hierarchy_chain(db: AsyncSession, group_id: uuid.UUID | None) -> list[PolicyHierarchyGroup]:
    """The group and its ancestors, the group itself first (a cycle cannot form: ``assert_no_cycle``; the loop is guarded anyway)."""
    chain: list[PolicyHierarchyGroup] = []
    seen: set[uuid.UUID] = set()
    while group_id is not None and group_id not in seen:
        seen.add(group_id)
        group = await db.get(PolicyHierarchyGroup, group_id)
        if group is None:
            break
        chain.append(group)
        group_id = group.parent_id
    return chain


async def blueprint_objects(db: AsyncSession, blueprint: Blueprint) -> list[BlueprintObject]:
    """Every object a host receives by joining the blueprint (its device groups and its hierarchy group). Read only."""
    group_ids = [g.id for g in blueprint.groups]
    chain_ids = [g.id for g in await hierarchy_chain(db, blueprint.hierarchy_group_id)]
    found: list[BlueprintObject] = []
    for kind, model, _service in _KINDS:
        conditions = []
        if group_ids:
            conditions.append(model.groups.any(DeviceGroup.id.in_(group_ids)))
        if chain_ids and hasattr(model, "policy_hierarchy_group_id"):
            conditions.append(model.policy_hierarchy_group_id.in_(chain_ids))
        if not conditions:
            continue
        rows = (await db.scalars(select(model).where(or_(*conditions)))).unique().all()
        found.extend(BlueprintObject(kind, row.id, _label(row), row) for row in sorted(rows, key=lambda r: (_label(r), str(r.id))))
    if chain_ids:
        rules = (await db.scalars(select(PolicyHierarchyRule).where(PolicyHierarchyRule.hierarchy_group_id.in_(chain_ids)))).all()
        found.extend(BlueprintObject(HIERARCHY_RULE, r.id, r.description, r) for r in sorted(rules, key=lambda r: (r.description, str(r.id))))
    return found


def _names_of(obj: BlueprintObject) -> set[str]:
    if obj.kind == HIERARCHY_RULE:   # reached through the group tree: only the interface field can hold a role
        return variables_service.names_in_payload(policy_hierarchy_deploy_service._base_payload(obj.entity))
    service = next(s for k, _, s in _KINDS if k == obj.kind)
    return variables_service.names_in_payload(service._base_payload(obj.entity)) if service is not None else set()


def version_of(row: Blueprint) -> str:
    """What can be edited: name, description, the groups (as a set), the hierarchy group, the annotations and the options (R23)."""
    return edit_version.version_of(
        name=row.name, description=row.description, groups=sorted(str(g.id) for g in row.groups),
        hierarchy_group=row.hierarchy_group_id, annotations=row.annotations or {}, options=row.options or {})


def _annotation(annotations: dict, name: str) -> dict:
    note = annotations.get(name) or {}
    return {"label": note.get("label") or "", "help": note.get("help") or "", "kind": note.get("kind"),
            "example": note.get("example") or "", "required": bool(note.get("required"))}


async def derived_schema(db: AsyncSession, blueprint: Blueprint, objects: list[BlueprintObject] | None = None) -> dict:
    """The variables and roles a host needs for this blueprint, taken from the objects (never from the stored host values), with the
    annotations of the blueprint. A name without an annotation is listed with its own name as the label; an annotation for a name no
    object uses any more is listed under ``unused_annotations``. There is no value and no default anywhere in the answer: ``example``
    is placeholder text only."""
    objects = await blueprint_objects(db, blueprint) if objects is None else objects
    used: dict[str, list[dict]] = {}
    for obj in objects:
        for name in sorted(_names_of(obj)):
            used.setdefault(name, []).append({"kind": obj.kind, "id": str(obj.id), "label": obj.label})
    annotations = blueprint.annotations or {}
    variables = []
    for name in sorted(used, key=lambda n: (variables_service.is_role(n), n)):
        role = variables_service.is_role(name)
        note = _annotation(annotations, name)
        variables.append({
            "name": name, "role": role,
            "label": note["label"] or name, "help": note["help"],
            "kind": "interface" if role else note["kind"],
            "example": note["example"],
            "required": role and note["required"],   # an ordinary variable is always needed; only a role can be optional
            "annotated": name in annotations,
            "used_by": used[name],
        })
    counts = {kind: 0 for kind in OBJECT_KINDS}
    for obj in objects:
        counts[obj.kind] += 1
    return {"blueprint_id": str(blueprint.id), "objects": {**counts, "total": len(objects)},
            "variables": variables, "unused_annotations": sorted(n for n in annotations if n not in used)}


def clean_annotations(raw: dict) -> dict[str, dict]:
    """Validated, normalised annotations. A name must be a valid variable name; ``required`` only makes sense for a role, and a role's kind
    can only be ``interface``."""
    cleaned: dict[str, dict] = {}
    for name, note in raw.items():
        if not variables_service.NAME_RE.fullmatch(name):
            raise api_error(422, ErrorCode.BLUEPRINT_INVALID, field=f"annotations.{name[:40]}")
        role = variables_service.is_role(name)
        if role and not variables_service.ROLE_NAME_RE.fullmatch(name):
            raise api_error(422, ErrorCode.BLUEPRINT_INVALID, field=f"annotations.{name}")
        if note.required and not role:
            raise api_error(422, ErrorCode.BLUEPRINT_INVALID, field=f"annotations.{name}.required")
        if role and note.kind not in (None, "interface"):
            raise api_error(422, ErrorCode.BLUEPRINT_INVALID, field=f"annotations.{name}.kind")
        if not role and note.kind == "interface":
            raise api_error(422, ErrorCode.BLUEPRINT_INVALID, field=f"annotations.{name}.kind")
        cleaned[name] = {"label": note.label.strip(), "help": note.help.strip(), "kind": note.kind,
                         "example": note.example.strip(), "required": note.required}
    return cleaned


# ── delete guards (called from the group, hierarchy-group and host routers) ──────────────────────────────────────

async def ensure_device_group_free(db: AsyncSession, group_id: uuid.UUID) -> None:
    name = await db.scalar(select(Blueprint.name).join(blueprint_groups, blueprint_groups.c.blueprint_id == Blueprint.id)
                           .where(blueprint_groups.c.group_id == group_id).order_by(Blueprint.name).limit(1))
    if name is not None:
        raise api_error(409, ErrorCode.BLUEPRINT_GROUP_IN_USE, blueprint=name)


async def ensure_hierarchy_group_free(db: AsyncSession, group_id: uuid.UUID) -> None:
    name = await db.scalar(select(Blueprint.name).where(Blueprint.hierarchy_group_id == group_id).order_by(Blueprint.name).limit(1))
    if name is not None:
        raise api_error(409, ErrorCode.BLUEPRINT_GROUP_IN_USE, blueprint=name)


async def ensure_host_free(db: AsyncSession, host_id: uuid.UUID) -> None:
    """A host with an open set-up run cannot be deleted: the run would be left without its firewall."""
    name = await db.scalar(select(BlueprintRun.blueprint_name).where(
        BlueprintRun.host_id == host_id, BlueprintRun.status.in_(OPEN_RUN_STATUSES)).limit(1))
    if name is not None:
        raise api_error(409, ErrorCode.BLUEPRINT_RUN_ACTIVE, blueprint=name)


async def ensure_blueprint_has_no_open_run(db: AsyncSession, blueprint_id: uuid.UUID) -> None:
    name = await db.scalar(select(BlueprintRun.blueprint_name).where(
        BlueprintRun.blueprint_id == blueprint_id, BlueprintRun.status.in_(OPEN_RUN_STATUSES)).limit(1))
    if name is not None:
        raise api_error(409, ErrorCode.BLUEPRINT_RUN_ACTIVE, blueprint=name)
