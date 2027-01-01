"""Kanonische Darstellung der zentralen Objekte und deren YAML-Text.

`canonical(db)` liefert dieselbe Form, die der Lader aus einer Datei erzeugt (Feldnamen und -folge des Schemas). Der
Planer vergleicht beide; der Export schreibt sie nur aus. Deterministisch: feste Abschnittsfolge, Objekte nach Schlüssel,
Ziel- und Mitgliederlisten sortiert, alle Felder immer (auch Defaults und `null`), kein Zeitstempel.
"""
import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config_code import schema
from app.models.alias import FirewallAlias
from app.models.category import FirewallCategory
from app.models.host import OpnsenseHost
from app.models.npt import NptRule
from app.models.one_to_one import OneToOneRule
from app.models.outbound_nat import OutboundNatRule
from app.models.policy import DeviceGroup
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.port_forward import PortForwardRule
from app.models.rule import FirewallRule
from app.services import alias_secrets
from app.version import APP_VERSION

HEADER = (
    "# OPNexus configuration (schema v{schema}), exported by OPNexus {version}.\n"
    "# Contains no access to firewalls, users, tokens or keys. Check: opnexus apply FILE --dry-run\n"
)


def _ordered(doc: type[schema._Doc], values: dict) -> dict:
    """Values in the field order of the schema model; a missing or extra field is a bug in the exporter."""
    fields = list(doc.model_fields)
    if set(values) != set(fields):
        raise RuntimeError(f"{doc.__name__}: exporter fields differ from schema ({sorted(set(values) ^ set(fields))})")
    return {name: values[name] for name in fields}


def _targets(doc: type[schema._Doc], obj, hierarchy_names: dict) -> dict:
    values = {"hosts": sorted(h.name for h in obj.targets), "groups": sorted(g.name for g in obj.groups)}
    if "hierarchy_group" in doc.model_fields:
        values["hierarchy_group"] = hierarchy_names.get(obj.policy_hierarchy_group_id)
    return _ordered(doc, values)


def _flat(doc: type[schema._Doc], obj, **extra) -> dict:
    """Scalar columns of `obj` for every schema field that is not computed here (`key` comes from `config_key`)."""
    values = dict(extra)
    for name in doc.model_fields:
        if name in values:
            continue
        values[name] = obj.config_key if name == "key" else getattr(obj, name)
    return _ordered(doc, values)


def _hierarchy_order(groups: list[PolicyHierarchyGroup]) -> list[PolicyHierarchyGroup]:
    """Parents before children, siblings by name; the same rule the loader expects."""
    children: dict = {}
    for group in groups:
        children.setdefault(group.parent_id, []).append(group)
    ordered: list[PolicyHierarchyGroup] = []

    def walk(parent_id) -> None:
        for group in sorted(children.get(parent_id, []), key=lambda g: g.name):
            ordered.append(group)
            walk(group.id)

    walk(None)
    return ordered


async def canonical(db: AsyncSession, kinds: set[str] | None = None) -> dict[str, list | dict]:
    """{kind: content} for the requested kinds (default all), in file order."""
    wanted = set(schema.KINDS) if kinds is None else kinds
    out: dict[str, list | dict] = {}

    all_groups = (await db.execute(select(PolicyHierarchyGroup).options(selectinload(PolicyHierarchyGroup.hosts)))).scalars().all()
    hierarchy_names = {g.id: g.name for g in all_groups}

    if "device_groups" in wanted:
        groups = (await db.execute(select(DeviceGroup).options(selectinload(DeviceGroup.hosts)))).scalars().all()
        out["device_groups"] = [
            _ordered(schema.DeviceGroupDoc, {"name": g.name, "description": g.description or "", "hosts": sorted(h.name for h in g.hosts)})
            for g in sorted(groups, key=lambda g: g.name)
        ]

    if "policy_hierarchy_groups" in wanted:
        out["policy_hierarchy_groups"] = [
            _ordered(schema.HierarchyGroupDoc, {
                "name": g.name,
                "parent": hierarchy_names.get(g.parent_id),
                "description": g.description or "",
                "hosts": sorted(h.name for h in g.hosts),
            })
            for g in _hierarchy_order(list(all_groups))
        ]

    if "categories" in wanted:
        categories = (await db.execute(
            select(FirewallCategory).options(selectinload(FirewallCategory.targets), selectinload(FirewallCategory.groups))
        )).scalars().all()
        out["categories"] = [
            _ordered(schema.CategoryDoc, {"name": c.name, "color": c.color or "", "targets": _targets(schema.Targets, c, hierarchy_names)})
            for c in sorted(categories, key=lambda c: c.name)
        ]

    if "aliases" in wanted:
        aliases = (await db.execute(
            select(FirewallAlias).options(selectinload(FirewallAlias.targets), selectinload(FirewallAlias.groups))
        )).scalars().all()
        out["aliases"] = [
            _ordered(schema.AliasDoc, {
                "name": a.name,
                "type": a.type,
                "description": a.description or "",
                "enabled": a.enabled,
                "entries": [line for line in (a.content or "").split("\n") if line],
                "proto": (a.proto.split(",") if a.proto else ["IPv4", "IPv6"]) if a.type == "geoip" else (a.proto.split(",") if a.type == "asn" and a.proto else None),
                "update_hours": round((a.update_days or 1.0) * 24) if a.type == "urltable" else None,
                "categories": sorted(c.name for c in a.categories) if a.categories_managed else None,
                "targets": _targets(schema.TargetsWithHierarchy, a, hierarchy_names),
            })
            for a in sorted(aliases, key=lambda a: a.name)
        ]

    simple = (
        ("rules", FirewallRule, schema.RuleDoc, schema.Targets),
        ("port_forwards", PortForwardRule, schema.PortForwardDoc, schema.TargetsWithHierarchy),
        ("one_to_one", OneToOneRule, schema.OneToOneDoc, schema.TargetsWithHierarchy),
        ("npt", NptRule, schema.NptDoc, schema.TargetsWithHierarchy),
        ("outbound_nat", OutboundNatRule, schema.OutboundNatDoc, schema.TargetsWithHierarchy),
    )
    for kind, model, doc, targets_doc in simple:
        if kind not in wanted:
            continue
        rows = (await db.execute(select(model).options(selectinload(model.targets), selectinload(model.groups)))).scalars().all()
        out[kind] = [
            _flat(doc, row, targets=_targets(targets_doc, row, hierarchy_names),
                  **({"categories": sorted(c.name for c in row.categories) if row.categories_managed else None} if kind == "rules" else {}))
            for row in sorted(rows, key=lambda r: r.config_key)
        ]

    if "policy_hierarchy_rules" in wanted:
        rules = (await db.execute(select(PolicyHierarchyRule))).scalars().all()
        group_order = {g.id: i for i, g in enumerate(_hierarchy_order(list(all_groups)))}
        out["policy_hierarchy_rules"] = [
            _flat(schema.HierarchyRuleDoc, r, group=hierarchy_names[r.hierarchy_group_id])
            for r in sorted(rules, key=lambda r: (group_order[r.hierarchy_group_id], r.rulebase != "pre", r.sequence, str(r.id)))  # deploy order
        ]

    if "variables" in wanted:
        hosts = (await db.execute(select(OpnsenseHost).options(selectinload(OpnsenseHost.variables)))).scalars().all()
        out["variables"] = {
            h.name: {v.name: v.value for v in sorted(h.variables, key=lambda v: v.name)}
            for h in sorted(hosts, key=lambda h: h.name)
            if h.variables
        }
    if "guarded_change_profiles" in wanted:
        from app.models.guarded_change import GuardedChangeProfile
        hosts = {h.id: h.name for h in (await db.execute(select(OpnsenseHost))).scalars().all()}
        profiles = (await db.execute(select(GuardedChangeProfile))).scalars().all()
        grouped: dict[str, list] = {}
        for prof in sorted(profiles, key=lambda x: (hosts.get(x.host_id, ""), x.name, str(x.id))):
            if prof.host_id in hosts:
                grouped.setdefault(hosts[prof.host_id], []).append(_ordered(schema.GuardedChangeProfileDoc, {
                    "name": prof.name, "source_iface": prof.source_iface, "test_ip": prof.test_ip,
                    "window_seconds": prof.window_seconds, "probes": list(prof.probes or [])}))
        out["guarded_change_profiles"] = {name: grouped[name] for name in sorted(grouped)}
    return out


def dump_yaml(content: dict[str, list | dict]) -> str:
    """The file text: fixed header, `opnexus_config: 1`, then the sections in schema order."""
    document = {"opnexus_config": schema.SCHEMA_VERSION, **{kind: content[kind] for kind in schema.KINDS if kind in content}}
    body = yaml.safe_dump(document, sort_keys=False, default_flow_style=False, allow_unicode=True, width=4096)
    return HEADER.format(schema=schema.SCHEMA_VERSION, version=APP_VERSION) + body


async def export_yaml(db: AsyncSession, kinds: set[str] | None = None) -> str:
    """The file for a person: access tokens in alias addresses are masked (``canonical`` keeps them, the plan compares them)."""
    content = await canonical(db, kinds)
    for alias in content.get("aliases", []):
        alias["entries"] = [alias_secrets.mask_content(entry) for entry in alias["entries"]]
        for name in ("proto", "update_hours"):       # only GeoIP, URL tables and ASN with a restriction have them: the file of every other alias stays as before 1.48
            if alias[name] is None:
                del alias[name]
    return dump_yaml(content)
