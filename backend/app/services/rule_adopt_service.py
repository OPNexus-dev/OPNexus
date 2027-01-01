"""Takes over a firewall rule that was created by hand on a host, so it can be
edited, versioned and deployed from OPNexus like any other rule.

Adoption itself writes NOTHING to the firewall: it records the rule as it is
right now (read fresh from the host at adoption time, never from what the
browser sent) together with its OPNsense UUID. The first change afterwards goes
through the normal preview → push → confirm/auto-revert flow.

Only rules OPNexus can describe without distortion are adopted. A rule using
something the model cannot express (several interfaces, an inverted source, a
non-quick rule, ...) is refused with the reason instead of being imported in a
way that would silently change its meaning on the next edit. Fields the model
does not know about (gateway, state options, schedules, tags, ...) are left
alone on the firewall: setRule only overwrites the fields it is sent.
"""
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.services import adopt_link_service, category_adopt_service, opnsense_client, rule_family
from app.services.adopt_common import NotAdoptable, NotFoundOnHost, clean, interface_role_for, on, roles_matching  # noqa: F401  (NotAdoptable is re-exported for routers/rules.py)
from app.services.policy_service import revision
from app.services.rule_deploy_service import _build_payload


class RuleNotFoundOnHost(NotFoundOnHost):
    pass


_on = on
_clean = clean


def reasons_not_adoptable(row: dict, managed_uuids: set[str]) -> list[str]:
    """Machine-readable reasons (the UI translates them); empty = adoptable."""
    reasons = []
    if row.get("is_automatic"):
        reasons.append("automatic")
    if _clean(row.get("uuid")) in managed_uuids:
        reasons.append("already_managed")
    interface = _clean(row.get("interface"))
    if not interface or "," in interface:
        reasons.append("interface_not_single")
    if _on(row.get("interfacenot")):
        reasons.append("negated_interface")
    if _on(row.get("source_not")):
        reasons.append("negated_source")
    if _on(row.get("destination_not")):
        reasons.append("negated_destination")
    if _clean(row.get("received-on")):
        reasons.append("received_on")
    if _clean(row.get("quick")) != "1":
        reasons.append("not_quick")
    if _clean(row.get("direction")) not in ("in", "out"):
        reasons.append("direction_unsupported")
    if _clean(row.get("action")) not in ("pass", "block", "reject"):
        reasons.append("action_unsupported")
    if _clean(row.get("ipprotocol")) not in ("inet", "inet6", rule_family.HYBRID):
        reasons.append("ipprotocol_unsupported")
    if rule_family.hybrid_literal({key: _clean(row.get(key)) for key in ("ipprotocol", *rule_family.FIELDS)}):
        reasons.append("hybrid_literal_address")
    if rule_family.icmp6_conflict(_clean(row.get("ipprotocol")), _clean(row.get("protocol"))):
        reasons.append("icmp6_family")
    if not _clean(row.get("description")):
        reasons.append("no_description")
    return reasons


def _values(row: dict) -> dict:
    """The fields OPNexus manages, normalised exactly as adopting stores them (also what a link compares)."""
    return {
        "description": _clean(row.get("description")),
        "interface": _clean(row.get("interface")),
        "direction": _clean(row.get("direction")),
        "ipprotocol": _clean(row.get("ipprotocol")),
        "protocol": _clean(row.get("protocol")) or "any",
        "action": _clean(row.get("action")),
        "source_net": _clean(row.get("source_net")) or "any",
        "source_port": _clean(row.get("source_port")) or None,
        "destination_net": _clean(row.get("destination_net")) or "any",
        "destination_port": _clean(row.get("destination_port")) or None,
        "enabled": _on(row.get("enabled")),
        "log": _on(row.get("log")),
    }


LINK_SPEC = adopt_link_service.LinkSpec(
    model=FirewallRule, deployment=RuleDeployment, fk="rule_id", uuid_attr="opnsense_rule_uuid",
    identity="description", payload=_build_payload, revision=revision,
)


async def _managed_uuids(db: AsyncSession, host: OpnsenseHost) -> set[str]:
    rows = await db.scalars(
        select(RuleDeployment.opnsense_rule_uuid).where(
            RuleDeployment.host_id == host.id, RuleDeployment.opnsense_rule_uuid.is_not(None)
        )
    )
    return set(rows.all())


async def _live_rows(host: OpnsenseHost) -> list[dict]:
    data = await opnsense_client.search_rules(host, all_rows=True)
    rows = data.get("rows", []) if isinstance(data, dict) else []
    return [r for r in rows if isinstance(r, dict) and r.get("uuid")]


async def list_unmanaged(db: AsyncSession, host: OpnsenseHost) -> list[dict]:
    managed = await _managed_uuids(db, host)
    central = await adopt_link_service.load_central(db, LINK_SPEC)
    category_names = await category_adopt_service.central_names(db)
    result = []
    for row in await _live_rows(host):
        if row.get("is_automatic"):
            continue  # built-in/system rules never show up here at all
        reasons = reasons_not_adoptable(row, managed)
        if "already_managed" in reasons:
            continue
        matches, similar = adopt_link_service.find(central, LINK_SPEC, host, _values(row))
        matches, similar = category_adopt_service.refine(matches, similar, row)    # an exact twin with other categories is only a hint
        result.append({
            "matches": [adopt_link_service.describe(LINK_SPEC, m) for m in matches],
            # a rule of the same description that differs in nothing but the categories can be linked once the operator says which side counts
            "similar": [{**adopt_link_service.describe(LINK_SPEC, m), **({} if reasons else category_adopt_service.link_choices(m, row, category_names, ("categories",)))}
                        for m in similar],
            "linkable": any(not m.busy for m in matches) and not reasons,
            "uuid": _clean(row.get("uuid")),
            "description": _clean(row.get("description")),
            "interface": _clean(row.get("interface")),
            "interface_label": _clean(row.get("%interface")) or _clean(row.get("interface")),
            "interface_roles": roles_matching(host, _clean(row.get("interface"))),
            "direction": _clean(row.get("direction")),
            "action": _clean(row.get("action")),
            "ipprotocol": _clean(row.get("ipprotocol")),
            "protocol": _clean(row.get("protocol")) or "any",
            "source_net": _clean(row.get("source_net")) or "any",
            "source_port": _clean(row.get("source_port")),
            "destination_net": _clean(row.get("destination_net")) or "any",
            "destination_port": _clean(row.get("destination_port")),
            "enabled": _on(row.get("enabled")),
            "log": _on(row.get("log")),
            "adoptable": not reasons,
            "reasons": reasons,
            "categories": category_adopt_service.names_of(row),
            "kept": ["categories"] if category_adopt_service.kept_for(row, category_names) else [],
        })
    return result


async def adopt(db: AsyncSession, host: OpnsenseHost, rule_uuid: str, link_to=None, interface_role: str | None = None,
                rows: list[dict] | None = None, categories_from: str | None = None) -> FirewallRule:
    """Takes the rule over as a new central rule, or - with `link_to` - links it to that existing rule. ``categories_from`` ("central" | "firewall"): which
    side counts when the categories of the two differ."""
    if link_to is not None:
        existing = await db.scalar(select(RuleDeployment).where(
            RuleDeployment.host_id == host.id, RuleDeployment.opnsense_rule_uuid == rule_uuid))
        if existing is not None:
            if existing.rule_id == link_to:
                return await db.get(FirewallRule, link_to)  # second click: already linked
            raise NotAdoptable(["already_managed"])
    managed = await _managed_uuids(db, host)
    rows = await _live_rows(host) if rows is None else rows     # the assistant reads once for all its rules
    row = next((r for r in rows if _clean(r.get("uuid")) == rule_uuid), None)
    if row is None:
        raise RuleNotFoundOnHost(rule_uuid)
    reasons = reasons_not_adoptable(row, managed)
    if reasons:
        raise NotAdoptable(reasons)
    if link_to is not None:
        target = await db.get(FirewallRule, link_to)
        extra = category_adopt_service.link_diff(target, row) if target is not None else []
        linked = await adopt_link_service.link(db, LINK_SPEC, host, link_to, rule_uuid, _values(row), extra_diff=extra, categories_from=categories_from,
                                              firewall_categories=lambda: category_adopt_service.firewall_categories(db, host, row))
        await category_adopt_service.register_linked(db, host, linked, row)
        return linked

    values = _values(row)
    if interface_role:  # stored as the role, so the next firewall can be linked to it with ITS interface
        values["interface"] = interface_role_for(host, interface_role, values["interface"])
    rule = FirewallRule(**values, targets=[host], groups=[], categories=[])
    db.add(rule)
    await db.flush()
    status = await category_adopt_service.attach(db, host, rule, row)     # the categories it carries, matched by name; nothing is written to the firewall
    rule.adopt_kept = ["categories"] if status == "kept" else []       # not stored: the answer of the adoption names what stays as it is on the firewall
    revision(db, rule, "Von Firewall übernommen")
    db.add(RuleDeployment(
        rule_id=rule.id,
        host_id=host.id,
        status="success",
        message="Von der Firewall übernommen",
        opnsense_rule_uuid=rule_uuid,
        last_payload=_build_payload(rule, host),
        previous_payload=None,
    ))
    await db.flush()
    return rule
