"""Guarded Change as a second way to deploy an OPNexus rule ("deploy guarded").

The change is built from exactly what the normal deploy would write on that host (rule_deploy_service._build_payload:
the wire payload with the host's variables resolved and, for a rule that manages its categories, the category UUIDs of
that firewall): `set` on the UUID OPNexus knows there, else `add`. An empty value is part of the change: it is how a
field is cleared (the firewall keeps every field that is not sent). Fields OPNexus does not manage are never named.
The operation
remembers the rule (its "created" event carries source_rule), and when the firewall confirms it, OPNexus records the
deployment like a normal deploy would (rule_deployments: success, the firewall's UUID, the payload as written) - in the
same transaction as the confirmation. The rule is then part of OPNexus' inventory, not a foreign difference.
"""
import uuid
from contextlib import contextmanager

from sqlalchemy import select

from app.models.host import OpnsenseHost
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.errors import ErrorCode, api_error
from app.services import audit_service, category_wire, opnsense_client, rule_family
from app.services.bounded import map_bounded, results_of
from app.services.opnsense_client import OPNEXUS_ONLY_RULE_KEYS, OpnsenseAPIError

RULE_KEYS = ("enabled", "action", "quick", "interface", "direction", "ipprotocol", "protocol", "source_net", "source_port",
             "destination_net", "destination_port", "description", "log")

# Guarded Change proves a filter rule per address family and cannot yet do that for one that covers both: such a rule takes the normal way only.
HYBRID_TEXT = ("Guarded Change kann Regeln für IPv4+IPv6 noch nicht prüfen. Rolle die Regel ohne Guarded Change aus; die Prüfung des Verwaltungszugangs "
               "und die automatische Rücknahme gelten dort weiter.")
# (a normal removal has no confirmation window, so this one does not promise an automatic revert)
HYBRID_REMOVE_TEXT = ("Guarded Change kann Regeln für IPv4+IPv6 noch nicht prüfen. Entferne oder lösche die Regel ohne Guarded Change; die Prüfung des "
                      "Verwaltungszugangs gilt dort weiter.")


def is_hybrid(rule: FirewallRule, dep: RuleDeployment | None) -> bool:
    """Is IPv4+IPv6 involved on this firewall: the rule as it is now, what was last written there, or - while a rollback is still armed - what
    the firewall goes back to. A change from IPv4+IPv6 to one version counts too: the firewall's plugin would accept it and could not prove it."""
    written = [dep.last_payload, dep.previous_payload if dep.revert_deadline is not None else None] if dep else []
    return rule.ipprotocol == rule_family.HYBRID or any((p or {}).get("ipprotocol") == rule_family.HYBRID for p in written)


def _rules_set(change: dict) -> set[str]:
    """The identifiers of the rules a validated change sets (``op: set``), also inside a change set."""
    parts = change.get("parts") if change.get("type") == "changeset" else [change]
    return {str(p.get("uuid") or "").lower() for p in parts or [] if (p.get("type") or "rule") == "rule" and p.get("op") == "set"}


async def ensure_live_rules_provable(checks: list[tuple[OpnsenseHost, dict]]) -> None:
    """Before a guarded start: a rule a change sets must not be IPv4+IPv6 on the firewall NOW. ``is_hybrid`` knows what OPNexus holds and wrote
    there, not a change made by hand on the firewall. ``checks``: (firewall, validated change) of everything that is started together. Reads
    only the firewalls where a rule is set, each once, side by side; one that cannot be read refuses the start. Looked at when the operation or
    the rollout is started, not again before a later step of a rollout."""
    wanted: dict = {}
    hosts: dict = {}
    for host, change in checks:
        if uuids := _rules_set(change):
            hosts[host.id] = host
            wanted.setdefault(host.id, set()).update(uuids)

    async def one(host: OpnsenseHost) -> None:
        try:
            data = await opnsense_client.search_rules(host, all_rows=True)
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail=str(exc)[:300]) from exc
        rows = data.get("rows") if isinstance(data, dict) else None
        if not isinstance(rows, list):
            raise api_error(502, ErrorCode.GUARDED_CHANGE_FIREWALL_ERROR, detail="Die Regeln der Firewall sind nicht lesbar")
        if any(str(r.get("uuid") or "").lower() in wanted[host.id] and str(r.get("ipprotocol") or "").strip() == rule_family.HYBRID for r in rows):
            from app.services.guarded_change.service import bad
            raise bad(HYBRID_TEXT)

    results_of(await map_bounded(one, hosts.values()))


async def change_for_rule(db, rule: FirewallRule, host: OpnsenseHost, sequence: str | None = None) -> dict:
    """The Guarded Change change for this rule on this host, plus what OPNexus knows of it there."""
    from app.services.rule_deploy_service import _build_payload
    from app.services.guarded_change.service import bad
    payload = _build_payload(rule, host)
    await category_wire.ensure_settled(db, rule, [host])          # as the normal deploy (checked_deploy)
    try:
        # relink=False: building (and showing) a change records nothing
        wire, _ = await category_wire.wire_payload(db, host, payload, relink=False)
    except OpnsenseAPIError as exc:
        raise bad(str(exc)) from exc
    fields = {k: str(v) for k, v in wire.items() if k not in OPNEXUS_ONLY_RULE_KEYS}
    if sequence:
        fields["sequence"] = str(sequence)
    dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.host_id == host.id))
    on_firewall = bool(dep and dep.opnsense_rule_uuid and dep.status in ("success", "reverted", "error"))
    change = {"op": "set", "uuid": dep.opnsense_rule_uuid, "rule": fields} if on_firewall else {"op": "add", "rule": fields}
    return {"change": change,
            "categories": payload.get(category_wire.KEY),          # the central ids (None: not managed), for the record
            "deployment": {"status": dep.status, "uuid": dep.opnsense_rule_uuid} if dep else None,
            "normal_deploy_open": bool(dep and dep.status in ("pending", "revert_failed")),
            "suggested_sequence": "1" if rule.placement == "top" else None,
            "unsupported": rule_family.HYBRID if is_hybrid(rule, dep) else None}


async def ensure_may_deploy(db, rule: FirewallRule, host: OpnsenseHost) -> None:
    """What the normal deploy refuses about the rule and its targets refuses a guarded one too (checked_deploy, the same functions).
    Not for a guarded removal: taking a rule off a firewall gives its aliases no new meaning."""
    from app.services import checked_deploy
    await checked_deploy.ensure_rule_fits_target(db, checked_deploy.RULE, rule.id, host.id)


async def change_for_removal(db, rule: FirewallRule, host: OpnsenseHost) -> dict:
    """The Guarded Change change that takes this rule off this firewall: delete of the UUID OPNexus deployed it under
    (`change` is None when it is not deployed there)."""
    dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.host_id == host.id))
    on_firewall = bool(dep and dep.opnsense_rule_uuid and dep.status == "success")
    return {"change": {"op": "delete", "uuid": dep.opnsense_rule_uuid} if on_firewall else None,
            "deployment": {"status": dep.status, "uuid": dep.opnsense_rule_uuid} if dep else None,
            "normal_deploy_open": bool(dep and dep.status in ("pending", "revert_failed")),
            "unsupported": rule_family.HYBRID if is_hybrid(rule, dep) else None}


def same_change(a: dict, b: dict) -> bool:
    """The change the person started is the one OPNexus builds from the rule now (management_path aside)."""
    strip = lambda c: {k: v for k, v in (c or {}).items() if k != "management_path"}   # noqa: E731
    return strip(a) == strip(b)


def source_rule(op) -> uuid.UUID | None:
    created = next((e for e in op.events or [] if e.get("event") == "created"), {})
    src = created.get("source") or {}
    try:
        return uuid.UUID(src["rule_id"]) if src.get("kind") == "rule" else None
    except (KeyError, ValueError, TypeError):
        return None


def source_action(op) -> str:
    created = next((e for e in op.events or [] if e.get("event") == "created"), {})
    return (created.get("source") or {}).get("action") or "deploy"


def source_flag(op, name: str) -> bool:
    created = next((e for e in op.events or [] if e.get("event") == "created"), {})
    return bool((created.get("source") or {}).get(name))


def source_comment(op) -> str:
    created = next((e for e in op.events or [] if e.get("event") == "created"), {})
    return str((created.get("source") or {}).get("comment") or "")


@contextmanager
def audit_as(op):
    """The deployment entry of a guarded rule change is filed like the normal path's: the person who asked, under the id of
    their request, as "deploy" or "remove", with the comment of the deploy. Other changes: nothing."""
    if source_rule(op) is None:
        yield
        return
    created = next((e for e in op.events or [] if e.get("event") == "created"), {})
    comment = source_comment(op)
    token = audit_service.context.set({"actor": f"{op.created_by or 'system'} (Guarded Change)"[:150], "id": created.get("audit_id") or str(op.id),
                                       "action": source_action(op), **({"comment": comment} if comment else {})})
    try:
        yield
    finally:
        audit_service.context.reset(token)


def source_categories(op) -> str:
    created = next((e for e in op.events or [] if e.get("event") == "created"), {})
    return str((created.get("source") or {}).get("categories") or "")


async def _delete_rule_if_free(db, op, rule: FirewallRule, removed: RuleDeployment | None) -> None:
    """"Delete guarded": the last firewall confirmed the removal - the rule goes from OPNexus too (what the plain delete does after
    taking the rule off its firewalls). While a deployment is left (a step before stopped, a firewall outside the steps) it stays."""
    from app.services.guarded_change.service import event
    await db.flush()
    # The rule row first: a push that wants to record a new deployment of it (on another firewall) waits for this commit
    # and then fails before it writes; one that committed earlier is seen below and keeps the rule.
    await db.execute(select(type(rule).id).where(type(rule).id == rule.id).with_for_update())
    left = (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id))).all()
    left = [d for d in left if removed is None or d.id != removed.id]
    if left:
        event(op, "rule_kept", rule_id=str(rule.id), deployments=len(left))
        return
    event(op, "rule_deleted", rule_id=str(rule.id), name=(rule.description or "")[:120])
    await db.refresh(rule, attribute_names=["deployments"])
    await db.delete(rule)


def _recorded(written, sent) -> str:
    """The value kept as the deployed one: what the firewall wrote, except where it only differs from what OPNexus sent
    in letter case (OPNsense stores "TCP" for "tcp"). The pending-changes check compares the stored payload with the
    one OPNexus builds from the rule, so the rule's own spelling has to stay (live finding 2026-12-14: "changes pending"
    after a confirmed guarded deploy)."""
    if written is None:
        return str(sent if sent is not None else "")
    if sent is not None and str(sent).lower() == str(written).lower():
        return str(sent)
    return str(written)


async def record_deployment(db, op) -> None:
    """After a confirmed guarded deploy: the rule is deployed on this host as far as OPNexus is concerned."""
    rule_id = source_rule(op)
    if rule_id is None or op.outcome != "confirmed" or not op.host_id:
        return
    if any(e.get("event") in ("rule_deployment_recorded", "rule_deployment_removed") for e in op.events or []):
        return
    rule = await db.get(FirewallRule, rule_id)
    if rule is None:
        return
    from app.services.guarded_change.service import event
    if source_action(op) == "remove":
        # "remove guarded": the rule is off this firewall (confirmed after the post-tests) - OPNexus forgets the deployment
        # like the normal removal does; the rule itself stays in OPNexus
        dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id, RuleDeployment.host_id == op.host_id))
        if dep is not None:
            await db.delete(dep)
        event(op, "rule_deployment_removed", rule_id=str(rule_id), uuid=(op.change or {}).get("uuid"))
        if source_flag(op, "delete_rule"):
            await _delete_rule_if_free(db, op, rule, dep)
        return
    fw_uuid = (op.fw_status or {}).get("uuid") or (op.change or {}).get("uuid")
    sent = dict((op.change or {}).get("rule") or {})
    written = dict((op.fw_status or {}).get("post") or {})      # the rule as the firewall wrote it (marker in the description)
    last = {k: _recorded(written.get(k), sent.get(k)) for k in RULE_KEYS}
    if category_wire.KEY in sent:
        # sent and written are this firewall's UUIDs; the recorded payload keeps the central ids, like the normal deploy
        last[category_wire.KEY] = source_categories(op)
    if rule.placement == "top":
        # as the normal deploy does (rule_deploy_service): the placement is part of the payload, so the preview of the
        # next deploy compares like with like (found live, GD1: "placement: - -> top" after a guarded deploy)
        last["placement"] = "top"
    dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id, RuleDeployment.host_id == op.host_id))
    if dep is None:
        dep = RuleDeployment(rule_id=rule_id, host_id=op.host_id, status="success")
        db.add(dep)
    else:
        dep.previous_payload = dep.last_payload
    dep.status, dep.opnsense_rule_uuid, dep.last_payload = "success", fw_uuid, last
    dep.message, dep.revert_deadline = None, None          # the dialogs show a message as an error; the origin is in the audit
    dep.deployed_at = op.finished_at
    event(op, "rule_deployment_recorded", rule_id=str(rule_id), uuid=fw_uuid)
