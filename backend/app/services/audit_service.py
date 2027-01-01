"""HTTP attempts plus transactionally recorded deployment state transitions.

Requests are committed before executing an operation, so an interrupted
request remains visible. Deployment events commit with the deployment state.
No credentials, cookies or arbitrary request bodies are recorded.
"""
import copy
import uuid
from contextvars import ContextVar
from sqlalchemy import event, inspect
from sqlalchemy.orm import Session
from app.database import SessionLocal
from app.models.audit import AuditEvent

context = ContextVar("audit_context", default=None)
# A key in ``details`` whose content only admins (session or admin-scope token) get to read (routers/audit.py):
# firewall addresses and management sources of the rule cleanup.
ADMIN_ONLY_DETAILS = "admin_only"


# 1.47 B-2a: the firewall accounts and groups. Their payloads hold names, e-mail addresses and public SSH keys (personal data, E5): every payload of an entry of these
# kinds goes under ``admin_only`` (only an admin sees it, see routers/audit.py). The entry itself keeps the account name, the firewall, the status. NEVER a secret
# (there is none in a payload, ``fw_account_wire.only_sent``).
PERSONAL_KINDS = frozenset({"fw_account", "fw_group"})
_PERSONAL_KEYS = ("before_payload", "after_payload", "rollback_payload", "requested_payload", "comment")


def personal_details(details: dict) -> dict:
    inner = {k: details[k] for k in _PERSONAL_KEYS if k in details}
    return {**{k: v for k, v in details.items() if k not in _PERSONAL_KEYS}, ADMIN_ONLY_DETAILS: inner}


def _masked_alias_payloads(details: dict) -> dict:
    """A URL alias may carry a token in its address: the audit trail (and its export) keeps the masked form."""
    from app.services import alias_secrets
    return {**details, **{key: alias_secrets.mask_payload(details[key])
                          for key in ("before_payload", "after_payload", "rollback_payload", "requested_payload") if details.get(key)}}


# Column widths of audit_events. entity_id/host_id/action are taken from the
# request path BEFORE the router validated it, so a junk segment (300 chars,
# or a NUL byte which Postgres text cannot store) used to turn into a 500 or a
# dropped connection instead of a plain 404/422 (found by fuzzing, 2026-10-09).
_LIMITS = {"correlation_id": 36, "actor": 150, "kind": 32, "action": 40, "status": 32,
           "entity_id": 36, "entity_name": 255, "host_id": 36, "host_name": 255}


def _clean(key, value):
    if not isinstance(value, str):
        return value
    value = value.replace("\x00", "")
    limit = _LIMITS.get(key)
    return value[:limit] if limit else value


def make_event(**values):
    ctx = context.get() or {}
    values = {k: _clean(k, v) for k, v in values.items()}
    return AuditEvent(actor=_clean("actor", ctx.get("actor", "system:rollback")),
                      correlation_id=_clean("correlation_id", ctx.get("id", str(uuid.uuid4()))), **values)


# Audit kinds that write the network configuration of a firewall or sync it to its partner: what the comparison of a cluster shows is out of date afterwards
# (``network_drift_cache``, review 1.46 K9).
_NETWORK_KINDS = frozenset({"network", "dhcp"})


_PLANNED = "planned_audit"


def planning_starts(db) -> None:
    """A deploy plans firewall after firewall; what planning records (a re-linked or taken-over object) is only true once it is committed.
    From here on ``persist_planned`` keeps the entries back until ``planned_written``."""
    db.info[_PLANNED] = []


async def persist_planned(db, **values) -> None:
    queue = db.info.get(_PLANNED)
    if queue is None:
        await persist(**values)
    else:
        queue.append(values)


async def planned_written(db) -> None:
    """The planned rows are about to be committed: write the entries kept back."""
    queue = db.info.get(_PLANNED)
    while queue:
        await persist(**queue.pop(0))


def planning_ends(db) -> None:
    """Entries still kept back belong to a plan that failed: they are dropped."""
    db.info.pop(_PLANNED, None)


async def persist(**values) -> str:
    """Writes one audit entry in a session of its own and returns its id (RV30: the result of a network change names the entry, so an undo from the result dialog can mark it)."""
    async with SessionLocal() as db:
        event = make_event(**values)
        db.add(event)
        await db.flush()      # the id is set on the flush; after the commit the attribute is expired
        event_id = str(event.id)
        await db.commit()
    if values.get("kind") in _NETWORK_KINDS:
        from app.services import network_drift_cache      # here, not on top: nothing else of that module is needed to write an audit entry
        network_drift_cache.bump()
    return event_id


@event.listens_for(Session, "before_flush")
def deployment_history(session, flush_context, instances):
    from app.models import (FirewallRule, FirewallAlias, RuleDeployment, AliasDeployment,
                            PortForwardRule, PortForwardDeployment, OneToOneRule, OneToOneDeployment, NptRule, NptDeployment, FirewallCategory, CategoryDeployment,
                            IdsProfile, IdsProfileDeployment, OutboundNatRule, OutboundNatDeployment, OpnsenseHost,
                            PolicyHierarchyRule, PolicyHierarchyRuleDeployment, FwAccount, FwAccountDeployment, FwGroup, FwGroupDeployment)
    mapping = {
        RuleDeployment: ("rule", FirewallRule, "rule_id", "opnsense_rule_uuid"),
        AliasDeployment: ("alias", FirewallAlias, "alias_id", "opnsense_alias_uuid"),
        PortForwardDeployment: ("port_forward", PortForwardRule, "port_forward_id", "opnsense_port_forward_uuid"),
        OneToOneDeployment: ("one_to_one", OneToOneRule, "one_to_one_id", "opnsense_one_to_one_uuid"),
        NptDeployment: ("npt", NptRule, "npt_id", "opnsense_npt_uuid"),
        CategoryDeployment: ("category", FirewallCategory, "category_id", "opnsense_category_uuid"),
        IdsProfileDeployment: ("ids_profile", IdsProfile, "profile_id", "opnsense_ids_profile_uuid"),
        OutboundNatDeployment: ("outbound_nat", OutboundNatRule, "outbound_nat_id", "opnsense_outbound_nat_uuid"),
        PolicyHierarchyRuleDeployment: ("policy_hierarchy", PolicyHierarchyRule, "policy_hierarchy_id", "opnsense_policy_hierarchy_uuid"),
        FwAccountDeployment: ("fw_account", FwAccount, "fw_account_id", "opnsense_fw_account_uuid"),
        FwGroupDeployment: ("fw_group", FwGroup, "fw_group_id", "opnsense_fw_group_uuid"),
    }
    for dep in list(session.new) + list(session.dirty) + list(session.deleted):
        if type(dep) not in mapping or getattr(dep, "_skip_audit", False):
            continue
        is_new, deleted = dep in session.new, dep in session.deleted
        if not is_new and not deleted and not session.is_modified(dep, include_collections=False):
            continue
        kind, model, id_attr, uuid_attr = mapping[type(dep)]
        entity_id = getattr(dep, id_attr)
        entity = session.get(model, entity_id)
        host = session.get(OpnsenseHost, dep.host_id)
        state = inspect(dep)
        old_status = state.attrs.status.history.deleted
        old_payload = state.attrs.last_payload.history.deleted
        ctx = context.get() or {}
        action = ctx.get("action", "rollback")
        if action == "confirm" and dep.status != "success":
            action = "state_change"
        details = {
            "remote_uuid": getattr(dep, uuid_attr),
            "before_status": old_status[0] if old_status else (None if is_new else dep.status),
            "before_payload": copy.deepcopy(old_payload[0] if old_payload else (None if is_new else dep.last_payload)),
            "after_payload": None if deleted else copy.deepcopy(dep.last_payload),
            "rollback_payload": copy.deepcopy(dep.previous_payload),
            "revert_deadline": dep.revert_deadline.isoformat() if dep.revert_deadline else None,
        }
        # RV18b O1: the deploy that CREATED the object on the firewall (its uuid came from nothing). Its payload before is the intent row written a moment earlier, so
        # before and after look the same and the entry showed "no field change": the flag lets the view show what was created.
        # (the IDS deployment has no column of this name: its uuid is a property, so there only a new row counts)
        uuid_history = state.attrs[uuid_attr].history if uuid_attr in state.attrs else None
        if not deleted and getattr(dep, uuid_attr) and (is_new or (uuid_history is not None and uuid_history.has_changes() and not any(uuid_history.deleted))):
            details["created"] = True
        if ctx.get("comment"):
            details["comment"] = ctx["comment"]
        if ctx.get("approval"):   # the change was approved by a second person (R18): who asked, who decided
            details["approval"] = copy.deepcopy(ctx["approval"])
        # The change would have cut the way OPNexus reaches the firewall and someone acknowledged that (R12b-2): the entry of a host
        # carries the findings of that host only (a deploy to several firewalls acknowledged a finding on one of them).
        # A bulk operation (1.48) names the object a finding belongs to; a finding that only the combination has is on all of them.
        own_ack = [f for f in (ctx.get("management_ack") or []) if host is not None and f.get("host") == host.name
                   and f.get("object_id") in (None, str(entity_id))]
        if own_ack:
            details["management_ack"] = [{k: v for k, v in f.items() if k != "object_id"} for f in own_ack]
        # A failed push may never have populated last_payload. Preserve the
        # intended payload separately from the last known applied state.
        if entity is not None and action == "deploy":
            from importlib import import_module
            builder = import_module(f"app.services.{kind}_deploy_service")._build_payload
            try:
                details["requested_payload"] = builder(entity, host) if host is not None else builder(entity)
            except Exception:  # a missing variable must not break the audit write; record the unresolved intent instead
                details["requested_payload"] = builder(entity)
        if kind in PERSONAL_KINDS:
            details = personal_details(details)
        if kind == "alias":
            details = _masked_alias_payloads(details)
        session.add(make_event(kind=kind, action=action, status="removed" if deleted else dep.status,
            entity_id=str(entity_id), entity_name=(getattr(entity, "name", None) or getattr(entity, "username", None) or getattr(entity, "description", None)),
            host_id=str(dep.host_id), host_name=host.name if host else None,
            message=dep.message, details=details))


async def announce_rollback(kind: str, db, deployment) -> tuple[dict, dict]:
    """The attempt, stored BEFORE a firewall is contacted: ``(values, context)`` of the rollback of ``deployment``. ``values`` name the entry that
    follows an unclear end, ``context`` is the audit context its state change has to be flushed in."""
    from app.models import OpnsenseHost
    ctx = context.get() or {"actor": "system:rollback", "id": str(uuid.uuid4()), "action": "rollback"}
    host = await db.get(OpnsenseHost, deployment.host_id)
    values = {"kind": kind, "action": ctx.get("action", "rollback"),
              "entity_id": str(getattr(deployment, f"{kind}_id")),
              "host_id": str(deployment.host_id), "host_name": host.name if host else None}
    requested = {
        "remote_uuid": getattr(deployment, f"opnsense_{kind}_uuid"),
        "rollback_payload": copy.deepcopy(deployment.previous_payload),
        "before_payload": copy.deepcopy(deployment.last_payload)}
    token = context.set(ctx)
    if kind == "alias":
        requested = _masked_alias_payloads(requested)
    try:
        await persist(**values, status="requested", details=personal_details(requested) if kind in PERSONAL_KINDS else requested)
    finally:
        context.reset(token)
    return values, ctx


INTERRUPTED = "Rollback-Ausgang unklar; gespeicherten und tatsächlichen Stand prüfen."


def tracked_rollback(kind):
    """Persist worker attempts before contacting a firewall, including crashes.
    Flush the resulting state while its correlation context is still active.
    """
    from functools import wraps
    def decorate(function):
        @wraps(function)
        async def wrapped(db, deployment, **kwargs):
            values, ctx = await announce_rollback(kind, db, deployment)
            token = context.set(ctx)
            from app.services.guarded_change import gate
            try:
                with gate.reverting():      # the way back of an unconfirmed change passes a late Guarded Change alarm
                    result = await function(db, deployment, **kwargs)
                await db.flush()
                return result
            except Exception:
                await persist(**values, status="interrupted", message=INTERRUPTED)
                raise
            finally:
                context.reset(token)
        return wrapped
    return decorate


async def record_management_ack(*, kind: str, action: str, host, entity_id: str | None, entity_name: str | None, findings: list[dict]) -> None:
    """An entry of its own for a change that has no deployment row to carry the acknowledgement (moving a rule, enforcing a group's order)."""
    await persist(kind=kind, action=action, status="accepted", entity_id=entity_id, entity_name=entity_name,
                  host_id=str(host.id) if host is not None else None, host_name=host.name if host is not None else None,
                  details={"management_ack": findings})
