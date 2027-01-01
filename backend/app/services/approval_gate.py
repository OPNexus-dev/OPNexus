"""The approval gate (R18): one call in front of every route that changes a firewall (DESIGN-APPROVAL 5.4).

    await approval_gate.enforce("rules.deploy", db, rule)
    await approval_gate.enforce("rules.remove", db, rule, host=deployment_host)
    await approval_gate.enforce("network.execute", db, host, payload=payload)
    await approval_gate.enforce_bulk("rules.bulk_deploy", db, rules)

The line goes right after the object is loaded and BEFORE the endpoint's own preview-token check, so an outdated request answers
APPROVAL_STALE rather than the path's own 409. In this order it decides:

1. The duty is off (default) -> return. Nothing else is read: no registry, no host, no query beyond the settings row.
1a. (Q-1) The area of the call (``approval_registry.areas_of``: the kind of the object, for a network change the kind in the body) is not under
   the duty (``exempt_areas`` of the same settings row, nothing more is read) -> no firewall is looked at, the call is free as far as the duty
   goes. An area nobody knows is the strictest case (always under the duty). Order: mode, area, firewall.
2. The call carries the claim of an approval (header X-OPNexus-Approval, set by the executor inside the approve call; the middleware puts
   it into the audit context): it must name an APPROVED request whose one-time key matches (compared in constant time), made for this
   very caller, with an item for exactly this object, action and firewall, and whose fingerprint equals the current one. Then the call
   goes ahead and the audit entries it writes carry ``details.approval``. A fingerprint that no longer fits is APPROVAL_STALE (409);
   anything else that does not fit is APPROVAL_CLAIM_INVALID (403) and an audit entry "denied". This is checked whenever the duty is
   on, even if the caller is exempt ("non_approvers" and holds approvals.decide) or no affected firewall needs an approval any more.
3. None of the firewalls the call affects needs an approval (approval_policy.requires, cluster partners included; an exempt area counts as none) -> return.
4. "applies to non-approvers" and the caller holds approvals.decide -> return (an approver rolls out directly).
5. Otherwise APPROVAL_REQUIRED (409) and an audit entry "required".

The gate never writes to the approval tables (the executor in approval_service does) and never takes a lock of its own: it runs inside
the endpoint's, so the fingerprint it computes is the one the endpoint then acts on.
"""
from __future__ import annotations

import hashlib
import hmac
import uuid
from typing import Any, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.approval import ApprovalItem, ApprovalRequest
from app.models.host import OpnsenseHost
from app.services import approval_fingerprints as fingerprints
from app.services import approval_policy, approval_registry as registry, audit_service

CLAIM_HEADER = "x-opnexus-approval"
INITIAL_RUN_KEY = "blueprint_runs.start"     # not a route of the register: the first run on a new firewall has its own step, see initial_run


# Routes whose refusal without a claim is only the question "does this need an approval?": the interface asks it each time it opens the request dialog (the ticket of a
# secret action). The refusal is the answer, not an event: no audit row (the filed request and the approved ticket are the rows, see auth_middleware.quiet_check).
PREFLIGHT_ROUTES = frozenset({"fw_accounts.secret_ticket"})


def nonce_hash(nonce: str) -> str:
    return hashlib.sha256(nonce.encode()).hexdigest()


def parse_claim(raw: Any) -> tuple[uuid.UUID, str] | None:
    """``<request id>.<nonce>`` or None (malformed)."""
    if not isinstance(raw, str) or raw.count(".") != 1:
        return None
    ident, nonce = raw.split(".")
    if not nonce or len(nonce) > 128:
        return None
    try:
        return uuid.UUID(ident), nonce
    except ValueError:
        return None


def _ctx() -> dict:
    return audit_service.context.get() or {}


def _can_request(route: registry.Route) -> bool:
    held = _ctx().get("permissions") or ()
    return "approvals.request" in held and all(needed in held for needed in route.request_permissions)


def _area_text(areas) -> str:
    """The area (or areas) of a call as one short text for the audit entry and the refusal: ``unknown`` is the strict case."""
    return ",".join(sorted({a or "unknown" for a in areas})) if areas else "unknown"


def _mark_held() -> None:
    """The call is not an attempt that was turned away but one that waits for a second person: the request entry of the audit trail says "awaiting_approval", not "rejected"."""
    ctx = audit_service.context.get()
    if ctx is not None:
        ctx["approval_required"] = True


async def _refuse(route: registry.Route, db: AsyncSession, obj, required, *, entity: str | None, areas=None) -> None:
    names = ", ".join(sorted(h.name for h in required))
    area = _area_text(areas)
    if _can_request(route):                    # "awaiting approval" only for a call somebody can still file a request for; otherwise it is an ordinary refusal
        _mark_held()
    if route.key not in PREFLIGHT_ROUTES:
        await audit_service.persist(kind="approval", action="required", status="refused", entity_id=entity,
                                    details={"route_key": route.key, "hosts": sorted(h.name for h in required), "approval_area": area})
    raise api_error(409, ErrorCode.APPROVAL_REQUIRED, hosts=names, host_ids=sorted(str(h.id) for h in required),
                    route_key=route.key, can_request=_can_request(route), approval_area=area)


async def _claim_invalid(route: registry.Route, reason: str, entity: str | None):
    await audit_service.persist(kind="approval", action="approve", status="denied", entity_id=entity,
                                details={"route_key": route.key, "reason": reason})
    return api_error(403, ErrorCode.APPROVAL_CLAIM_INVALID)


async def _verify_claim(route: registry.Route, db: AsyncSession, obj, host: OpnsenseHost | None, payload: Any, raw_claim: Any) -> None:
    """Raises unless the claim is good for exactly this call; on success puts the approval into the audit context."""
    entity = registry.object_id(route, obj)
    claim = parse_claim(raw_claim)
    if claim is None:
        raise await _claim_invalid(route, "malformed", entity)
    request_id, nonce = claim
    row = await db.get(ApprovalRequest, request_id)
    if row is None or row.status != "approved" or not row.nonce_hash:
        raise await _claim_invalid(route, "not_approved", entity)
    if not hmac.compare_digest(nonce_hash(nonce), row.nonce_hash):
        raise await _claim_invalid(route, "wrong_key", entity)
    if row.decided_by_id is None or str(row.decided_by_id) != _ctx().get("user_id"):
        raise await _claim_invalid(route, "other_caller", entity)
    wanted = (route.kind, entity, route.action, registry.item_host_id(route, obj, host))
    items = (await db.scalars(select(ApprovalItem).where(ApprovalItem.request_id == row.id))).all()
    item = next((i for i in items if (i.object_kind, i.object_id, i.action, i.host_id) == wanted), None)
    if item is None:
        raise await _claim_invalid(route, "other_object", entity)
    with registry.batch_preview_memo(gate=True):       # the replay of an approved call is not turned away by the read gate (a 429 would end it)
        current = await fingerprints.compute(route, db, obj, host=host, payload=payload)
    if item.fingerprint != current:
        raise api_error(409, ErrorCode.APPROVAL_STALE)
    ctx = audit_service.context.get()
    if ctx is not None:
        ctx["approval"] = {"id": str(row.id), "requested_by": row.requested_by_name, "approved_by": row.decided_by_name,
                           "self_approved": bool(row.self_approved)}
        ctx["approval_requester_id"] = str(row.requested_by_id) if row.requested_by_id else None      # for what the approval hands to the REQUESTER (the secret ticket, B-2c); not logged


async def _must_ask(route: registry.Route, db: AsyncSession, hosts, settings, areas=None) -> list[OpnsenseHost]:
    """The affected firewalls that need an approval for this caller (empty: the call is free). ``areas``: the areas of the call (None: unknown, strict)."""
    required = await approval_policy.required_hosts(db, hosts, settings, approval_area=areas)
    if required and settings.applies_to == "non_approvers" and approval_policy.holds_decide(_ctx().get("permissions")):
        return []
    return required


async def enforce(route_key: str, db: AsyncSession, obj, *, host: OpnsenseHost | None = None, payload: Any = None) -> None:
    """See the module docstring. ``obj`` is the loaded object (the firewall for ``network.execute`` and ``order.move``), ``host`` the
    firewall of a remove, ``payload`` the request body where the fingerprint needs it (network, order)."""
    settings = await approval_policy.read_settings(db)
    if not approval_policy.is_on(settings):
        return
    route = registry.BY_KEY[route_key]
    areas = registry.areas_of(route, payload)                           # in memory: the body is here already
    required: list[OpnsenseHost] = []
    if approval_policy.covers_area(settings, areas):                    # an exempt area: no firewall is looked at (the claim below is still checked)
        hosts = await registry.affected_hosts(route, db, obj, host=host, payload=payload)
        required = await _must_ask(route, db, hosts, settings, areas)
    claim = _ctx().get("approval_claim")
    if claim:
        # A claim is ALWAYS verified while the duty is on, also when this caller is exempt (an approver under "non_approvers") or no
        # affected firewall is required any more: the second fingerprint check under the endpoint's lock and ``details.approval`` in
        # the audit entry must not depend on who the caller is.
        await _verify_claim(route, db, obj, host, payload, claim)
        return
    if not required:
        return
    await _refuse(route, db, obj, required, entity=registry.object_id(route, obj), areas=areas)


async def require_free(route_key: str, db: AsyncSession, hosts: Sequence[OpnsenseHost]) -> None:
    """A write that cannot be filed as one request (a Guarded Change rollout over several firewalls, B5.2): while the duty applies to one of
    its firewalls for this caller it is refused with can_request false - the steps are started (and requested) one by one."""
    settings = await approval_policy.read_settings(db)
    if not approval_policy.is_on(settings):
        return
    required = await approval_policy.required_hosts(db, [h for h in hosts if h is not None], settings)
    if required and settings.applies_to == "non_approvers" and approval_policy.holds_decide(_ctx().get("permissions")):
        return
    if required:
        names = ", ".join(sorted(h.name for h in required))
        await audit_service.persist(kind="approval", action="required", status="refused", entity_id=None,
                                    details={"route_key": route_key, "hosts": sorted(h.name for h in required)})
        raise api_error(409, ErrorCode.APPROVAL_REQUIRED, hosts=names, host_ids=sorted(str(h.id) for h in required),
                        route_key=route_key, can_request=False)


async def enforce_bulk(route_key: str, db: AsyncSession, objs: list) -> None:
    """The whole-call check of a bulk deploy, before its loop: one approval-needing rule refuses the whole call (no partial success).
    With a claim every rule must be covered by it. Each rule is checked again by ``enforce`` on its own path."""
    settings = await approval_policy.read_settings(db)
    if not approval_policy.is_on(settings):
        return
    route = registry.BY_KEY[route_key]
    item_route = registry.BY_KEY[route.item_route]
    areas = registry.areas_of(item_route)                               # a bulk deploy is a deploy of the item kind (rules: policy)
    required: list[OpnsenseHost] = []
    if approval_policy.covers_area(settings, areas):
        required = await _must_ask(route, db, await registry.bulk_hosts(db, objs), settings, areas)
    claim = _ctx().get("approval_claim")
    if not claim:
        if required:
            await _refuse(route, db, objs, required, entity=None, areas=areas)
        return
    for obj in objs:    # a claim is verified for every rule, exempt caller or not (see ``enforce``)
        await _verify_claim(item_route, db, obj, None, None, claim)


async def ensure_free_to_deploy(route_key: str, db: AsyncSession, obj, payload: Any = None) -> bool:
    """True when the caller may roll this object out without an approval (obligation off, no affected firewall needs one, or the caller
    is an approver the settings exempt). Used by the rule expiry (R22, DESIGN-CAPACITY-LIFECYCLE B5): setting an automatic expiry puts a
    write on a timetable, so it needs the same freedom as the deploy it will run. Never writes."""
    settings = await approval_policy.read_settings(db)
    if not approval_policy.is_on(settings):
        return True
    route = registry.BY_KEY[route_key]
    areas = registry.areas_of(route)
    if not approval_policy.covers_area(settings, areas):
        return True
    return not await _must_ask(route, db, await registry.affected_hosts(route, db, obj, payload=payload), settings, areas)


async def initial_run_needs_proof(db: AsyncSession, host: OpnsenseHost, areas=None) -> bool:
    """Must every object a first run rolls out be proven approved elsewhere? True when the duty is on, this firewall needs an approval and
    the caller is not freed by the settings (an approver of "applies to non-approvers" may roll out anything directly anyway, gate step 3).
    The preview asks this to turn an unapproved object into a blocker; ``initial_run`` asks it again as the last line of defence.
    ``areas``: the areas of the objects of the run (``registry.run_areas``; None = unknown, strict): the run is under the duty when any of them is."""
    settings = await approval_policy.read_settings(db)
    if not approval_policy.is_on(settings) or not await approval_policy.requires(db, host, settings, approval_area=areas):
        return False
    return not (settings.applies_to == "non_approvers" and approval_policy.holds_decide(_ctx().get("permissions")))


async def initial_run(db: AsyncSession, host: OpnsenseHost, *, unproven: Sequence[str] = (), areas=None) -> dict:
    """The approval step of setting up a NEW firewall from a blueprint (R20, DESIGN-BLUEPRINT 12): the answer is what the run records
    (``approval``), or the 409 that stops it. Never writes (apart from the audit entry of a refusal).

    * the duty is off, or this firewall needs no approval, or none of the areas of the run's objects (``areas``, Q-1; None = unknown, strict) is
      under the duty -> ``{"mode": "not_required"}``;
    * the caller could decide a request himself (holds ``approvals.decide``) -> ``{"mode": "exempt_initial"}``: the run needs no request of
      its own, because nothing runs on a new firewall yet AND every object it rolls out is already active and confirmed on another firewall
      with exactly the content it has now - so a second person has seen it where it is live. The caller proves that: ``unproven`` names
      the objects for which that does not hold (a draft nobody else ever saw, an object changed since). Any such object ends the exemption:
      APPROVAL_REQUIRED, as for anybody else. (A new firewall alone proves nothing: the host row is the admin's to delete and add again.)
      The one exception is "applies to non-approvers": an approver rolls out directly there, object by object, so the run takes nothing from
      the gate;
    * anyone else needs an approval of the WHOLE run. Asking for one is not built (a run is one call that goes on step by step with a
      person in the browser, not one stored call): the answer is APPROVAL_REQUIRED with ``can_request = False`` - a person who may decide
      starts the run."""
    settings = await approval_policy.read_settings(db)
    if not approval_policy.is_on(settings) or not await approval_policy.requires(db, host, settings, approval_area=areas):
        return {"mode": "not_required"}
    ctx = _ctx()
    if approval_policy.holds_decide(ctx.get("permissions")) and (not unproven or settings.applies_to == "non_approvers"):
        return {"mode": "exempt_initial", "by": str(ctx.get("actor") or "")[:150]}
    # nobody can ask for an approval of a whole run (can_request is False below): an ordinary refusal, not a call that waits for a second person
    await audit_service.persist(kind="approval", action="required", status="refused", entity_id=str(host.id),
                                details={"route_key": INITIAL_RUN_KEY, "hosts": [host.name], **({"unproven": list(unproven)[:20]} if unproven else {})})
    raise api_error(409, ErrorCode.APPROVAL_REQUIRED, hosts=host.name, host_ids=[str(host.id)], route_key=INITIAL_RUN_KEY, can_request=False)
