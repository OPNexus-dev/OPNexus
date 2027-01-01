"""Approval requests: ask, withdraw, reject, approve-and-roll-out, expire (R18, DESIGN-APPROVAL 4, 5, 7, 8).

A request holds one stored call (a route of the register) and the fingerprint of what it would change. Somebody else decides:

* ``create``    checks the call against the register, loads the object, runs the checks the preview runs, stores the fingerprint and
                a redacted picture of the preview. Needs ``approvals.request`` and the write right of the area.
* ``approve``   locks the row (FOR UPDATE), checks state, expiry, rights, the requester, the self-approval rule and the fingerprint,
                writes "approved" with the hash of a one-time key and COMMITS (no lock is held while the call runs), makes the stored
                call in this process with the approver's session (services/approval_executor.py) and writes the outcome.
* ``reject`` / ``withdraw`` / ``sweep`` close a request without running it.

Every change of state writes its audit entry in the same transaction. The gate (services/approval_gate.py) only reads these rows;
this module is the one that writes them (and approval_policy.withdraw_open_requests when the duty is switched off).
"""
from __future__ import annotations

import asyncio
import copy
import json
import logging
import re
import secrets
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import SessionLocal
from app.errors import ErrorCode, api_error
from app.models.api_token import ApiToken
from app.models.approval import ApprovalItem, ApprovalRequest
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.models.user import AdminUser
from app.services import alias_deploy_service
from app.services import approval_executor as executor
from app.services import approval_fingerprints as fingerprints
from app.services import approval_gate, approval_policy, approval_secret_store, audit_service, dhcp_leases, permission_service, redaction
from app.services import approval_registry as registry
from app.services.opnsense_client import OpnsenseAPIError

logger = logging.getLogger(__name__)

OPEN_LIMIT = 50                                 # open requests per account (T18)
COMMENT_LIMIT = 2000
CALL_COMMENT_LIMIT = 500                        # the comment field of the deploy calls (schemas/rule.py DeployApproval)
BODY_LIMIT = 200_000                            # characters of the stored body: a request is not a place to park data
APPROVED_TIMEOUT = timedelta(minutes=60)        # a request that stays "approved" this long: the process died in the call (4.4)
SWEEP_EVERY = 30.0                              # seconds between two sweeps (the loop calling it runs every 10)
STALE_CHECKS_PER_SWEEP = 100
LEASE_REQUEST_SECONDS = 5                       # asking for approval of a lease deletion reads the lease table: at most this often per account and firewall

# What may be read of a request: the read right of the area its call belongs to (the register names the write right).
_READ_OF = {"policy.write": "policy.read", "vpn.write": "vpn.read", "certificates.write": "certificates.read", "hosts.prepare": "hosts.read"}
_last_sweep = 0.0


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ctx() -> dict:
    return audit_service.context.get() or {}


def read_permission(route: registry.Route) -> str:
    return _READ_OF.get(route.request_permission, "approvals.read")


def read_permissions(route: registry.Route) -> tuple[str, ...]:
    """Every right needed to see a request of this route: the read right of its area, and the extra right of the call (a lease: ``hosts.leases``,
    because the stored picture names the address, the interface and the subnet of a device, P12 M-1)."""
    return (read_permission(route), *([route.extra_permission] if route.extra_permission else []))


def may_read(route: registry.Route, held) -> bool:
    return all(needed in held for needed in read_permissions(route))


_ROUTE_PERMISSION: dict[str, str | None] = {}


def decide_permission(route: registry.Route) -> str | None:
    """The right the route table asks for the stored call itself (the approver needs it, and the middleware checks it again)."""
    if route.key not in _ROUTE_PERMISSION:
        _ROUTE_PERMISSION[route.key] = registry.route_permission(route)
    return _ROUTE_PERMISSION[route.key]


def readable_route_keys(held) -> list[str]:
    """The register keys whose requests the caller may see (the read right of the area; ``approvals.read`` is checked by the route table)."""
    return [r.key for r in registry.ROUTES if may_read(r, held)]


@contextmanager
def system_context(actor: str, action: str):
    """The audit context for a change made by a background job or a command line tool (there is no request that sets one)."""
    if audit_service.context.get() is not None:
        yield
        return
    token = audit_service.context.set({"actor": actor, "id": str(uuid.uuid4()), "action": action})
    try:
        yield
    finally:
        audit_service.context.reset(token)


def _event(row: ApprovalRequest, action: str, status: str, **details):
    return audit_service.make_event(kind="approval", action=action, status=status, entity_id=str(row.id),
                                    entity_name=(row.summary.get("params") or {}).get("name") if isinstance(row.summary, dict) else None,
                                    details={"route_key": row.route_key, "requested_by": row.requested_by_name, **details})


async def _end(db: AsyncSession, row: ApprovalRequest, status: str, *, action: str, audit_status: str, close_reason: str | None = None,
               result: dict | None = None, commit: bool = True, **details) -> None:
    """Move a request to an end state: items become inactive (the object may be asked about again), the one-time key and the secrets go,
    and the audit entry is written in the same transaction."""
    row.status, row.close_reason, row.nonce_hash, row.updated_at = status, close_reason, None, _now()
    if result is not None:
        row.result = result
    await db.execute(update(ApprovalItem).where(ApprovalItem.request_id == row.id).values(active=False))
    db.add(_event(row, action, audit_status, **({"close_reason": close_reason} if close_reason else {}), **details))
    if commit:
        await db.commit()
    approval_secret_store.delete(row.id)


# ── Reading a stored call ──────────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass
class Target:
    """One object of a request: the single-object route (the item route of a bulk call), the loaded object, the firewall named in the
    path of a remove, and the body where the fingerprint needs it (network, order)."""
    route: registry.Route
    obj: Any
    host: OpnsenseHost | None
    payload: Any


def _bad(field: str):
    return api_error(422, ErrorCode.APPROVAL_CALL_INVALID, field=field)


async def _targets(db: AsyncSession, route: registry.Route, params: dict[str, uuid.UUID], body: dict | None) -> list[Target]:
    """Load what the call acts on. Raises the router's own 404 for an object that does not exist."""
    if route.bulk:
        item_route = registry.BY_KEY[route.item_route]
        out = []
        for item in (body or {}).get("items") or []:
            obj = await registry.load(db, item_route, {item_route.id_param: uuid.UUID(item["rule_id"])})
            if obj is None:
                raise _bad("path")
            out.append(Target(item_route, obj, None, None))
        return out
    obj = await registry.load(db, route, params)
    if obj is None:
        raise _bad("path")
    host = None
    if route.action in registry.HOST_ACTIONS:
        host = await db.get(OpnsenseHost, params[route.host_param])
        if host is None:
            raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return [Target(route, obj, host, body if route.kind in registry.HOST_KINDS or route.kind in registry.ACCOUNT_KINDS else None)]


def _row_params(row: ApprovalRequest) -> tuple[registry.Route, dict[str, uuid.UUID]]:
    found = registry.match(row.call_method, row.call_path)
    route = registry.BY_KEY.get(row.route_key)
    if found is None or route is None or found[0].key != route.key:
        raise _bad("path")
    return route, found[1]


async def _row_targets(db: AsyncSession, row: ApprovalRequest, secret: dict | None) -> tuple[registry.Route, list[Target]]:
    """The targets of a stored request, with the secrets of a network change put back (the fingerprint was made with them)."""
    route, params = _row_params(row)
    body = copy.deepcopy(row.call_body) if row.call_body is not None else None
    executor.merge_secrets(body, secret)
    return route, await _targets(db, route, params, body)


async def _affected(db: AsyncSession, targets: list[Target]) -> list[OpnsenseHost]:
    hosts: dict[uuid.UUID, OpnsenseHost] = {}
    for t in targets:
        for h in await registry.affected_hosts(t.route, db, t.obj, host=t.host, payload=t.payload):
            hosts[h.id] = h
    return list(hosts.values())


async def _fingerprint(db: AsyncSession, t: Target) -> str:
    return await fingerprints.compute(t.route, db, t.obj, host=t.host, payload=t.payload)


def _identity(t: Target) -> tuple:
    return (t.route.kind, registry.object_id(t.route, t.obj), t.route.action, registry.item_host_id(t.route, t.obj, t.host))


def _preview_error(exc: Exception) -> dict:
    if isinstance(exc, HTTPException) and isinstance(exc.detail, dict):
        return {"code": exc.detail.get("code"), "params": exc.detail.get("params") or {}}
    if isinstance(exc, OpnsenseAPIError):
        return {"code": ErrorCode.HOST_REQUEST_FAILED.value, "params": {}}
    raise exc


async def _must_ask(db: AsyncSession, hosts, settings, held, areas=None) -> list[OpnsenseHost]:
    """The affected firewalls that need an approval of THIS caller (the same rule as the gate: ``non approvers`` who may decide are free, and so
    is a call whose area (Q-1) is not under the duty: ``areas`` None is unknown = strict)."""
    required = await approval_policy.required_hosts(db, hosts, settings, approval_area=areas)
    if required and settings.applies_to == "non_approvers" and approval_policy.holds_decide(held):
        return []
    return required


# ── Asking ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

_UNDO_OF = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")       # as `undo_of` of the execute schemas


def _clean_call(route: registry.Route, query: dict | None, body: dict | None, comment: str) -> tuple[dict, dict | None]:
    """Only the fields the register allows survive; the acknowledgements are taken out (the approver gives them, 4.3). The comment of a
    deploy call is the comment of the request. Everything is validated the way the endpoint would validate it."""
    clean_query = {}
    for key in sorted(route.query - route.ack):
        if query and key in query:
            clean_query[key] = str(query[key])[:200]
    allowed = route.body - route.ack - {"items[].acknowledge_management_risk"}
    if route.bulk:
        raw_items = (body or {}).get("items")
        if not isinstance(raw_items, list) or not 1 <= len(raw_items) <= 50:
            raise _bad("items")
        items, seen = [], set()
        for raw in raw_items:
            try:
                rule_id = str(uuid.UUID(str(raw["rule_id"])))
            except (KeyError, TypeError, ValueError):
                raise _bad("items") from None
            if rule_id in seen:
                raise _bad("items")
            seen.add(rule_id)
            item = {"rule_id": rule_id}
            if raw.get("preview_token") is not None:
                item["preview_token"] = _token(raw["preview_token"])
            items.append(item)
        clean = {"items": items}
    else:
        clean = {k: v for k, v in (body or {}).items() if k in allowed - {"comment"}}
        if "preview_token" in clean:
            clean["preview_token"] = _token(clean["preview_token"])
    if "comment" in allowed:
        clean["comment"] = comment[:CALL_COMMENT_LIMIT] or None
        if clean["comment"] is None:
            del clean["comment"]
    if route.kind in ("network", "network_batch") and "undo_of" in clean:
        if not isinstance(clean["undo_of"], str) or not _UNDO_OF.match(clean["undo_of"]):
            raise _bad("body")                 # the same pattern as the execute schemas: nothing else is stored
    if route.kind == "network":
        from app.schemas.network import NetworkChangeRequest
        try:
            NetworkChangeRequest(**{k: clean[k] for k in ("kind", "action", "uuid", "fields") if k in clean})
        except (ValidationError, TypeError):
            raise _bad("body") from None
        clean.setdefault("fields", {})
    elif route.kind == "network_batch":
        # The batch's own rules (rows, kinds, references, 150 000 characters), so every batch that previews can also be stored: the structured 422 stands.
        from app.schemas.network_batch import NetworkBatchRequest
        from app.services import network_batch_service
        try:
            parsed = NetworkBatchRequest(**{k: clean[k] for k in ("items", "source", "label", "planned_at", "defer_apply") if k in clean})
        except (ValidationError, TypeError):
            raise _bad("body") from None
        network_batch_service.validate_request(parsed)
    elif route.kind == "ha_sync":
        from app.schemas.ha_sync import HaSyncRestartRequest
        try:
            HaSyncRestartRequest(**{k: clean[k] for k in ("item",) if k in clean})
        except (ValidationError, TypeError):
            raise _bad("body") from None
        clean.setdefault("item", "kea")
    elif route.kind == "dhcp_lease":
        from app.schemas.kea_lease import KeaLeaseDeleteRequest
        try:
            KeaLeaseDeleteRequest(**{k: clean[k] for k in ("address",) if k in clean})
        except (ValidationError, TypeError):
            raise _bad("body") from None
    elif route.kind == "baseline_fix":
        ids = clean.get("action_ids")
        if not isinstance(ids, list) or not 1 <= len(ids) <= 200 or not all(isinstance(i, str) and re.fullmatch(r"[0-9a-f]{16}", i) for i in ids):
            raise _bad("body")
        clean["action_ids"] = list(dict.fromkeys(ids))
    elif route.kind == "rule_order":
        from app.schemas.rule_order import MoveRequest
        try:
            MoveRequest(**{k: clean[k] for k in ("rule_uuid", "before_uuid") if k in clean})
        except (ValidationError, TypeError):
            raise _bad("body") from None
    elif route.kind == "guarded_change":
        from app.services.guarded_change.service import validate_change
        try:
            if clean.get("level") == "basic":
                if clean.get("profile_id") is not None:
                    raise ValueError("basic protection has no test profile")
            else:
                uuid.UUID(str(clean.get("profile_id")))
            clean["change"] = validate_change(clean.get("change"))
        except (ValueError, TypeError, HTTPException):
            raise _bad("body") from None
    if route.kind in registry.ACCOUNT_KINDS:
        _check_account_body(clean)
    if len(json.dumps(clean, default=str)) > BODY_LIMIT:
        raise _bad("body")
    return clean_query, (clean or None)


def _check_account_body(clean: dict) -> None:
    """1.47 B-2a: the firewalls of a wave or of a secret-free action are canonical ids (at most 500), a key id is a text of at most 1024 characters; nothing else is stored."""
    if "host_ids" in clean:
        ids = clean["host_ids"]
        if not isinstance(ids, list) or not 1 <= len(ids) <= 500:
            raise _bad("body")
        try:
            clean["host_ids"] = sorted({str(uuid.UUID(str(i))) for i in ids})
        except (ValueError, TypeError):
            raise _bad("body") from None
    if "key_ref" in clean and (not isinstance(clean["key_ref"], str) or not 1 <= len(clean["key_ref"]) <= 128):
        raise _bad("body")
    if "action" in clean and clean["action"] not in ("password", "otp", "api_key"):         # the ticket of a secret action (B-2c)
        raise _bad("body")


def _token(value: Any) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise _bad("preview_token")
    return value


def _split_secrets(route: registry.Route, body: dict | None) -> tuple[dict | None, dict | None]:
    """A network change keeps its secret fields out of the database: (body without them, {"fields": secrets}); a Guarded Change VIP
    change its CARP password (review B6R-09). Other calls have none."""
    if route.kind == "guarded_change":
        return executor.split_guarded_change_secrets(body)
    if route.kind != "network" or body is None:
        return body, None
    from app.services.network_change_service import vault_fields
    names = vault_fields(body.get("kind"))
    fields = body.get("fields") or {}
    kept = {k: v for k, v in fields.items() if k not in names}
    return {**body, "fields": kept}, {"fields": {k: v for k, v in fields.items() if k in names}}


_RECEIVER_ACTION = {"fw_accounts.secret_ticket": "", "fw_accounts.scramble": "scramble", "fw_accounts.otp_remove": "otp_remove", "fw_accounts.key_revoke": "key_revoke"}


async def _preflight(db: AsyncSession, t: Target, body: dict | None) -> dict:
    """What the preview would tell: the same refusals before somebody is asked to decide something that cannot go out. Returns the
    preview picture to store."""
    route, kind = t.route, registry.KINDS.get(t.route.kind)
    if kind is not None and kind.preview and route.action == "deploy":
        if any(d.status in ("pending", "revert_failed") for d in (getattr(t.obj, "deployments", None) or [])):
            raise api_error(409, ErrorCode.OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN)
    if route.key in _RECEIVER_ACTION:      # U1 / R1-2: no request for an action that is refused anyway (a firewall that only receives its accounts)
        from app.services import fw_account_secret_service
        asked = t.payload if isinstance(t.payload, dict) else t.payload.model_dump()
        if route.key == "fw_accounts.secret_ticket":
            wanted, action = asked.get("host_ids") or [], str(asked.get("action") or "")
        else:
            wanted, action = ([t.host.id] if t.host is not None else (asked.get("host_ids") or [])), _RECEIVER_ACTION[route.key]
        await fw_account_secret_service.refuse_receivers(db, t.obj, wanted, action)
    try:
        plan = await registry.preview_of(route, db, t.obj, host=t.host, payload=t.payload)
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.HOST_REQUEST_FAILED, host=getattr(t.obj, "name", "")) from exc
    plan = await _compared_with_firewalls(t, plan)
    given = (body or {}).get("preview_token") if not route.bulk else None
    if given is not None and plan.get("token") not in (None, given):
        raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
    if route.kind in ("network", "network_batch", "ha_sync", "dhcp_lease", "plugin_job", "setting_rollout", "ids_rollout"):
        blocked = ErrorCode.PLUGIN_JOB_BLOCKED if route.kind == "plugin_job" else ErrorCode.NETWORK_CHANGE_BLOCKED       # a plugin job is no network change
        if plan.get("blocks"):
            raise api_error(409, blocked, reasons=", ".join(sorted({b["code"] for b in plan["blocks"]})))
        if route.kind == "network_batch" and plan.get("token") is None:
            raise api_error(409, ErrorCode.NETWORK_CHANGE_BLOCKED, reasons="row_error")      # a row that cannot be planned: the preview shows which
        if not plan.get("can_execute", True):
            raise api_error(409, blocked, reasons="nothing_to_change")
    elif route.kind == "baseline_fix":
        if plan.get("can_execute") is False:
            raise api_error(409, ErrorCode.BASELINE_FIX_BLOCKED, reasons=", ".join(sorted({b["code"] for item in plan.get("actions") or [] for b in item.get("blocks") or []})))
    elif plan.get("can_deploy") is False and route.action == "deploy":
        raise api_error(409, ErrorCode.APPROVAL_NOT_APPLICABLE)
    return plan


async def _compared_with_firewalls(t: Target, plan: dict) -> dict:
    """An alias with site variables that was changed on a firewall by hand is written again by its roll-out although the stored
    state says "unchanged": the picture (and "is there anything to do") says so. The token and the fingerprint stay the same."""
    if t.route.kind == "alias" and t.route.action == "deploy":
        return await alias_deploy_service.mark_hand_changes(t.obj, plan)
    return plan


def _picture(plans: list[dict], route: registry.Route, targets: list[Target]) -> dict:
    data = {"items": [{"object": registry.object_name(t.obj) if t.route.kind not in registry.HOST_KINDS else t.obj.name,
                       "preview": p} for t, p in zip(targets, plans)]} if route.bulk else plans[0]
    return redaction.scrub(json.loads(json.dumps(data, default=str)))


def _summary(route: registry.Route, targets: list[Target], plans: list[dict] | None = None, query: dict | None = None) -> dict:
    if route.bulk:
        return {"code": f"approvals.summary.{route.key}", "params": {"count": len(targets), "name": registry.object_name(targets[0].obj)}}
    t = targets[0]
    summary = registry.summary_of(route, t.obj, t.host, t.payload)
    if route.key == "rules.delete":
        # let go of the rule: it stays on the firewalls (the sentence says so; an approver must not read "delete")
        summary["params"]["keep"] = "true" if (query or {}).get("keep_on_firewalls") == "true" else "false"
    if route.kind == "network_batch" and plans:
        summary["params"]["risks"] = len(plans[0].get("risks") or [])      # the approver sees at once whether there is something to confirm
    return summary


def _like_actor(user: AdminUser, token_name: str | None) -> str:
    return (user.username if token_name is None else f"{user.username} (API: {token_name})")[:150]


async def _find_open(db: AsyncSession, items: list[dict]) -> uuid.UUID | None:
    """The open request that already holds one of these objects (and action, and firewall), if any."""
    def same(column, value):
        return column.is_(None) if value is None else column == value
    for item in items:
        found = await db.scalar(select(ApprovalItem.request_id).where(
            ApprovalItem.active, ApprovalItem.object_kind == item["object_kind"], same(ApprovalItem.object_id, item["object_id"]),
            ApprovalItem.action == item["action"], same(ApprovalItem.host_id, item["host_id"])))
        if found is not None:
            return found
    return None


async def create(db: AsyncSession, *, user: AdminUser, held, token_id: uuid.UUID | None, token_name: str | None,
                 method: str, path: str, query: dict | None, body: dict | None, comment: str) -> ApprovalRequest:
    settings = await approval_policy.read_settings(db)
    if not approval_policy.is_on(settings):
        raise api_error(409, ErrorCode.APPROVAL_NOT_APPLICABLE)
    matched = registry.match(method, path)
    if matched is None:
        raise _bad("path")
    route, params = matched
    for needed in ("approvals.request", *route.request_permissions):
        if needed not in held:
            raise api_error(403, ErrorCode.APPROVAL_PERMISSION_MISSING, permission=needed)
    comment = comment.strip()
    from app.routers.governance import get_settings as governance
    # a guarded rule deploy is filed as "execute" of guarded_change and is a rule deploy all the same (not a guarded removal)
    rule_deploy = route.action == "deploy" or (route.kind == "guarded_change" and bool((body or {}).get("source_rule_id"))
                                               and (body or {}).get("source_rule_action") != "remove")
    if rule_deploy and "comment" in route.body and not comment and (await governance(db)).require_deploy_comment:
        raise api_error(422, ErrorCode.APPROVAL_COMMENT_REQUIRED)
    if await db.scalar(select(func.count()).select_from(ApprovalRequest).where(
            ApprovalRequest.requested_by_id == user.id, ApprovalRequest.status.in_(("open", "approved")))) >= OPEN_LIMIT:
        raise api_error(409, ErrorCode.APPROVAL_TOO_MANY_OPEN, limit=OPEN_LIMIT)

    query, body = _clean_call(route, query, body, comment)
    stored_body, secret = _split_secrets(route, body)
    targets = await _targets(db, route, params, body)
    if route.kind in ("network", "network_batch") and body and body.get("undo_of"):
        # G4 fix (L-7): a marker that names no entry, an entry that was taken back already, or a change that is not its counter-change fails NOW, not after
        # somebody approved it (the execute checks it again).
        from app.services import network_undo_service
        await network_undo_service.check_marker(db, targets[0].obj, body["undo_of"], change=body if route.kind == "network" else None,
                                                items=body.get("items") if route.kind == "network_batch" else None)
    hosts = await _affected(db, targets)
    if not await _must_ask(db, hosts, settings, held, registry.areas_of(route, body)):
        raise api_error(409, ErrorCode.APPROVAL_NOT_APPLICABLE)
    if route.kind == "network_batch":
        # A request for the same firewall that is open already is found before the batch is read from the firewall (the read is the expensive part).
        early = [{"object_kind": t.route.kind, "object_id": registry.object_id(t.route, t.obj), "action": t.route.action,
                  "host_id": registry.item_host_id(t.route, t.obj, t.host)} for t in targets]
        found = await _find_open(db, early)
        if found is not None:
            raise api_error(409, ErrorCode.APPROVAL_ALREADY_OPEN, id=str(found))
    if route.kind == "dhcp_lease":
        # P12 M-1: the preflight reads the whole lease table twice (picture and fingerprint): the same per-account allowance as the preview route
        # (its own key, so that "preview, then ask for approval" is not refused by the preview's claim).
        wait = dhcp_leases.claim(targets[0].obj.id, "lease_delete_request", LEASE_REQUEST_SECONDS, account=str(user.id))
        if wait:
            raise api_error(429, ErrorCode.DHCP_LEASES_THROTTLED, wait=wait)
    with registry.batch_preview_memo(display=True):     # a batch preview is read once for the picture AND the fingerprint
        plans = [await _preflight(db, t, body if not route.bulk else None) for t in targets]
        if route.bulk:   # the tokens the requester saw, per rule
            for plan, item in zip(plans, body["items"]):
                if item.get("preview_token") not in (None, plan.get("token")):
                    raise api_error(409, ErrorCode.ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN)
        items = [{"position": i, "object_kind": t.route.kind, "object_id": registry.object_id(t.route, t.obj), "action": t.route.action,
                  "host_id": registry.item_host_id(t.route, t.obj, t.host), "fingerprint": await _fingerprint(db, t)}
                 for i, t in enumerate(targets)]
    already = await _find_open(db, items)
    if already is not None:
        raise api_error(409, ErrorCode.APPROVAL_ALREADY_OPEN, id=str(already))
    plans = [await registry.with_field_changes(t.route, db, t.obj, p) for t, p in zip(targets, plans)]      # the field table of an account roll-out (R1-5): the picture, not the fingerprint

    actor = _ctx().get("actor") or _like_actor(user, token_name)
    now = _now()
    row = ApprovalRequest(
        status="open", route_key=route.key, call_method=route.method, call_path=path, call_query=query, call_body=stored_body,
        host_ids=sorted(str(h.id) for h in hosts), summary=_summary(route, targets, plans, query), preview=_picture(plans, route, targets), comment=comment,
        requested_by_id=user.id, requested_by_name=actor[:150], requested_via_token_id=token_id, requested_at=now,
        expires_at=now + timedelta(hours=settings.expiry_hours), result={}, correlation_id=str(_ctx().get("id") or uuid.uuid4())[:36])
    db.add(row)
    await db.flush()
    for item in items:
        db.add(ApprovalItem(request_id=row.id, active=True, **item))
    db.add(_event(row, "request", "success", hosts=sorted(h.name for h in hosts), comment=comment[:COMMENT_LIMIT],
                  object={"kind": items[0]["object_kind"], "id": items[0]["object_id"], "count": len(items)},
                  fingerprint=items[0]["fingerprint"] if len(items) == 1 else [i["fingerprint"] for i in items]))
    if route.kind in SECRET_KINDS:
        approval_secret_store.save(row.id, secret or {"fields": {}})   # always: its absence at approval means "lost"
    try:
        await db.commit()
    except IntegrityError:   # somebody asked for the same object a moment ago: the unique index of the active items decides
        await db.rollback()
        approval_secret_store.delete(row.id)
        raise api_error(409, ErrorCode.APPROVAL_ALREADY_OPEN, id=str(await _find_open(db, items) or "")) from None
    except Exception:
        approval_secret_store.delete(row.id)
        raise
    return row


# ── Closing without running ───────────────────────────────────────────────────────────────────────────────────────────────────

async def _locked(db: AsyncSession, approval_id: uuid.UUID) -> ApprovalRequest:
    row = await db.scalar(select(ApprovalRequest).where(ApprovalRequest.id == approval_id).with_for_update().execution_options(populate_existing=True))
    if row is None:
        raise api_error(404, ErrorCode.APPROVAL_NOT_FOUND)
    return row


def _must_be_open(row: ApprovalRequest) -> None:
    if row.status != "open":
        raise api_error(409, ErrorCode.APPROVAL_NOT_OPEN, status=row.status)


async def withdraw(db: AsyncSession, approval_id: uuid.UUID, user: AdminUser, held) -> ApprovalRequest:
    row = await _locked(db, approval_id)
    if row.requested_by_id != user.id or "approvals.request" not in held:
        await db.rollback()
        raise api_error(403, ErrorCode.APPROVAL_NOT_REQUESTER)
    _must_be_open(row)
    await _end(db, row, "withdrawn", action="withdraw", audit_status="success", close_reason="by_requester")
    return row


async def _ensure_may_see_and_decide(db: AsyncSession, row: ApprovalRequest, held) -> None:
    """Deciding a request needs the read right of its area (otherwise it does not exist for the caller: 404, as in the list) and the
    right the stored call itself asks for (otherwise APPROVAL_PERMISSION_MISSING). Called under the row lock; nothing was changed yet."""
    if not can_read(row, held):
        await db.rollback()
        raise api_error(404, ErrorCode.APPROVAL_NOT_FOUND)
    needed = decide_permission(registry.BY_KEY[row.route_key])
    if needed is None or needed not in held:
        await db.rollback()
        raise api_error(403, ErrorCode.APPROVAL_PERMISSION_MISSING, permission=needed or "unmapped")


async def reject(db: AsyncSession, approval_id: uuid.UUID, user: AdminUser, held, comment: str) -> ApprovalRequest:
    if not approval_policy.holds_decide(held):
        raise api_error(403, ErrorCode.APPROVAL_PERMISSION_MISSING, permission=approval_policy.DECIDE)
    comment = comment.strip()
    if not comment:
        raise api_error(422, ErrorCode.APPROVAL_COMMENT_REQUIRED)
    row = await _locked(db, approval_id)
    await _ensure_may_see_and_decide(db, row, held)
    _must_be_open(row)
    row.decided_by_id, row.decided_by_name, row.decided_at, row.decision_comment = user.id, (_ctx().get("actor") or user.username)[:150], _now(), comment
    await _end(db, row, "rejected", action="reject", audit_status="success", decision_comment=comment[:COMMENT_LIMIT])
    return row


# ── Deciding ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def requester_problem(db: AsyncSession, row: ApprovalRequest, route: registry.Route) -> tuple[str, str] | None:
    """Is the person (or token) that asked still the one that may ask? (reason, close_reason) when not (DESIGN-APPROVAL 7.3)."""
    if row.requested_by_id is None:
        return "requester_deleted", "requester_changed"
    account = await db.get(AdminUser, row.requested_by_id)
    if account is None:
        return "requester_deleted", "requester_changed"
    if row.requested_via_token_id is not None and await db.get(ApiToken, row.requested_via_token_id) is None:
        return "token_revoked", "token_revoked"
    held = await permission_service.role_permissions(db, account.role)
    if "approvals.request" not in held or any(needed not in held for needed in route.request_permissions):
        return "requester_lost_right", "requester_changed"
    return None


async def self_approval_allowed(db: AsyncSession, settings, row: ApprovalRequest, user_id: uuid.UUID) -> bool:
    """Approving your own request: only with the setting AND while nobody else holds ``approvals.decide`` (counted now, every time).
    Accounts are compared, never tokens: a request made with a token is the account's own (7.2)."""
    if row.requested_by_id != user_id:
        return True
    if settings is None or not settings.allow_self_approval:
        return False
    return set(await approval_policy.approver_account_ids(db)) <= {user_id}


SECRET_KINDS = ("network", "guarded_change")


async def _secret_of(route: registry.Route, row: ApprovalRequest) -> dict | None:
    return approval_secret_store.load(row.id) if route.kind in SECRET_KINDS else None


async def _verify(db: AsyncSession, row: ApprovalRequest) -> tuple[registry.Route, list[Target], dict[int, str], dict | None, dict[int, list[str]]]:
    """The stored call against the world as it is now: every item's fingerprint must be the one stored. Raises APPROVAL_STALE (the object
    is gone, or the fingerprint differs) or APPROVAL_SECRET_MISSING; the caller closes the request. The last element: per item of a route that
    takes ``acknowledged_risks`` (a network change), the codes of the risks the preview shows NOW - the list the approver confirms (Q7-03)."""
    route, params = _row_params(row)
    secret = await _secret_of(route, row)
    if route.kind in SECRET_KINDS and secret is None:
        raise api_error(409, ErrorCode.APPROVAL_SECRET_MISSING)
    try:
        route, targets = await _row_targets(db, row, secret)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise api_error(409, ErrorCode.APPROVAL_STALE) from None
        raise
    stored = (await db.scalars(select(ApprovalItem).where(ApprovalItem.request_id == row.id).order_by(ApprovalItem.position))).all()
    if len(stored) != len(targets):
        raise api_error(409, ErrorCode.APPROVAL_STALE)
    tokens: dict[int, str] = {}
    risks: dict[int, list[str]] = {}
    for position, (item, t) in enumerate(zip(stored, targets)):
        with registry.batch_preview_memo():
            if (item.object_kind, item.object_id, item.action, item.host_id) != _identity(t) or item.fingerprint != await _fingerprint(db, t):
                raise api_error(409, ErrorCode.APPROVAL_STALE)
            if route.bulk or "preview_token" in route.body:
                preview = await registry.preview_of(t.route, db, t.obj, host=t.host, payload=t.payload)
                tokens[position] = preview["token"]
                if "acknowledged_risks" in route.ack:
                    risks[position] = sorted({r["code"] for r in preview.get("risks") or []})
    return route, targets, tokens, secret, risks


async def approve(db: AsyncSession, approval_id: uuid.UUID, user: AdminUser, held, *, app, cookie: str, comment: str,
                  acknowledge_management: bool, acknowledge_network: bool, api_token: bool = False) -> tuple[ApprovalRequest, dict]:
    """Decide yes and roll out, in one act. Returns the finished request and the result of the call. Raises the endpoint's own answer
    when the request goes back to open (an acknowledgement is missing, the firewall is locked for maintenance) and APPROVAL_STALE when
    the change is outdated."""
    if api_token or not cookie:   # the route table says "session only" too; this is the second lock
        raise api_error(403, ErrorCode.API_TOKEN_SCOPE_FORBIDDEN, scope="session")
    if not approval_policy.holds_decide(held):
        raise api_error(403, ErrorCode.APPROVAL_PERMISSION_MISSING, permission=approval_policy.DECIDE)
    settings = await approval_policy.read_settings(db)
    row = await _locked(db, approval_id)
    await _ensure_may_see_and_decide(db, row, held)
    _must_be_open(row)
    if row.expires_at <= _now():
        await _end(db, row, "expired", action="expire", audit_status="refused", by="approve")
        raise api_error(409, ErrorCode.APPROVAL_EXPIRED)
    try:
        route, _ = _row_params(row)
    except HTTPException:
        await db.rollback()
        raise
    needed = decide_permission(route)
    if needed is None or needed not in held:
        await db.rollback()
        raise api_error(403, ErrorCode.APPROVAL_PERMISSION_MISSING, permission=needed or "unmapped")
    problem = await requester_problem(db, row, route)
    if problem is not None:
        await _end(db, row, "withdrawn", action="withdraw", audit_status="success", close_reason=problem[1], reason=problem[0])
        raise api_error(409, ErrorCode.APPROVAL_REQUESTER_INVALID)
    if not await self_approval_allowed(db, settings, row, user.id):
        await db.rollback()
        raise api_error(403, ErrorCode.APPROVAL_SELF_FORBIDDEN)
    self_approved = row.requested_by_id == user.id
    try:
        route, targets, tokens, secret, risks = await _verify(db, row)
    except HTTPException as exc:
        code = exc.detail.get("code") if isinstance(exc.detail, dict) else None
        if code == ErrorCode.APPROVAL_STALE.value:
            await _end(db, row, "stale", action="stale", audit_status="refused", by="approve")
        elif code == ErrorCode.APPROVAL_SECRET_MISSING.value:
            await _end(db, row, "failed", action="approve", audit_status="failed",
                       result={"status_code": 409, "error": {"code": code, "params": {}}})
        else:
            await db.rollback()
        raise

    actor = (_ctx().get("actor") or user.username)[:150]
    key = secrets.token_urlsafe(32)
    row.status, row.nonce_hash, row.decided_by_id, row.decided_by_name = "approved", approval_gate.nonce_hash(key), user.id, actor
    row.decided_at, row.decision_comment, row.self_approved, row.updated_at = _now(), comment.strip()[:COMMENT_LIMIT] or None, self_approved, _now()
    db.add(_event(row, "approve", "started", decision_comment=row.decision_comment, self_approved=self_approved,
                  acknowledged={"management": acknowledge_management, "network": acknowledge_network}))
    call = executor.build_call(route, row, acknowledge_management=acknowledge_management, acknowledge_network=acknowledge_network,
                               tokens=tokens, secrets=secret, risks=risks)
    claim = f"{row.id}.{key}"
    await db.commit()    # nothing is locked while the call runs (T21)
    # The call and its bookkeeping run to the end even when the browser goes away: a half-recorded roll-out is worse than a late answer.
    return await asyncio.shield(asyncio.ensure_future(_run_and_record(app, row.id, call, cookie, claim)))


async def _run_and_record(app, approval_id: uuid.UUID, call: executor.Call, cookie: str, claim: str) -> tuple[ApprovalRequest, dict]:
    try:
        outcome = executor.classify(await executor.run(app, call, cookie=cookie, claim=claim))
    except Exception as exc:  # noqa: BLE001 - whatever came out of the call: its effect on the firewall is unknown
        outcome = executor.unclear(exc)
    async with SessionLocal() as db:
        row = await _locked(db, approval_id)
        if row.status != "approved":   # the sweeper gave up on it in the meantime: its state stands
            await db.rollback()
            return row, {"status_code": outcome.status_code}
        result: dict = {"status_code": outcome.status_code}
        if outcome.error:
            result["error"] = outcome.error
        if outcome.summary:
            result["summary"] = outcome.summary
        if outcome.status == "executed":
            await _end(db, row, "executed", action="approve", audit_status="executed", result=result)
        elif outcome.status == "failed":
            await _end(db, row, "failed", action="approve", audit_status="failed", result=result, code=(outcome.error or {}).get("code"))
        elif outcome.status == "stale":
            await _end(db, row, "stale", action="stale", audit_status="refused", result=result, by="execute")
            raise api_error(409, ErrorCode.APPROVAL_STALE)
        else:   # open again: nothing was written, the attempt stays in the audit log
            code = (outcome.error or {}).get("code")
            row.status, row.nonce_hash, row.result, row.updated_at = "open", None, result, _now()
            row.decided_by_id = row.decided_by_name = row.decided_at = row.decision_comment = None
            row.self_approved = False
            db.add(_event(row, "approve", "refused", code=code, status_code=outcome.status_code))
            await db.commit()
            raise HTTPException(status_code=outcome.status_code, detail=outcome.error)
        return row, result


# ── The account changed (7.3) ────────────────────────────────────────────────────────────────────────────────────────────────────

async def _withdraw_rows(db: AsyncSession, rows, reason: str) -> list[uuid.UUID]:
    ids = []
    for row in rows:
        await _end(db, row, "withdrawn", action="withdraw", audit_status="success", close_reason=reason, commit=False)
        ids.append(row.id)
    return ids


async def withdraw_for_account(db: AsyncSession, user_id: uuid.UUID, reason: str) -> int:
    """Close the open requests of an account (deleted, reset, lost the right): ``reason`` is the close_reason. The caller commits."""
    with system_context("system:accounts", "withdraw"):
        rows = (await db.scalars(select(ApprovalRequest).where(ApprovalRequest.requested_by_id == user_id, ApprovalRequest.status == "open")
                                 .with_for_update())).all()
        return len(await _withdraw_rows(db, rows, reason))


async def withdraw_for_tokens(db: AsyncSession, token_ids) -> int:
    """Close the open requests that were made with one of these API tokens (revoked or deleted). The caller commits."""
    ids = list(token_ids)
    if not ids:
        return 0
    with system_context("system:accounts", "withdraw"):
        rows = (await db.scalars(select(ApprovalRequest).where(ApprovalRequest.requested_via_token_id.in_(ids), ApprovalRequest.status == "open")
                                 .with_for_update())).all()
        return len(await _withdraw_rows(db, rows, "token_revoked"))


async def withdraw_after_role_change(db: AsyncSession, user_id: uuid.UUID, new_permissions: frozenset[str]) -> int:
    """After a role change: the open requests of the account whose call it may no longer ask for are closed. The caller commits."""
    with system_context("system:accounts", "withdraw"):
        rows = (await db.scalars(select(ApprovalRequest).where(ApprovalRequest.requested_by_id == user_id, ApprovalRequest.status == "open")
                                 .with_for_update())).all()
        lost = []
        for row in rows:
            route = registry.BY_KEY.get(row.route_key)
            if route is None or "approvals.request" not in new_permissions or any(needed not in new_permissions for needed in route.request_permissions):
                lost.append(row)
        return len(await _withdraw_rows(db, lost, "requester_changed"))


# ── The sweeper ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def sweep(db: AsyncSession, *, force: bool = False) -> dict:
    """Housekeeping on the leader (called from main._deploy_revert_sweep_loop, at most every SWEEP_EVERY seconds): open requests that ran
    out, are outdated (those kinds that need no firewall read) or whose requester is gone; requests stuck in "approved" (the process died
    in the call: "outcome unclear"); secret files of requests that ended."""
    global _last_sweep
    if not force and time.monotonic() - _last_sweep < SWEEP_EVERY:
        return {}
    _last_sweep = time.monotonic()
    counts = {"expired": 0, "unclear": 0, "withdrawn": 0, "stale": 0, "secrets": 0}
    with system_context("system:approvals", "sweep"):
        now = _now()
        for row in (await db.scalars(select(ApprovalRequest).where(ApprovalRequest.status == "open", ApprovalRequest.expires_at <= now)
                                     .with_for_update(skip_locked=True))).all():
            await _end(db, row, "expired", action="expire", audit_status="success", commit=False)
            counts["expired"] += 1
        for row in (await db.scalars(select(ApprovalRequest).where(ApprovalRequest.status == "approved", ApprovalRequest.decided_at <= now - APPROVED_TIMEOUT)
                                     .with_for_update(skip_locked=True))).all():
            await _end(db, row, "failed", action="approve", audit_status="failed", close_reason="outcome_unknown", commit=False,
                       result={"status_code": 0, "error": {"code": ErrorCode.APPROVAL_OUTCOME_UNKNOWN.value, "params": {}}},
                       code=ErrorCode.APPROVAL_OUTCOME_UNKNOWN.value)
            counts["unclear"] += 1
        await db.commit()
        checked = 0
        for row in (await db.scalars(select(ApprovalRequest).where(ApprovalRequest.status == "open").order_by(ApprovalRequest.requested_at)
                                     .with_for_update(skip_locked=True))).all():
            try:
                route = registry.BY_KEY.get(row.route_key)
                if route is None:
                    continue
                problem = await requester_problem(db, row, route)
                if problem is not None:
                    await _end(db, row, "withdrawn", action="withdraw", audit_status="success", close_reason=problem[1], commit=False, reason=problem[0])
                    counts["withdrawn"] += 1
                elif (route.kind not in registry.HOST_KINDS or route.kind == "guarded_change") and checked < STALE_CHECKS_PER_SWEEP:   # guarded_change: database only
                    checked += 1
                    try:
                        await _verify(db, row)
                    except HTTPException as exc:
                        if isinstance(exc.detail, dict) and exc.detail.get("code") == ErrorCode.APPROVAL_STALE.value:
                            await _end(db, row, "stale", action="stale", audit_status="success", commit=False, by="sweep")
                            counts["stale"] += 1
            except Exception:  # noqa: BLE001 - one unreadable request must not stop the sweep of the others
                logger.exception("Approval sweep: request %s could not be checked", row.id)
        await db.commit()
        live = (await db.scalars(select(ApprovalRequest.id).where(ApprovalRequest.status.in_(("open", "approved"))))).all()
        counts["secrets"] = approval_secret_store.purge_except(live)
        await settle_executed(db)
    return counts


# ── Reading ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def can_read(row: ApprovalRequest, held) -> bool:
    route = registry.BY_KEY.get(row.route_key)
    return route is not None and may_read(route, held)


async def items_of(db: AsyncSession, row: ApprovalRequest) -> list[ApprovalItem]:
    return list((await db.scalars(select(ApprovalItem).where(ApprovalItem.request_id == row.id).order_by(ApprovalItem.position))).all())


async def decide_problem(db: AsyncSession, row: ApprovalRequest, user: AdminUser, held, settings) -> tuple[str, str | None] | None:
    """Why this caller cannot approve now: (reason, missing permission), or None when they can. The same checks as ``approve``, no changes."""
    route = registry.BY_KEY.get(row.route_key)
    if row.status != "open":
        return "not_open", None
    if row.expires_at <= _now():
        return "expired", None
    if route is None:
        return "permission", "unmapped"
    for needed in (approval_policy.DECIDE, decide_permission(route)):
        if needed is None or needed not in held:
            return "permission", needed or "unmapped"
    if await requester_problem(db, row, route) is not None:
        return "requester_invalid", None
    if not await self_approval_allowed(db, settings, row, user.id):
        return "own_request", None
    return None


# approval object kind -> kind of the audit entries of its deployment rows (only the one that differs)
_AUDIT_KIND = {"hierarchy_rule": "policy_hierarchy"}
_DEPLOYED_AUDIT_KINDS = frozenset({"rule", "alias", "port_forward", "one_to_one", "npt", "outbound_nat", "category", "policy_hierarchy"})


async def _taken_back_hosts(db: AsyncSession, row: ApprovalRequest, host_ids: set[str]) -> set[str]:
    """RV25: of these firewalls, those where the audit log records a take-back (``rollback``: the deployment was removed again or reverted) of EVERY object of
    the request after it was rolled out. Used when the object itself is gone and cannot be asked any more. Empty when unsure (no database, no objects with deployment
    rows, no entry): then nothing is guessed."""
    if db is None or not host_ids or row.decided_at is None:
        return set()
    try:
        items = await items_of(db, row)
        wanted = [(_AUDIT_KIND.get(i.object_kind, i.object_kind), i.object_id) for i in items]
        if not wanted or any(not oid or kind not in _DEPLOYED_AUDIT_KINDS for kind, oid in wanted):
            return set()
        events = (await db.execute(select(AuditEvent.kind, AuditEvent.entity_id, AuditEvent.host_id)
                                   .where(AuditEvent.action == "rollback", AuditEvent.status.in_(("removed", "reverted")), AuditEvent.created_at >= row.decided_at,
                                          AuditEvent.host_id.in_(host_ids), AuditEvent.entity_id.in_({str(oid) for _k, oid in wanted})))).all()
    except Exception:  # noqa: BLE001 - the audit lookup is a help; a failure leaves the stored result as it is
        logger.exception("Approval %s: the audit log could not be asked about the take-back", row.id)
        return set()
    seen = {(e.kind, e.entity_id, e.host_id) for e in events}
    return {h for h in host_ids if all((kind, str(oid), h) in seen for kind, oid in wanted)}


async def object_gone(db: AsyncSession, row: ApprovalRequest) -> bool:
    """RV27 F-1: the object the request is about no longer exists (deleted after the roll-out, or the removal itself was rolled out), so the page must
    not offer to open it. True only when the stored call is understood and the lookup answers "not found"; anything unclear (unknown route, database
    problem) counts as "still there" because a hidden link would then be a wrong answer."""
    if db is None:
        return False
    try:
        route, params = _row_params(row)
    except HTTPException:
        return False
    body = copy.deepcopy(row.call_body) if row.call_body is not None else None
    try:
        await _targets(db, route, params, body)
    except HTTPException as exc:
        return exc.status_code in (404, 422)
    except Exception:  # noqa: BLE001 - the link is a convenience; a failed look-up leaves it where it was
        logger.exception("Approval %s: the object could not be looked up", row.id)
    return False


async def current_result(db: AsyncSession, row: ApprovalRequest) -> dict:
    """The stored result of an executed request, with the firewalls that were still "pending" at the time (the confirmation window was
    running) brought up to date: the person confirmed in between, or the window ran out and the change was taken back. The stored row
    stays as it was written; only what is read is current. Anything that cannot be looked up (object deleted since) stays as stored."""
    result = row.result or {}
    deployments = (result.get("summary") or {}).get("deployments")
    if row.status != "executed" or not isinstance(deployments, list) or not any(isinstance(d, dict) and d.get("status") == "pending" for d in deployments):
        return result
    try:
        _route, targets = await _row_targets(db, row, None)
    except HTTPException:
        # RV25: the object is gone (deleted after the roll-out). Its deployment rows went with it, but the audit log (append-only, no foreign keys) still
        # knows whether the automatic revert took the change back: only that evidence settles a firewall; without it the stored entry stays (it may have been confirmed).
        taken_back = await _taken_back_hosts(db, row, {str(d.get("host_id")) for d in deployments if isinstance(d, dict) and d.get("status") == "pending"})
        if not taken_back:
            return result
        fresh = [{**d, "status": "reverted", "revert_deadline": None} if isinstance(d, dict) and d.get("status") == "pending" and str(d.get("host_id")) in taken_back else d
                 for d in deployments]
        return {**result, "summary": {**result["summary"], "deployments": fresh}}
    live: dict[str, Any] = {}
    for target in targets:
        for dep in getattr(target.obj, "deployments", None) or []:
            live[str(dep.host_id)] = dep
    # RV21a C1: an object that was CREATED by the roll-out has no deployment row after the automatic revert (the rollback deletes it with the object on the firewall).
    # Where every object of the request keeps deployment rows (rules, aliases, NAT, categories, ...) a "pending" firewall without a row is a taken-back one.
    rows_kept = bool(targets) and all(getattr(t.obj, "deployments", None) is not None for t in targets)
    fresh = []
    for entry in deployments:
        pending = isinstance(entry, dict) and entry.get("status") == "pending"
        dep = live.get(str(entry.get("host_id"))) if pending else None
        if dep is None and pending and rows_kept:
            fresh.append({**entry, "status": "reverted", "revert_deadline": None})
            continue
        if dep is None:
            fresh.append(entry)
            continue
        deadline = getattr(dep, "revert_deadline", None)
        message = getattr(dep, "message", None)
        fresh.append({**entry, "status": dep.status, "revert_deadline": deadline.isoformat() if deadline is not None else None,
                      **({"message": message[:300]} if isinstance(message, str) and message else {})})
    return {**result, "summary": {**result["summary"], "deployments": fresh}}


def _has_pending(result: dict) -> bool:
    deployments = ((result or {}).get("summary") or {}).get("deployments")
    return isinstance(deployments, list) and any(isinstance(d, dict) and d.get("status") == "pending" for d in deployments)


async def settled_result(db: AsyncSession, row: ApprovalRequest) -> dict:
    """``current_result``, and what it found out is KEPT (RV23): a firewall that was "pending" when the request ran and is now confirmed or taken
    back is written into the stored result, so the answer stays when the object (and with it its deployment rows) is deleted later. Only a
    settled firewall is written (never "still pending"); an object that cannot be looked up leaves the stored result as it is."""
    fresh = await current_result(db, row)
    if db is None or fresh is (row.result or {}):
        return fresh
    before = ((row.result or {}).get("summary") or {}).get("deployments") or []
    after = ((fresh or {}).get("summary") or {}).get("deployments") or []
    if len(before) != len(after):
        return fresh
    # keep only the entries that left "pending" (a changed deadline or message of a still pending one is not worth a write)
    kept = [new if isinstance(old, dict) and old.get("status") == "pending" and isinstance(new, dict) and new.get("status") != "pending" else old
            for old, new in zip(before, after)]
    if kept == before:
        return fresh
    stored = {**row.result, "summary": {**row.result["summary"], "deployments": kept}}
    try:
        row.result = stored
        await db.commit()
    except Exception:  # noqa: BLE001 - a read must not fail because the result could not be kept; the next read tries again
        logger.exception("Approval %s: the settled result could not be stored", row.id)
        await db.rollback()
    return fresh


async def settle_executed(db: AsyncSession, limit: int = 200) -> int:
    """Sweep helper: the executed requests of the last days that still hold a "pending" firewall are settled while their objects still exist."""
    since = _now() - timedelta(days=3)
    done = 0
    for row in (await db.scalars(select(ApprovalRequest).where(ApprovalRequest.status == "executed", ApprovalRequest.decided_at >= since)
                                 .order_by(ApprovalRequest.decided_at.desc()).limit(limit))).all():
        if not _has_pending(row.result):
            continue
        try:
            await settled_result(db, row)
            done += 1
        except Exception:  # noqa: BLE001 - one unreadable request must not stop the others
            logger.exception("Approval sweep: request %s could not be settled", row.id)
    return done


async def live_view(db: AsyncSession, row: ApprovalRequest, *, account_changes: bool = False) -> dict:
    """``account_changes``: the reader may see the field tables of firewall accounts (``hosts.accounts``); only then are the firewalls read for them (RV2-3).

    For an open request: what a roll-out would be NOW (the preview of each object), whether the fingerprints still hold, and the
    desired order of the hierarchy rules on the affected firewalls (what an alias, NAT or hierarchy deploy re-establishes besides, L2)."""
    out: dict = {"live_preview": None, "live_error": None, "stale": False, "hierarchy_order": {}}
    try:
        route, params = _row_params(row)
        secret = await _secret_of(route, row)
        if route.kind in SECRET_KINDS and secret is None:
            out["live_error"] = {"code": ErrorCode.APPROVAL_SECRET_MISSING.value, "params": {}}
            return out
        route, targets = await _row_targets(db, row, secret)
        stored = await items_of(db, row)
        plans, stale = [], len(stored) != len(targets)
        for item, t in zip(stored, targets):
            with registry.batch_preview_memo(display=True):
                plan = await _compared_with_firewalls(t, await registry.preview_of(t.route, db, t.obj, host=t.host, payload=t.payload))
                plans.append(await registry.with_field_changes(t.route, db, t.obj, plan) if account_changes else plan)
                stale = stale or item.fingerprint != await _fingerprint(db, t)
        data = {"items": [{"object": registry.object_name(t.obj) if t.route.kind not in registry.HOST_KINDS else t.obj.name, "preview": p}
                          for t, p in zip(targets, plans)]} if route.bulk else (plans[0] if plans else None)
        out["live_preview"] = redaction.scrub(json.loads(json.dumps(data, default=str)))
        out["stale"] = stale
        out["hierarchy_order"] = await fingerprints.hierarchy_order(db, await _affected(db, targets))
    except HTTPException as exc:
        error = _preview_error(exc)
        out["live_error"] = error
        out["stale"] = exc.status_code == 404
    except OpnsenseAPIError as exc:
        out["live_error"] = _preview_error(exc)
    return out
