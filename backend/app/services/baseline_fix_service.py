"""1.47 A-12: fixing a deviation from the baseline - what can be fixed (the plan), what a fix would change (the preview) and the fix itself.

What "fix" means here, and only this: the object exists in OPNexus, OPNexus rolled it out to this firewall (deployment ``success``, with the identifier on the
firewall), it is the object of the baseline (the baseline file, translated, sends exactly what OPNexus last rolled out) and somebody changed it by hand on the
firewall. Then ``checked_deploy.reassert_checked`` writes what OPNexus last rolled out back onto the firewall, through the checks of a deploy (management
path, locks, HA receiver, confirmation window, automatic revert to the state the firewall had).

Everything else is NOT fixable and says why (``reason``), never a guess:

* ``unmanaged_object``        the object is not one of OPNexus (nothing was rolled out): taking it over or deleting it is another decision (take-over, 1.4x)
* ``managed_missing_live`` / ``managed_not_in_baseline``   an object of OPNexus was deleted on the firewall / does not exist in the baseline
* ``deployment_busy``         the deployment is not settled (pending, error): confirm or clear it first
* ``deployment_reverted``     a roll-out or an earlier fix was not confirmed and the firewall took it back (the deployment says what the firewall has again, the
                              object in OPNexus says what it should have). A fix would have to write the object in OPNexus, which is exactly what its normal roll-out does,
                              with the same checks and its own preview and confirmation window: so that is the way, and the plan says so (live test C, finding 7)
* ``baseline_not_translatable`` the object of the baseline cannot be described without distortion (a field outside what OPNexus can send)
* ``central_differs``         OPNexus sends something else than the baseline has (the object was changed in OPNexus after the baseline): OPNexus wins,
                              so writing it would NOT bring the baseline back; the way is a new baseline or the deploy of the object itself
* ``field_not_managed``       the entry is about a field that OPNexus does not send (the fix would not reach it)
* ``object_partly_fixable``  another entry of the same object is about a field OPNexus does not send: the object is left as it is, not half repaired
* ``reorder`` / ``rekeyed``   the order of rules and objects that were created again are no objects to write
* ``not_resolvable``          the identifier of the object could not be read from the path

The plan reads no firewall (two files and the database). The preview reads the firewall once per object; the fix writes. Nothing here moves the baseline.
"""
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.services import (backup_store, baseline_compare, baseline_drift_service as drift, baseline_fix_network as network, baseline_live, baseline_map, baseline_service,
                          checked_deploy)
from app.services.backup_diff_service import InvalidConfig
from app.services.deploy_flow import ReassertRefused
from app.services.policy_service import policy_lock

REASSERT, NONE = "reassert", "none"
MAX_ACTIONS = 50                       # objects in one fix (the preview reads the firewall once per object)
TITLE_LIMIT = 120
VALUE_LIMIT = 200
ENTRY_LIMIT = 2000                     # entries of the six kinds in one plan (the rest is counted)
_CHANGES = ("changed", "added", "removed")


def _action_id(kind: str, ident: str) -> str:
    return hashlib.sha256(f"{kind}\0{ident}".encode()).hexdigest()[:16]


def _title(kind: str, values: dict | None, ident: str) -> str:
    for name in ("description", "name"):
        value = (values or {}).get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()[:TITLE_LIMIT]
    return f"{kind} {ident[:8]}"


async def _deployment(db: AsyncSession, spec: baseline_map.Spec, host_id: uuid.UUID, ident: str):
    remote = getattr(spec.deployment, spec.uuid_attr)
    return await db.scalar(select(spec.deployment).where(spec.deployment.host_id == host_id, remote == ident))


def _resolve(where: baseline_map.Located, change: str, base: baseline_map.Objects, new: baseline_map.Objects) -> str | None:
    if where.key:
        return where.key
    return (base if change == "removed" else new).sole(where.kind)


async def plan(db: AsyncSession, host: OpnsenseHost) -> dict[str, Any]:
    """What of the current deviation can be fixed. ``entries``: one row per deviation of the six kinds (``id`` is the id of the comparison, the same as on the
    page), with ``way`` (``reassert`` | ``none``), ``reason`` when none and ``action_id``; ``actions``: one per object that would be written; ``other``: the number
    of entries outside the six kinds (no write path: they are fixed by hand or by the restore). No value is in the answer."""
    active = await baseline_service.get_active(db, host.id)
    if active is None:
        raise api_error(404, ErrorCode.BASELINE_NOT_FOUND)
    snapshots = backup_store.list_snapshots(host.id)
    if not snapshots:
        raise api_error(404, ErrorCode.BACKUP_NICHT_GEFUNDEN)
    snapshot_id = snapshots[0]["id"]
    base_xml, new_xml = backup_store.read_snapshot(host.id, active.snapshot_id), backup_store.read_snapshot(host.id, snapshot_id)
    if base_xml is None:
        raise api_error(409, ErrorCode.BASELINE_FILE_UNAVAILABLE)
    if new_xml is None:
        raise api_error(404, ErrorCode.BACKUP_NICHT_GEFUNDEN)
    try:
        expected = await drift.expectation_for(db, host.id, active, new_xml)
        result = baseline_compare.compare(base_xml, new_xml, drift.fingerprint_key(), expected, salt=os.urandom(16))
        base, new = baseline_map.Objects(base_xml), baseline_map.Objects(new_xml)
        net_base, net_new = baseline_map.Objects(base_xml, network.LISTS), baseline_map.Objects(new_xml, network.LISTS)
    except InvalidConfig as exc:
        raise api_error(422, ErrorCode.BACKUP_UNLESBAR, reason=str(exc)) from exc

    entries: list[dict] = []
    groups: dict[tuple[str, str], list[dict]] = {}
    net_groups: dict[tuple[str, str], list[dict]] = {}
    other = 0
    for area, sec in result["sections"].items():
        for change in (*_CHANGES, "reordered", "rekeyed"):
            for entry in sec[change]:
                if entry.get("expected"):
                    continue
                path = entry.get("path", "")
                where = baseline_map.locate(path)
                if where is not None and not baseline_map.SPECS[where.kind].fixable:
                    other += 1                                            # decided as "rolled out by OPNexus" only (categories): no write path from here
                    continue
                if where is None:
                    dns = network.locate(path)
                    if dns is None:
                        other += 1
                        continue
                    row = {"id": entry["id"], "area": area, "change": change, "path": baseline_compare.generalise(path) or "", "kind": dns[0], "way": NONE,
                           "reason": None, "action_id": None}
                    entries.append(row)
                    ident = dns[1] or (net_base if change == "removed" else net_new).sole(dns[0])
                    if change in ("reordered", "rekeyed") or ident is None:
                        row["reason"] = {"reordered": "reorder", "rekeyed": "rekeyed"}.get(change, "not_resolvable")
                        continue
                    row["_rest"] = dns[2]
                    net_groups.setdefault((dns[0], ident), []).append(row)
                    continue
                row = {"id": entry["id"], "area": area, "change": change, "path": baseline_compare.generalise(entry.get("path", "")) or "", "kind": where.kind,
                       "way": NONE, "reason": None, "action_id": None}
                entries.append(row)
                if change in ("reordered", "rekeyed"):
                    row["reason"] = "reorder" if change == "reordered" else "rekeyed"
                    continue
                ident = _resolve(where, change, base, new)
                if ident is None:
                    row["reason"] = "not_resolvable"
                    continue
                row["_ident"], row["_rest"] = ident, where.rest
                groups.setdefault((where.kind, ident), []).append(row)
    actions = []
    for (kind, ident), rows in groups.items():
        action = await _judge(db, host, kind, ident, rows, base, new)
        if action is not None:
            actions.append(action)
    network_actions = []
    for (list_key, ident), rows in net_groups.items():
        action = network.judge(list_key, ident, rows, net_base, net_new)
        if action is not None:
            network_actions.append(action)
    for row in entries:
        row.pop("_ident", None), row.pop("_rest", None)
    capped = max(0, len(entries) - ENTRY_LIMIT)
    entries = entries[:ENTRY_LIMIT]
    baseline_id = str(active.id)
    basis = [baseline_id, snapshot_id, [(a["id"], a["deployment_id"], a["deployment_at"], a["entry_ids"]) for a in sorted(actions, key=lambda a: a["id"])]]
    return {"host_id": str(host.id), "baseline_id": baseline_id, "snapshot_id": snapshot_id, "entries": entries, "actions": actions, "network_actions": network_actions, "other": other, "capped": capped,
            "fingerprint": hashlib.sha256(json.dumps(basis, default=str).encode()).hexdigest(), "max_actions": MAX_ACTIONS}


async def _judge(db: AsyncSession, host: OpnsenseHost, kind: str, ident: str, rows: list[dict], base: baseline_map.Objects, new: baseline_map.Objects) -> dict | None:
    """Gives every entry of one object its way. Returns the action when the object can be fixed, else None (the entries carry the reason)."""
    spec = baseline_map.SPECS[kind]

    def refuse(reason: str) -> None:
        for row in rows:
            row["reason"] = reason

    whole = [r for r in rows if r["_rest"] is None]
    deployment = await _deployment(db, spec, host.id, ident)
    in_base, in_new = ident in base.uuids(kind), ident in new.uuids(kind)
    if deployment is None:
        return refuse("unmanaged_object")
    if not in_new:
        return refuse("managed_missing_live")
    if not in_base:
        return refuse("managed_not_in_baseline")
    if whole:
        return refuse("not_resolvable")             # a whole object entry for an object that is in both files: not a plain field deviation
    if deployment.status == "reverted":
        return refuse("deployment_reverted")          # a fix (or a roll-out) was not confirmed and the firewall took it back: see the docstring
    if deployment.status != "success" or not isinstance(deployment.last_payload, dict):
        return refuse("deployment_busy")
    values, _ = baseline_map.translate(kind, base.fields(kind, ident))
    if values is None:
        return refuse("baseline_not_translatable")
    sent = baseline_map.clean_payload(deployment.last_payload)
    try:
        equal = baseline_map.aligned(kind, baseline_map.payload_of(kind, values), sent) == sent
    except (TypeError, ValueError):
        equal = False
    if not equal:
        return refuse("central_differs")
    managed = baseline_map.managed_keys(kind, sent)
    ok = [r for r in rows if r["_rest"] in managed or baseline_map.is_bookkeeping(r["_rest"])]
    for row in rows:
        if row not in ok:
            row["reason"] = "field_not_managed"
    if len(ok) != len(rows):
        for row in ok:
            row["reason"] = "object_partly_fixable"
        return None                                  # a hand change of a field OPNexus does not send stays: the fix would leave the object half-repaired
    action_id = _action_id(kind, ident)
    for row in rows:
        row["way"], row["action_id"] = REASSERT, action_id
    return {"id": action_id, "kind": kind, "ident": ident, "object_id": str(getattr(deployment, spec.fk)), "deployment_id": str(deployment.id),
            "deployment_at": deployment.deployed_at.isoformat() if deployment.deployed_at else None, "title": _title(kind, values, ident),
            "entry_ids": [r["id"] for r in rows]}


async def pending(db: AsyncSession, host: OpnsenseHost) -> list[dict]:
    """What waits for a confirmation on this firewall (live finding U3a: after "Fix now" the baseline page said nothing about it): the objects of the six kinds whose
    deployment is ``pending`` with its window still open, soonest first. ``fix_id`` is the fix that wrote it (the audit entry names the deployment), or None when it was an
    ordinary roll-out: the page confirms the first kind itself and links to the object for the second. No identifier of the firewall, no value."""
    from datetime import datetime, timezone
    from app.models.audit import AuditEvent
    now = datetime.now(timezone.utc)
    rows: list[dict] = []
    for spec in baseline_map.SPECS.values():
        if not spec.fixable:
            continue
        dep, central = spec.deployment, spec.model
        query = (select(dep.id, dep.revert_deadline, central).join(central, central.id == getattr(dep, spec.fk))
                 .where(dep.host_id == host.id, dep.status == "pending", dep.revert_deadline.is_not(None), dep.revert_deadline > now))
        for dep_id, deadline, obj in (await db.execute(query)).all():
            rows.append({"kind": spec.key, "title": _title(spec.key, {"description": getattr(obj, "description", None), "name": getattr(obj, "name", None)}, str(dep_id)),
                         "deadline": deadline.isoformat(), "object_id": str(obj.id), "_dep": str(dep_id), "fix_id": None})
    if rows:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == AUDIT_KIND, AuditEvent.action == AUDIT_ACTION, AuditEvent.host_id == str(host.id),
                                          AuditEvent.status.in_(("ok", "partial")))      # not the refused or rejected calls: they must not push the real fixes out of the window (late review L4)
                                   .order_by(AuditEvent.created_at.desc()).limit(50))).all()
        by_dep = {}
        for event in events:
            for item in (event.details or {}).get("actions", []):
                by_dep.setdefault(item.get("deployment_id"), event.entity_id)
        for row in rows:
            row["fix_id"] = by_dep.get(row["_dep"])
    for row in rows:
        row.pop("_dep")
    return sorted(rows, key=lambda r: r["deadline"])


def public_plan(plan_: dict) -> dict:
    """The plan as the route returns it: the actions without the identifiers on the firewall and of the deployment."""
    actions = [{k: v for k, v in a.items() if k not in ("ident", "deployment_id", "deployment_at")} for a in plan_["actions"]]
    rows = [{k: v for k, v in a.items() if k != "item"} for a in plan_["network_actions"]]
    return {**plan_, "actions": actions, "network_actions": rows}


async def network_batch(db: AsyncSession, host: OpnsenseHost, action_ids: list[str]) -> dict:
    """The body of the batch preview for the chosen DNS actions of the plan (the page opens the existing review with it). Reads no firewall, writes nothing."""
    found = await plan(db, host)
    by_id = {a["id"]: a for a in found["network_actions"]}
    chosen = list(dict.fromkeys(action_ids))
    if not chosen:
        raise api_error(422, ErrorCode.BASELINE_FIX_NOTHING_SELECTED)
    if any(i not in by_id for i in chosen):
        raise api_error(409, ErrorCode.BASELINE_FIX_ACTION_GONE)
    return network.request_body([by_id[i] for i in chosen])


# ── the preview ─────────────────────────────────────────────────────────────────────────────────────────────────

def _flat(value: Any, prefix: str = "") -> dict[str, str]:
    if isinstance(value, dict):
        out: dict[str, str] = {}
        for name, inner in value.items():
            out.update(_flat(inner, f"{prefix}{name}."))
        return out
    return {prefix[:-1]: "" if value is None else str(value)[:VALUE_LIMIT]}


def _differences(live: dict, desired: dict) -> list[dict]:
    a, b = _flat(live), _flat(desired)
    return [{"field": name, "live": a.get(name, ""), "desired": b.get(name, "")} for name in sorted(set(a) | set(b)) if a.get(name) != b.get(name)]


_REFUSAL = {
    "not_deployed": ErrorCode.BASELINE_FIX_NOT_DEPLOYED, "deployment_not_settled": ErrorCode.BASELINE_FIX_NOT_SETTLED,
    "not_on_firewall": ErrorCode.BASELINE_FIX_NOT_ON_FIREWALL, "live_not_translatable": ErrorCode.BASELINE_FIX_LIVE_NOT_TRANSLATABLE,
    "write_refused": ErrorCode.BASELINE_FIX_WRITE_REFUSED,
}


def refusal(exc: ReassertRefused) -> HTTPException:
    """The 409 for a refusal of the write path (an unknown reason is the generic one: a refusal must never become a 500)."""
    reasons = ", ".join(str(r) for r in (exc.details or {}).get("reasons", []))[:200]
    return api_error(409, _REFUSAL.get(exc.reason, ErrorCode.BASELINE_FIX_NOT_FIXABLE), reasons=reasons)


def _problem(exc: Exception) -> dict:
    if isinstance(exc, ReassertRefused):
        exc = refusal(exc)
    if isinstance(exc, HTTPException) and isinstance(exc.detail, dict):
        return {"code": exc.detail.get("code", "ERROR"), "params": exc.detail.get("params", {})}
    raise exc


async def preview(db: AsyncSession, host: OpnsenseHost, action_ids: list[str], plan_: dict | None = None) -> dict:
    """What the fix of the chosen objects would change, read from the firewall now: per object the fields that differ (what the firewall has, what would be
    written), the risks (``MANAGEMENT_PATH_AT_RISK``: needs the acknowledgement) and the blocks (nothing is written while one exists). ``token`` covers the plan
    and what the firewall has; the fix refuses when either changed."""
    plan_ = plan_ or await plan(db, host)
    chosen = list(dict.fromkeys(action_ids))
    if not chosen:
        raise api_error(422, ErrorCode.BASELINE_FIX_NOTHING_SELECTED)
    if len(chosen) > MAX_ACTIONS:
        raise api_error(422, ErrorCode.BASELINE_FIX_TOO_MANY, limit=MAX_ACTIONS)
    by_id = {a["id"]: a for a in plan_["actions"]}
    missing = [i for i in chosen if i not in by_id]
    if missing:
        raise api_error(409, ErrorCode.BASELINE_FIX_ACTION_GONE)         # a stale id: the plan has moved on since the page was loaded
    out, seen = [], []
    for action_id in chosen:
        action = by_id[action_id]
        item: dict[str, Any] = {"id": action_id, "kind": action["kind"], "title": action["title"], "entry_ids": action["entry_ids"], "fields": [], "risks": [], "blocks": []}
        try:
            live = await baseline_live.live_payload(action["kind"], host, action["ident"])
            deployment = await _deployment(db, baseline_map.SPECS[action["kind"]], host.id, action["ident"])
            desired = baseline_map.clean_payload(deployment.last_payload or {}) if deployment is not None else {}
            item["fields"] = _differences(baseline_map.aligned(action["kind"], live, desired), desired)
            seen.append([action_id, live])
            await checked_deploy.reassert_checked(db, action["kind"], uuid.UUID(action["object_id"]), host, acknowledge=False, dry_run=True)
        except (HTTPException, ReassertRefused) as exc:
            problem = _problem(exc)
            (item["risks"] if problem["code"] == "MANAGEMENT_PATH_AT_RISK" else item["blocks"]).append(problem)
        if not item["fields"] and not item["blocks"]:
            item["blocks"].append({"code": ErrorCode.BASELINE_FIX_NOTHING_TO_CHANGE.value, "params": {}})
        out.append(item)
    token = hashlib.sha256(json.dumps([plan_["fingerprint"], chosen, seen], sort_keys=True, default=str).encode()).hexdigest()
    return {"host_id": plan_["host_id"], "token": token, "actions": out, "needs_acknowledge": any(i["risks"] for i in out),
            "can_execute": all(not i["blocks"] for i in out)}


# ── the fix ─────────────────────────────────────────────────────────────────────────────────────────────────────

AUDIT_KIND, AUDIT_ACTION = "backup", "baseline.fix"


def _now():
    return datetime.now(timezone.utc)


async def execute(db: AsyncSession, host: OpnsenseHost, action_ids: list[str], preview_token: str, acknowledge: bool) -> dict:
    """Writes the chosen objects back, one after the other, each through ``checked_deploy.reassert_checked``. Everything that can be known before the first
    write is checked first (the plan and the firewall are read again and must give the token of the preview; a block or an unacknowledged management risk
    refuses the whole call, nothing is written). A write that fails midway stops the series: what was written stays under its own confirmation window and
    automatic revert (the answer says which), nothing after it is written.

    Nothing here moves the baseline and nothing is confirmed: the objects are ``pending`` until somebody confirms (``confirm``) or the window ends."""
    fresh = await plan(db, host)
    shown = await preview(db, host, action_ids, fresh)
    if shown["token"] != preview_token:
        raise api_error(409, ErrorCode.BASELINE_FIX_PREVIEW_STALE)
    if not shown["can_execute"]:
        raise api_error(409, ErrorCode.BASELINE_FIX_BLOCKED, reasons=", ".join(sorted({b["code"] for item in shown["actions"] for b in item["blocks"]})))
    risk = next((r for item in shown["actions"] for r in item["risks"]), None)
    if risk is not None and not acknowledge:
        raise api_error(409, ErrorCode(risk["code"]), **risk["params"])
    by_id = {a["id"]: a for a in fresh["actions"]}
    fix_id = str(uuid.uuid4())
    results: list[dict] = []
    failed: dict | None = None
    for action_id in dict.fromkeys(action_ids):
        action = by_id[action_id]
        try:
            done = await checked_deploy.reassert_checked(db, action["kind"], uuid.UUID(action["object_id"]), host, acknowledge=acknowledge)
        except (HTTPException, ReassertRefused) as exc:
            await db.rollback()
            failed = {"id": action_id, "title": action["title"], **_problem(exc)}
            break
        results.append({"id": action_id, "kind": action["kind"], "title": action["title"], "deployment_id": str(done.deployment.id), "status": done.deployment.status,
                        "deployed_at": done.deployment.deployed_at.isoformat() if done.deployment.deployed_at else None,     # which write of the row this is (``confirm``)
                        "written": done.written, "revert_deadline": done.deployment.revert_deadline.isoformat() if done.deployment.revert_deadline else None})
    if failed is not None and not results:
        raise api_error(409, ErrorCode(failed["code"]), **failed["params"])
    from app.services import audit_service
    await audit_service.persist(
        kind=AUDIT_KIND, action=AUDIT_ACTION, status="ok" if failed is None else "partial", entity_id=fix_id, host_id=str(host.id), host_name=host.name,
        details={"fix_id": fix_id, "acknowledged": bool(acknowledge), "requested": len(set(action_ids)),
                 "actions": [{"kind": r["kind"], "deployment_id": r["deployment_id"], "status": r["status"], "written": r["written"],
                              "deployed_at": r["deployed_at"]} for r in results],
                 "failed": failed["code"] if failed else None})
    deadlines = [r["revert_deadline"] for r in results if r["revert_deadline"]]
    return {"fix_id": fix_id, "status": "ok" if failed is None else "partial", "results": results, "failed": failed,
            "needs_confirmation": any(r["status"] == "pending" for r in results), "revert_deadline": min(deadlines) if deadlines else None}


async def confirm(db: AsyncSession, host: OpnsenseHost, fix_id: str) -> dict:
    """Keeps what a fix wrote: the deployments of that fix that are still ``pending`` and inside their window become ``success``. Looks only at the
    deployments the audit entry of this fix names, on this firewall, and only those not rolled out again since (a later rollout of the same object
    is confirmed by its own button)."""
    from app.models.audit import AuditEvent
    await policy_lock(db)          # first, before any row lock: a rollout that is writing finishes before the rows are judged
    event = await db.scalar(select(AuditEvent).where(AuditEvent.kind == AUDIT_KIND, AuditEvent.action == AUDIT_ACTION, AuditEvent.entity_id == fix_id,
                                                      AuditEvent.host_id == str(host.id), AuditEvent.status.in_(("ok", "partial"))).limit(1))
    if event is None:
        raise api_error(404, ErrorCode.BASELINE_FIX_NOT_FOUND)
    named: dict[str, dict[str, str | None]] = {}
    for item in (event.details or {}).get("actions", []):
        named.setdefault(item["kind"], {})[item["deployment_id"]] = item.get("deployed_at")
    confirmed = 0
    for kind, ids in named.items():
        model = baseline_map.SPECS[kind].deployment
        rows = (await db.scalars(select(model).where(model.id.in_([uuid.UUID(i) for i in ids]), model.host_id == host.id, model.status == "pending",
                                                     model.revert_deadline > _now()).with_for_update())).all()
        for row in rows:
            written = ids[str(row.id)]
            # An entry from before the time was recorded: anything deployed after the entry was written is a later rollout.
            if row.deployed_at != datetime.fromisoformat(written) if written else row.deployed_at > event.created_at:
                continue
            row.status, row.revert_deadline = "success", None
            confirmed += 1
    await db.commit()
    return {"fix_id": fix_id, "confirmed": confirmed}
