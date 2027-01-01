"""The set-up run of a new firewall from a blueprint (R20 WP3, docs/DESIGN-BLUEPRINT.md sections 10 to 13).

The run puts ONE new firewall, stage by stage, into the state the blueprint describes. It writes nothing of its own to a firewall: every
object goes through ``checked_deploy.deploy_checked`` (origin ``run``, ``hosts=[host]``) - the one checked write path the six routes use,
so the run cannot skip a check - or, for an object an exactly equal copy of which is on the firewall already, through the adopt/link
services (which write nothing there). What this module adds is the order, the sections, the state and the paper trail:

    draft --start--> running --advance--> awaiting_confirm --confirm--> running ... --> verifying --verify--> succeeded
       \\________________________________ abort ________________________________/  (cancelled | failed)

* **S0 (start)**: the overall preview again, fresh (a stale token is refused, a blocker stops the run, a sure finding of the management
  check needs the tick AND the typed firewall name), the approval step (R18, ``approval_gate.initial_run``), a backup of the firewall's
  configuration (if it fails nothing else happens), then in ONE transaction the membership (device groups and hierarchy group), the
  frozen snapshot and the items.
* **advance**: at most ``PER_CALL`` objects per call, in the order of the preview. A section ends when the next object belongs to the next
  stage, when half of the confirmation window has gone since the section's first push, or at ``CHUNK_MAX`` objects: then the run waits
  for the person (``awaiting_confirm``). No window is ever extended and nothing runs without a person who keeps calling.
* **confirm**: the existing ``confirm_*`` of every object of the section. A window that ended meanwhile pauses the run
  (``BLUEPRINT_WINDOW_EXPIRED``): the firewall's sweeper takes the object back, the next advance pushes it again.
* **verify**: OPNexus still reaches the firewall, every confirmed object is live, the blueprint's probes run from the firewall.
* **abort**: what is waiting for its confirmation is taken back at once (the way back is never checked against the management path);
  ``keep`` leaves what is confirmed and the membership, ``remove`` takes every object back off the firewall and ends the membership.

The state of the run lives in ``blueprint_runs`` / ``blueprint_run_items``; the truth about what is on the firewall stays in the
``*_deployments`` tables. Calls on one run are serialised in this process (``_lock_of``) and every call claims the run with its
``revision`` (a second process loses with BLUEPRINT_RUN_STALE).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import uuid
import weakref
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import HTTPException
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app import runtime_settings
from app.errors import ErrorCode, api_error
from app.models.alias_deployment import AliasDeployment
from app.models.blueprint import OPEN_RUN_STATUSES, Blueprint, BlueprintRun, BlueprintRunItem
from app.models.host import OpnsenseHost
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.policy import DeviceGroup
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.port_forward_deployment import PortForwardDeployment
from app.models.rule_deployment import RuleDeployment
from app.services import (alias_deploy_service, approval_gate, approval_policy, audit_service, backup_store, blueprint_preview, blueprint_service, checked_deploy,
                          management_guard, object_adopt_service, one_to_one_deploy_service, opnsense_client, outbound_nat_deploy_service,
                          policy_hierarchy_deploy_service, port_forward_deploy_service, rollout_health, rule_adopt_service, rule_deploy_service,
                          rule_management_guard_service, variables_service)
from app.services.adopt_common import HostAlreadyHasObject, LinkTargetBusy, LinkTargetChanged, LinkTargetNotFound, NotAdoptable, NotFoundOnHost
from app.services.host_maintenance_service import ensure_no_open_cleanup
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import policy_lock

logger = logging.getLogger(__name__)

PER_CALL = 5          # objects one ``advance`` call handles at most (short requests, live progress in the browser)
CHUNK_MAX = 50        # objects in one section (the same ceiling as the bulk rule deploy, BULK_LIMIT)
STAGE_VERIFY = 5
REACH_TIMEOUT = 6.0   # seconds the "does OPNexus still reach the firewall" read may take
MAX_LIST = 200

RESOLVED = ("confirmed", "linked", "skipped")      # item states that need nothing more


# ── what differs between the kinds of object ─────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Info:
    """The facts of one kind of object a run handles. The callables are looked up when called (lambdas over module names)."""
    checked: checked_deploy.Kind
    deployment: type
    fk: str                       # deployment column that points at the central object
    uuid_attr: str                # deployment column with the firewall-side uuid
    confirm: Callable             # (db, entity): confirm every pending deployment of the object
    revert: Callable              # (db, deployment): take it back (the automatic revert's function)
    delete: str                   # opnsense_client function that removes the object from the firewall
    apply: str                    # ... and the one that applies the removal
    removal_guard: bool = False   # R12 asked before a removal (rules and hierarchy rules, as in their routers)
    adopt_key: str | None = None  # key in object_adopt_service.KINDS (aliases and NAT); a rule links through rule_adopt_service


INFO: dict[str, Info] = {
    "alias": Info(checked_deploy.ALIAS, AliasDeployment, "alias_id", "opnsense_alias_uuid", lambda db, e: alias_deploy_service.confirm_alias(db, e),
                  lambda db, d: alias_deploy_service.revert_alias_deployment(db, d), "del_alias_item", "reconfigure_aliases", adopt_key="alias"),
    "port_forward": Info(checked_deploy.PORT_FORWARD, PortForwardDeployment, "port_forward_id", "opnsense_port_forward_uuid",
                         lambda db, e: port_forward_deploy_service.confirm_port_forward(db, e),
                         lambda db, d: port_forward_deploy_service.revert_deployment(db, d), "del_port_forward_rule", "apply_port_forward",
                         adopt_key="port_forward"),
    "one_to_one": Info(checked_deploy.ONE_TO_ONE, OneToOneDeployment, "one_to_one_id", "opnsense_one_to_one_uuid",
                       lambda db, e: one_to_one_deploy_service.confirm_one_to_one(db, e),
                       lambda db, d: one_to_one_deploy_service.revert_deployment(db, d), "del_one_to_one_rule", "apply_one_to_one", adopt_key="one_to_one"),
    "outbound_nat": Info(checked_deploy.OUTBOUND_NAT, OutboundNatDeployment, "outbound_nat_id", "opnsense_outbound_nat_uuid",
                         lambda db, e: outbound_nat_deploy_service.confirm_outbound_nat(db, e),
                         lambda db, d: outbound_nat_deploy_service.revert_deployment(db, d), "del_outbound_nat_rule", "apply_outbound_nat",
                         adopt_key="outbound_nat"),
    "rule": Info(checked_deploy.RULE, RuleDeployment, "rule_id", "opnsense_rule_uuid", lambda db, e: rule_deploy_service.confirm_rule(db, e),
                 lambda db, d: rule_deploy_service.revert_deployment(db, d), "del_rule", "apply", removal_guard=True),
    blueprint_service.HIERARCHY_RULE: Info(
        checked_deploy.HIERARCHY_RULE, PolicyHierarchyRuleDeployment, "policy_hierarchy_id", "opnsense_policy_hierarchy_uuid",
        lambda db, e: policy_hierarchy_deploy_service.confirm_hierarchy_rule(db, e),
        lambda db, d: policy_hierarchy_deploy_service.revert_hierarchy_deployment(db, d), "del_rule", "apply", removal_guard=True),
}


# ── small helpers ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _reason(code: str, **params) -> dict:
    return {"code": code, "params": params}


def _detail(code: ErrorCode, **params) -> dict:
    return {"code": code.value, "params": params}


_locks: "weakref.WeakValueDictionary[uuid.UUID, asyncio.Lock]" = weakref.WeakValueDictionary()


def _lock_of(run_id: uuid.UUID) -> asyncio.Lock:
    lock = _locks.get(run_id)
    if lock is None:
        lock = _locks[run_id] = asyncio.Lock()
    return lock


def fingerprint(kind: str, payload: dict | None, placement: str | None, rulebase: str | None) -> str:
    """What an object is, as far as the run is concerned: its payload for THIS host and where it goes. The preview freezes it per object,
    every push compares it again, so an object that changed after the preview is never pushed (BLUEPRINT_OBJECT_CHANGED)."""
    body = [kind, payload, placement, rulebase]
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()


def _entity_fingerprint(kind: str, entity, host: OpnsenseHost) -> str:
    spec = blueprint_preview._SPECS[kind]    # noqa: SLF001 - the same builders the preview used
    try:
        payload = spec.service._build_payload(entity, host)
    except variables_service.MissingVariables:
        return "missing-variable"
    placement = ("top" if entity.placement == "top" else "end") if kind == "rule" else None
    rulebase = entity.rulebase if kind == blueprint_service.HIERARCHY_RULE else None
    return fingerprint(kind, payload, placement, rulebase)


def _comment(run: BlueprintRun) -> str:
    extra = ((run.snapshot or {}).get("comment") or "").strip()
    return (f"Blueprint {run.blueprint_name}" + (f": {extra}" if extra else ""))[:500]


async def _audit(run: BlueprintRun, action: str, status: str = "success", **details) -> None:
    await audit_service.persist(kind="blueprint_run", action=action, status=status, entity_id=str(run.id), entity_name=run.host_name,
                                host_id=str(run.host_id) if run.host_id else None, host_name=run.host_name,
                                details={"blueprint": run.blueprint_name, **details})


def _items_query(run_id: uuid.UUID):
    return select(BlueprintRunItem).where(BlueprintRunItem.run_id == run_id).order_by(
        BlueprintRunItem.stage, BlueprintRunItem.position, BlueprintRunItem.id).execution_options(populate_existing=True)


async def _items(db: AsyncSession, run_id: uuid.UUID) -> list[BlueprintRunItem]:
    return list((await db.scalars(_items_query(run_id))).all())


async def _load(db: AsyncSession, run_id: uuid.UUID) -> tuple[BlueprintRun, OpnsenseHost]:
    run = await db.get(BlueprintRun, run_id, populate_existing=True)
    if run is None:
        raise api_error(404, ErrorCode.BLUEPRINT_RUN_NOT_FOUND)
    host = await db.get(OpnsenseHost, run.host_id, populate_existing=True) if run.host_id else None
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    return run, host


def _require(run: BlueprintRun, *statuses: str) -> None:
    if run.status not in statuses:
        raise api_error(409, ErrorCode.BLUEPRINT_RUN_STATE, status=run.status)


async def _claim(db: AsyncSession, run: BlueprintRun) -> None:
    """Take the run for this call: bump the revision only if nobody else did (another process). The in-process lock serialises the rest."""
    done = await db.execute(update(BlueprintRun).where(BlueprintRun.id == run.id, BlueprintRun.revision == run.revision)
                            .values(revision=run.revision + 1))
    if done.rowcount != 1:
        await db.rollback()
        raise api_error(409, ErrorCode.BLUEPRINT_RUN_STALE)
    run.revision += 1
    await db.commit()


async def host_has_deployments(db: AsyncSession, host_id: uuid.UUID) -> bool:
    for model in blueprint_preview._DEPLOYMENTS:   # noqa: SLF001
        if await db.scalar(select(model.id).where(model.host_id == host_id).limit(1)):
            return True
    return False


# ── creating and reading ──────────────────────────────────────────────────────────────────────────────────────────────

async def create_run(db: AsyncSession, host_id: uuid.UUID, blueprint_id: uuid.UUID, created_by: str) -> BlueprintRun:
    host = await db.get(OpnsenseHost, host_id)
    if host is None:
        raise api_error(404, ErrorCode.HOST_NICHT_GEFUNDEN)
    blueprint = await db.get(Blueprint, blueprint_id)
    if blueprint is None:
        raise api_error(404, ErrorCode.BLUEPRINT_NOT_FOUND)
    await policy_lock(db)
    open_name = await db.scalar(select(BlueprintRun.blueprint_name).where(BlueprintRun.host_id == host.id, BlueprintRun.status.in_(OPEN_RUN_STATUSES)).limit(1))
    if open_name is not None:
        raise api_error(409, ErrorCode.BLUEPRINT_RUN_ACTIVE, blueprint=open_name)
    if await host_has_deployments(db, host.id):
        raise api_error(409, ErrorCode.BLUEPRINT_HOST_NOT_NEW, host=host.name)
    run = BlueprintRun(blueprint_id=blueprint.id, blueprint_name=blueprint.name, snapshot={}, host_id=host.id, host_name=host.name, status="draft",
                       stage=0, chunk=0, revision=0, created_by=created_by[:150], created_at=_now())
    db.add(run)
    try:
        await db.commit()
    except IntegrityError:      # the unique index of the open runs: somebody was a moment faster
        await db.rollback()
        raise api_error(409, ErrorCode.BLUEPRINT_RUN_ACTIVE, blueprint=blueprint.name) from None
    ctx = audit_service.context.get()
    if ctx is not None:
        ctx["id"] = str(run.id)         # the whole run is ONE operation in the audit view (DESIGN 13)
    await _audit(run, "create", host=host.name)
    return run


def _item_view(item: BlueprintRunItem) -> dict:
    return {"id": str(item.id), "stage": item.stage, "position": item.position, "kind": item.kind, "object_id": str(item.object_id),
            "object_label": item.object_label, "action": item.action, "status": item.status, "reason": item.reason, "chunk": item.chunk,
            "pushed_at": item.pushed_at, "finished_at": item.finished_at}


async def _deployment(db: AsyncSession, info: Info, object_id: uuid.UUID, host_id: uuid.UUID, *, lock: bool = False):
    """The object's deployment on the host. ``lock``: FOR UPDATE, so a confirmation that comes in at the same moment (one that does not hold
    the policy lock at that point: the abort lets go of it while it reads the firewall) waits until the decision here is made and then finds
    the deployment as it is afterwards."""
    query = select(info.deployment).where(getattr(info.deployment, info.fk) == object_id, info.deployment.host_id == host_id)
    return await db.scalar((query.with_for_update() if lock else query).execution_options(populate_existing=True))


async def reachable(host: OpnsenseHost) -> bool:
    """A fresh, cheap read of the firewall (the connection check of "add a firewall"): OPNexus reaches it, or it does not."""
    try:
        await asyncio.wait_for(opnsense_client.get_vip_status(host), REACH_TIMEOUT)
        return True
    except Exception:  # noqa: BLE001 - any failure is "not reachable"
        return False


async def run_view(db: AsyncSession, run: BlueprintRun, *, with_items: bool = True, host: OpnsenseHost | None = None) -> dict:
    """The run the way ``frontend/lib/blueprints.ts`` reads it. While it waits for a confirmation: the earliest end of a window and a fresh
    answer to "does OPNexus still reach the firewall"."""
    items = await _items(db, run.id) if with_items else []
    view = {
        "id": str(run.id), "blueprint_id": str(run.blueprint_id) if run.blueprint_id else None, "blueprint_name": run.blueprint_name,
        "host_id": str(run.host_id) if run.host_id else None, "host_name": run.host_name, "status": run.status, "stage": run.stage,
        "chunk": run.chunk, "preview_token": run.preview_token, "detail": run.detail, "created_at": run.created_at, "started_at": run.started_at,
        "finished_at": run.finished_at, "started_by": run.started_by, "created_by": run.created_by, "approval": run.approval,
        "confirm_deadline": None, "firewall_reachable": None,
    }
    if with_items:
        view["items"] = [_item_view(i) for i in items]
    if with_items and run.status == "awaiting_confirm":
        deadlines = []
        for item in items:
            if item.status == "pushed":
                dep = await _deployment(db, INFO[item.kind], item.object_id, run.host_id)
                if dep is not None and dep.revert_deadline is not None:
                    deadlines.append(dep.revert_deadline)
        view["confirm_deadline"] = min(deadlines) if deadlines else None
        host = host or (await db.get(OpnsenseHost, run.host_id) if run.host_id else None)
        view["firewall_reachable"] = await reachable(host) if host is not None else None
    return view


async def list_runs(db: AsyncSession) -> list[dict]:
    rows = (await db.scalars(select(BlueprintRun).order_by(BlueprintRun.created_at.desc()).limit(MAX_LIST))).all()
    return [await run_view(db, r, with_items=False) for r in rows]


async def read_run(db: AsyncSession, run_id: uuid.UUID) -> dict:
    """One run. While objects wait for their confirmation the answer first looks at what became of them (the firewall's sweeper takes an
    unconfirmed object back when its window ends): so a person who only watches sees the run pause instead of a countdown at zero."""
    run = await db.get(BlueprintRun, run_id, populate_existing=True)
    if run is None:
        raise api_error(404, ErrorCode.BLUEPRINT_RUN_NOT_FOUND)
    lock = _lock_of(run_id)
    if run.status in ("running", "awaiting_confirm") and not lock.locked():
        async with lock:
            run, host = await _load(db, run_id)
            items = await _items(db, run.id)
            if run.status in ("running", "awaiting_confirm") and any(i.status == "pushed" for i in items):
                if await _settle(db, run, host, items):
                    await db.commit()
    return await run_view(db, run)


# ── what became of the pushed objects ────────────────────────────────────────────────────────────────────────────────

async def _settle(db: AsyncSession, run: BlueprintRun, host: OpnsenseHost, items: list[BlueprintRunItem]) -> bool:
    """Look at the deployment of every pushed object: confirmed by somebody, taken back (window over), failed, or still waiting. Changes
    the items and, when the window ended or an object failed, the run's ``detail``; returns whether anything changed. The caller commits."""
    changed, window, failed = False, False, False
    now = _now()
    for item in items:
        # A push that reached the firewall but not the item (the process ended between the two, or the answer was lost): the deployment is
        # the truth. Without this the next advance pushes again, gets "a deployment is open", fails the object and burns its second try.
        if item.status not in ("queued", "failed", "reverted"):
            continue
        dep = await _deployment(db, INFO[item.kind], item.object_id, host.id)
        if dep is None:
            continue
        if dep.status == "pending" and item.action == "create":
            run.chunk = max(run.chunk, 1)
            item.status, item.pushed_at, item.finished_at, item.chunk, item.reason = "pushed", getattr(dep, "deployed_at", None) or now, None, run.chunk, None
            changed = True
        elif dep.status == "success":
            item.status, item.finished_at, item.reason = ("linked", now, _reason("already_there")) if item.action == "link" else ("confirmed", now, None)
            changed = True
    for item in items:
        if item.status != "pushed":
            continue
        dep = await _deployment(db, INFO[item.kind], item.object_id, host.id)
        if dep is None or dep.status == "reverted":
            item.status, item.finished_at, item.reason = "reverted", now, _reason("window_expired")
            window, changed = True, True
        elif dep.status == "success":
            item.status, item.finished_at, item.reason = "confirmed", now, None
            changed = True
        elif dep.status == "pending":
            if dep.revert_deadline is not None and dep.revert_deadline <= now and run.detail is None:
                window, changed = True, True           # the revert is due; the object stays "pushed" until the sweeper has taken it back
        else:       # error, revert_failed: the firewall's answer is not what we wanted
            item.status, item.finished_at, item.reason = "failed", now, _reason("push_failed", error=(dep.message or dep.status)[:200], state=dep.status)
            failed, changed = True, True
    if window and run.detail is None:
        run.detail = _detail(ErrorCode.BLUEPRINT_WINDOW_EXPIRED)
    elif failed and run.detail is None:
        bad = next(i for i in items if i.status == "failed")
        run.detail = _detail(ErrorCode.BLUEPRINT_ITEM_FAILED, object=bad.object_label)
    if run.status == "awaiting_confirm" and not any(i.status == "pushed" for i in items):
        run.status = "running"
        changed = True
    if changed:
        run.revision += 1
    return changed


# ── start (S0) ────────────────────────────────────────────────────────────────────────────────────────────────────────

_VERDICT_ACTION = {"create": ("create", "queued"), "link": ("link", "queued"), "not_applicable": ("not_applicable", "skipped"),
                   "draft_not_deployed": ("not_applicable", "skipped"), "manual": ("manual", "skipped")}


async def start_run(db: AsyncSession, run_id: uuid.UUID, *, preview_token: str, acknowledge: bool, confirm_name: str, comment: str,
                    started_by: str, started_by_id: uuid.UUID | None) -> dict:
    async with _lock_of(run_id):
        run, host = await _load(db, run_id)
        _require(run, "draft", "ready")
        blueprint = await db.get(Blueprint, run.blueprint_id, populate_existing=True) if run.blueprint_id else None
        if blueprint is None:
            raise api_error(404, ErrorCode.BLUEPRINT_NOT_FOUND)
        await _claim(db, run)
        await policy_lock(db)
        preview = await blueprint_preview.build_preview(db, run, blueprint, host, fresh=True)
        if preview["token"] != preview_token:
            raise api_error(409, ErrorCode.BLUEPRINT_RUN_STALE)
        _refuse_blockers(preview)
        findings, paths = _management_findings(preview, host, acknowledge, confirm_name)
        unproven = await blueprint_preview.unproven_labels(db, preview["items"])
        areas = blueprint_preview.run_areas(preview["items"])
        approval = await approval_gate.initial_run(db, host, unproven=unproven, areas=areas)
        if areas is not None and None not in areas and approval_policy.is_on(await approval_policy.read_settings(db)):
            approval = {**approval, "areas": sorted(areas)}       # kept for the later steps (advance, abort): the run is judged by what it holds (duty on only)
        try:    # nothing else happens if the safety copy cannot be made: it is the last way back (10.1, S0)
            backup_id = backup_store.save_snapshot(host.id, await opnsense_client.download_backup(host))
        except OpnsenseAPIError as exc:
            raise api_error(502, ErrorCode.BLUEPRINT_BACKUP_FAILED, host=host.name, reason=str(exc)[:200]) from exc

        added, hierarchy_set = [], False
        for group in blueprint.groups:
            full = await db.get(DeviceGroup, group.id, options=[selectinload(DeviceGroup.hosts)], populate_existing=True)
            if full is not None and host.id not in {h.id for h in full.hosts}:
                full.hosts.append(host)
                added.append(str(full.id))
        if blueprint.hierarchy_group_id is not None and host.policy_hierarchy_group_id is None:
            host.policy_hierarchy_group_id, hierarchy_set = blueprint.hierarchy_group_id, True

        objects: dict[str, dict] = {}
        for entry in preview["items"]:
            action, status = _VERDICT_ACTION[entry["verdict"]]
            stage = entry["stage"] or 0
            content_hash = fingerprint(entry["kind"], entry["payload"], entry["placement"], entry["rulebase"]) if status == "queued" else "-" * 64
            reason = None if status == "queued" else entry["reason"]
            db.add(BlueprintRunItem(run_id=run.id, stage=stage, position=entry["position"], kind=entry["kind"], object_id=uuid.UUID(entry["id"]),
                                    object_label=entry["label"][:255], content_hash=content_hash, action=action, status=status, reason=reason,
                                    finished_at=_now() if status == "skipped" else None))
            if status == "queued":
                objects[entry["id"]] = {"live_uuid": entry["live_uuid"]}
        run.snapshot = {
            "blueprint": {"id": str(blueprint.id), "name": blueprint.name, "version": blueprint_service.version_of(blueprint)},
            "groups": [{"id": str(g.id), "name": g.name} for g in blueprint.groups],
            "hierarchy_group": {"id": str(blueprint.hierarchy_group_id), "name": blueprint.hierarchy_group.name} if blueprint.hierarchy_group_id else None,
            "annotations": blueprint.annotations or {}, "probes": (blueprint.options or {}).get("probes") or [],
            "comment": comment.strip()[:300], "membership": {"groups_added": added, "hierarchy_set": hierarchy_set}, "backup": backup_id,
            "objects": objects, "counters": preview["counters"],
        }
        run.preview_token, run.management_ack, run.approval = preview["token"], {"findings": findings, "paths": paths} if findings else None, approval
        run.started_by, run.started_by_id, run.started_at, run.detail = started_by[:150], started_by_id, _now(), None
        run.stage, run.chunk = 0, 0
        run.status = "running" if objects else "verifying"
        if not objects:
            run.stage = STAGE_VERIFY
        run.revision += 1
        await db.commit()
        await _audit(run, "start", approval=approval, counters=preview["counters"], groups_added=len(added), hierarchy_group_set=hierarchy_set,
                     backup=backup_id, **({"management_ack": findings} if findings else {}))
        return await run_view(db, run)


def _refuse_blockers(preview: dict) -> None:
    """A run starts only from a preview that says it can. A missing value is named; nothing is guessed, nothing is written."""
    if preview["can_start"]:
        return
    blockers = preview["blockers"]
    for first in blockers:
        if first["code"] in (ErrorCode.BLUEPRINT_VARIABLE_MISSING.value, ErrorCode.BLUEPRINT_ROLE_MISSING.value, ErrorCode.BLUEPRINT_HOST_NOT_NEW.value,
                           ErrorCode.BLUEPRINT_HIERARCHY_GROUP_TAKEN.value, ErrorCode.BLUEPRINT_OBJECT_NEVER_APPROVED.value):
            raise api_error(409, ErrorCode(first["code"]), **first["params"])
    verdicts = sorted({i["verdict"] for i in preview["items"] if i["verdict"] in blueprint_preview.BLOCKING})
    codes = sorted({b["code"] for b in blockers} | {f"verdict:{v}" for v in verdicts} | {
        f"precondition:{p['id']}" for p in preview["preconditions"] if p["status"] == "blocked"})
    raise api_error(409, ErrorCode.BLUEPRINT_BLOCKED, reasons=", ".join(codes))


def _management_findings(preview: dict, host: OpnsenseHost, acknowledged: bool, confirm_name: str) -> tuple[list[dict], list[list]]:
    """A SURE finding of the check of the finished set-up needs the tick and the typed name of the firewall (the way back into a new
    firewall is often only the console). A doubtful one ("unknown") is a hint, not a stop. Returns what was acknowledged: (for the audit,
    with sources and destinations for the comparison during the run; that part stays in the run's row)."""
    if preview["management"]["risk"] != "blocks":
        return [], []
    if not acknowledged:
        raise api_error(409, ErrorCode.MANAGEMENT_PATH_AT_RISK, hosts=host.name)
    if confirm_name.strip() != host.name:
        raise api_error(409, ErrorCode.BLUEPRINT_NAME_REQUIRED, host=host.name)
    answer = management_guard.HostAnswer({"host_name": host.name, "risk": "blocks", "findings": preview["management"]["findings"]})
    answer.sure = getattr(preview["management"], "sure", frozenset())
    guard = {"hosts": [answer]}
    return management_guard.acknowledged_findings(guard), management_guard.path_keys(guard)


# ── advance ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def _next_state(run: BlueprintRun, items: list[BlueprintRunItem]) -> str:
    if any(i.status == "pushed" for i in items):
        return "awaiting_confirm"
    if any(i.status == "queued" for i in items):
        return "running"
    if all(i.status in RESOLVED for i in items):
        run.stage = STAGE_VERIFY
        return "verifying"
    return "running"        # a failed or taken-back object that cannot go on by itself: the person decides (continue retries once, abort ends)


def _requeue(items: list[BlueprintRunItem]) -> None:
    """A taken-back object is pushed again; a failed one gets a second try; an unclear outcome (``revert_failed``) is never touched here."""
    for item in items:
        reason = item.reason or {}
        if item.status == "reverted" and item.action == "create":
            item.status, item.reason, item.pushed_at, item.finished_at = "queued", None, None, None
        elif item.status == "failed" and not reason.get("retried") and (reason.get("params") or {}).get("state") != "revert_failed":
            item.status, item.reason, item.pushed_at, item.finished_at = "queued", {**reason, "retried": True}, None, None


async def advance_run(db: AsyncSession, run_id: uuid.UUID) -> dict:
    async with _lock_of(run_id):
        run, host = await _load(db, run_id)
        _require(run, "running", "awaiting_confirm")
        await _require_duty_still_off(db, run, host)
        await _claim(db, run)
        items = await _items(db, run.id)
        await _settle(db, run, host, items)
        if run.status != "running":
            await db.commit()
            raise api_error(409, ErrorCode.BLUEPRINT_RUN_STATE, status=run.status)
        run.detail = None
        _requeue(items)
        await db.commit()

        window = float(runtime_settings.value("deploy_confirm_window_seconds"))
        granted, comment = list((run.management_ack or {}).get("paths") or []), _comment(run)
        handled, problem, closed = 0, None, False
        while handled < PER_CALL and problem is None and not closed:
            items = await _items(db, run.id)
            queued = [i for i in items if i.status == "queued"]
            if not queued:
                break
            item, pushed = queued[0], [i for i in items if i.status == "pushed"]
            stuck = next((i for i in items if i.status == "failed" and i.stage < item.stage), None)
            if stuck is not None:      # an object of an earlier stage is still not on the firewall (and was tried twice): nothing may build on it
                problem = _detail(ErrorCode.BLUEPRINT_ITEM_FAILED, object=stuck.object_label, error=str(((stuck.reason or {}).get("params") or {}).get("error") or "")[:200])
                break
            if pushed:
                first = min(i.pushed_at for i in pushed if i.pushed_at is not None)
                if item.stage != pushed[0].stage or len(pushed) >= CHUNK_MAX or (_now() - first).total_seconds() >= window / 2:
                    closed = True      # the next object belongs to the next stage, or the section is as long as the window allows
                    break
            first_of_stage = not any(i.stage == item.stage and i.action in ("create", "link") and i.status != "queued" for i in items)
            if first_of_stage:
                await _audit(run, "stage_start", stage=item.stage)
            run.stage = item.stage
            await db.commit()
            outcome = await _process(db, run_id, item.id, host, granted=granted, comment=comment)
            handled += 1
            run = await db.get(BlueprintRun, run_id, populate_existing=True)
            if outcome[0] in ("failed", "changed"):
                problem = outcome[1]

        items = await _items(db, run.id)
        run = await db.get(BlueprintRun, run_id, populate_existing=True)
        pushed = [i for i in items if i.status == "pushed"]
        if problem is not None:
            run.detail = problem
        if pushed and (closed or problem is not None or not any(i.status == "queued" and i.stage == pushed[0].stage for i in items)):
            run.status = "awaiting_confirm"
        elif pushed:
            run.status = "running"
        else:
            run.status = _next_state(run, items)
            if run.status == "running" and run.detail is None and not any(i.status == "queued" for i in items):
                bad = next((i for i in items if i.status in ("failed", "reverted")), None)
                run.detail = _detail(ErrorCode.BLUEPRINT_ITEM_FAILED, object=bad.object_label) if bad else None
        run.revision += 1
        await db.commit()
        return await run_view(db, run)


async def _process(db: AsyncSession, run_id: uuid.UUID, item_id: uuid.UUID, host: OpnsenseHost, *, granted: list[list], comment: str) -> tuple[str, dict | None]:
    """One object: ("pushed" | "linked" | "failed" | "changed", the run's detail for a problem). Never raises for a refusal of the object:
    the item says what happened and the run pauses."""
    item = await db.get(BlueprintRunItem, item_id, populate_existing=True)
    info = INFO[item.kind]
    label, kind, object_id, expected, host_name = item.object_label, item.kind, item.object_id, item.content_hash, host.name
    try:
        try:
            entity = await info.checked.load(db, object_id)
        except HTTPException:
            return await _fail(db, item_id, "changed", _reason("object_changed"), _detail(ErrorCode.BLUEPRINT_OBJECT_CHANGED, object=label))
        if _entity_fingerprint(kind, entity, host) != expected:
            return await _fail(db, item_id, "changed", _reason("object_changed"), _detail(ErrorCode.BLUEPRINT_OBJECT_CHANGED, object=label))
        run = await db.get(BlueprintRun, item.run_id)
        if item.action == "link":
            return await _link(db, run, item, host)
        return await _push(db, run, item, host, granted=granted, comment=comment)
    except HTTPException as exc:
        await db.rollback()
        code = exc.detail.get("code") if isinstance(exc.detail, dict) else str(exc.detail)
        if code == ErrorCode.MANAGEMENT_PATH_AT_RISK.value:      # a finding the person never saw (and nobody acknowledged): the run stops, nothing was written
            problem = _detail(ErrorCode.MANAGEMENT_PATH_AT_RISK, hosts=host_name)
        else:
            problem = _detail(ErrorCode.BLUEPRINT_ITEM_FAILED, object=label, error=str(code)[:200])
        return await _fail(db, item_id, "failed", _reason("push_failed", error=str(code)[:200]), problem)
    except Exception as exc:  # noqa: BLE001 - one object must never take the run down half way: it fails, the run pauses, the log has the trace
        logger.exception("Blueprint run %s: object %s failed", run_id, label)
        await db.rollback()
        return await _fail(db, item_id, "failed", _reason("push_failed", error=type(exc).__name__), _detail(ErrorCode.BLUEPRINT_ITEM_FAILED, object=label, error=type(exc).__name__))


async def _fail(db: AsyncSession, item_id: uuid.UUID, outcome: str, reason: dict, detail: dict) -> tuple[str, dict]:
    item = await db.get(BlueprintRunItem, item_id, populate_existing=True)
    prior = item.reason or {}
    item.status = "skipped" if outcome == "changed" else "failed"
    item.reason, item.finished_at = ({**reason, "retried": True} if prior.get("retried") else reason), _now()
    run = await db.get(BlueprintRun, item.run_id)
    await db.commit()
    await _audit(run, "item_skipped" if outcome == "changed" else "item_failed", object=item.object_label, kind=item.kind, reason=reason)
    return outcome, detail


def _covered(found: list[list], granted: list[list]) -> bool:
    """Is every finding the check just refused over one the person acknowledged at the start (``management_guard.path_keys``: same
    firewall, who, port, interface, source and destination)? Nothing new?"""
    known = {tuple(k) for k in granted}
    return bool(found) and all(tuple(k) in known for k in found)


async def _deploy_one(db: AsyncSession, item: BlueprintRunItem, host: OpnsenseHost, *, granted: list[list], comment: str, ctx: dict | None):
    """One push through the checked path, WITHOUT the acknowledgement: the check of this very push is asked afresh (docs/DESIGN-BLUEPRINT.md 11).
    It is repeated with the acknowledgement only when everything it refuses over is something the person acknowledged at the start; a new
    sure finding (hours later, another operator, another object) stops the run before anything is written."""
    info = INFO[item.kind]
    if ctx is not None:
        ctx.pop(management_guard.REFUSED_KEY, None)
    try:
        return await checked_deploy.deploy_checked(db, info.checked, item.object_id, acknowledge=False, comment=comment, origin="run", hosts=[host])
    except HTTPException as exc:
        code = exc.detail.get("code") if isinstance(exc.detail, dict) else None
        found = (ctx or {}).pop(management_guard.REFUSED_KEY, None) or []
        if code != ErrorCode.MANAGEMENT_PATH_AT_RISK.value or not _covered(found, granted):
            raise
    return await checked_deploy.deploy_checked(db, info.checked, item.object_id, acknowledge=True, comment=comment, origin="run", hosts=[host])


async def _push(db: AsyncSession, run: BlueprintRun, item: BlueprintRunItem, host: OpnsenseHost, *, granted: list[list], comment: str) -> tuple[str, dict | None]:
    ctx = audit_service.context.get()
    before = None
    if ctx is not None:
        before = (ctx.get("action"), ctx.get("comment"))
        ctx["action"], ctx["comment"] = "deploy", comment      # the deployment entries read as an ordinary roll-out, with the comment "Blueprint <name>"
    try:
        done = await _deploy_one(db, item, host, granted=granted, comment=comment, ctx=ctx)
    finally:
        if ctx is not None:
            ctx["action"], ctx["comment"] = before
    dep = next((d for d in done.entity.deployments if d.host_id == host.id), None)
    item = await db.get(BlueprintRunItem, item.id, populate_existing=True)
    label = item.object_label
    if dep is not None and dep.status in ("pending", "success"):
        run = await db.get(BlueprintRun, run.id, populate_existing=True)
        waiting = await db.scalar(select(func.count()).select_from(BlueprintRunItem).where(BlueprintRunItem.run_id == run.id, BlueprintRunItem.status == "pushed"))
        if not waiting:
            run.chunk += 1                                # the first push of a new section
        if dep.status == "pending":
            item.status, item.pushed_at, item.chunk, item.reason = "pushed", _now(), run.chunk, None
        else:                                             # confirmed in the meantime by somebody else
            item.status, item.finished_at, item.chunk, item.reason = "confirmed", _now(), run.chunk, None
        await db.commit()
        return "pushed", None
    error = (dep.message or dep.status) if dep is not None else "no_deployment"
    state = dep.status if dep is not None else "none"
    return await _fail(db, item.id, "failed", _reason("push_failed", error=str(error)[:200], state=state),
                       _detail(ErrorCode.BLUEPRINT_ITEM_FAILED, object=label, error=str(error)[:200]))


async def _link(db: AsyncSession, run: BlueprintRun, item: BlueprintRunItem, host: OpnsenseHost) -> tuple[str, dict | None]:
    """An exactly equal object is on the firewall already: link it, write nothing there. The host reaches the object through its groups
    (the membership is set), so no direct target is added (adopt_link_service.link only adds one for a host the groups do not reach)."""
    live_uuid = ((run.snapshot or {}).get("objects") or {}).get(str(item.object_id), {}).get("live_uuid")
    info = INFO[item.kind]
    try:
        if not live_uuid:
            raise NotFoundOnHost("no live uuid")
        if info.adopt_key is not None:
            await object_adopt_service.adopt(db, info.adopt_key, host, live_uuid, link_to=item.object_id)
        elif item.kind == "rule":
            await rule_adopt_service.adopt(db, host, live_uuid, link_to=item.object_id)
        else:
            raise NotAdoptable(["no_link_path"])
        await db.commit()
    except (NotAdoptable, NotFoundOnHost, LinkTargetBusy, LinkTargetChanged, LinkTargetNotFound, HostAlreadyHasObject) as exc:
        await db.rollback()
        return await _fail(db, item.id, "failed", _reason("push_failed", error=type(exc).__name__), _detail(ErrorCode.BLUEPRINT_ITEM_FAILED, object=item.object_label, error=type(exc).__name__))
    item = await db.get(BlueprintRunItem, item.id, populate_existing=True)
    item.status, item.finished_at, item.reason = "linked", _now(), _reason("already_there")
    await db.commit()
    return "linked", None


# ── confirm ───────────────────────────────────────────────────────────────────────────────────────────────────────────

async def confirm_run(db: AsyncSession, run_id: uuid.UUID) -> dict:
    async with _lock_of(run_id):
        run, host = await _load(db, run_id)
        _require(run, "awaiting_confirm")
        await _claim(db, run)
        items = await _items(db, run.id)
        confirmed = 0
        seen: set[tuple[str, uuid.UUID]] = set()
        for item in items:
            if item.status != "pushed" or (item.kind, item.object_id) in seen:
                continue
            seen.add((item.kind, item.object_id))
            info = INFO[item.kind]
            entity = await info.checked.load(db, item.object_id)
            await info.confirm(db, entity)
        items = await _items(db, run.id)
        before = sum(1 for i in items if i.status == "confirmed")
        await _settle(db, run, host, items)
        confirmed = sum(1 for i in items if i.status == "confirmed") - before
        run.status = _next_state(run, items)
        run.revision += 1
        await db.commit()
        await _audit(run, "chunk_confirm", chunk=run.chunk, confirmed=confirmed, stage=run.stage)
        return await run_view(db, run)


# ── verify (S5) ───────────────────────────────────────────────────────────────────────────────────────────────────────

async def verify_run(db: AsyncSession, run_id: uuid.UUID) -> dict:
    async with _lock_of(run_id):
        run, host = await _load(db, run_id)
        _require(run, "verifying")
        await _claim(db, run)
        items = await _items(db, run.id)
        problems = await _verification_problems(db, run, host, items)
        if problems:
            run.detail = _detail(ErrorCode.BLUEPRINT_VERIFY_FAILED, failed=", ".join(problems)[:500])
            run.revision += 1
            await db.commit()
            await _audit(run, "verify", "failed", problems=problems)
            return await run_view(db, run)
        run.status, run.detail, run.finished_at = "succeeded", None, _now()
        run.revision += 1
        await db.commit()
        await _audit(run, "verify", "success", probes=len((run.snapshot or {}).get("probes") or []))
        await _audit(run, "succeeded", counters=(run.snapshot or {}).get("counters"))
        return await run_view(db, run)


async def _verification_problems(db: AsyncSession, run: BlueprintRun, host: OpnsenseHost, items: list[BlueprintRunItem]) -> list[str]:
    """What is not right yet: the firewall does not answer, an object that was confirmed is not live (or its deployment is gone), a probe
    from the firewall fails. Empty: all good."""
    managed = [i for i in items if i.status in ("confirmed", "linked")]
    kinds = {i.kind for i in managed}
    live = await blueprint_preview._read_live(host, kinds)   # noqa: SLF001 - the reader the preview used: one source of what is on the firewall
    if live.error is not None:
        return ["firewall_unreadable"]
    problems: list[str] = []
    rows = {"alias": live.aliases, "rule": live.rules, blueprint_service.HIERARCHY_RULE: live.rules, "port_forward": live.forwards,
            "one_to_one": live.binat, "outbound_nat": live.outbound}
    for item in managed:
        info = INFO[item.kind]
        dep = await _deployment(db, info, item.object_id, host.id)
        remote = getattr(dep, info.uuid_attr, None) if dep is not None else None
        if dep is None or dep.status != "success" or not remote:
            problems.append(f"{item.object_label}: not_confirmed")
        elif rows.get(item.kind) is not None and str(remote).lower() not in {str(r.get("uuid", "")).lower() for r in rows[item.kind]}:
            problems.append(f"{item.object_label}: not_on_firewall")
    probes = (run.snapshot or {}).get("probes") or []
    for result in await rollout_health.run_probes(host, probes):
        if not result["ok"]:
            problems.append(f"probe {result['key']}")
    return problems


# ── abort ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _approval_required(run: BlueprintRun, route_key: str) -> HTTPException:
    return api_error(409, ErrorCode.APPROVAL_REQUIRED, hosts=run.host_name, host_ids=[str(run.host_id)], route_key=route_key, can_request=False)


def _run_areas(run: BlueprintRun) -> frozenset | None:
    """The areas of the objects of the run as they were when it started (Q-1), or None (a run from before the areas, an unknown kind): strict."""
    kept = (run.approval or {}).get("areas")
    if isinstance(kept, list) and kept and all(isinstance(a, str) for a in kept):
        return frozenset(kept)
    return None


async def _duty_came_later(db: AsyncSession, run: BlueprintRun, host: OpnsenseHost) -> bool:
    """A run that began as ``not_required`` (the duty was off or did not cover the firewall) and the duty covers the firewall NOW: what the
    run still does is judged at the time of the call, not by what was true at the start."""
    return (run.approval or {}).get("mode") == "not_required" and await approval_policy.requires(db, host, approval_area=_run_areas(run))


async def _require_owner_or_approver(db: AsyncSession, run: BlueprintRun, host: OpnsenseHost) -> None:
    """Taking everything off again deletes rules on the firewall, which the normal route would put behind an approval.
    * A run that was exempt from the approval (``exempt_initial``) was started by somebody who could decide: only that person, or another
      one who could, may end it with the removal.
    * A run begun as ``not_required`` on a firewall the duty covers only NOW: the starter proves nothing (he never had to ask anybody),
      so only somebody who can decide may end it with the removal.
    (Continuing the run - ``advance`` - is open to anybody with deploy and manage rights while the run is exempt: what it pushes was
    approved by the one who started it; see ``_require_duty_still_off`` for the other kind.)"""
    ctx = audit_service.context.get()
    if ctx is None:
        return
    mode = (run.approval or {}).get("mode")
    if mode != "exempt_initial" and not await approval_policy.requires(db, host, approval_area=_run_areas(run)):
        return
    if approval_policy.holds_decide(ctx.get("permissions")):
        return
    if mode == "exempt_initial" and run.started_by_id is not None and str(run.started_by_id) == ctx.get("user_id"):
        return
    raise _approval_required(run, "blueprint_runs.abort_remove")


async def _require_duty_still_off(db: AsyncSession, run: BlueprintRun, host: OpnsenseHost) -> None:
    """``advance`` pushes objects nobody approved (the run was started without the duty). When the duty has come to the firewall since,
    only somebody who can decide may go on; anybody else is turned away like at the start (APPROVAL_REQUIRED, nothing is written).
    ``verify`` only reads and ends the run, it needs no such check."""
    ctx = audit_service.context.get()
    if ctx is None or not await _duty_came_later(db, run, host):
        return
    if approval_policy.holds_decide(ctx.get("permissions")):
        return
    raise _approval_required(run, "blueprint_runs.advance")


async def abort_run(db: AsyncSession, run_id: uuid.UUID, *, mode: str, acknowledge: bool) -> dict:
    async with _lock_of(run_id):
        run, host = await _load(db, run_id)
        _require(run, *OPEN_RUN_STATUSES)
        if mode == "remove":
            await _require_owner_or_approver(db, run, host)
        await _claim(db, run)
        if run.status in ("draft", "ready"):
            run.status, run.finished_at, run.detail = "cancelled", _now(), None
            run.revision += 1
            await db.commit()
            await _audit(run, "abort", mode=mode, started=False)
            return await run_view(db, run)
        await policy_lock(db)                       # like the firewall's sweeper: nobody takes the same object back at the same moment
        items = await _items(db, run.id)
        if await _settle(db, run, host, items):     # what somebody confirmed (the normal route) or the sweeper took back meanwhile is no longer "waiting"
            await db.commit()
            items = await _items(db, run.id)
        if mode == "remove":
            await _check_removals(db, host, items, acknowledge)      # BEFORE anything is changed: a sure finding needs the tick
        reverted_failed = await _take_back_pending(db, run, host, items)
        removal_failed: list[str] = []
        if mode == "remove":
            # The first question (above) let go of the lock, and the take-back took and let go of it again: anybody could have taken another
            # rule off the firewall since (the routes ask and delete under the lock). So ask once more, now WITH the lock, and keep it up to
            # the last deletion (``_remove_everything`` does not commit in between): two removals can no longer pass the check each and cut
            # the way in together.
            items = await _items(db, run.id)
            await _check_removals(db, host, items, acknowledge, keep_lock=True)
            await _end_membership(db, run, host, commit=False)
            removal_failed = await _remove_everything(db, run, host, items)
        items = await _items(db, run.id)
        for item in items:
            if item.status == "queued":
                item.status, item.finished_at, item.reason = "skipped", _now(), _reason("aborted")
        run.status = "failed" if (reverted_failed or removal_failed) else "cancelled"
        run.detail = _detail(ErrorCode.BLUEPRINT_ITEM_FAILED, object=", ".join(reverted_failed + removal_failed)[:200]) if run.status == "failed" else None
        run.finished_at = _now()
        run.revision += 1
        await db.commit()
        await _audit(run, "abort", mode=mode, started=True, status_after=run.status)
        return await run_view(db, run)


async def _check_removals(db: AsyncSession, host: OpnsenseHost, items: list[BlueprintRunItem], acknowledged: bool, *, keep_lock: bool = False) -> None:
    """Taking a rule off the firewall cannot be undone by the automatic revert: ask R12 (G2) ONCE for all the rules the run made, before the
    first one goes. One by one is not enough: two rules that cover for each other pass singly and cut the way in when both are gone.

    "All the rules the run made" are the confirmed ones AND the ones still waiting for their confirmation: the abort takes the waiting ones
    back as well, and the end state has neither (a waiting rule must not "cover" for a confirmed one in the question). Counting the waiting
    ones also settles the race with a confirmation that arrives after this look: whichever way such a rule ends (taken back or confirmed and
    removed), it was in the question.

    ``keep_lock``: the question right before the deletions. The caller goes on to delete under the same transaction, so the policy lock
    stays with it (like the routes, which ask and delete under the lock) and the firewall is read under it."""
    if keep_lock:
        await policy_lock(db)
    rules = []
    for item in items:
        info = INFO[item.kind]
        if info.removal_guard and item.status in ("confirmed", "pushed") and item.action == "create":
            try:
                rules.append(await info.checked.load(db, item.object_id))
            except HTTPException as exc:
                if exc.status_code != 404:
                    raise
                # Deleted meanwhile (by its own route): there is nothing left of it to take off or to ask about. Without this the abort
                # answered 404 for ever and the run stayed open, blocking the deletion of the blueprint, the firewall and the group.
    if rules and keep_lock:
        await management_guard.checked(lambda: rule_management_guard_service.check_removals(db, rules, host, fresh=True), acknowledged)
    elif rules:
        # Loading the rules took the policy lock. The question reads the firewall afresh (seconds, or the timeout of an unreachable one):
        # not under the lock, it would stop the sweeper and every deploy meanwhile. Nothing here needs it: a waiting rule that is taken back
        # or confirmed behind our back was in the question either way, and every step that changes something takes the lock again.
        await db.commit()
        await management_guard.checked(lambda: rule_management_guard_service.check_removals(db, rules, host, fresh=True), acknowledged)


async def _take_back_pending(db: AsyncSession, run: BlueprintRun, host: OpnsenseHost, items: list[BlueprintRunItem]) -> list[str]:
    """Everything that still waits for its confirmation goes back NOW, by the same function the automatic revert uses. The way back is never
    checked against the management path (a rollback restores a state OPNexus already reached). Each object is looked at again under the
    policy lock first: only a deployment that is still ``pending`` is reverted - one that somebody confirmed in the meantime stays (it is what
    ``keep`` promises), one that is gone is not reverted twice. Returns the objects that could not be taken back."""
    ctx = audit_service.context.get()
    before = ctx.get("action") if ctx is not None else None
    if ctx is not None:
        ctx["action"] = "rollback"
    waiting = sum(1 for i in items if i.status == "pushed")
    failed: list[str] = []
    try:
        for item in items:
            if item.status != "pushed":
                continue
            await policy_lock(db)
            dep = await _deployment(db, INFO[item.kind], item.object_id, host.id, lock=True)
            if dep is not None and dep.status == "success":
                item = await db.get(BlueprintRunItem, item.id, populate_existing=True)
                item.status, item.finished_at, item.reason = "confirmed", _now(), None
                await db.commit()
                waiting -= 1
                continue
            if dep is not None and dep.status != "pending" and dep.status != "reverted":     # error / revert_failed: not ours to touch, the person decides
                item = await db.get(BlueprintRunItem, item.id, populate_existing=True)
                item.status, item.finished_at, item.reason = "failed", _now(), _reason("push_failed", error=dep.message or dep.status, state=dep.status)
                failed.append(item.object_label)
                await db.commit()
                continue
            ok = True if dep is None or dep.status == "reverted" else await INFO[item.kind].revert(db, dep)
            await db.commit()
            item = await db.get(BlueprintRunItem, item.id, populate_existing=True)
            if ok:
                item.status, item.finished_at, item.reason = "reverted", _now(), _reason("aborted")
            else:
                item.status, item.finished_at, item.reason = "failed", _now(), _reason("push_failed", error="revert_failed", state="revert_failed")
                failed.append(item.object_label)
            await db.commit()
    finally:
        if ctx is not None:
            ctx["action"] = before
    if waiting:
        await _audit(run, "rollback", objects=waiting, failed=failed)
    return failed


async def _end_membership(db: AsyncSession, run: BlueprintRun, host: OpnsenseHost, *, commit: bool = True) -> None:
    """Takes the firewall out of what this run put it into (only that: a group it was in before the run is left alone).
    ``commit=False``: the caller keeps the transaction (and with it the policy lock) open and commits."""
    membership = (run.snapshot or {}).get("membership") or {}
    await policy_lock(db)
    for group_id in membership.get("groups_added") or []:
        group = await db.get(DeviceGroup, uuid.UUID(group_id), options=[selectinload(DeviceGroup.hosts)], populate_existing=True)
        if group is not None:
            group.hosts = [h for h in group.hosts if h.id != host.id]
    blueprint_group = (run.snapshot or {}).get("hierarchy_group")
    if membership.get("hierarchy_set") and blueprint_group and str(host.policy_hierarchy_group_id) == blueprint_group["id"]:
        host.policy_hierarchy_group_id = None
    if commit:
        await db.commit()
    else:
        await db.flush()


async def _remove_everything(db: AsyncSession, run: BlueprintRun, host: OpnsenseHost, items: list[BlueprintRunItem]) -> list[str]:
    """Each object the run made goes off the firewall, the last stage first (a rule before the alias it names). An object the run only LINKED
    (it was on the firewall before) is left there: OPNexus stops managing it, nothing foreign is deleted. Returns the labels that failed.

    The caller holds the policy lock (it asked the removal question under it): the lock must last up to the last deletion, so nothing in here
    commits until the end - one commit for the whole removal, which also lets the lock go."""
    failed: list[str] = []
    for item in sorted(items, key=lambda i: (-i.stage, -i.position)):
        if item.status not in ("confirmed", "linked"):
            continue
        info = INFO[item.kind]
        dep = await _deployment(db, info, item.object_id, host.id)
        label = item.object_label
        if dep is None:
            item.status, item.finished_at = "reverted", _now()
            continue
        if item.status == "confirmed":
            remote = getattr(dep, info.uuid_attr, None)
            try:
                await ensure_no_open_cleanup(db, [host])       # a rule cleanup owns the firewall: no other writes (like the routes)
                if remote:
                    await getattr(opnsense_client, info.delete)(host, remote)
                    await getattr(opnsense_client, info.apply)(host)
            except (OpnsenseAPIError, HTTPException) as exc:
                dep.status, dep.message = "error", str(exc if isinstance(exc, OpnsenseAPIError) else "cleanup")[:500]
                item.status, item.finished_at = "failed", _now()
                item.reason = _reason("push_failed", error=dep.message[:200], state="error")
                await db.flush()
                failed.append(label)
                continue
        await db.delete(dep)
        item.status, item.finished_at = "reverted", _now()
        item.reason = _reason("already_there") if item.action == "link" else None
        await db.flush()
    await db.commit()
    await _audit(run, "rollback", removed=sum(1 for i in items if i.status == "reverted"), failed=failed, mode="remove")
    return failed
