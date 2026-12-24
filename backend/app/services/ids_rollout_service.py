"""IDS/IPS roll-out over several firewalls, in waves, canary first (1.47 B-3b, design 3.11).

A roll-out is a ``FleetJob`` of the kind ``ids_rollout`` (services/fleet_job_runner.py carries it out). What is specific to IDS/IPS is here:

* the PLAN (``plan_for``): the waves of a profile (its own, or the default "canary, then the rest"), the nodes of an HA pair BACKUP before MASTER, and the canary rule
  (a profile that can drop traffic needs a first wave of exactly ONE firewall),
* the DRAFT (``create_draft``) freezes the profile content, the waves and the firewalls; the PREVIEW (``preview_job``) shows per firewall the blocks, risks and warnings of
  the single roll-out (``ids_profile_service.check_host``) plus the download plan; ONE approval covers the whole run (the call ``ids_rollouts.start``),
* the STEP on one firewall (``step``): everything the single roll-out checks (``ids_profile_checked.deploy_host``) with the risks the person acknowledged at the start,
  then the observation of ``ids_observe_service`` runs on its own; the second node of a pair is only written after the first one passed its observation,
* the DECISION after a wave (``confirm``): only when every firewall of the wave passed its observation; then ``advance`` writes the next wave, but only after the soak
  time and a fresh health check of the waves before, and only for an unchanged profile,
* ``abort`` takes everything not confirmed back; what a person confirmed stays (it has its own way back, ``undo`` per firewall),
* ``reconcile`` (every 10 s, leader) keeps the job in step with what happens to its deployments: one that was taken back (observation failed, deadline) stops the job.

Everything a step writes goes through the same single path as a roll-out to one firewall; this module never reboots a firewall.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.errors import ErrorCode, api_error
from app.models.fleet_job import FleetJob, FleetJobItem
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.services import audit_service, ids_download_plan, ids_observe_service, ids_profile_checked, ids_profile_policy_service as policy, ids_profile_service, ids_waves
from app.services import fleet_job_runner as runner
from app.services import ids_profile_deploy_service as deploy
from app.services import plugin_job_service, variables_service
from app.services.approval_fingerprints import digest
from app.services.deploy_lease import resource_lease
from app.services.network_kinds_core import risk
from app.services.opnsense_client import OpnsenseAPIError
from app.services.policy_service import effective_hosts

logger = logging.getLogger(__name__)

KIND = "ids_rollout"
ACTION = "deploy"


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── the profile as frozen ────────────────────────────────────────────────────────────────────────────────────────

def content_hash(profile: IdsProfile) -> str:
    """The content of the profile that a roll-out is about: every field, the targets and the download token (its digest, never the value). A change after the draft (or between
    two waves) makes the next step refuse: the approval and the acknowledged risks were for THIS content."""
    return digest(policy.snapshot(profile), ids_download_plan.token_digests(profile))


async def load_job(db: AsyncSession, job_id: uuid.UUID) -> FleetJob:
    job = await db.get(FleetJob, job_id)
    if job is None or job.kind != KIND:
        raise api_error(404, ErrorCode.IDS_ROLLOUT_NOT_FOUND)
    return job


async def _profile_of(db: AsyncSession, job: FleetJob) -> IdsProfile:
    return await ids_profile_checked.load_profile(db, uuid.UUID(job.subject["profile_id"]))


def _targets(profile: IdsProfile) -> list[OpnsenseHost]:
    return variables_service.applicable_hosts(deploy._build_payload, profile, [h for h in effective_hosts(profile) if h.enabled])


def up_to_date(profile: IdsProfile, host: OpnsenseHost) -> bool:
    """The firewall follows the profile already (RV30, audit 7): its last roll-out succeeded with exactly the payload built now and was not taken back. A roll-out to it would end
    "already there" (nothing is written), so a wave plan has no use for it."""
    dep = next((d for d in profile.deployments if d.host_id == host.id), None)
    if dep is None or dep.status != "success" or (dep.observe or {}).get("rolled_back"):
        return False
    try:
        return dep.last_payload == deploy._build_payload(profile, host)
    except variables_service.MissingVariables:
        return False


async def plan_for(db: AsyncSession, profile: IdsProfile, hosts: list[OpnsenseHost]) -> tuple[list[dict], dict]:
    """(waves, roles). ``waves``: ``[{"label", "host_ids", "soak_minutes"}]``."""
    roles = await plugin_job_service.roles_of(hosts) if len(hosts) > 1 else {}
    groups = {str(g.id): {str(h.id) for h in g.hosts} for g in profile.groups}
    return ids_waves.plan(hosts, roles, profile.waves or None, groups, risky=ids_waves.risky(profile)), roles


# ── the draft ──────────────────────────────────────────────────────────────────────────────────────────────────

def fingerprint(job: FleetJob, items: list[FleetJobItem]) -> str:
    return digest(job.kind, job.subject, job.options, sorted((str(i.host_id), i.wave, i.position) for i in items))


async def create_draft(db: AsyncSession, profile_id: uuid.UUID, *, actor: str, actor_id: uuid.UUID | None) -> FleetJob:
    """A draft of the roll-out of a profile to ALL its targets: freezes the waves. Nothing is written to a firewall."""
    profile = await ids_profile_checked.load_profile(db, profile_id)
    if any(deploy.is_open(d) for d in profile.deployments):
        raise api_error(409, ErrorCode.IDS_OPEN_DEPLOYMENT)
    targets = _targets(profile)
    if not targets:
        raise api_error(400, ErrorCode.IDS_NO_TARGETS)
    hosts = [h for h in targets if not up_to_date(profile, h)]
    if not hosts:
        raise api_error(409, ErrorCode.IDS_NOTHING_TO_CHANGE)
    if len(hosts) > runner.MAX_HOSTS:
        raise api_error(422, ErrorCode.IDS_ROLLOUT_INVALID, field="host_ids")
    busy = await runner.hosts_in_other_jobs(db, [h.id for h in hosts])
    if busy:
        raise api_error(409, ErrorCode.IDS_ROLLOUT_HOST_BUSY, hosts=", ".join(busy))
    waves, _roles = await plan_for(db, profile, hosts)
    desired = deploy._build_payload(profile)
    subject = {"profile_id": str(profile.id), "profile_name": profile.name, "profile_hash": content_hash(profile), "mode": profile.mode, "enabled": bool(profile.enabled),
               "risky": ids_waves.risky(profile), "host_count": len(hosts), "waves": waves, "confirm_ok": False, "observe_seconds": profile.observe_seconds,
               "rulesets": len(desired["rulesets"])}
    options = {"pause_after_wave": True, "canary_host_id": waves[0]["host_ids"][0] if len(waves) > 1 and len(waves[0]["host_ids"]) == 1 else None}
    job = FleetJob(kind=KIND, subject=subject, status="draft", options=options, acknowledged_risks=[], created_by=actor[:150], created_by_id=actor_id)
    db.add(job)
    await db.flush()
    names = {str(h.id): h for h in hosts}
    items = []
    for host_id, wave, position in ids_waves.flat(waves):
        host = names[host_id]
        item = FleetJobItem(job_id=job.id, host_id=host.id, host_name=host.name, wave=wave, position=position, action=ACTION, status="queued", result={}, before={}, after={},
                            expected_before={})
        db.add(item)
        items.append(item)
    await db.flush()
    job.fingerprint = fingerprint(job, items)
    await db.commit()
    await runner.audit(job, "create", "success", hosts=[i.host_name for i in items], wave_count=len(waves))
    return job


# ── the preview ────────────────────────────────────────────────────────────────────────────────────────────────

def _unique(items: list[dict]) -> list[dict]:
    seen, out = set(), []
    for item in items:
        marker = digest(item)
        if marker not in seen:
            seen.add(marker)
            out.append(item)
    return out


async def preview_job(db: AsyncSession, job: FleetJob) -> dict:
    """The preview of a saved roll-out against what is NOW: per firewall the blocks, risks and warnings of its roll-out, the waves, the download plan. Reads only."""
    items = await runner.items_of(db, job.id)
    s = job.subject
    profile = await ids_profile_checked.load_profile(db, uuid.UUID(s["profile_id"]))
    hosts = {i.host_id: await db.get(OpnsenseHost, i.host_id) for i in items if i.host_id}
    blocks: list[dict] = []
    risks: list[dict] = []
    warnings: list[dict] = []
    if len(hosts) != len(items) or any(h is None for h in hosts.values()):
        raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state="host_gone")
    in_job = {i.host_id for i in items}
    now_hosts = {h.id for h in _targets(profile) if h.id in in_job or not up_to_date(profile, h)}      # a firewall that is up to date and was never part of the draft is no change
    if content_hash(profile) != s["profile_hash"]:
        blocks.append(risk("ids_profile_changed"))
    if now_hosts != {i.host_id for i in items}:
        blocks.append(risk("ids_wave_hosts_changed"))
    if ids_waves.canary_problem(s["waves"], risky=bool(s.get("risky"))):
        blocks.append(risk("ids_canary_required"))
    target_names = {h.name for h in hosts.values()}
    rows = []
    needs_name = False
    for item in items:
        if item.status not in runner.OPEN and item.status not in runner.ATTENTION:
            continue
        host = hosts[item.host_id]
        row_blocks, row_risks, row_warnings = [], [], []
        busy = await plugin_job_service.busy_reason(db, host, job.id)
        if busy:
            row_blocks.append(risk("ids_host_busy", host=host.name, what=busy))
        own = next((d for d in profile.deployments if d.host_id == host.id), None)
        if deploy.is_open(own) and item.status == "queued":
            row_blocks.append(risk("ids_deployment_open", host=host.name))
        if not row_blocks:
            result = await ids_profile_service.check_host(db, profile, host, target_names)
            row_blocks += result["blocks"]
            row_risks += result["risks"]
            row_warnings += result["warnings"]
            if result["status"] == "unavailable":
                row_blocks.append(risk("ids_host_unreachable", host=host.name))
        needs_name = needs_name or any(r["code"] == "ids_mode_to_ips" for r in row_risks)
        blocks.extend({**b, "host": host.name} for b in row_blocks)
        risks.extend({**r, "host": host.name} for r in row_risks)
        warnings.extend({**w, "host": host.name} for w in row_warnings)
        rows.append({"host_id": str(host.id), "host_name": host.name, "cluster_name": host.cluster_name, "wave": item.wave, "position": item.position,
                     "canary": item.wave == 0 and len(s["waves"]) > 1, "blocks": [b["code"] for b in row_blocks], "risks": sorted({r["code"] for r in row_risks})})
    codes = sorted({r["code"] for r in risks})
    download = ids_download_plan.plan_rows(profile, [h for h in hosts.values()])
    token = digest(s["profile_hash"], [w["host_ids"] for w in s["waves"]], sorted((r["host_id"], r["risks"]) for r in rows))
    return {"token": token, "profile": {"id": s["profile_id"], "name": s["profile_name"]}, "mode": s["mode"], "risky": bool(s.get("risky")), "rows": rows,
            "waves": [{"index": i, "label": w["label"], "soak_minutes": w["soak_minutes"], "host_ids": w["host_ids"]} for i, w in enumerate(s["waves"])],
            "blocks": _unique(blocks), "risks": _unique(risks), "warnings": _unique(warnings), "can_execute": not blocks and bool(rows),
            "requires_acknowledgement": bool(risks), "acknowledge": codes, "needs_confirm_name": needs_name, "observe_seconds": s.get("observe_seconds"),
            "download_plan": download, "download_bytes": ids_download_plan.estimate_bytes(download, int(s.get("rulesets") or 0)), "token_property": (profile.schedule or {}).get("token_property") or None,
            "token_set": bool(profile.token_set)}


# ── start, delete ───────────────────────────────────────────────────────────────────────────────────────────────

async def start_job(db: AsyncSession, job: FleetJob, *, actor: str, actor_id: uuid.UUID | None, preview_token: str | None, acknowledged_risks: list[str] | None,
                    confirm_name: str | None) -> FleetJob:
    """Checks everything again and sets the job running. Nothing is written to a firewall here (the runner does that, one step per round)."""
    if job.status != "draft":
        raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state=job.status)
    items = await runner.items_of(db, job.id)
    if fingerprint(job, items) != job.fingerprint:
        raise api_error(409, ErrorCode.IDS_PREVIEW_STALE)
    busy = await runner.hosts_in_other_jobs(db, [i.host_id for i in items], job.id)
    if busy:
        raise api_error(409, ErrorCode.IDS_ROLLOUT_HOST_BUSY, hosts=", ".join(busy))
    plan = await preview_job(db, job)
    if preview_token is None or plan["token"] != preview_token:
        raise api_error(409, ErrorCode.IDS_PREVIEW_STALE)
    if plan["blocks"]:
        raise api_error(409, ErrorCode.IDS_BLOCKED, hosts=", ".join(sorted({b.get("host") or "-" for b in plan["blocks"]})), codes=", ".join(sorted({b["code"] for b in plan["blocks"]})))
    if plan["needs_confirm_name"] and (confirm_name or "").strip() != job.subject["profile_name"]:
        raise api_error(409, ErrorCode.IDS_CONFIRM_NAME_REQUIRED)
    seen, now = sorted(set(acknowledged_risks or [])), plan["acknowledge"]
    missing = sorted(set(now) - set(seen))
    if missing:
        raise api_error(409, ErrorCode.IDS_RISK_NOT_ACKNOWLEDGED, codes=", ".join(missing))
    job.subject = {**job.subject, "confirm_ok": bool(plan["needs_confirm_name"])}
    job.status, job.acknowledged_risks, job.started_by, job.started_by_id, job.started_at = "running", now, actor[:150], actor_id, _now()
    job.current_wave, job.pause_reason, job.pause_detail, job.step_at = 0, None, None, None
    job.revision += 1
    await db.commit()
    runner.wake()
    await runner.audit(job, "start", "started", hosts=[i.host_name for i in items], acknowledged=now, profile=job.subject["profile_name"])
    return job


async def delete_draft(db: AsyncSession, job: FleetJob) -> None:
    if job.status != "draft":
        raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state=job.status)
    await db.delete(job)
    await db.commit()


# ── the step on one firewall ───────────────────────────────────────────────────────────────────────────────────

def _stop(item: FleetJobItem, status: str, code: str, **params) -> None:
    runner.finish_item(item, status, code, **{k: (str(v)[:300] if isinstance(v, str) else v) for k, v in params.items()})


def _code_of(exc: HTTPException) -> str:
    detail = exc.detail if isinstance(exc.detail, dict) else {}
    return str(detail.get("code") or exc.status_code)


async def _peer_wait(db: AsyncSession, job: FleetJob, item: FleetJobItem, items: list[FleetJobItem]) -> str | None:
    """The node of a pair that is written BEFORE this one must have passed its observation first (never both nodes at once). Returns "wait", "failed" or None."""
    host = await db.get(OpnsenseHost, item.host_id)
    if host is None or not host.cluster_name:
        return None
    for other in items:
        if other.id == item.id or other.host_id is None or (other.wave, other.position) > (item.wave, item.position):
            continue
        peer = await db.get(OpnsenseHost, other.host_id)
        if peer is None or peer.cluster_name != host.cluster_name or other.status in runner.FINISHED_OK:
            continue
        dep = await db.scalar(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == other.host_id))
        if dep is None or dep.status in ("reverted", "error", "revert_failed"):
            return "failed"
        if dep.status == "pending" and (dep.observe or {}).get("state") != "passed":
            return "wait"
    return None


async def step(db: AsyncSession, job: FleetJob, item: FleetJobItem) -> None:
    """One firewall: look again, then the roll-out of the single path with the risks that were acknowledged at the start. The observation runs on its own afterwards."""
    if item.status == "running":
        return          # cut off in the middle of a write: the runner turns it into "unclear" after INTERRUPTED_AFTER; nothing is repeated here
    s = job.subject
    host = await db.get(OpnsenseHost, item.host_id) if item.host_id else None

    async def stop(status: str, code: str, **params) -> None:
        _stop(item, status, code, **params)
        await db.commit()
        await runner.audit(job, "item", status, item=item, code=code, **params)

    if host is None or not host.enabled:
        return await stop("blocked", "host_unavailable")
    try:
        profile = await _profile_of(db, job)
    except HTTPException:
        return await stop("blocked", "profile_gone")
    if content_hash(profile) != s["profile_hash"]:
        return await stop("blocked", "profile_changed")
    items = await runner.items_of(db, job.id)
    peer = await _peer_wait(db, job, item, items)
    if peer == "wait":
        return                                                   # the first node of the pair is still being observed: the next round looks again
    if peer == "failed":
        return await stop("blocked", "partner_not_ok")
    busy = await plugin_job_service.busy_reason(db, host, job.id)
    if busy:
        return await stop("blocked", "host_busy", what=busy)
    item.status, item.phase, item.phase_since, item.started_at = "running", "consume", _now(), item.started_at or _now()
    await db.commit()
    targets = _targets(profile)
    try:
        row = await ids_profile_checked.deploy_host(db, profile, host, targets, acknowledged_risks=list(job.acknowledged_risks or []),
                                                    confirm_name=profile.name if s.get("confirm_ok") else None, comment=None, job_id=job.id, redownload=int((item.result or {}).get("attempts") or 0) > 0)
    except HTTPException as exc:
        code = _code_of(exc)
        params = {k: v for k, v in ((exc.detail or {}).get("params") or {}).items() if k in ("codes", "hosts", "host", "reason")} if isinstance(exc.detail, dict) else {}
        status, name = ("blocked", "blocked_by_check") if code == ErrorCode.IDS_BLOCKED.value else \
                       ("blocked", "ack_stale") if code in (ErrorCode.IDS_RISK_NOT_ACKNOWLEDGED.value, ErrorCode.IDS_CONFIRM_NAME_REQUIRED.value) else \
                       ("blocked", "host_busy") if code in (ErrorCode.IDS_OPEN_DEPLOYMENT.value, ErrorCode.IDS_ROLLOUT_HOST_BUSY.value) or code.startswith("OPEN_") else \
                       ("failed", "unreachable") if code == ErrorCode.HOST_REQUEST_FAILED.value else \
                       ("failed", "write_failed") if code in (ErrorCode.UPSTREAM_REJECTED.value, ErrorCode.NETWORK_BACKUP_FAILED.value) else ("blocked", "refused")
        return await stop(status, name, error=code, **params)
    except OpnsenseAPIError:
        return await stop("failed", "unreachable")
    row.observe = {**(row.observe or {}), "job_id": str(job.id), "wave": item.wave}
    item.phase, item.phase_since = None, _now()
    if row.status == "pending":
        item.status, item.finished_at = "pending_confirm", None
        item.result = {**(item.result or {}), "code": "written", "params": {}}
        item.revert_deadline = row.revert_deadline
        item.host_operation_id = None
        await db.commit()
        await runner.audit(job, "item", "written", item=item, code="written")
    elif row.status == "success":
        _stop(item, "unchanged", "already_there")
        await db.commit()
        await runner.audit(job, "item", "unchanged", item=item, code="already_there")
    elif row.status == "error" and row.revert_deadline is not None:
        await db.commit()
        await stop("unclear", "outcome_unknown")
    else:
        await db.commit()
        await stop("failed", "write_failed", reason=(row.message or "")[:200])


async def on_interrupted(db: AsyncSession, job: FleetJob, item: FleetJobItem) -> None:
    await runner.audit(job, "item", "unclear", item=item, code="interrupted")


async def on_wave_end(db: AsyncSession, job: FleetJob, pending: list[FleetJobItem]) -> None:
    """The wave is written: every deployment of it gets the same fresh confirmation window, from now (they were written minutes apart)."""
    until = _now() + timedelta(seconds=runtime_settings.value("ids_confirm_window_seconds"))
    for item in pending:
        dep = await db.scalar(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == item.host_id))
        if dep is not None and dep.status == "pending" and (dep.revert_deadline is None or dep.revert_deadline < until):
            dep.revert_deadline = until
        item.revert_deadline = dep.revert_deadline if dep is not None else item.revert_deadline


runner.register("ids_", step, on_interrupted, on_wave_end)


# ── the decision after a wave ──────────────────────────────────────────────────────────────────────────────────

async def _deployment(db: AsyncSession, item: FleetJobItem) -> IdsProfileDeployment | None:
    return await db.scalar(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == item.host_id))


async def confirm(db: AsyncSession, job: FleetJob) -> FleetJob:
    """Keep the wave: every firewall of it has passed its observation and is confirmed; the job goes on (and pauses before the next wave: ``advance``)."""
    async with resource_lease("fleet-job", job.id, ErrorCode.IDS_ROLLOUT_HOST_BUSY):
        await db.refresh(job)
        if job.status != "awaiting_confirm":
            raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state=runner.public_status(job))
        items = await runner.items_of(db, job.id)
        pending = [i for i in items if i.status == "pending_confirm"]
        deps = {i.id: await _deployment(db, i) for i in pending}
        for item in pending:
            dep = deps[item.id]
            if dep is None or dep.status != "pending":
                raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state="rolled_back")
            if (dep.observe or {}).get("state") != "passed":
                raise api_error(409, ErrorCode.IDS_OBSERVATION_NOT_PASSED)
            if dep.revert_deadline is not None and dep.revert_deadline <= _now():
                raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state="expired")
        for item in pending:
            async with resource_lease("ids", item.host_id, ErrorCode.IDS_OPEN_DEPLOYMENT):
                await db.refresh(deps[item.id])
                await deploy.confirm_deployment(db, deps[item.id])
            runner.finish_item(item, "confirmed", "confirmed")
        job.status, job.pause_reason, job.pause_detail = "running", None, None
        job.revision += 1
        await db.commit()
        runner.wake()
        await runner.audit(job, "wave", "confirmed", hosts=[i.host_name for i in pending])
    return job


async def _health(db: AsyncSession, profile: IdsProfile, item: FleetJobItem) -> str | None:
    """A fresh look at one firewall of an earlier wave: None when it is fine, else the reason (the words of the observation)."""
    host = await db.get(OpnsenseHost, item.host_id)
    if host is None:
        return "host_gone"
    dep = await _deployment(db, item)
    # a firewall that has run for a while: no grace period for the start, and ONE failed answer of the API is enough (a roll-out must not go on beside a silent firewall)
    observe = {"seconds": 0, "failures": ids_observe_service.API_FAILURES_LIMIT - 1, "started_at": (_now() - timedelta(seconds=600)).isoformat(), "gateways_down": None, "probes_before": [],
               # the lines that were already in the Suricata log when this firewall was written (an old start warning of days ago is not a finding of this roll-out)
               "log_seen": list((dep.observe or {}).get("log_seen") or []) if dep is not None else []}
    results = await ids_observe_service.collect(host, observe, profile, since=None)
    expect = bool((dep.last_payload or {}).get("enabled", True)) if dep is not None else True
    new = ids_observe_service.decide(observe, results, _now(), expect_running=expect)
    return str(new.get("reason") or "failed") if new["state"] == "failed" else None


def soak_ends(job: FleetJob, items: list[FleetJobItem]) -> datetime | None:
    """When the waiting time after the confirmed wave is over (the next wave may start then), or None: no waiting time, or the job does not wait for a next wave."""
    if job.status != "paused" or job.pause_reason != "wave_done":
        return None
    waves = job.subject.get("waves") or []
    wave = int((job.pause_detail or {}).get("wave", job.current_wave - 1))
    before = [i for i in items if i.wave <= wave]
    if not before or not waves:
        return None
    soak = int(waves[max(0, min(len(waves) - 1, wave))].get("soak_minutes") or 0)
    waited = [i.finished_at for i in before if i.wave == max(j.wave for j in before) and i.status == "confirmed" and i.finished_at is not None]
    if not soak or not waited:
        return None
    return max(waited) + timedelta(minutes=soak)


async def advance(db: AsyncSession, job: FleetJob) -> FleetJob:
    """Write the next wave: only when the profile is unchanged, every firewall before is confirmed, the soak time of the wave before is over and a fresh health check of the
    earlier waves is green. Otherwise 409 IDS_WAVE_NOT_READY with the reason (the job stays paused)."""
    async with resource_lease("fleet-job", job.id, ErrorCode.IDS_ROLLOUT_HOST_BUSY):
        await db.refresh(job)
        if job.status != "paused" or job.pause_reason != "wave_done":
            raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state=runner.public_status(job))
        profile = await _profile_of(db, job)
        if content_hash(profile) != job.subject["profile_hash"]:
            raise api_error(409, ErrorCode.IDS_PREVIEW_STALE)
        items = await runner.items_of(db, job.id)
        before = [i for i in items if i.wave <= int((job.pause_detail or {}).get("wave", job.current_wave - 1))]
        if any(i.status not in runner.FINISHED_OK for i in before):
            raise api_error(409, ErrorCode.IDS_WAVE_NOT_READY, reason="not_confirmed")
        not_before = soak_ends(job, items)
        if not_before is not None and _now() < not_before:
            # the time travels as an ISO instant: the web interface writes it in the reader's own time zone (a "HH:MM UTC" text was read as local time)
            raise api_error(409, ErrorCode.IDS_WAVE_NOT_READY, reason=f"soak until {not_before.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
        for item in before:
            if item.status == "confirmed":
                bad = await _health(db, profile, item)
                if bad:
                    raise api_error(409, ErrorCode.IDS_WAVE_NOT_READY, reason=f"{item.host_name}: {bad}")
        job.status, job.pause_reason, job.pause_detail = "running", None, None
        job.revision += 1
        await db.commit()
        runner.wake()
        await runner.audit(job, "wave", "advanced", wave=job.current_wave)
    return job


async def resume(db: AsyncSession, job: FleetJob) -> FleetJob:
    """A job that stopped because a firewall did not end well tries that firewall again (every step reads the firewall first). Not after a way back that failed."""
    if job.status != "paused" or job.pause_reason in ("cancel_requested", "wave_done"):
        raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state=runner.public_status(job))
    items = await runner.items_of(db, job.id)
    if any(i.status in ("revert_failed", "unclear") for i in items):
        raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state="revert_failed")
    if fingerprint(job, items) != job.fingerprint:
        raise api_error(409, ErrorCode.IDS_PREVIEW_STALE)
    again = await runner.resume_job(db, job)
    await db.commit()
    runner.wake()
    await runner.audit(job, "resume", "resumed", hosts=[i.host_name for i in again])
    return job


async def abort(db: AsyncSession, job: FleetJob) -> FleetJob:
    """Stops the roll-out and takes back every firewall of it that is not confirmed (last written first); the confirmed ones stay. The way back of one that fails is left to
    a person (``revert_failed``): the job then pauses and can only be aborted again."""
    async with resource_lease("fleet-job", job.id, ErrorCode.IDS_ROLLOUT_HOST_BUSY):
        await db.refresh(job)
        if job.status not in runner.LIVE_JOB:
            raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state=job.status)
        items = await runner.items_of(db, job.id)
        if any(runner.in_flight(i) for i in items):
            raise api_error(409, ErrorCode.IDS_ROLLOUT_STATE, state="running_step")
        reverted = failed = False
        for item in sorted((i for i in items if i.status in ("pending_confirm", "unclear") or (i.status in runner.ATTENTION and i.status != "revert_failed")), key=lambda i: -i.position):
            dep = await _deployment(db, item)
            if dep is None or dep.status in ("reverted", "success"):
                continue
            if dep.status not in ("pending", "error", "revert_failed"):
                continue
            async with resource_lease("ids", item.host_id, ErrorCode.IDS_OPEN_DEPLOYMENT):
                await db.refresh(dep)
                ok = await deploy.revert_deployment(db, dep, reason="manual")
            await db.commit()
            if ok:
                runner.finish_item(item, "reverted", "reverted")
                reverted = True
            else:
                runner.finish_item(item, "revert_failed", "revert_failed")
                failed = True
            await runner.audit(job, "item", item.status, item=item, code=(item.result or {}).get("code"), reason="abort")
        if failed:
            runner.pause(job, "revert_failed", {"reason": "abort"})
        else:
            for item in items:
                if item.status in runner.OPEN and not runner.in_flight(item):
                    runner.finish_item(item, "skipped", "cancelled")
            runner.end_job(job, "cancelled", "reverted" if reverted else "cancelled")
        job.revision += 1
        await db.commit()
        await runner.audit(job, "cancel", "reverted" if reverted and not failed else "revert_failed" if failed else "cancelled")
    return job


# ── keeping the job in step with its deployments ──────────────────────────────────────────────────────────────

async def reconcile(db: AsyncSession) -> int:
    """Every 10 s (leader). A written firewall whose deployment was taken back (the observation failed, the deadline passed, a person pressed "revert now") or confirmed
    elsewhere is no longer "waiting": the item says so and the job stops for a person (or goes on, for a confirmation made elsewhere). While a wave is still being written
    the deployments that passed keep their window open (the first firewall must not run out of time while the last one is written). Returns the jobs it touched."""
    jobs = list((await db.scalars(select(FleetJob).where(FleetJob.kind == KIND, FleetJob.status.in_(runner.LIVE_JOB)))).all())
    touched = 0
    window = timedelta(seconds=runtime_settings.value("ids_confirm_window_seconds"))
    for job in jobs:
        items = await runner.items_of(db, job.id)
        changed = False
        for item in [i for i in items if i.status == "pending_confirm"]:
            dep = await _deployment(db, item)
            if dep is not None and dep.status == "pending":
                if job.status == "running" and (dep.observe or {}).get("state") == "passed" and dep.revert_deadline is not None and dep.revert_deadline < _now() + window / 2:
                    dep.revert_deadline = _now() + window                 # the wave is still being written: keep the window of a firewall that already passed
                    changed = True
                continue
            if dep is not None and dep.status == "success":
                runner.finish_item(item, "confirmed", "confirmed_elsewhere")
            elif dep is not None and dep.status == "revert_failed":
                runner.finish_item(item, "revert_failed", "revert_failed")
            else:
                info = ((dep.observe or {}).get("rolled_back") if dep is not None else (item.result or {}).get("rolled_back")) or {}
                reason = info.get("reason") or ("expired" if dep is None else "unknown")
                runner.finish_item(item, "failed", "rolled_back", reason=reason, detail=str(info.get("detail") or "")[:150])
            changed = True
            await runner.audit(job, "item", item.status, item=item, code=(item.result or {}).get("code"))
        if changed:
            if job.status in ("running", "awaiting_confirm") and job.pause_reason != "cancel_requested" and any(i.status in runner.ATTENTION for i in items):
                bad = next(i for i in items if i.status in runner.ATTENTION)
                runner.pause(job, "item_failed", {"item_id": str(bad.id), "host": bad.host_name, "status": bad.status, "code": (bad.result or {}).get("code")})
            job.revision += 1
            await db.commit()
            touched += 1
    return touched


# ── what the API shows ─────────────────────────────────────────────────────────────────────────────────────────

def item_view(item: FleetJobItem, dep: IdsProfileDeployment | None) -> dict:
    result = item.result or {}
    if item.status in ("queued", "skipped") and dep is not None and (dep.observe or {}).get("job_id") != str(item.job_id):
        dep = None                                  # not written by this run yet: the status of an EARLIER deployment says nothing about it (live test D2)
    observe = (dep.observe or {}) if dep is not None else {}
    return {"id": str(item.id), "host_id": str(item.host_id) if item.host_id else None, "host_name": item.host_name, "wave": item.wave, "position": item.position,
            "status": item.status, "phase": item.phase, "started_at": item.started_at, "finished_at": item.finished_at, "code": result.get("code"), "params": result.get("params") or {},
            "attempts": result.get("attempts", 0), "revert_deadline": item.revert_deadline,
            "deployment_status": dep.status if dep is not None else None, "observe_state": observe.get("state"), "observe_elapsed": observe.get("elapsed"),
            "observe_seconds": observe.get("seconds"), "observe_reason": observe.get("reason"), "deployment_deadline": dep.revert_deadline if dep is not None else None}


def job_view(job: FleetJob, items: list[FleetJobItem], deployments: dict) -> dict:
    counts: dict[str, int] = {}
    for item in items:
        counts[item.status] = counts.get(item.status, 0) + 1
    s = job.subject or {}
    pending = [i.revert_deadline for i in items if i.status == "pending_confirm" and i.revert_deadline is not None]
    return {"id": str(job.id), "profile_id": s.get("profile_id"), "profile_name": s.get("profile_name"), "mode": s.get("mode"), "risky": bool(s.get("risky")),
            "status": runner.public_status(job), "end_reason": job.end_reason, "pause_reason": job.pause_reason, "pause_detail": job.pause_detail, "current_wave": job.current_wave,
            "waves": [{"index": i, "label": w.get("label") or "", "soak_minutes": w.get("soak_minutes", 0), "host_ids": w.get("host_ids") or []} for i, w in enumerate(s.get("waves") or [])],
            "acknowledged_risks": job.acknowledged_risks, "created_by": job.created_by, "created_at": job.created_at, "started_by": job.started_by, "started_at": job.started_at,
            "finished_at": job.finished_at, "confirm_deadline": min(pending) if pending else None, "counts": counts,
            "advance_not_before": soak_ends(job, items), "items": [item_view(i, deployments.get(i.host_id)) for i in items]}
