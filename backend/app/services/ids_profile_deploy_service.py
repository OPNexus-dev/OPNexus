"""Write path of an IDS/IPS profile to ONE firewall (1.47 B-3, S4): the state machine of deploy / observe / confirm / rollback.

Unlike the central objects that are ONE object on the firewall (NPT, categories), a profile is a set of settings, rule sets, policies, user rules and signature adjustments,
written in several calls and made real by one ``reconfigure``. The safety property is the same as in deploy_flow.py: from the moment OPNexus may have changed something, a durable
record exists that lets the sweeper (or a person) find and undo it.

1. Read the firewall FRESH (``read_live``): the state the way back returns to is the state read now (``previous_payload``), not what OPNexus remembers.
2. Nothing to write: the row is "success" and no call is made. Otherwise the backup: no backup, no write.
3. The intent is committed BEFORE the first write: status "pending" with the revert deadline armed (observation time + confirmation window) and the previous state as the way
   back. A crash leaves a normal, sweepable pending row. Created items are remembered in ``item_uuids`` at once (one commit each).
4. The writes in this order: rule sets on/off, (download of the sets that were never downloaded), policies, user rules, signature adjustments, ``general`` LAST (the switch that
   makes Suricata act differently, IPS included, comes after everything it needs), then ONE ``reconfigure``.
5. A refusal the firewall answered after some writes is rolled back at once; a lost answer (timeout, 5xx) keeps the armed deadline, the sweeper reverts. Before the first write a
   refusal changes nothing.
6. The way back is the SAME engine with the previous state as the target, ``general`` FIRST (IPS is taken off before anything else is touched).
7. The observation (ids_observe_service) runs until ``observe.state == "passed"``; only then can the change be confirmed, a failed one reverts by itself.

The download token of the rule sets is never part of anything stored or written here.
"""
from __future__ import annotations

import copy
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import inspect, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.services import backup_store, ids_client, ids_download_plan, ids_write_client, ids_wire, opnsense_client, rollout_health, variables_service
from app.services import audit_service
from app.services.audit_service import tracked_rollback
from app.services.deploy_flow import checkpoint
from app.services.deploy_lease import resource_lease
from app.services.opnsense_client import OpnsenseAmbiguousError, OpnsenseAPIError

logger = logging.getLogger(__name__)

UNKNOWN_OUTCOME = "Outcome unknown: the firewall may have carried out the request. Check its state; the automatic rollback will bring it back to the previous state."
GROUPS = ids_wire.GROUPS


def _now() -> datetime:
    return datetime.now(timezone.utc)


def is_open(deployment: IdsProfileDeployment | None) -> bool:
    """A deployment that is not settled: waiting for its confirmation, a way back that failed, or an answer that was lost (``error`` with the revert deadline still armed:
    the firewall may hold half of the change and the sweeper still has to bring it back). Neither a new roll-out nor an edit may start over such a row (it would lose the
    state the way back returns to)."""
    return deployment is not None and (deployment.status in ("pending", "revert_failed") or (deployment.status == "error" and deployment.revert_deadline is not None))


# ── the desired state ────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _base_payload(profile: IdsProfile) -> dict:
    return {
        "enabled": bool(profile.enabled), "mode": profile.mode, "ips_engine": profile.ips_engine if profile.mode == "ips" else "netmap",
        "interfaces": sorted(profile.interfaces or []), "promisc": bool(profile.promisc), "homenet": sorted(profile.homenet or []) or None,
        "mpm_algo": profile.mpm_algo or "", "detect_profile": profile.detect_profile or "", "logging": copy.deepcopy(profile.logging or {}),
        "rulesets": sorted(profile.rulesets or []), "policies": copy.deepcopy(profile.policies or []), "user_rules": copy.deepcopy(profile.user_rules or []),
        "overrides": copy.deepcopy(profile.overrides or []),
    }


def _build_payload(profile: IdsProfile, host: OpnsenseHost | None = None) -> dict:
    """The desired state; with a host the interface roles ``{{IF_NAME}}`` are filled in (a host without the role raises MissingVariables: it takes no part)."""
    payload = _base_payload(profile)
    if host is None:
        return payload
    schedule = ids_download_plan.for_host(profile, host)
    if schedule is not None:
        payload["schedule"] = schedule                    # when THIS firewall fetches its rule updates (stagger, canary earlier): only a profile that manages it has the key
    resolved = []
    for item in payload["interfaces"]:
        value = variables_service.interface_for(item, host)
        if value is None:
            raise variables_service.MissingVariables({host.name: sorted(variables_service.names_in(item))})
        resolved.append(value)
    payload["interfaces"] = sorted(set(resolved))
    return payload


# ── reading ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def read_live(host: OpnsenseHost) -> ids_wire.Live:
    """The whole managed picture of one firewall, read now. Raises OpnsenseAPIError (Forbidden/NotFound included): the caller decides what that means."""
    general = await ids_client.read_general(host)
    rulesets = await ids_client.read_rulesets(host)
    form = await ids_client.read_policy_form(host)
    policies = await ids_client.read_policies(host)
    user_rules = await ids_client.read_user_rules(host)
    overrides = await ids_client.read_overrides(host)
    cron, readable = None, True
    try:
        cron = await ids_client.read_cron_jobs(host)
    except OpnsenseAPIError:                              # Forbidden (no `page-system-cron`) included: the schedule is neither read nor written, the target check says so
        readable = False
    try:
        properties = await ids_client.read_ruleset_properties(host)
    except OpnsenseAPIError:
        properties = None
    return ids_wire.build_live(general, rulesets, form, policies, user_rules, overrides, cron=cron, cron_readable=readable, properties=properties)


async def _gateways_down(host: OpnsenseHost) -> list[str] | None:
    try:
        from app.services import network_service
        net = await network_service.get_host_network(host)
    except OpnsenseAPIError:
        return None
    return sorted(g.name for g in net.gateways if str(g.status).lower() in ("down", "loss", "force_down"))


# ── executing a plan ────────────────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass
class _Run:
    wrote: bool = False


async def _remember(db: AsyncSession, row: IdsProfileDeployment, owned: dict) -> None:
    """The created / removed items go into the row at once: a crash after a create must not lose the uuid."""
    row.item_uuids = copy.deepcopy(owned)
    row._skip_audit = True
    await checkpoint(db)
    row._skip_audit = False


_ADD = {"policies": ids_write_client.add_policy, "user_rules": ids_write_client.add_user_rule, "overrides": ids_write_client.add_override}
_SET = {"policies": ids_write_client.set_policy, "user_rules": ids_write_client.set_user_rule, "overrides": ids_write_client.set_override}
_DEL = {"policies": ids_write_client.del_policy, "user_rules": ids_write_client.del_user_rule, "overrides": ids_write_client.del_override}


async def _item_op(db, row, host, op: ids_wire.Op, uuid_by_file: dict, owned: dict, run: _Run) -> None:
    group = owned.setdefault(op.group, {})
    if op.kind == "del":
        run.wrote = True
        await _DEL[op.group](host, op.uuid)
        group.pop(op.key, None)
        await _remember(db, row, owned)
        return
    try:
        body = ids_wire.to_wire(op, uuid_by_file)
    except ValueError as exc:
        raise OpnsenseAPIError(str(exc)) from exc
    run.wrote = True
    if op.kind == "add":
        answer = await _ADD[op.group](host, body)
        group[op.key] = str(answer["uuid"])
        await _remember(db, row, owned)
        return
    await _SET[op.group](host, op.uuid, body)
    if op.group == "overrides":
        # an adjustment of a SID the profile lists is owned from now on, unless the target says it was a local one before
        if (op.item or {}).get("owned") is False:
            group.pop(op.key, None)
        else:
            group[op.key] = op.uuid
        await _remember(db, row, owned)


async def _write_schedule(host: OpnsenseHost, wanted: dict, run: _Run) -> None:
    """The update job of the firewall to the wanted time and switch, whole job again (a job another service registered refuses a changed command). The job a firewall makes
    at its first reconfigure is found again by the link `general.UpdateCron`."""
    uuid = wanted.get("uuid")
    job = None
    cron = await ids_client.read_cron_jobs(host)
    if uuid is None:
        general = ids_wire.parse_general(await ids_client.read_general(host))
        uuid = ids_wire.update_job_uuid(cron, general["update_cron"] if general else None)
    if uuid is not None:
        job = ids_wire.parse_schedule(cron, uuid)
    if job is None:
        return                                            # this firewall made no update job (nothing is linked): there is nothing to time
    run.wrote = True
    await ids_write_client.set_cron_job(host, uuid, ids_wire.cron_body(job, enabled=bool(wanted["enabled"]), hour=int(wanted["hour"]), minute=int(wanted["minute"])))
    await ids_write_client.reconfigure_cron(host)


async def _execute(db: AsyncSession, row: IdsProfileDeployment, host: OpnsenseHost, plan: ids_wire.Plan, live: ids_wire.Live, owned: dict, run: _Run, *, reverse: bool,
                   token: dict[str, str] | None = None) -> dict:
    """Carry out ``plan``; returns the ownership map afterwards. Raises OpnsenseAPIError at the first failure (``run.wrote`` tells whether something was written before).
    ``token``: ``{property name: value}`` of the download token, written before the sets are downloaded (the way back never writes it; it only lives in this call)."""
    owned = {g: dict((owned or {}).get(g) or {}) for g in GROUPS}
    uuid_by_file = dict(live.uuid_by_file)

    async def refresh_uuids() -> None:
        nonlocal uuid_by_file
        # the policies point at the uuid of the rule set NODE: only sets that are switched on have one, so it is read again
        uuid_by_file = ids_wire.parse_policy_form(await ids_client.read_policy_form(host))["uuid_by_file"]

    async def switch_on(refresh: bool = True) -> None:
        if plan.rulesets_on:
            run.wrote = True
            await ids_write_client.toggle_rulesets(host, plan.rulesets_on, True)
            if refresh:
                await refresh_uuids()

    async def switch_off() -> None:
        if plan.rulesets_off:
            run.wrote = True
            await ids_write_client.toggle_rulesets(host, plan.rulesets_off, False)

    async def rulesets() -> None:
        if plan.properties and token:
            run.wrote = True
            await ids_write_client.set_ruleset_properties(host, {name: token[name] for name in plan.properties if name in token})
        await switch_on(refresh=False)
        await switch_off()
        if not reverse and plan.download:
            run.wrote = True
            await ids_write_client.update_rules(host)
        if plan.rulesets_on or plan.rulesets_off or (not reverse and plan.download):
            await refresh_uuids()

    async def items() -> None:
        ordered = [op for op in plan.ops if op.kind != "del"] + [op for op in plan.ops if op.kind == "del"]
        for op in ordered:
            await _item_op(db, row, host, op, uuid_by_file, owned, run)

    async def general() -> None:
        if plan.general:
            run.wrote = True
            await ids_write_client.set_general(host, plan.general)

    # the way back: the engine first, rule sets that come back ON before the items that point at them, rule sets that go OFF after the items that used them
    for step in ((general, switch_on, items, switch_off) if reverse else (rulesets, items, general)):
        await step()
    if run.wrote or (plan.schedule and plan.schedule.get("uuid") is None):
        await ids_write_client.reconfigure(host)           # the first reconfigure also makes the update job a firewall did not have yet
    if plan.schedule:
        await _write_schedule(host, plan.schedule, run)
    return owned


# ── deploy ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _deploy_to_host(db: AsyncSession, profile: IdsProfile, host: OpnsenseHost, *, target: dict | None = None, release: bool = False,
                          redownload: bool = False, undo: bool = False) -> IdsProfileDeployment:
    """Write the profile (or, for an undo / a let-go with the original state, ``target``) as a pending deployment. ``release``: when the change is confirmed the row is
    deleted (the firewall follows no profile any more)."""
    existing = await db.scalar(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == host.id))
    if existing is not None and existing.profile_id != profile.id:
        other = await db.get(IdsProfile, existing.profile_id)
        raise api_error(409, ErrorCode.IDS_HOST_HAS_OTHER_PROFILE, host=host.name, profile=other.name if other else "?")
    if is_open(existing):
        return existing
    desired = copy.deepcopy(target) if target is not None else _build_payload(profile, host)
    live = await read_live(host)                      # a failure here writes nothing: the caller turns it into an error answer
    if live.shape is None:
        raise api_error(409, ErrorCode.IDS_BLOCKED, hosts=host.name, codes="ids_unsupported")
    owned = copy.deepcopy(existing.item_uuids) if existing is not None and existing.item_uuids else {}
    digests = ids_download_plan.token_digests(profile) if target is None else {}
    owned, renewed = ids_wire.relink(owned, desired, live)       # after an HA sync: the rows the partner copied are ours again (design 3.7 rule 4)
    # The files of a roll-out that was taken back may be the broken ones, and a FIRST roll-out that was taken back leaves no row to remember it: so a first roll-out always
    # loads its rule sets (a file that was there before OPNexus came may be stale as well), and a later one after a way back does too (live tests D2, D3)
    redownload = redownload or existing is None or bool((existing.observe or {}).get("rolled_back"))
    plan = ids_wire.plan(desired, live, owned, token_digests=digests, force_download=redownload and target is None)
    sids = {int(o["sid"]) for o in desired["overrides"]}
    previous = ids_wire.managed_state(live, owned, sids)
    if plan.empty:
        if existing is not None and release:
            await db.delete(existing)                  # nothing to write and the firewall is to be let go: the link ends here
            return existing
        if existing is not None:
            existing.status, existing.message, existing.revert_deadline, existing.last_payload = "success", None, None, desired
            existing.deployed_at, existing.shape = _now(), live.shape
            # What this row says about its state is decided by THIS call: an undo that finds nothing to write is an undo (the way back goes one step), any other call
            # (a roll-out that finds the firewall already like the profile) is not one - the old mark of an earlier undo must not outlive it.
            kept = {k: v for k, v in (existing.observe or {}).items() if k != "undo"}
            existing.observe = {**kept, "undo": True} if undo else (kept or None)
            return existing
        row = IdsProfileDeployment(profile_id=profile.id, host_id=host.id, status="success", previous_payload=previous, original_payload=previous, last_payload=desired,
                                   item_uuids={}, shape=live.shape, observe=None, deployed_at=_now(), confirmed_at=_now())
        db.add(row)
        return row

    try:
        backup_id = backup_store.save_snapshot(host.id, await opnsense_client.download_backup(host))
    except OpnsenseAPIError as exc:
        raise api_error(502, ErrorCode.NETWORK_BACKUP_FAILED, host=host.name) from exc

    window = runtime_settings.value("ids_confirm_window_seconds")
    deadline = _now() + timedelta(seconds=profile.observe_seconds + window)
    observe = {"state": "writing", "first": existing is None, **({"release": True} if release else {}), **({"undo": True} if undo else {}), "backup_id": backup_id, "seconds": profile.observe_seconds, "gateways_down": await _gateways_down(host),
               "log_seen": await ids_client.log_marker(host),
               "token_written": [n for n in plan.properties if live.properties is not None and not live.properties.get(n)],
               "token_was_empty": sorted(set((existing.observe or {}).get("token_was_empty") or [] if existing is not None else []) |
                                        {n for n in plan.properties if live.properties is not None and not live.properties.get(n)}),
               "probes_before": await rollout_health.run_probes(host, list(profile.probes)) if profile.probes else []}
    before = None
    if existing is not None:
        before = {name: getattr(existing, name) for name in ("status", "message", "last_payload", "previous_payload", "revert_deadline", "deployed_at", "observe", "shape")}
        row = existing
        row.status, row.message, row.previous_payload, row.last_payload = "pending", None, previous, desired
        row.revert_deadline, row.deployed_at, row.observe, row.shape = deadline, _now(), observe, live.shape
        if row.original_payload is None:
            row.original_payload = previous
    else:
        row = IdsProfileDeployment(profile_id=profile.id, host_id=host.id, status="pending", message=None, previous_payload=previous, original_payload=previous,
                                   last_payload=desired, item_uuids=copy.deepcopy(owned), revert_deadline=deadline, deployed_at=_now(), observe=observe, shape=live.shape)
        db.add(row)
    row._skip_audit = True                            # the intent is a technical safety record; the request itself is audited
    await checkpoint(db)
    row._skip_audit = False

    for group, key in renewed:
        await audit_service.persist(kind="ids_profile", action="link_renewed", status="success", entity_id=str(profile.id), entity_name=profile.name, host_id=str(host.id),
                                    host_name=host.name, details={"group": group, "key": key})
    run = _Run()
    try:
        owned_after = await _execute(db, row, host, plan, live, owned, run, reverse=False, token=_token_values(profile, plan))
    except OpnsenseAPIError as exc:
        return await _failed(db, row, host, exc, run, before)
    row.item_uuids = owned_after
    row.status, row.message, row.last_payload, row.revert_deadline, row.deployed_at = "pending", None, desired, deadline, _now()
    row.confirmed_at = None                                  # a pending rollout carries no confirmation time of the previous one (live test D)
    row.observe = {**observe, "state": "running", "started_at": _now().isoformat(), "failures": 0, "checks": []}
    return row


def _token_values(profile: IdsProfile, plan: ids_wire.Plan) -> dict[str, str] | None:
    """The download token for the property the plan writes, read from its file only now (in memory for this call, never stored with the deployment)."""
    if not plan.properties:
        return None
    value = ids_download_plan.read_token(profile.id)
    name = str((profile.schedule or {}).get("token_property") or "")
    return {name: value} if value and name else None


async def _failed(db: AsyncSession, row: IdsProfileDeployment, host: OpnsenseHost, exc: OpnsenseAPIError, run: _Run, before: dict | None) -> IdsProfileDeployment:
    window = timedelta(seconds=runtime_settings.value("ids_confirm_window_seconds"))
    if isinstance(exc, OpnsenseAmbiguousError):
        # the request may have been carried out: keep the armed deadline, the sweeper brings the firewall back
        row.status, row.message = "error", f"{exc} (outcome unknown, will be rolled back)"
        row.revert_deadline, row.deployed_at = _now() + window, _now()
        return row
    if not run.wrote:
        # the firewall refused the very first call: nothing changed
        if before is not None:
            for name, value in before.items():
                setattr(row, name, value)
        else:
            row.previous_payload, row.last_payload, row.revert_deadline, row.item_uuids = None, None, None, {}
        row.status, row.message, row.deployed_at = "error", str(exc)[:500], _now()
        row.revert_deadline = None if before is None else before["revert_deadline"]
        return row
    reason = str(exc)
    reverted = await revert_deployment(db, row, reason="write_failed", detail=reason[:150])
    if inspect(row).deleted or inspect(row).detached or row in db.deleted:     # a first deployment that was rolled back leaves no row: say why (the deletion must be committed first)
        await db.commit()
        raise api_error(502, ErrorCode.UPSTREAM_REJECTED, reason=f"{reason[:300]} (rolled back)")
    if reverted:
        row.status, row.message, row.revert_deadline = "error", f"{reason[:380]} (rolled back)"[:500], None
    else:
        row.message = f"{reason[:240]}; rollback: {row.message or ''}"[:500]
    return row


async def deploy_profile(db: AsyncSession, profile: IdsProfile, host: OpnsenseHost, *, redownload: bool = False) -> IdsProfileDeployment:
    """Write the profile to ``host`` (the caller has done every check, see ids_profile_checked). ``redownload``: the rule sets are loaded again even where a file exists."""
    row = await _deploy_to_host(db, profile, host, redownload=redownload)
    await db.commit()
    return row


async def undo_deployment(db: AsyncSession, profile: IdsProfile, host: OpnsenseHost, deployment: IdsProfileDeployment) -> IdsProfileDeployment:
    """Take a CONFIRMED roll-out back to the state before it: not the instant way back but a forward change like a roll-out (the caller has done every check and holds the
    lease): backup first, the intent committed with the armed deadline, the writes, then the observation and a confirmation (1.47 review H1). A first roll-out ends with no
    row when the undo is confirmed (the firewall follows no profile again)."""
    target = deployment.previous_payload
    if deployment.status != "success" or target is None:
        raise api_error(409, ErrorCode.IDS_ROLLBACK_NOT_POSSIBLE)
    if (deployment.observe or {}).get("undo"):
        raise api_error(409, ErrorCode.IDS_UNDO_USED)          # the way back goes one step: a second undo would only write the undone state again (live test U2 B2)
    row = await _deploy_to_host(db, profile, host, target=target, release=bool((deployment.observe or {}).get("first")), undo=True)
    await db.commit()
    return row


# ── confirm / way back ────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def confirm_deployment(db: AsyncSession, deployment: IdsProfileDeployment) -> IdsProfileDeployment:
    """Make the change permanent. Only after the observation has passed; a deployment whose deadline has gone is the sweeper's."""
    if deployment.status != "pending" or deployment.revert_deadline is None or deployment.revert_deadline <= _now():
        raise api_error(409, ErrorCode.IDS_NOT_PENDING)
    if (deployment.observe or {}).get("state") != "passed":
        raise api_error(409, ErrorCode.IDS_OBSERVATION_NOT_PASSED)
    if (deployment.observe or {}).get("release"):
        await db.delete(deployment)                 # an undo of a first roll-out / a let-go with the original state: confirmed, the firewall follows no profile any more
        await db.commit()
        return deployment
    deployment.status, deployment.revert_deadline, deployment.confirmed_at = "success", None, _now()
    deployment.observe = {**(deployment.observe or {}), "confirmed": True}
    await db.commit()
    return deployment


async def sweep_expired_ids_deployments(db: AsyncSession) -> list[IdsProfileDeployment]:
    from app.services.policy_service import policy_lock
    await policy_lock(db)
    result = await db.execute(select(IdsProfileDeployment).where(IdsProfileDeployment.status.in_(("pending", "error")), IdsProfileDeployment.revert_deadline <= _now()))
    touched = []
    for deployment in list(result.scalars().all()):
        try:
            async with resource_lease("ids", deployment.host_id, ErrorCode.IDS_OPEN_DEPLOYMENT):
                await db.refresh(deployment)                      # what a person did meanwhile (revert-now, a confirm) counts
                if deployment.status not in ("pending", "error") or deployment.revert_deadline is None or deployment.revert_deadline > _now():
                    continue
                await revert_deployment(db, deployment, reason="expired")
        except HTTPException:
            continue                                              # a person works on this firewall right now: the next round
        touched.append(deployment)
    await db.commit()
    return touched


ROLLBACK_REASONS = ("expired", "manual", "observation_failed", "write_failed")


def rollback_message(reason: str, at: datetime, detail: str | None = None) -> str:
    """The sentence a rolled-back deployment keeps (and the audit entry of a first roll-out that leaves no row): WHY and WHEN. The web interface writes its own sentence from
    ``observe.rolled_back`` (reason, time); this one is for the audit log and API readers."""
    when = at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    why = {"expired": "the confirmation window ran out before somebody confirmed", "manual": "a person took it back",
           "observation_failed": f"the check after the roll-out failed ({detail or 'unknown'})", "write_failed": f"the firewall refused a change ({detail or 'unknown'})"}.get(reason, reason)
    return f"Rolled back at {when}: {why}."[:500]


async def _clear_token(deployment: IdsProfileDeployment, host: OpnsenseHost, profile: IdsProfile | None, names: list[str]) -> None:
    """Put the download token OPNexus wrote back to empty, where the property was empty before (a token that was there before is not ours to remove). A value that is no
    longer OPNexus' own token is left alone. Never fails the way back: what cannot be cleaned stays and the removal preview says so."""
    name = str(((profile.schedule if profile is not None else None) or {}).get("token_property") or "")
    if not name or name not in names:
        return
    try:
        live = await ids_client.read_ruleset_properties(host)
        if not live.get(name):
            return
        ours = ids_download_plan.token_digests(profile) if profile is not None else {}
        if ours and live[name] != ours.get(name):
            return
        await ids_write_client.set_ruleset_properties(host, {name: ""})
    except OpnsenseAPIError:
        logger.warning("IDS %s: the download token property %s could not be cleared", host.name, name)


async def _note_for_job(db: AsyncSession, deployment: IdsProfileDeployment, reason: str, at: datetime, detail: str | None) -> None:
    """A first roll-out that is taken back leaves no row; the item of the wave job it belongs to keeps WHY and WHEN instead."""
    job_id = (deployment.observe or {}).get("job_id")
    if not job_id:
        return
    from app.models.fleet_job import FleetJobItem
    try:
        item = await db.scalar(select(FleetJobItem).where(FleetJobItem.job_id == uuid.UUID(str(job_id)), FleetJobItem.host_id == deployment.host_id))
    except ValueError:
        return
    if item is not None:
        item.result = {**(item.result or {}), "rolled_back": {"reason": reason, "at": at.isoformat(), "detail": (detail or "")[:200]}}


@tracked_rollback("ids_profile")
async def revert_deployment(db: AsyncSession, deployment: IdsProfileDeployment, *, reason: str = "manual", detail: str | None = None) -> bool:
    """Back to ``previous_payload`` with the same engine (``general`` first). A first deployment ends with no row: the firewall follows no profile again. Never guarded: the way back
    must stay possible whatever the state. ``reason`` (``ROLLBACK_REASONS``) and the time are kept in the row: a rolled-back deployment says why and when."""
    host = await db.get(OpnsenseHost, deployment.host_id)
    if host is None:
        await db.delete(deployment)
        return True
    target = deployment.previous_payload
    if target is None:
        deployment.status, deployment.message, deployment.revert_deadline = "revert_failed", "No previous state is known: restore the configuration backup.", None
        return False
    try:
        live = await read_live(host)
        if live.shape is None:
            raise OpnsenseAPIError("The IDS settings of the firewall have a form OPNexus does not know.")
        owned = copy.deepcopy(deployment.item_uuids or {})
        if deployment.last_payload:
            owned, _renewed = ids_wire.relink(owned, deployment.last_payload, live)         # after an HA sync the rows have the uuids of the partner (live test D2)
        plan = ids_wire.plan(target, live, owned)
        if not plan.empty:
            deployment.item_uuids = await _execute(db, deployment, host, plan, live, owned, _Run(), reverse=True)
        await _clear_token(deployment, host, await db.get(IdsProfile, deployment.profile_id), list((deployment.observe or {}).get("token_written") or []))
        at = _now()
        if (deployment.observe or {}).get("first"):
            await _note_for_job(db, deployment, reason, at, detail)
            await db.delete(deployment)
            return True
        deployment.last_payload, deployment.status, deployment.revert_deadline = target, "reverted", None
        deployment.message = rollback_message(reason, at, detail)
        deployment.observe = {**{k: v for k, v in (deployment.observe or {}).items() if k in ("job_id", "wave", "token_was_empty")},
                              "rolled_back": {"reason": reason, "at": at.isoformat(), "detail": (detail or "")[:200]}}
        return True
    except OpnsenseAPIError as exc:
        deployment.status, deployment.message, deployment.revert_deadline = "revert_failed", str(exc)[:500], None
        return False


async def undeploy_profile(db: AsyncSession, deployment: IdsProfileDeployment, *, restore: str, acknowledged: list[str] | None = None) -> None:
    """Take the profile off one firewall. ``keep``: forget the link, the firewall stays as it is (OPNexus' own policies and rules become local ones). ``original``: write the
    state OPNexus found when it first wrote here. Raises OpnsenseAPIError when the firewall refuses (the row stays).

    An original state with IPS switched ON is a roll-out like any other: the management-path guard runs and it is written as a pending deployment (backup, observation, the
    revert deadline); the row goes when that is confirmed. Any other original state is written at once (it only makes the firewall quieter)."""
    if restore == "original":
        host = await db.get(OpnsenseHost, deployment.host_id)
        target = deployment.original_payload
        if host is None or target is None:
            raise OpnsenseAPIError("The original state is not known.")
        live = await read_live(host)
        if live.shape is None:
            raise OpnsenseAPIError("The IDS settings of the firewall have a form OPNexus does not know.")
        owned = copy.deepcopy(deployment.item_uuids or {})
        if deployment.last_payload:
            owned, _renewed = ids_wire.relink(owned, deployment.last_payload, live)
        plan = ids_wire.plan(target, live, owned)
        if not plan.empty and target.get("mode") == "ips" and target.get("enabled"):
            from app.services import ids_management_guard
            await ids_management_guard.checked(db, host, target, list(target.get("interfaces") or []), acknowledge_unknown="ids_management_unclear" in (acknowledged or []))
            profile = await db.get(IdsProfile, deployment.profile_id)
            await _deploy_to_host(db, profile, host, target=target, release=True)
            await db.commit()
            return
        if not plan.empty:
            try:
                backup_store.save_snapshot(host.id, await opnsense_client.download_backup(host))
            except OpnsenseAPIError as exc:
                raise OpnsenseAPIError("Backup before the change failed; nothing was written.") from exc
            await _execute(db, deployment, host, plan, live, owned, _Run(), reverse=True)
        await _clear_token(deployment, host, await db.get(IdsProfile, deployment.profile_id), list((deployment.observe or {}).get("token_was_empty") or []))
    await db.delete(deployment)
    await db.commit()
