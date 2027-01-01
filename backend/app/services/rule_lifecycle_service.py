"""The expiry job of the rule lifecycle (R22-3, docs/DESIGN-CAPACITY-LIFECYCLE.md B4): a rule whose expiry has come and that is marked
"switch off automatically" is switched off through the normal deploy path, and the confirmation window is closed by the job itself
- but only after a machine check, never blindly.

Where it runs: one loop of its own (main.py ``_rule_lifecycle_loop``, registered in the leader gate as "rule-lifecycle"), so only on the
node that leads. Rows are taken one at a time with ``FOR UPDATE SKIP LOCKED``; the state of the work is the row's ``expiry_state``
(``scheduled`` -> ``running`` -> ``verifying`` -> ``done`` | ``skipped`` | ``failed`` | ``missed``), committed BEFORE the first call to a
firewall, so a process that dies half way is found again (``_recover``) and never writes twice.

The write is ``rule_deploy_entry.deploy_checked(..., origin="job", strict_guard=True)``: the very function the routes call, so the
job passes through every check a person's deploy passes through (maintenance lock, interface and alias equality, management-path guard,
confirmation window). It passes no R18 gate: nobody is there to ask or approve; the decision was taken when the expiry was set, and
that is where R18 guards it (routers/rule_lifecycle.py, ``RULE_EXPIRY_NEEDS_APPROVER``).

Every precondition that is not met ends in ``skipped`` with a reason code, never in a write. The management-path guard is strict
here: a doubtful answer counts as a finding too, and a firewall that cannot be read is a reason to wait, not to write.

Steps of one attempt (B4.4):
  1. ``running`` committed (the intent), audit context = ``system:rule-lifecycle``;
  2. read-only preconditions (``_preconditions``), then the management guard on the switched-off draft (``_guard``);
  3. draft ``enabled = false`` + revision, then the checked deploy (all of it one transaction up to the push);
  4. ``verifying``: wait for the firewall to reload, read the rule back from EVERY firewall (``getRule``: enabled = 0 and the API
     answers - which is the way the automatic revert needs), and only if all are good confirm the window. The windows are looked at
     again with the rows locked after the reads, and ALL must still be open (no mixed state). Any bad firewall: nothing is
     confirmed, the normal revert sweeper takes the change back (the rule is active again = the safe side for access) -> ``failed``.

The job writes the switch of the one rule and nothing else: the order of the hierarchy rules is not re-asserted after its push (an order
change nobody released would go out with it), an expiry first looked at more than ``MISSED_AFTER`` after its date is ``missed``.
"""
import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import leader
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.models.policy import RuleRevision
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.models.rule_lifecycle import ACTIVE_STATES, RuleLifecycle
from app.services import audit_service, carp_maintenance_window_service, checked_deploy, management_guard, opnsense_client, policy_service, rule_deploy_entry
from app.services import rule_lifecycle_store as store, rule_management_guard_service, variables_service
from app.services.deploy_flow import is_unsettled
from app.services.host_maintenance_service import ensure_no_maintenance, peers
from app.services.interface_service import role_targets
from app.services.opnsense_client import OpnsenseAPIError
from app.services.rule_deploy_service import _build_payload as rule_payload, confirm_rule

logger = logging.getLogger(__name__)

ACTOR = "system:rule-lifecycle"
COMMENT = "Automatic expiry (rule lifecycle)"          # also satisfies the mandatory deploy comment; ``_comment`` adds who set the expiry
REVISION_NOTE = "Ablauf: automatisch deaktiviert"       # German source text, translated by frontend/lib/i18n/serverMessages.ts

RETRY_INTERVAL = timedelta(minutes=15)                  # between two attempts of a skipped expiry
RETRY_LIMIT = timedelta(hours=24)                       # from the first attempt; then the expiry is ``failed`` (button "try again")
RUN_LEASE = timedelta(minutes=5)                        # a ``running`` row older than this belongs to a process that died
VERIFY_LEASE = timedelta(minutes=2)                     # the same for ``verifying`` (the smallest confirmation window is 60 s)
VERIFY_MARGIN = timedelta(seconds=5)                    # a window closing within this is not confirmed any more
MISSED_AFTER = timedelta(hours=24)                      # an expiry first looked at later than this after its date is ``missed``, not carried out (outage, old dump)
MAX_RESTARTS = 3                                        # a run that dies this many times in a row (before it wrote anything) is ``failed``, not started again
VERIFY_WAIT_SECONDS = 15.0                              # pf needs a moment to load the new ruleset before it is read back

# The reasons of B4.3 (the web interface has a text for each: ruleLifecycle.reason.<code>) and the ones of the outcomes after a write.
REASONS = ("already_disabled", "never_deployed", "open_deployment", "draft_differs", "retained_target", "missing_variable", "maintenance",
           "cleanup", "unreachable", "management_path", "inconsistent")
OUTCOME_REASONS = ("write_failed", "verify_failed", "interrupted", "missed", "disabled_host")

_ERROR_REASON = {
    "MANAGEMENT_PATH_AT_RISK": "management_path",
    "INTERFACE_MEANING_DIFFERS": "inconsistent", "ALIAS_CONTENT_DIFFERS": "inconsistent", "ALIAS_NOT_AS_DEFINED": "inconsistent",
    "ROLE_NOT_APPLICABLE_ANYWHERE": "inconsistent", "ROLE_INTERFACE_UNKNOWN": "inconsistent",
    "OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN": "open_deployment", "ALIAS_NOCH_NICHT_BESTAETIGT": "open_deployment",
    "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY": "maintenance", "OPEN_RESTORE_BLOCKS_DEPLOY": "maintenance", "OPEN_ORDER_CHANGE_BLOCKS_DEPLOY": "maintenance",
    "FIREWALL_HOLDS_UNAPPLIED_CHANGE": "maintenance",
    "OPEN_CLEANUP_BLOCKS_DEPLOY": "cleanup",
    "REGEL_HAT_KEINE_ZIEL_HOSTS": "unreachable",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Outcome:
    """What one attempt came to. ``state``: done, skipped, failed (a write went wrong or could not be proven), gone (the rule was deleted)."""
    state: str
    code: str | None = None
    detail: dict = field(default_factory=dict)


def _skip(code: str, **detail) -> Outcome:
    return Outcome("skipped", code, {k: v for k, v in detail.items() if v})


def _failed(code: str, **detail) -> Outcome:
    return Outcome("failed", code, {k: v for k, v in detail.items() if v})


async def _setter(db: AsyncSession, rule_id: uuid.UUID) -> str | None:
    """Who set the expiry: the actor of the latest ``expiry_update`` entry that set it (not a retry). ``updated_by`` of the row is the LAST
    person who touched the lifecycle data (owner, review date, a retry), which is not the person whose decision the switch-off is."""
    events = (await db.execute(select(AuditEvent.actor, AuditEvent.details).where(
        AuditEvent.kind == "rule_lifecycle", AuditEvent.action == "expiry_update", AuditEvent.entity_id == str(rule_id))
        .order_by(AuditEvent.created_at.desc()).limit(20))).all()
    for actor, details in events:
        if isinstance(details, dict) and isinstance(details.get("new"), dict) and not details.get("retry") and details["new"].get("auto_disable"):
            return actor
    return None


async def _comment(db: AsyncSession, row: RuleLifecycle) -> str:
    """The comment of the deploy and of the confirmation: the entries of the deployment name the system actor, so the person whose decision
    this is (who set the expiry, from the audit trail) is named here; without a trace of it the comment stays neutral."""
    who = await _setter(db, row.rule_id)
    return f"{COMMENT}, set by {who}"[:400] if who else COMMENT


def _still_active_on_disabled(rule: FirewallRule) -> list[str]:
    """The firewalls that are switched off in OPNexus (a CARP partner, say) and still carry the rule active: nothing can be written there."""
    return sorted({d.host.name for d in rule.deployments if d.opnsense_rule_uuid and d.host is not None and not d.host.enabled
                   and (d.last_payload or {}).get("enabled") != "0"})


def _names(hosts) -> list[str]:
    return sorted({h.name for h in hosts})


def classify_error(exc: BaseException) -> tuple[str, dict]:
    """The reason code of an error the checked deploy (or a check before it) raised, with the firewalls it names."""
    if isinstance(exc, HTTPException) and isinstance(exc.detail, dict):
        code = str(exc.detail.get("code") or "")
        params = exc.detail.get("params") or {}
        hosts = [h.strip() for h in str(params.get("hosts") or "").split(",") if h.strip()]
        if code in _ERROR_REASON:
            return _ERROR_REASON[code], ({"hosts": hosts} if hosts else {})
        return ("unreachable" if exc.status_code >= 500 else (code.lower() or "unreachable")), {}
    if isinstance(exc, variables_service.MissingVariables):
        return "missing_variable", {"hosts": sorted(exc.missing)}
    return "unreachable", {}       # a firewall that does not answer (OpnsenseAPIError, a timeout): wait and try again


# ── The loop's entry ─────────────────────────────────────────────────────────────────────────────────────────────────────────

async def run_due(db: AsyncSession) -> dict:
    """One round: finish what a dead process left half done, then take every due expiry, one row at a time. With the feature off nothing
    new starts (a step that was under way is still finished). Returns the number of rows per resulting state."""
    counts: dict[str, int] = {}
    gov = await store.governance(db)
    enabled, enabled_at = bool(gov.rule_lifecycle_enabled), gov.rule_lifecycle_enabled_at
    await db.commit()
    for state, n in (await _recover(db)).items():
        counts[state] = counts.get(state, 0) + n
    if not enabled:
        return counts
    seen: set[uuid.UUID] = set()
    while True:
        await leader.checkpoint()          # a node that lost the lead starts nothing new (the loop is cancelled anyway; this is the second lock)
        now = _now()
        row = await db.scalar(
            select(RuleLifecycle)
            .where(RuleLifecycle.auto_disable.is_(True), RuleLifecycle.expires_at.isnot(None), RuleLifecycle.expires_at <= now,
                   RuleLifecycle.expiry_state.in_(("scheduled", "skipped")),
                   or_(RuleLifecycle.expiry_next_try.is_(None), RuleLifecycle.expiry_next_try <= now),
                   RuleLifecycle.rule_id.not_in(seen) if seen else RuleLifecycle.rule_id.isnot(None))
            .order_by(RuleLifecycle.expires_at, RuleLifecycle.rule_id)
            .limit(1)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True))
        if row is None:
            await db.commit()
            return counts
        seen.add(row.rule_id)
        state = await _attempt(db, row, enabled_at)
        counts[state] = counts.get(state, 0) + 1


# ── One attempt ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

@dataclass
class _Context:
    """The audit context of the job's writes; the deployment entries take actor, comment and action from it."""
    token: object = None

    def set(self, action: str, comment: str | None = COMMENT) -> None:
        self.reset()
        ctx = {"actor": ACTOR, "id": str(uuid.uuid4()), "action": action}
        if comment:
            ctx["comment"] = comment
        self.token = audit_service.context.set(ctx)

    def reset(self) -> None:
        if self.token is not None:
            audit_service.context.reset(self.token)
            self.token = None


async def _attempt(db: AsyncSession, row: RuleLifecycle, enabled_at: datetime | None) -> str:
    now = _now()
    rule_id = row.rule_id
    # Two ways to come late: the date passed while the feature was off (nobody is to be surprised by a wave of old switch-offs when it is
    # turned on), or the job looks at it for the first time long after the date (an outage of days, an old database dump put back). A person's
    # "try again" and every later attempt have ``expiry_since`` set and are not judged by the age any more.
    late = row.expiry_since is None and now - row.expires_at > MISSED_AFTER
    if late or (enabled_at is not None and row.expires_at < enabled_at):
        return await _settle(db, rule_id, Outcome("missed", "missed", {"expires_at": row.expires_at.isoformat()}))
    # The intent, committed before anything is read from or written to a firewall. The lease lets a later round find a dead run.
    row.expiry_state, row.expiry_attempts = "running", (row.expiry_attempts or 0) + 1
    row.expiry_since = row.expiry_since or now
    row.expiry_next_try = now + RUN_LEASE
    await db.commit()
    audit = _Context()
    comment = await _comment(db, row)
    audit.set("deploy", comment)
    try:
        outcome = await _execute(db, rule_id, audit, comment)
    except Exception as exc:  # noqa: BLE001 - one broken rule must not stop the others; the state below tells what is known
        logger.exception("Rule expiry %s: unexpected error", rule_id)
        outcome = await _after_error(db, rule_id, exc)
    finally:
        audit.reset()
    return await _settle(db, rule_id, outcome)


async def _after_error(db: AsyncSession, rule_id: uuid.UUID, exc: Exception) -> Outcome:
    """An error nobody planned for. If a write may have gone out (an unsettled deployment of the rule) the revert sweeper has it and the
    expiry is ``failed``; otherwise nothing happened and it is tried again."""
    await db.rollback()
    db.expunge_all()
    try:
        rule = await db.get(FirewallRule, rule_id, options=checked_deploy.rule_load_options())
    except Exception:  # noqa: BLE001
        rule = None
    if rule is not None and any(is_unsettled(d) for d in rule.deployments):
        return _failed("write_failed", hosts=_names(d.host for d in rule.deployments if is_unsettled(d) and d.host is not None))
    code, detail = classify_error(exc)
    return _skip(code, **detail)


async def _settle(db: AsyncSession, rule_id: uuid.UUID, outcome: Outcome) -> str:
    """Writes the end of an attempt into the row (and the audit trail) and commits. A skipped expiry is tried again every RETRY_INTERVAL
    until RETRY_LIMIT has passed since the first attempt; then it is ``failed`` and waits for a person (button "try again")."""
    await db.rollback()
    # The row is locked from here to the commit: a person's change of the expiry (route) must not be overwritten by what was decided on the old one.
    row = await db.scalar(select(RuleLifecycle).where(RuleLifecycle.rule_id == rule_id).with_for_update().execution_options(populate_existing=True))
    if row is None or outcome.state == "gone":       # the rule was deleted meanwhile (the row goes with it)
        await db.commit()
        return "gone"
    if outcome.state == "missed" and (row.expiry_state not in ("scheduled", "skipped") or row.expires_at is None
                                      or row.expires_at.isoformat() != outcome.detail.get("expires_at")):
        current = row.expiry_state          # nothing is running here (the lease of this attempt was never taken): the expiry was moved or retried meanwhile
        await db.commit()
        return current
    now = _now()
    state, detail = outcome.state, dict(outcome.detail)
    if state == "skipped" and now - (row.expiry_since or now) >= RETRY_LIMIT:
        state, detail = "failed", {**detail, "gave_up": True}
    previous = (row.expiry_detail or {}).get("code") if row.expiry_state in ("running", "skipped") else None
    row.expiry_state = state
    row.expiry_detail = {**({"code": outcome.code} if outcome.code else {}), **detail} or None
    row.expiry_next_try = now + RETRY_INTERVAL if state == "skipped" else None
    action = {"done": "expiry_done", "skipped": "expiry_skipped", "failed": "expiry_failed", "missed": "expiry_missed"}[state]
    if state != "skipped" or previous != outcome.code:     # a skip that repeats every 15 minutes is written once
        rule = await db.get(FirewallRule, rule_id)
        audit = _Context()
        audit.set("expiry", comment=None)
        try:
            db.add(audit_service.make_event(kind="rule_lifecycle", action=action, status="success" if state in ("done", "skipped") else "error",
                                            entity_id=str(rule_id), entity_name=rule.description if rule else None,
                                            details={**(row.expiry_detail or {}), "attempts": row.expiry_attempts,
                                                     "expires_at": row.expires_at.isoformat() if row.expires_at else None}))
        finally:
            audit.reset()
    await db.commit()
    return state


async def _execute(db: AsyncSession, rule_id: uuid.UUID, audit: _Context, comment: str) -> Outcome:
    db.expunge_all()
    try:
        rule = await checked_deploy.load_rule(db, rule_id)
    except HTTPException:
        return Outcome("gone")
    early = await _preconditions(db, rule)
    if early is not None:
        await db.rollback()
        return early
    # The draft first (the same revision a person's edit leaves), then the guard on exactly what the deploy will see, then the one checked
    # deploy. Nothing is committed before the push's own intent record, so a refusal on the way is undone by a rollback and leaves neither
    # a changed draft nor a revision behind.
    if not await db.scalar(select(RuleRevision.id).where(RuleRevision.rule_id == rule_id).limit(1)):
        policy_service.revision(db, rule, "Vor erster Bearbeitung")
    rule.enabled = False
    rule.updated_at = _now()
    policy_service.revision(db, rule, REVISION_NOTE)
    try:
        blocked = await _guard(db, rule, [h for h in policy_service.effective_hosts(rule) if h.enabled])
    except Exception as exc:  # noqa: BLE001 - whatever stops the read stops the write
        await db.rollback()
        code, detail = classify_error(exc)
        return _skip(code, **detail)
    if blocked is not None:
        await db.rollback()
        return blocked
    try:
        done = await rule_deploy_entry.deploy_checked(db, rule_id, None, False, comment, strict_guard=True, origin="job")
    except Exception as exc:  # noqa: BLE001
        outcome = await _after_error(db, rule_id, exc)
        return outcome
    pushed_ids = {h.id for h in done.hosts}
    bad = [d for d in done.entity.deployments if d.host_id in pushed_ids and d.status not in ("pending", "success")]
    if bad:
        # A write went wrong. No new attempt (a firewall that answers with errors must not be hit every 15 minutes); whatever is armed is
        # taken back by the normal revert sweeper.
        return _failed("write_failed", hosts=_names(d.host for d in bad if d.host is not None))
    row = await db.get(RuleLifecycle, rule_id, populate_existing=True)
    if row is None:
        return Outcome("gone")
    row.expiry_state, row.expiry_next_try = "verifying", _now() + VERIFY_LEASE
    await db.commit()
    return await _verify_and_confirm(db, rule_id, pushed_ids, audit, wait=True, comment=comment)


async def _preconditions(db: AsyncSession, rule: FirewallRule) -> Outcome | None:
    """B4.3, read only. ``None``: go on. Anything else is the end of this attempt (and for ``done`` the rule needs no firewall write)."""
    deployments = list(rule.deployments)
    if any(is_unsettled(d) for d in deployments):
        return _skip("open_deployment", hosts=_names(d.host for d in deployments if is_unsettled(d) and d.host is not None))
    deployed = [d for d in deployments if d.opnsense_rule_uuid]
    if not deployed:
        # Never on a firewall: only the draft has to change, there is nothing to write.
        if rule.enabled:
            if not await db.scalar(select(RuleRevision.id).where(RuleRevision.rule_id == rule.id).limit(1)):
                policy_service.revision(db, rule, "Vor erster Bearbeitung")
            rule.enabled, rule.updated_at = False, _now()
            policy_service.revision(db, rule, REVISION_NOTE)
            await db.commit()
        return Outcome("done", "never_deployed")
    targets = policy_service.effective_hosts(rule)
    target_ids = {h.id for h in targets}
    retained = [d for d in deployed if d.host_id not in target_ids and (d.last_payload or {}).get("enabled") != "0"]
    if retained:
        return _skip("retained_target", hosts=_names(d.host for d in retained if d.host is not None))
    plan = policy_service.preview(rule)
    missing = [r["host_name"] for r in plan["hosts"] if r["action"] == "missing_variable"]
    if missing:
        return _skip("missing_variable", hosts=sorted(missing))
    changing = [r for r in plan["hosts"] if r["action"] in ("create", "update")]
    # An unreviewed draft must not ride along with the switch-off: only the switch itself may differ from what is on the firewalls.
    differing = [r["host_name"] for r in changing
                 if rule.enabled or r["action"] == "create" or {c["field"] for c in r["changes"]} - {"enabled"}]
    if differing:
        return _skip("draft_differs", hosts=sorted(differing))
    still_active = _still_active_on_disabled(rule)
    if not rule.enabled and not changing:
        # Switched off in the draft and on every firewall it is deployed to. (A disabled firewall cannot be written to: said, not failed.)
        return Outcome("done", "already_disabled" if not still_active else "disabled_host", {"hosts": still_active} if still_active else {})
    enabled_targets = [h for h in targets if h.enabled]
    if not enabled_targets:
        return _skip("unreachable", hosts=_names(targets))
    try:
        await ensure_no_maintenance(db, enabled_targets)
    except HTTPException as exc:
        code, detail = classify_error(exc)
        return _skip(code, **detail)
    # A node in a CARP maintenance window is deliberately demoted (B4.6): the switch-off waits until it is back.
    for host in enabled_targets:
        for node in await peers(db, host):
            if await carp_maintenance_window_service.active_window(db, node.id) is not None:
                return _skip("maintenance", hosts=[node.name])
    return None


async def _guard(db: AsyncSession, rule: FirewallRule, targets: list[OpnsenseHost]) -> Outcome | None:
    """The management-path guard on the SWITCHED-OFF rule (``rule.enabled`` is already false in this transaction), fresh from the firewalls
    and strict: a sure finding and a doubtful answer both skip, and so does a firewall that cannot be read (the normal check lets that pass
    because a person is there to look). Nothing is acknowledged, ever. ``deploy_checked`` asks again right before the push; this one is what
    tells the reason."""
    hosts = await role_targets(rule_payload, rule, targets)
    with rule_management_guard_service.without_reorder():      # as the push below: the job never re-orders
        guard = await rule_management_guard_service.check_rule(db, rule, hosts, fresh=True)
    unreadable = [h["host_name"] for h in guard.get("hosts", []) if h.get("status") == "unavailable"]
    if unreadable:
        return _skip("unreachable", hosts=sorted(unreadable))
    risky = management_guard.risky_hosts(guard, strict=True)
    if risky:
        findings = management_guard.acknowledged_findings(guard, strict=True)[:8]
        return _skip("management_path", hosts=sorted(h["host_name"] for h in risky), findings=findings)
    return None


async def _verify_and_confirm(db: AsyncSession, rule_id: uuid.UUID, host_ids: set[uuid.UUID] | None, audit: _Context, *, wait: bool,
                              comment: str = COMMENT) -> Outcome:
    """The machine check that replaces the person's "I still have access": every firewall the rule was switched off on answers, and
    its own copy says ``enabled = 0``. Only then is the window closed. ``host_ids`` None: every enabled firewall the rule is deployed to."""
    if wait and VERIFY_WAIT_SECONDS > 0:
        await asyncio.sleep(VERIFY_WAIT_SECONDS)
    db.expunge_all()
    try:
        rule = await checked_deploy.load_rule(db, rule_id)
    except HTTPException:
        return Outcome("gone")
    wanted = [d for d in rule.deployments if d.opnsense_rule_uuid and d.host is not None and d.host.enabled
              and (host_ids is None or d.host_id in host_ids)]
    pending = [d for d in wanted if d.status == "pending"]
    bad = [d.host for d in wanted if d.status not in ("pending", "success")]
    now = _now()
    bad += [d.host for d in pending if d.revert_deadline is None or d.revert_deadline <= now + VERIFY_MARGIN]
    for deployment in wanted:
        try:
            live = await opnsense_client.get_rule(deployment.host, deployment.opnsense_rule_uuid)
        except OpnsenseAPIError:
            bad.append(deployment.host)
            continue
        if str(live.get("enabled")).strip().lower() not in ("0", "false", "no", "off"):
            bad.append(deployment.host)
    if bad or not wanted:
        names = _names(bad)           # before the rollback: it expires the objects
        await db.rollback()
        return _failed("verify_failed", hosts=names)
    if pending:
        # The reads above took their time one after the other: look at the windows again, with the rows locked, so none can close between the
        # look and the confirmation. ``confirm_rule`` confirms only the windows still open - ALL of them must be, or nothing is (no mixed
        # state across the firewalls).
        names = _names(d.host for d in pending)
        locked = list((await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id, RuleDeployment.status == "pending")
                                        .with_for_update().execution_options(populate_existing=True))).all())
        closing = {d.id for d in locked if d.revert_deadline is None or d.revert_deadline <= _now() + VERIFY_MARGIN}
        if closing or not {d.id for d in pending} <= {d.id for d in locked}:
            await db.rollback()
            return _failed("verify_failed", hosts=names)
        audit.set("confirm", comment)
        confirmed = await confirm_rule(db, rule)
        if {d.id for d in confirmed} != {d.id for d in pending}:     # the window closed under our hands: the sweeper has it
            return _failed("verify_failed", hosts=names)
    # A firewall that is switched off in OPNexus cannot be written to: if the rule is still active there, the expiry is done but not everywhere.
    inactive = _still_active_on_disabled(rule)
    return Outcome("done", "disabled_host", {"hosts": inactive}) if inactive else Outcome("done")


# ── What a dead process left behind ──────────────────────────────────────────────────────────────────────────────────────────

async def _recover(db: AsyncSession) -> dict[str, int]:
    """Rows still ``running``/``verifying`` after their lease: the process that worked on them is gone (a restart, a failover). What is
    on the firewalls decides, never a guess: a change that is still armed and switched off is verified and confirmed as usual; a change
    that can no longer be confirmed is ``failed`` (the revert sweeper has it); nothing written yet means the attempt starts again (bounded:
    ``_restart``). ``verifying`` without an open deployment is always ``failed``: the push was out, and whatever closed the window (the
    sweeper is quicker than the lease) must not be answered by a second write."""
    counts: dict[str, int] = {}
    now = _now()
    ids = list((await db.scalars(select(RuleLifecycle.rule_id).where(
        RuleLifecycle.expiry_state.in_(ACTIVE_STATES), or_(RuleLifecycle.expiry_next_try.is_(None), RuleLifecycle.expiry_next_try <= now)))).all())
    await db.commit()
    for rule_id in ids:
        row = await db.scalar(select(RuleLifecycle).where(
            RuleLifecycle.rule_id == rule_id, RuleLifecycle.expiry_state.in_(ACTIVE_STATES),
            or_(RuleLifecycle.expiry_next_try.is_(None), RuleLifecycle.expiry_next_try <= _now()))
            .with_for_update(skip_locked=True).execution_options(populate_existing=True))
        if row is None:
            await db.commit()
            continue
        audit = _Context()
        comment = await _comment(db, row)
        audit.set("deploy", comment)
        row.expiry_next_try = _now() + RUN_LEASE      # the lease is renewed BEFORE the lock goes (the commit in ``_resume``): nobody else takes the row meanwhile
        try:
            outcome = await _resume(db, row, audit, comment)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Rule expiry %s: recovery failed", rule_id)
            outcome = await _after_error(db, rule_id, exc)
        finally:
            audit.reset()
        if outcome is None:                      # nothing was written: due again at once - but not for ever
            state = await _restart(db, rule_id)
        else:
            state = await _settle(db, rule_id, outcome)
        counts[state] = counts.get(state, 0) + 1
    return counts


async def _restart(db: AsyncSession, rule_id: uuid.UUID) -> str:
    """A dead run that wrote nothing starts again at once. The limits of a skipped expiry hold here too: past RETRY_LIMIT since the first
    attempt, or after MAX_RESTARTS dead runs in a row (kept in the detail; every outcome of a run that finished replaces it), it is ``failed``."""
    await db.rollback()
    row = await db.scalar(select(RuleLifecycle).where(RuleLifecycle.rule_id == rule_id).with_for_update().execution_options(populate_existing=True))
    if row is None:
        await db.commit()
        return "gone"
    now = _now()
    detail = dict(row.expiry_detail) if isinstance(row.expiry_detail, dict) else {}
    restarts = int(detail.get("restarts") or 0) + 1
    if now - (row.expiry_since or now) >= RETRY_LIMIT:
        return await _settle(db, rule_id, _failed("interrupted", gave_up=True))
    if restarts > MAX_RESTARTS:
        return await _settle(db, rule_id, _failed("interrupted", restarts=restarts))
    row.expiry_state, row.expiry_next_try, row.expiry_detail = "scheduled", now, {**detail, "restarts": restarts}
    await db.commit()
    return "scheduled"


async def _resume(db: AsyncSession, row: RuleLifecycle, audit: _Context, comment: str) -> Outcome | None:
    rule_id, state, since = row.rule_id, row.expiry_state, row.expiry_since
    await db.commit()
    db.expunge_all()
    try:
        rule = await checked_deploy.load_rule(db, rule_id)
    except HTTPException:
        return Outcome("gone")
    deployments = [d for d in rule.deployments if d.opnsense_rule_uuid or is_unsettled(d)]
    unsettled = [d for d in deployments if is_unsettled(d)]
    now = _now()
    if unsettled:
        switched_off = all(d.status == "pending" and (d.last_payload or {}).get("enabled") == "0"
                           and d.revert_deadline is not None and d.revert_deadline > now + VERIFY_MARGIN for d in unsettled)
        if not switched_off:
            # Window gone, or the write was never certain: the revert sweeper takes it back; nobody confirms what cannot be proven.
            return _failed("interrupted", hosts=_names(d.host for d in unsettled if d.host is not None))
        return await _verify_and_confirm(db, rule_id, None, audit, wait=False, comment=comment)
    live = [d for d in deployments if d.host is not None and d.host.enabled]       # a firewall that is switched off in OPNexus cannot have been written to
    if not rule.enabled and live and all(d.status == "success" and (d.last_payload or {}).get("enabled") == "0" for d in live):
        inactive = _still_active_on_disabled(rule)
        return Outcome("done", "disabled_host", {"hosts": inactive}) if inactive else Outcome("done")      # written AND confirmed before the process died
    # Nothing is open any more. ``verifying`` is committed only after the push: the change WAS written, and the normal revert sweeper took
    # it back before this round came (the lease of 2 minutes is longer than the smallest window plus the sweeper's beat). Never write again:
    # this ends the attempt (B4.4 step 5). The same for ``running`` when a deployment of this very expiry was reverted.
    reverted = [d for d in rule.deployments if d.status == "reverted" and since is not None and d.deployed_at >= since]
    if state == "verifying" or reverted:
        return _failed("interrupted", hosts=_names(d.host for d in (reverted or rule.deployments) if d.host is not None))
    return None
