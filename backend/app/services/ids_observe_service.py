"""The check after an IDS/IPS rollout (1.47 B-3, S7): does the firewall still work with the new settings?

``observe_step`` runs every 10 s on the leader for every deployment whose ``observe.state`` is ``running`` (the sweep loop of main.py). It asks the firewall (read only):

* is the API reachable (``ids/service/status``),
* does Suricata run (it may need up to 90 s to start; IPS with many rules longer than IDS),
* does the Suricata log show an error or "no rules were loaded" since the start,
* did a gateway go down that was up before the rollout,
* do the probes of the profile still pass (ping / TCP from the firewall) that passed before.

``decide`` is the pure rule: three failed API probes in a row are an immediate failure (a firewall that stops answering after an IPS switch cannot be waited for),
any other finding fails the check, and only after ``seconds`` without a finding and with Suricata running (or not expected to run) the check has ``passed``. A
failed check reverts the rollout at once, a passed one allows the confirmation (``confirm`` is refused before). The way back never depends on this check.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime_settings
from app.errors import ErrorCode
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.services import ids_client, ids_profile_deploy_service as deploy
from app.services import rollout_health
from app.services.deploy_lease import resource_lease
from app.services.opnsense_client import OpnsenseAPIError

START_GRACE_SECONDS = 90
API_FAILURES_LIMIT = 3
BAD_LOG = ("no rules were loaded", "no rules loaded")
BAD_SEVERITY = ("error", "critical", "alert", "emergency")


_ERROR_COUNTER = re.compile(r"\berrors?\b\s*[:=]?\s*(\d+)", re.IGNORECASE)


def is_bad_log_row(row: dict) -> str | None:
    """The line of a Suricata log row when it is a real problem, else ``None``. The statistics line the engine writes at every stop
    (``Treated: Pkts 0, Bytes 0, Errors 0``) holds the word "error" and can arrive with an error severity, but ``Errors 0`` means no error: only a counter above 0,
    a marker of a bad start or an error-level line without such a zero counter count (RV33)."""
    line = str(row.get("line") or row.get("message") or "")[:200]
    lowered = line.lower()
    if any(marker in lowered for marker in BAD_LOG):
        return line
    counters = [int(n) for n in _ERROR_COUNTER.findall(line)]
    if any(n > 0 for n in counters):
        return line
    if str(row.get("severity", "")).lower() in BAD_SEVERITY:
        if counters and "error" not in _ERROR_COUNTER.sub("", lowered):         # only the zero counter named an error: a statistics line, not a problem
            return None
        return line
    return None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(text) -> datetime | None:
    try:
        return datetime.fromisoformat(str(text))
    except ValueError:
        return None


def decide(observe: dict, results: dict, now: datetime, *, expect_running: bool = True) -> dict:
    """The new ``observe`` after one round of probes. ``results``: ``api`` (bool), ``running`` (bool or None = not readable), ``log_error`` (str or None),
    ``gateways_down`` (list of names that went down), ``probes`` (list of failed probe keys)."""
    started = _parse(observe.get("started_at")) or now
    elapsed = (now - started).total_seconds()
    failures = 0 if results.get("api") else int(observe.get("failures") or 0) + 1
    out = {**observe, "failures": failures, "checked_at": now.isoformat(), "elapsed": int(elapsed)}
    reason = None
    if not results.get("api"):
        if failures >= API_FAILURES_LIMIT:
            reason = "api_unreachable"
    else:
        if results.get("running") is False and expect_running and elapsed > START_GRACE_SECONDS:
            reason = "suricata_not_running"
        elif results.get("log_error"):
            reason = "log_error"
        elif results.get("gateways_down"):
            reason = "gateway_down"
        elif results.get("probes"):
            reason = "probe_failed"
    if reason:
        out.update(state="failed", reason=reason, detail=_detail(results))
        return out
    running_ok = results.get("running") is True or not expect_running
    if elapsed >= int(observe.get("seconds") or 0) and results.get("api") and running_ok:
        out.update(state="passed", reason=None)
        return out
    out["state"] = "running"
    return out


def _detail(results: dict) -> str:
    parts = []
    for key in ("log_error", "gateways_down", "probes"):
        value = results.get(key)
        if value:
            parts.append(f"{key}: {value if isinstance(value, str) else ', '.join(map(str, value))}")
    return "; ".join(parts)[:300]


async def collect(host: OpnsenseHost, observe: dict, profile: IdsProfile | None, *, since: datetime | None) -> dict:
    """One round of probes, read only. Every probe that cannot be read is simply left out (``None``), never counted as a finding, except the API probe itself."""
    results: dict = {"api": True, "running": None, "log_error": None, "gateways_down": [], "probes": []}
    try:
        status = await ids_client.service_status(host)
        results["running"] = str((status or {}).get("status", "")).lower() == "running"
    except OpnsenseAPIError:
        results["api"] = False
        return results
    try:
        log = await ids_client.read_log(host, "", 50)
        seen = set(observe.get("log_seen") or [])
        for row in (log or {}).get("rows") or []:
            if ids_client.log_key(row) in seen:                  # already in the log when this roll-out began (the firewall's timestamps carry no zone: a marker, not the clock)
                continue
            stamp = _parse(row.get("timestamp"))
            if stamp is not None and since is not None and stamp.tzinfo is not None and stamp < since:
                continue
            bad = is_bad_log_row(row)
            if bad is not None:
                results["log_error"] = bad
                break
    except OpnsenseAPIError:
        pass
    before = observe.get("gateways_down")
    if before is not None:
        now_down = await deploy._gateways_down(host)
        if now_down is not None:
            results["gateways_down"] = sorted(set(now_down) - set(before))
    if profile is not None and profile.probes:
        probes = await rollout_health.run_probes(host, list(profile.probes))
        was = {p["key"]: p["ok"] for p in observe.get("probes_before") or []}
        results["probes"] = [p["key"] for p in probes if not p["ok"] and was.get(p["key"], True)]
    return results


async def observe_step(db: AsyncSession, deployment: IdsProfileDeployment) -> str:
    """One round for one deployment; returns the new state. On ``failed`` the rollout is reverted here.

    The probes are slow and run without a lock. What they found is only applied under the ``ids`` lease of the firewall (the one revert-now, undo and deploy take; busy
    means this round is skipped, the next one is in 10 s) and after the row was read AGAIN: a person's revert-now or confirm that ran meanwhile is not overwritten and
    nothing is reverted twice (1.47 review M4)."""
    host = await db.get(OpnsenseHost, deployment.host_id)
    profile = await db.get(IdsProfile, deployment.profile_id)
    observe = dict(deployment.observe or {})
    if host is None or observe.get("state") != "running":
        return observe.get("state", "")
    results = await collect(host, observe, profile, since=_parse(observe.get("started_at")))
    try:
        async with resource_lease("ids", deployment.host_id, ErrorCode.IDS_OPEN_DEPLOYMENT):
            try:
                await db.refresh(deployment)
            except InvalidRequestError:                          # the row is gone (a first rollout that was taken back)
                return ""
            observe = dict(deployment.observe or {})
            if deployment.status != "pending" or observe.get("state") != "running":
                return observe.get("state", "")
            return await _apply(db, deployment, observe, results)
    except HTTPException as exc:
        if exc.status_code != 409:
            raise
        return observe.get("state", "")                          # busy: somebody works on this firewall right now


async def _apply(db: AsyncSession, deployment: IdsProfileDeployment, observe: dict, results: dict) -> str:
    expect_running = bool((deployment.last_payload or {}).get("enabled", True))
    new = decide(observe, results, _now(), expect_running=expect_running)
    deployment.observe = new
    if new["state"] == "passed":
        # the confirmation window starts when the check has passed
        from datetime import timedelta
        deployment.revert_deadline = _now() + timedelta(seconds=runtime_settings.value("ids_confirm_window_seconds"))
    await db.commit()
    if new["state"] == "failed":
        reason = f"Automatic rollback: {new.get('reason') or 'failed'}"[:500]
        deployment.message = reason                      # shows in the audit entry of a first rollout that ends with no row
        await deploy.revert_deployment(db, deployment, reason="observation_failed", detail=str(new.get("reason") or "failed"))
        if deployment not in db.deleted and deployment.status == "reverted":
            deployment.observe = {**(deployment.observe or {}), **{k: new[k] for k in ("state", "reason", "detail", "elapsed", "failures") if k in new}, "reverted": True}
        await db.commit()
    return new["state"]


async def run_pending_observations(db: AsyncSession) -> int:
    """Every deployment whose check is running, one round each. Returns how many were looked at."""
    rows = list((await db.scalars(select(IdsProfileDeployment).where(IdsProfileDeployment.status == "pending"))).all())
    count = 0
    for row in rows:
        if (row.observe or {}).get("state") == "running":
            await observe_step(db, row)
            count += 1
    return count
