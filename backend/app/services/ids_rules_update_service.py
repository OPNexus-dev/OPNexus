"""Load the rules of one firewall now (1.47 B-3b, design 3.10): "Load rules now" and "Load rules on {partner}".

``ids/service/updateRules`` downloads the rule sets and applies them. It needs internet and DNS on the firewall and takes minutes. A rule update is never undoable (the old files
are overwritten), so there is nothing to roll back; instead the same observation as after a roll-out runs ONCE afterwards (API reachable, Suricata running, no error line in its
log, gateways, the probes of the profile) and the answer says whether the firewall is fine. A bad result is reported, never reverted by itself: the person is pointed to the
previous revision of the profile (a drop policy that is too eager, for example).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.errors import ErrorCode, api_error
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.services import audit_service, ids_observe_service as observe, ids_client, ids_profile_deploy_service as deploy, ids_write_client
from app.services.deploy_lease import resource_lease
from app.services.host_maintenance_service import ensure_no_maintenance
from app.services.opnsense_client import OpnsenseAPIError


async def rules_update(db: AsyncSession, host: OpnsenseHost) -> dict:
    await ensure_no_maintenance(db, [host])
    async with resource_lease("ids", host.id, ErrorCode.IDS_OPEN_DEPLOYMENT):
        dep = await db.scalar(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == host.id))
        if deploy.is_open(dep):
            raise api_error(409, ErrorCode.IDS_OPEN_DEPLOYMENT)           # a roll-out is being watched: the update would blur what the observation sees
        profile = await db.get(IdsProfile, dep.profile_id) if dep is not None else None
        started = datetime.now(timezone.utc) - timedelta(seconds=5)
        gateways = await deploy._gateways_down(host)
        log_seen = await ids_client.log_marker(host)
        system_seen = await ids_client.system_log_marker(host)
        stamps_before = await _rule_stamps(host)
        count_before = await _rule_count(host)
        try:
            await ids_write_client.update_rules(host)
        except OpnsenseAPIError as exc:
            await audit_service.persist(kind="ids_profile", action="rules_update", status="failed", entity_id=str(host.id), entity_name=host.name, host_id=str(host.id), host_name=host.name,
                                        message=_reason(exc))
            raise api_error(502, ErrorCode.IDS_RULES_UPDATE_FAILED, host=host.name, reason=_reason(exc)) from exc
        stamps_after = await _rule_stamps(host)
        count_after = await _rule_count(host)
        system_lines, same_version = await _new_system_lines(host, system_seen)
        log_lines = await _new_download_lines(host, log_seen) + system_lines
        base = {"seconds": 0, "failures": observe.API_FAILURES_LIMIT - 1, "started_at": started.isoformat(), "gateways_down": gateways, "log_seen": log_seen, "probes_before": []}
        results = await observe.collect(host, base, profile, since=started)
        expect = bool((dep.last_payload or {}).get("enabled", True)) if dep is not None else True
        new = observe.decide(base, results, datetime.now(timezone.utc), expect_running=expect)
        ok = new["state"] != "failed"
    # `ids update` answers OK although the download servers were not reached (it keeps the old files): when no rule set file of the firewall changed, the answer is
    # "unverified" (the rules may simply be current) and says so, instead of "passed" (live test D2)
    # The time of a file has the resolution of a minute, so a second download inside the same minute shows no change there: the rows as a whole (size, version, hash when
    # the firewall offers them), the number of enabled rules and the download lines the update wrote to the log count as well (live test D3)
    comparable = bool(stamps_before and stamps_after)
    downloaded = None if not comparable else (stamps_before != stamps_after or (count_before is not None and count_after is not None and count_before != count_after) or log_lines > 0)
    state = "failed" if not ok else ("unverified" if downloaded is False else "passed")
    # the firewall says itself that it has the rules ("download skipped <file>, same version"): then "already current" is what it reported, not a guess
    already_current = state == "unverified" and same_version > 0
    await audit_service.persist(kind="ids_profile", action="rules_update", status="success" if ok else "failed", entity_id=str(host.id), entity_name=host.name,
                                host_id=str(host.id), host_name=host.name, details={"state": state, "reason": new.get("reason"), "downloaded": downloaded, "already_current": already_current})
    return {"host_id": str(host.id), "host_name": host.name, "ok": ok, "state": state, "reason": new.get("reason"), "detail": new.get("detail"), "downloaded": downloaded,
            "already_current": already_current, "suggest_previous_revision": (not ok) and profile is not None}


def _reason(exc: OpnsenseAPIError) -> str:
    """The reason of a failed download as one sentence in the language of the server texts (the write client's own labels are English fragments inside German text)."""
    text = str(exc)
    prefix = "IDS: download rules"
    if text.startswith(prefix):
        rest = text[len(prefix):]
        if rest.startswith(": "):                                  # "<label>: no usable confirmation" (an empty answer)
            return "Die Firewall hat keine auswertbare Antwort auf das Laden der Regeln geliefert"
        parts = text.split(": ", 2)                                # "<label> not confirmed by the firewall: <what it said>"
        if len(parts) == 3:
            return f"Die Firewall hat das Laden der Regeln nicht bestätigt: {parts[2]}"[:200]
    return text[:200]


async def _rule_stamps(host: OpnsenseHost) -> dict[str, str] | None:
    """The time each enabled rule set file was written (``modified_local``), or None when the list cannot be read."""
    try:
        data = await ids_client.read_rulesets(host)
    except OpnsenseAPIError:
        return None
    rows = (data or {}).get("rows")
    if not isinstance(rows, list):
        return None
    return {str(r.get("filename")): json.dumps({k: v for k, v in r.items() if k not in ("uuid", "enabled", "description", "documentation_url")}, sort_keys=True, default=str)
            for r in rows if isinstance(r, dict) and str(r.get("enabled")) == "1"}


async def _rule_count(host: OpnsenseHost) -> int | None:
    try:
        total = (await ids_client.count_enabled_rules(host) or {}).get("total")
        return int(total) if total is not None else None
    except (OpnsenseAPIError, ValueError, TypeError):
        return None


async def _new_system_lines(host: OpnsenseHost, seen: list[str]) -> tuple[int, int]:
    """(`download completed` lines, `same version` lines) the rule updater added to the system log since ``seen``. It writes one `download completed` per source, also for
    files that did not change, and `download skipped <file>, same version` for a file it already holds in that version."""
    try:
        rows = (await ids_client.read_system_log(host) or {}).get("rows") or []
    except OpnsenseAPIError:
        return 0, 0
    known = set(seen)
    new = [str(row.get("line") or row.get("message") or "").lower() for row in rows if isinstance(row, dict) and ids_client.log_key(row) not in known]
    return sum(1 for line in new if "download completed" in line), sum(1 for line in new if "same version" in line)


async def _new_download_lines(host: OpnsenseHost, seen: list[str]) -> int:
    """How many lines the update added to the Suricata log that speak of a download (not of an error)."""
    try:
        rows = (await ids_client.read_log(host, "", 50) or {}).get("rows") or []
    except OpnsenseAPIError:
        return 0
    known = set(seen)
    count = 0
    for row in rows:
        if not isinstance(row, dict) or ids_client.log_key(row) in known:
            continue
        line = str(row.get("line") or row.get("message") or "").lower()
        if ("download" in line or "fetch" in line) and "error" not in line and "fail" not in line:
            count += 1
    return count
