"""Draft / preview / state of IDS/IPS profiles (1.47 B-3) - the shape of npt_policy_service.py.

The preview reads the database only. It answers codes with parameters (``{"code", "params"}``); what needs the firewall (does it offer the rule set, is the interface there,
is IPS on the management path) is the read-only target check (ids_profile_service.py) and is NOT part of the token."""
import hashlib
import json

from app.models.ids_profile import IdsProfileRevision
from app.services import ids_download_plan, variables_service
from app.services.ids_profile_deploy_service import _build_payload, is_open
from app.services.policy_service import effective_hosts

PROFILE_FIELDS = ("name", "description", "enabled", "mode", "ips_engine", "interfaces", "promisc", "homenet", "mpm_algo", "detect_profile", "logging", "rulesets",
                  "policies", "user_rules", "overrides", "probes", "observe_seconds", "schedule", "waves")


def snapshot(profile):
    return {
        **{key: getattr(profile, key) for key in PROFILE_FIELDS},
        "target_host_ids": sorted(str(h.id) for h in profile.targets),
        "target_group_ids": sorted(str(g.id) for g in profile.groups),
    }


def revision(db, profile, note):
    db.add(IdsProfileRevision(profile_id=profile.id, note=note, snapshot=snapshot(profile)))


def _warn(code: str, **params) -> dict:
    return {"code": code, "params": params}


def _changes(before: dict | None, after: dict) -> list[dict]:
    return [{"field": k, "before": (before or {}).get(k), "after": v} for k, v in after.items() if (before or {}).get(k) != v]


def preview(profile):
    deployments = {d.host_id: d for d in profile.deployments}
    hosts = effective_hosts(profile)
    blocked = any(is_open(d) for d in profile.deployments)
    rows = []
    for host in hosts:
        dep = deployments.get(host.id)
        try:
            payload = _build_payload(profile, host)
        except variables_service.MissingVariables as exc:
            rows.append(variables_service.preview_row_missing(host, exc.missing[host.name], dep))
            continue
        before = dep.last_payload if dep else None
        action = "create" if not dep else "update"
        if before == payload and dep and dep.status in ("success", "reverted"):
            action = "unchanged"
        if not host.enabled:
            action = "disabled"
        rows.append({"host_id": str(host.id), "host_name": host.name, "action": action, "status": dep.status if dep else None, "message": dep.message if dep else None,
                     "observe_state": (dep.observe or {}).get("state") if dep else None,
                     "can_remove": bool(dep and not is_open(dep) and host.enabled and not blocked),
                     "can_retry_rollback": bool(dep and dep.status == "revert_failed" and host.enabled),
                     "changes": _changes(before, payload)})
    target_ids = {h.id for h in hosts}
    for dep in profile.deployments:
        if dep.host_id not in target_ids:
            rows.append({"host_id": str(dep.host_id), "host_name": dep.host.name, "action": "retained", "status": dep.status, "message": dep.message,
                         "observe_state": (dep.observe or {}).get("state"), "can_remove": bool(not is_open(dep) and dep.host.enabled and not blocked),
                         "can_retry_rollback": bool(dep.status == "revert_failed" and dep.host.enabled), "changes": []})
    warnings = []
    if blocked:
        warnings.append(_warn("blocked_open"))
    for action, code in (("retained", "retained"), ("missing_variable", "missing_variable"), ("not_applicable", "not_applicable"), ("disabled", "disabled_hosts")):
        if any(r["action"] == action for r in rows):
            warnings.append(_warn(code))
    if any(d.status == "error" for d in profile.deployments):
        warnings.append(_warn("previous_error"))
    if profile.mode == "ips" and profile.enabled:
        warnings.append(_warn("ips_mode"))
    if profile.deployments and (ids_download_plan.managed(profile.schedule) or profile.token_set or profile.rulesets):
        warnings.append(_warn("removal_leftovers"))          # what the firewall's API cannot take away again (live test D2)
    state = {"snapshot": snapshot(profile), "rows": rows,
             "hosts": [(str(h.id), h.base_url, h.enabled, h.verify_tls) for h in hosts],
             "deployments": sorted([(str(d.host_id), d.status, d.last_payload, d.previous_payload, d.item_uuids, d.host.base_url, d.host.enabled, d.host.verify_tls)
                                    for d in profile.deployments], key=lambda row: row[0])}
    token = hashlib.sha256(json.dumps(state, sort_keys=True, default=str).encode()).hexdigest()
    return {"token": token, "hosts": rows, "warnings": warnings,
            "can_deploy": not blocked and not any(r["action"] == "missing_variable" for r in rows) and any(r["action"] in ("create", "update") for r in rows)}


def workflow(profile, deployments):
    hosts = effective_hosts(profile)
    active = [h for h in hosts if h.enabled]
    by_host = {d.host_id: d for d in deployments}
    target_ids = {h.id for h in hosts}
    counts = {
        "targets": len(hosts),
        "active_targets": len(active),
        "changes": sum(1 for h in active if not variables_service.is_skipped(_build_payload, profile, h)
                       and (h.id not in by_host or by_host[h.id].last_payload != variables_service.payload_or_none(_build_payload, profile, h))),
        "pending": sum(d.status == "pending" for d in deployments),
        "errors": sum(d.status in ("error", "revert_failed") for d in deployments),
        "retained": sum(d.host_id not in target_ids for d in deployments),
    }
    if counts["errors"]:
        state = "attention"
    elif counts["pending"]:
        state = "pending"
    elif counts["retained"]:
        state = "cleanup"
    elif not hosts:
        state = "unassigned"
    elif not active:
        state = "disabled"
    elif counts["changes"]:
        state = "draft"
    else:
        state = "synced"
    return state, counts
