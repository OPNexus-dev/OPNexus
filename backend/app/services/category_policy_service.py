"""Draft / preview / push state machine for categories (1.47, B-1a) - the shape of npt_policy_service.py.

The preview reads the database only. It returns CODES with parameters (``{"code", "params"}``) for its warnings: the texts are in the web
interface (``categories.preview.<code>``). What needs the firewall (does a category of that name exist there, rights, HA role) is the read-only
``target-check`` of the router, not part of this token. The action ``create`` means "create it, or take over the category of the same name that is
already there" (the target check says which)."""
import hashlib
import json

from app.models.category import CategoryRevision
from app.services.category_deploy_service import _build_payload
from app.services.policy_service import effective_hosts

CATEGORY_FIELDS = ("name", "color")


def snapshot(category):
    return {
        **{key: getattr(category, key) for key in CATEGORY_FIELDS},
        "target_host_ids": sorted(str(h.id) for h in category.targets),
        "target_group_ids": sorted(str(g.id) for g in category.groups),
    }


def revision(db, category, note):
    db.add(CategoryRevision(category_id=category.id, note=note, snapshot=snapshot(category)))


def _warn(code: str, **params) -> dict:
    return {"code": code, "params": params}


def preview(category):
    deployments = {d.host_id: d for d in category.deployments}
    hosts = effective_hosts(category)
    blocked = any(d.status in ("pending", "revert_failed") for d in category.deployments)
    rows = []
    for host in hosts:
        dep = deployments.get(host.id)
        payload = _build_payload(category, host)
        before = dep.last_payload if dep else None
        action = "create" if not dep or not dep.opnsense_category_uuid else "update"
        if before == payload and dep and dep.status in ("success", "reverted"):
            action = "unchanged"
        if not host.enabled:
            action = "disabled"
        rows.append({"host_id": str(host.id), "host_name": host.name, "action": action,
                     "status": dep.status if dep else None,
                     "message": dep.message if dep else None,
                     "can_remove": False,
                     "can_retry_rollback": bool(dep and dep.status == "revert_failed" and host.enabled),
                     "changes": [{"field": k, "before": (before or {}).get(k), "after": v}
                                 for k, v in payload.items() if k != "auto" and (before or {}).get(k) != v]})
    target_ids = {h.id for h in hosts}
    for dep in category.deployments:
        if dep.host_id not in target_ids:
            rows.append({"host_id": str(dep.host_id), "host_name": dep.host.name,
                         "action": "retained", "status": dep.status, "message": dep.message,
                         "can_remove": bool(not blocked and dep.host.enabled and dep.opnsense_category_uuid),
                         "can_retry_rollback": bool(dep.status == "revert_failed" and dep.host.enabled),
                         "changes": []})
    warnings = []
    if blocked:
        warnings.append(_warn("blocked_open"))
    if any(r["action"] == "retained" for r in rows):
        warnings.append(_warn("retained"))
    if any(r["action"] == "disabled" for r in rows):
        warnings.append(_warn("disabled_hosts"))
    if any(d.status == "error" for d in category.deployments):
        warnings.append(_warn("previous_error"))
    state = {"snapshot": snapshot(category), "rows": rows,
             "hosts": [(str(h.id), h.base_url, h.enabled, h.verify_tls) for h in hosts],
             "deployments": sorted([(str(d.host_id), d.opnsense_category_uuid, d.last_payload, d.previous_payload, d.created_by_opnexus,
                                      d.host.base_url, d.host.enabled, d.host.verify_tls) for d in category.deployments], key=lambda row: row[0])}
    token = hashlib.sha256(json.dumps(state, sort_keys=True, default=str).encode()).hexdigest()
    return {"token": token, "hosts": rows, "warnings": warnings,
            "can_deploy": not blocked and any(r["action"] in ("create", "update") for r in rows)}


def workflow(category, deployments):
    hosts = effective_hosts(category)
    active = [h for h in hosts if h.enabled]
    by_host = {d.host_id: d for d in deployments}
    target_ids = {h.id for h in hosts}
    counts = {
        "targets": len(hosts),
        "active_targets": len(active),
        "changes": sum(1 for h in active if h.id not in by_host or by_host[h.id].last_payload != _build_payload(category, h)),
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
