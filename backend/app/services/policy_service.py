import hashlib
import json

from app.database import write_lock_taken
from app.errors import ErrorCode, api_error
from sqlalchemy import text

from app.models.policy import RuleRevision
from app.services import category_wire, write_lock
from app.services.rule_deploy_service import _build_payload
from app.services import variables_service

RULE_FIELDS = ("description", "interface", "direction", "ipprotocol", "protocol", "action", "source_net", "source_port", "destination_net", "destination_port", "enabled", "log", "placement")


async def policy_lock(db):
    # Serialize management changes and the rollback worker across processes.
    # Held only until commit/rollback; no migration or external lock service.
    if write_lock.held_by_current_task():
        return  # this task already holds the same lock for the session (a parallel push): waiting here would wait for itself
    await db.execute(text("SELECT pg_advisory_xact_lock(728194031)"))
    await write_lock.acquired(db)
    write_lock_taken.set(True)   # from here on this task's further sessions do not use the request pool (see database.py)


async def try_policy_lock(db) -> bool:
    """``policy_lock`` without waiting: False while somebody else holds it (a background loop then tries again later)."""
    if not write_lock.held_by_current_task():
        if not await db.scalar(text("SELECT pg_try_advisory_xact_lock(728194031)")):
            return False
        await write_lock.acquired(db)
        write_lock_taken.set(True)
    return True


def effective_hosts(rule):
    hosts = {h.id: h for h in rule.targets}
    for group in rule.groups:
        hosts.update({h.id: h for h in group.hosts})
    # Alias/NAT resources can additionally target one node in the separate
    # policy hierarchy. Routers hydrate this transient collection from the
    # complete descendant tree before preview/workflow/deploy.
    hosts.update({h.id: h for h in getattr(rule, "_policy_hierarchy_hosts", [])})
    return sorted(hosts.values(), key=lambda h: (h.name, str(h.id)))


def snapshot(rule):
    return {
        **{key: getattr(rule, key) for key in RULE_FIELDS},
        "target_host_ids": sorted(str(h.id) for h in rule.targets),
        "target_group_ids": sorted(str(g.id) for g in rule.groups),
        **category_wire.snapshot_part(rule),
    }


def revision(db, rule, note):
    db.add(RuleRevision(rule_id=rule.id, note=note, snapshot=snapshot(rule)))


def ensure_editable(rule):
    if any(d.status in ("pending", "revert_failed") for d in rule.deployments):
        raise api_error(409, ErrorCode.OPEN_DEPLOYMENT_DRAFT_UNCHANGED)


def preview(rule):
    deployments = {d.host_id: d for d in rule.deployments}
    hosts = effective_hosts(rule)
    blocked = any(d.status in ("pending", "revert_failed") for d in rule.deployments)
    rows = []
    for host in hosts:
        dep = deployments.get(host.id)
        try:
            payload = _build_payload(rule, host)
        except variables_service.MissingVariables as exc:
            rows.append(variables_service.preview_row_missing(host, exc.missing[host.name], dep))
            continue
        before = dep.last_payload if dep else None
        action = "create" if not dep or not dep.opnsense_rule_uuid else "update"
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
                                 for k, v in payload.items() if (before or {}).get(k) != v]})
    target_ids = {h.id for h in hosts}
    for dep in rule.deployments:
        if dep.host_id not in target_ids:
            rows.append({"host_id": str(dep.host_id), "host_name": dep.host.name,
                         "action": "retained", "status": dep.status, "message": dep.message,
                         "can_remove": bool(not blocked and dep.host.enabled and dep.opnsense_rule_uuid),
                         "can_retry_rollback": bool(dep.status == "revert_failed" and dep.host.enabled),
                         "changes": []})
    warnings = []
    if blocked:
        warnings.append("Offene Bestätigung oder fehlgeschlagener Rollback: Ausrollen gesperrt.")
    if any(r["action"] == "retained" for r in rows):
        warnings.append("Frühere Ziele behalten ihre Regel, bis du sie hier gezielt entfernst. Diese Löschung hat keinen automatischen Rollback.")
    if any(r["action"] == "missing_variable" for r in rows):
        warnings.append("Für mindestens einen Ziel-Host fehlt der Wert einer Variable ({{NAME}}). Erst auf der Host-Seite unter „Variablen“ eintragen.")
    if any(r["action"] == "not_applicable" for r in rows):
        warnings.append("Auf mindestens einem Ziel ist die Schnittstellen-Rolle nicht zugeordnet: dort wird nichts ausgerollt.")
    if any(r["action"] == "disabled" for r in rows):
        warnings.append("Deaktivierte Hosts werden übersprungen.")
    if any(d.status == "error" for d in rule.deployments):
        warnings.append("Vorheriges Ausrollen fehlgeschlagen. Vor erneutem Ausrollen den Firewall-Stand prüfen.")
    # Include addresses and deployment states so a changed target invalidates approval.
    state = {"snapshot": snapshot(rule), "rows": rows,
             "hosts": [(str(h.id), h.base_url, h.enabled, h.verify_tls) for h in hosts],
             "deployments": sorted([(str(d.host_id), d.opnsense_rule_uuid, d.last_payload, d.previous_payload,
                                      d.host.base_url, d.host.enabled, d.host.verify_tls) for d in rule.deployments], key=lambda row: row[0])}
    token = hashlib.sha256(json.dumps(state, sort_keys=True, default=str).encode()).hexdigest()
    return {"token": token, "hosts": rows, "warnings": warnings,
            "can_deploy": not blocked and not any(r["action"] == "missing_variable" for r in rows) and any(r["action"] in ("create", "update") for r in rows),
            "basis": "Zuletzt von OPNexus gespeicherter Rollout-Stand; kein Live-Abgleich."}


def workflow(rule, deployments):
    """Summarize actual targets and persisted deployments, not UI guesses."""
    hosts = effective_hosts(rule)
    active = [h for h in hosts if h.enabled]
    by_host = {d.host_id: d for d in deployments}
    target_ids = {h.id for h in hosts}
    counts = {
        "targets": len(hosts),
        "active_targets": len(active),
        "changes": sum(1 for h in active if not variables_service.is_skipped(_build_payload, rule, h) and (h.id not in by_host or by_host[h.id].last_payload != variables_service.payload_or_none(_build_payload, rule, h))),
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
