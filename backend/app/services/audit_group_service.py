"""Audit history grouped by operation (read only).

One operation is one ``correlation_id``: the HTTP request ("requested", then "accepted" or "rejected") and every state change it caused
("pending", "success", "removed", ...). The audit list shows one row per operation instead of one card per step
(docs/DESIGN-UI-2026-11.md section 9.4). Nothing is written: ``audit_events`` stays append-only and the export is untouched.

Result of an operation: the most serious state wins, otherwise the last business state, otherwise the last HTTP state.
  revert_failed > error > denied > rejected > interrupted > (last business state) > accepted > requested
"""
from dataclasses import dataclass
from datetime import datetime

# Priority of a step for the result. Business states (success, pending, reverted, removed, ...) all share BUSINESS: the later one wins.
CRITICAL = {"revert_failed": 100, "error": 90, "denied": 80, "rejected": 70, "interrupted": 60}
HTTP_ONLY = {"accepted": 20, "requested": 10}
BUSINESS = 50
COMMENT_LIMIT = 300
# The request step names an operation by the last word of the path ("restart"); a step that names the operation itself wins for the action of the row
# (1.45 rc2, F-F: the sync of the Kea configuration to the partner read "Restart . kea-dhcp").
OWN_ACTIONS = ("ha_sync.restart", "lease.delete")


@dataclass
class Step:
    created_at: datetime
    actor: str
    kind: str
    action: str
    status: str
    entity_id: str | None
    entity_name: str | None
    host_id: str | None
    host_name: str | None
    message: str | None
    comment: str | None = None


def step_priority(status: str) -> int:
    return CRITICAL.get(status) or HTTP_ONLY.get(status) or BUSINESS


def is_http_message(message: str | None) -> bool:
    """The bare line the request middleware writes ("HTTP 202") tells nothing; the list hides it."""
    return bool(message) and message.startswith("HTTP ") and message[5:].isdigit()


def summarize(correlation_id: str, steps: list[Step]) -> dict:
    """``steps`` ascending by time (the order they happened in)."""
    first = steps[0]
    result = max(enumerate(steps), key=lambda pair: (step_priority(pair[1].status), pair[0]))[1]
    hosts: list[dict] = []
    seen: dict[str, dict] = {}
    for step in steps:
        key = step.host_id or step.host_name
        if not key:
            continue
        if key not in seen:
            seen[key] = {"id": step.host_id, "name": step.host_name}
            hosts.append(seen[key])
        elif not seen[key]["name"] and step.host_name:
            # The HTTP request step knows only the id of the firewall (the middleware has no name); a later step of the same operation names it.
            seen[key]["name"] = step.host_name
    # One request can touch many objects (a bulk deploy of up to 50 rules shares one correlation id): count them, so the row
    # does not pretend the operation was about the first object only.
    own = next((s for s in steps if s.action in OWN_ACTIONS), None)
    # (the request step of such an operation names the firewall by its id: that is no second object)
    entities = {s.entity_id or s.entity_name for s in steps if (s.entity_id or s.entity_name) and (own is None or s.action in OWN_ACTIONS)}
    # A batch of network changes (1.46): its steps name the firewall (the request step: the host id from the path), the batch itself and one row event per
    # written object. Counting all of them showed "and 4 more" for a batch of 3 rows. The count of such an operation is the number of rows that were
    # written, the same number the preview calls "writes"; ``batch_rows`` tells the list to say "3 rows" instead of "and N more".
    batch_rows = None
    if any(s.kind == "network_batch" for s in steps):
        batch_rows = len({s.entity_id or s.entity_name for s in steps if s.kind == "network" and (s.entity_id or s.entity_name)})
        entities = set(range(max(1, batch_rows)))
    comment = next((s.comment for s in steps if s.comment), None)
    # Entity: the first step that names one (the HTTP request often only knows the id).
    named = next((s for s in steps if s.entity_name), first)
    return {
        "correlation_id": correlation_id,
        "started_at": first.created_at,
        "ended_at": steps[-1].created_at,
        "actor": first.actor,
        "kind": first.kind,
        "action": own.action if own else first.action,
        "entity_id": named.entity_id or first.entity_id,
        "entity_name": named.entity_name,
        "entities": len(entities),
        "batch_rows": batch_rows,
        "hosts": hosts,
        "result": result.status,
        "message": None if is_http_message(result.message) else result.message,
        "steps": len(steps),
        "comment": comment[:COMMENT_LIMIT] if comment else None,
    }
