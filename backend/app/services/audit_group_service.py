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
# Entries whose entity id names the operation itself (the id of a baseline fix), not an object: next to the objects it changed it is no further object (RV6 B2).
OPERATION_ENTRIES = ("baseline.fix",)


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
    # RV6 (V1 U4): the request step names the firewall by the id in the path; a step that names the object itself (a baseline, ...) makes that no second object
    # ("Baseline set - fw-4 and 1 more" for one firewall). Only when some step names something else: an operation that is about the firewall itself keeps its one.
    about_the_object = {s.entity_id or s.entity_name for s in steps if (s.entity_id or s.entity_name) and not (s.entity_id and s.entity_id == s.host_id) and s.action not in OPERATION_ENTRIES
                        and (own is None or s.action in OWN_ACTIONS)}
    if about_the_object:
        entities = about_the_object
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


# RV21a F-13: a roll-out is one operation and its confirmation (or the automatic take-back) is another one (its own request), so the roll-out row would read "Confirmation
# pending" for ever. The states a pending deployment ends in; the row of the roll-out is shown with the state of the LATER entry of the same object on the same firewall.
SETTLING = ("success", "reverted", "removed", "revert_failed", "error")
SETTLING_SEVERITY = ("revert_failed", "error", "reverted", "removed", "success")      # what a roll-out reads as when its firewalls ended differently: the worst one


def settled_result(steps: list[Step], later: list[Step]) -> str | None:
    """The result an operation whose own result is "pending" has by now, read from the entries that came after it (``later``: the entries of OTHER operations about the
    same objects, ascending by time). Every pending firewall of the operation must have one; the most serious of those states is the answer. None: still pending.
    A later entry that is "pending" again (the object was rolled out anew) ends the search for that firewall: the earlier roll-out is not what is waiting any more, it is
    shown as what the next entry says only when that one settled, otherwise as it was."""
    ended = max(s.created_at for s in steps)
    targets = {(s.kind, s.entity_id, s.host_id) for s in steps if s.status == "pending" and s.entity_id}
    if not targets:
        return None
    states = []
    for kind, entity, host in targets:
        outcome = None
        for step in later:
            if step.created_at <= ended or step.kind != kind or step.entity_id != entity or (host and step.host_id and step.host_id != host):
                continue
            if step.status == "pending":
                break
            if step.status in SETTLING:
                outcome = step.status
                break
        if outcome is None:
            return None
        states.append(outcome)
    return next(x for x in SETTLING_SEVERITY if x in states)
