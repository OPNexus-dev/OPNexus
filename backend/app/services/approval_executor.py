"""Rolling out an approved request: the stored call is made, in this process, with the approver's own session (DESIGN-APPROVAL 4.1-4.4).

``run`` sends the call through the whole application (all middlewares, as services/routes mcp.py does for its reads) with the session
cookie of the person who approved and the one-time key in ``X-OPNexus-Approval: <id>.<key>``. So the approver's rights are checked a
second time by the middleware, the audit entries name the approver, and the approval gate inside the endpoint checks the key (only its
hash is stored), the caller, the object and the fingerprint under the endpoint's own lock. The key is never written anywhere: it lives
in this process for the duration of the call.

``classify`` turns the answer into the state of the request (table 4.4):

* 2xx                                          executed
* 409 APPROVAL_STALE                           stale
* a retryable 409 (RETRYABLE), a 429 "not now" (RETRY_LATER), or a refusal    the request goes back to open (nothing was written: every one of these
  of the middleware (MIDDLEWARE_DENIALS)       checks runs before the first write), the attempt stays in the audit log
* anything else, a failure of the call itself  failed (look at the firewall; a new request is needed)
"""
from __future__ import annotations

import copy
import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.errors import ErrorCode
from app.services import approval_registry as registry

logger = logging.getLogger(__name__)

CLAIM_HEADER = "X-OPNexus-Approval"

# Answers of the endpoint after which the request is open again: a temporary block (maintenance, restore, cleanup, an open
# confirmation window, a blocklist apply still running on the firewall) or an acknowledgement the approver has not given yet. Each of them is raised before anything is written
# (tests/test_approval_execute.py proves that for every entry).
RETRYABLE: frozenset[str] = frozenset({
    ErrorCode.MANAGEMENT_PATH_AT_RISK.value,
    ErrorCode.NETWORK_ACK_REQUIRED.value,
    ErrorCode.NETWORK_ACK_STALE.value,
    ErrorCode.NETWORK_CHANGE_RUNNING.value,
    ErrorCode.OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY.value,
    ErrorCode.OPEN_RESTORE_BLOCKS_DEPLOY.value,
    ErrorCode.OPEN_CLEANUP_BLOCKS_DEPLOY.value,
    ErrorCode.OPEN_ORDER_CHANGE_BLOCKS_DEPLOY.value,
    ErrorCode.FIREWALL_HOLDS_UNAPPLIED_CHANGE.value,
    ErrorCode.OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN.value,
})
# Refusals with 429 that come before anything is written and say "not now": the batch's read gate is busy, or the last call for the firewall
# had a wrong token (NETWORK_BATCH_THROTTLED). The request goes back to open and the approver tries again.
RETRY_LATER: frozenset[str] = frozenset({ErrorCode.NETWORK_BATCH_THROTTLED.value})
# What the authentication middleware answers (401/403) when the approver's session or rights are gone. The gate's own
# APPROVAL_CLAIM_INVALID is also a 403 and is NOT in this list: a refused claim is a failure.
MIDDLEWARE_DENIALS: frozenset[str] = frozenset({
    ErrorCode.NICHT_AUTHENTIFIZIERT.value,
    ErrorCode.PERMISSION_MISSING.value,
    ErrorCode.READ_ONLY_ACCESS.value,
    ErrorCode.ADMIN_REQUIRED.value,
    ErrorCode.DEPLOY_NEEDS_ADMIN.value,
    ErrorCode.API_TOKEN_SCOPE_FORBIDDEN.value,
    ErrorCode.CROSS_ORIGIN_BLOCKED.value,
    ErrorCode.CROSS_SITE_REQUEST_BLOCKED.value,
})
STALE = ErrorCode.APPROVAL_STALE.value
RESULT_KEYS = ("status", "uuid", "verified", "mismatches", "backup_id", "batch_id", "deployed", "attention", "failed", "skipped", "confirmed",
               "fix_id", "needs_confirmation", "revert_deadline")      # the last three: a baseline fix (A-12), so that whoever asked can confirm it


@dataclass(frozen=True)
class Call:
    method: str
    path: str
    query: dict = field(default_factory=dict)
    body: dict | None = None


@dataclass(frozen=True)
class Outcome:
    status: str                       # executed | open | stale | failed
    status_code: int
    error: dict | None = None         # {code, params} of a refusal or failure
    summary: dict | None = None       # a short description of what the endpoint answered


def build_call(route: registry.Route, row, *, acknowledge_management: bool, acknowledge_network: bool,
               tokens: dict[int, str], secrets: dict | None, risks: dict[int, list[str]] | None = None) -> Call:
    """The stored call with what the approver adds: the acknowledgements (the stored call has none, 4.3), the current preview token of
    each object (the gate has just proved it equals the approved state) and the secrets of a network change. A network change also gets
    ``acknowledged_risks``: with the network acknowledgement the approver confirms exactly the risks the preview shows now (``risks``, position 0),
    so the endpoint's check "what was confirmed = what is found" (NETWORK_ACK_STALE) holds for this call (Q7-03)."""
    body = copy.deepcopy(row.call_body) if row.call_body is not None else None
    query = dict(row.call_query or {})
    if route.bulk:
        body = body if isinstance(body, dict) else {}
        for position, item in enumerate(body.get("items") or []):
            if position in tokens:
                item["preview_token"] = tokens[position]
            if acknowledge_management:
                item["acknowledge_management_risk"] = True
    else:
        if "preview_token" in route.body and 0 in tokens:
            body = body if isinstance(body, dict) else {}
            body["preview_token"] = tokens[0]
        for name in sorted(route.ack):
            if name == "acknowledged_risks":
                if acknowledge_network and risks is not None and 0 in risks:
                    body = body if isinstance(body, dict) else {}
                    body[name] = list(risks[0])
                continue
            if name == "acknowledge":
                value = acknowledge_network
            elif "management" in name:
                value = acknowledge_management
            else:
                continue
            if not value:
                continue
            if name in route.body:
                body = body if isinstance(body, dict) else {}
                body[name] = True
            elif name in route.query:
                query[name] = "true"
    merge_secrets(body, secrets)
    return Call(row.call_method, row.call_path, query, body)


def _vip_parts(body: dict) -> list[tuple[str, dict]]:
    """The VIP objects of a Guarded Change call body: ("", vip) for a single change, (str(i), vip) for the parts of a set."""
    change = body.get("change") if isinstance(body, dict) else None
    if not isinstance(change, dict):
        return []
    if change.get("type") == "changeset":
        return [(str(i), p["vip"]) for i, p in enumerate(change.get("parts") or []) if isinstance(p, dict) and isinstance(p.get("vip"), dict)]
    return [("", change["vip"])] if isinstance(change.get("vip"), dict) else []


def split_guarded_change_secrets(body: dict | None) -> tuple[dict | None, dict]:
    """Review B6R-09: the CARP password of a Guarded Change VIP change stays out of the stored request (it lives in the secret
    store like the secrets of a network change) - (body without it, {"vip_passwords": {part: password}})."""
    if not isinstance(body, dict):
        return body, {}
    body = copy.deepcopy(body)
    found = {}
    for key, vip in _vip_parts(body):
        if "password" in vip:
            found[key] = vip.pop("password")
    return body, ({"vip_passwords": found} if found else {})


def merge_secrets(body: dict | None, secrets: dict | None) -> None:
    """Put the secrets of a stored request back into its call body (network fields, Guarded Change VIP passwords)."""
    if not secrets or not isinstance(body, dict):
        return
    if secrets.get("fields"):
        body["fields"] = {**(body.get("fields") or {}), **secrets["fields"]}
    pw = secrets.get("vip_passwords") or {}
    for key, vip in _vip_parts(body):
        if key in pw:
            vip["password"] = pw[key]


async def run(app, call: Call, *, cookie: str, claim: str) -> httpx.Response:
    """Make the call through ``app`` itself. Raises what the application raises (an unhandled error): the caller treats that as an
    unclear outcome."""
    transport = httpx.ASGITransport(app=app)
    headers = {"cookie": cookie, CLAIM_HEADER: claim}
    async with httpx.AsyncClient(transport=transport, base_url="http://opnexus", headers=headers, timeout=600) as client:
        return await client.request(call.method, call.path, params=call.query or None, json=call.body)


def _json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        return None


def error_of(status_code: int, body: Any) -> dict:
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict) and isinstance(detail.get("code"), str):
        return {"code": detail["code"], "params": detail.get("params") or {}}
    reason = detail if isinstance(detail, str) else ""
    return {"code": f"HTTP_{status_code}", "params": {"reason": reason[:200]}}


def summarise(body: Any) -> dict:
    """What is kept of a successful answer: the state per firewall (single call) or per object (bulk call), not the object itself."""
    if not isinstance(body, dict):
        return {}
    out: dict[str, Any] = {k: body[k] for k in RESULT_KEYS if k in body and not isinstance(body[k], dict)}
    if isinstance(body.get("deployments"), list):
        out["deployments"] = [{**{k: d.get(k) for k in ("host_id", "host_name", "status", "revert_deadline") if k in d},
                               **({"message": d["message"][:300]} if isinstance(d.get("message"), str) and d["message"] else {})}
                              for d in body["deployments"] if isinstance(d, dict)]
    if isinstance(body.get("results"), list):
        out["results"] = [{**{k: r.get(k) for k in ("rule_id", "status") if k in r},
                           **({"error": error_of(0, {"detail": r["error"]})} if isinstance(r.get("error"), dict) else {})}
                          for r in body["results"] if isinstance(r, dict)]
    return out


def classify(response: httpx.Response) -> Outcome:
    code, body = response.status_code, _json(response)
    if 200 <= code < 300:
        refused = _all_refused(body)
        if refused is not None:
            return refused
        return Outcome("executed", code, summary=summarise(body))
    error = error_of(code, body)
    if code == 409 and error["code"] == STALE:
        return Outcome("stale", code, error)
    if code == 409 and error["code"] in RETRYABLE:
        return Outcome("open", code, error)
    if code == 429 and error["code"] in RETRY_LATER:
        return Outcome("open", code, error)
    if code in (401, 403) and error["code"] in MIDDLEWARE_DENIALS:
        return Outcome("open", code, error)
    return Outcome("failed", code, error)


def _all_refused(body: Any) -> Outcome | None:
    """A bulk call answers 200 with one result per object. When EVERY object was refused for a reason that is checked before anything
    is written (the retryable ones, the gate's stale answer), nothing was rolled out: the request is open again (or stale), not executed."""
    results = body.get("results") if isinstance(body, dict) else None
    if not isinstance(results, list) or not results:
        return None
    errors = []
    for item in results:
        if not isinstance(item, dict) or item.get("status") != "failed" or not isinstance(item.get("error"), dict):
            return None
        errors.append(error_of(0, {"detail": item["error"]}))
    if all(e["code"] == STALE for e in errors):
        return Outcome("stale", 409, errors[0])
    if all(e["code"] in RETRYABLE for e in errors):
        return Outcome("open", 409, errors[0])
    return None


def unclear(exc: BaseException) -> Outcome:
    """The call did not come back (an unhandled error inside it): whatever it did to the firewall is not known."""
    logger.error("Approved call %s: outcome unclear (%s)", type(exc).__name__, str(exc)[:200])
    return Outcome("failed", 500, {"code": ErrorCode.APPROVAL_OUTCOME_UNKNOWN.value, "params": {}})
