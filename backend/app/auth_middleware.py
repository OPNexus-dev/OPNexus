import logging
import re
import uuid
from app.services import audit_service

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from sqlalchemy import select

from app.database import SessionLocal
from app.models.blueprint import BlueprintRun
from app.errors import ErrorCode
from app.routers.auth import session_token
from app.routers.auth import client_ip
from app import permissions, route_index
from app.services import api_token_service, auth_service, permission_service

logger = logging.getLogger(__name__)

# Families that got their request entry with 1.48: their routes change the firewall without failing on the audit trail. The entry written
# BEFORE the change still has to succeed; if only the closing one fails, a change that is already live is not reported as an error.
_CLOSING_ENTRY_OPTIONAL = frozenset({"policy-hierarchy", "rule-order", "overlay", "logs", "pending-confirmations"})

_PUBLIC_PATHS = {
    "/api/auth/login",
    "/api/auth/logout",
    "/api/auth/me",
    "/api/health",
    # SSO: the browser arrives here without a session; every step is checked inside.
    "/api/auth/oidc/config",
    "/api/auth/oidc/start",
    "/api/auth/oidc/callback",
}

# While a second factor is mandatory, a local account without one reaches these (and the public paths above: status, sign-out) and
# nothing else.
_SECOND_FACTOR_SETUP = {
    ("GET", "/api/auth/2fa"),
    ("POST", "/api/auth/2fa/setup"),
    ("POST", "/api/auth/2fa/enable"),
    ("POST", "/api/auth/change-password"),
}

# /docs, /redoc and /openapi.json used to be public — fully documenting a
# firewall-fleet-management API surface to anyone unauthenticated is
# unnecessary recon for an attacker probing a public instance. Kept out
# of _PUBLIC_PATHS so a logged-in browser session (cookie sent
# automatically, same-origin) still sees them fine, anonymous requests
# now get the normal 401 like any other endpoint.

# Resource families whose URLs are /api/<family>/<collection>/<id>/<action>
# (or /api/<family>/<action> for the account/notification endpoints). The
# older kinds below keep their original /api/<kind>/<id>/<action> parsing.
_SECURITY_KINDS = {
    "ipsec": "ipsec_tunnel", "openvpn": "openvpn_instance", "wireguard": "wireguard_tunnel",
    "certificates": "certificate", "acme": "acme", "notifications": "notification", "auth": "auth",
    "tokens": "api_token", "rollouts": "rollout", "approvals": "approval",
}
_COLLECTIONS = {"tunnels", "instances", "managed", "accounts", "certificates", "settings", "plans", "runs"}


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except ValueError:
        return False


def _security_event(parts: list[str], method: str) -> dict:
    """kind/action/entity/host for VPN, certificate, notification and account-security
    requests. Only path segments are used — never query strings or bodies."""
    ids = [p for p in parts[2:] if _is_uuid(p)]
    tail = parts[-1]
    if parts[1] == "auth":
        action = "/".join(parts[2:])
    elif method == "POST" and parts[1] == "approvals" and len(parts) == 2:
        action = "approval_requested"          # filing a request for an approval (R1-5): not a "create" of anything
    elif method == "DELETE":
        action = "delete"
    elif ids and not _is_uuid(tail):
        action = tail  # deploy / push / remove / register / sign / poll
    elif method in ("PUT", "PATCH"):
        action = "edit"
    elif not ids and tail not in _COLLECTIONS and len(parts) > 2:
        action = tail  # e.g. notifications/test
    else:
        action = "create"
    return {"kind": _SECURITY_KINDS[parts[1]], "action": action[:40], "entity_id": ids[0] if ids else None,
            "host_id": ids[1] if len(ids) > 1 else None}


def _token_is_the_reason(entry, scope: str, method: str) -> bool:
    """Would the token refuse this request even for an account that may do everything? Then the answer is "token scope", as it always
    was: the token is looked at before the role."""
    return not permissions.decide(permissions.scope_permissions(scope), scope, method, entry.permission, entry.flags).allowed


def _role_denial(role: str, method: str, entry, role_perms: frozenset[str], verdict) -> tuple[ErrorCode, str, int]:
    """The answer for an account whose role lacks the permission: the codes the old checks gave, so nothing outside notices."""
    perm = permissions.BY_NAME.get(entry.permission or "")
    if entry.permission == "backups.download":
        return ErrorCode.READ_ONLY_ACCESS, "Rohdownload nur für Administratoren", 403
    if verdict.reason == "unmapped" or perm is None:
        return ErrorCode.PERMISSION_MISSING, "Für diese Anfrage ist kein Recht hinterlegt", 403
    if role == "read_only":
        if method not in permissions.SAFE_METHODS:
            return ErrorCode.READ_ONLY_ACCESS, "Schreibzugriff für Nur-Lese-Konto verweigert", 403
        return ErrorCode.ADMIN_REQUIRED, "Nur für Administratoren", 403
    if role == "operator":
        if perm.admin_only:
            return ErrorCode.ADMIN_REQUIRED, "Nur für Administratoren", 403
        if perm.tier == "deploy":
            return ErrorCode.DEPLOY_NEEDS_ADMIN, "Ausrollen nur durch Administratoren (Aufgabentrennung)", 403
    return ErrorCode.PERMISSION_MISSING, f"Recht fehlt: {entry.permission}", 403


def _denial_params(code: ErrorCode, entry) -> dict:
    """The words a refusal needs: the missing permission (PERMISSION_MISSING), and for a read-only account whether only the Admin role helps (an admin-only function, the raw
    backup download) or the account just lacks the right this call needs (RV6: the text names that right, not a role that is higher than necessary)."""
    if code is ErrorCode.PERMISSION_MISSING:
        return {"permission": entry.permission}
    if code is ErrorCode.READ_ONLY_ACCESS:
        perm = permissions.BY_NAME.get(entry.permission or "")
        only_admin = perm is None or perm.admin_only or entry.permission == "backups.download"
        return {"admin_only": "true" if only_admin else "false", "permission": entry.permission or ""}
    return {}


_UUID_SEGMENT = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


async def _operation_id(parts: list[str]) -> str:
    """The correlation id of a request: its own, except for the requests of one set-up run from a blueprint (``/api/blueprint-runs/<id>/...``):
    they all carry the id of the run, so the audit view shows the whole run as ONE operation (R20, DESIGN-BLUEPRINT 13). Only the id of a run
    that exists: any other uuid in the path would put the entries of this request into somebody else's operation."""
    if len(parts) > 2 and parts[1] == "blueprint-runs":
        try:
            run_id = uuid.UUID(parts[2])
        except ValueError:
            return str(uuid.uuid4())
        async with SessionLocal() as db:
            if await db.scalar(select(BlueprintRun.id).where(BlueprintRun.id == run_id)) is not None:
                return str(run_id)
    return str(uuid.uuid4())


_KINDS = {"rules": "rule", "aliases": "alias", "port-forward": "port_forward", "one-to-one": "one_to_one", "npt": "npt", "ids": "ids_profile", "categories": "category", "fw-accounts": "fw_account", "fw-groups": "fw_group", "outbound-nat": "outbound_nat", "hosts": "host", "users": "user", "system": "system", "backups": "backup", "maintenance-windows": "maintenance_window", "groups": "group", "config": "config", "roles": "role", "blueprints": "blueprint", "blueprint-runs": "blueprint_run", "plugin-jobs": "plugin_job", "report-schedules": "report_schedule", "setting-rollouts": "setting_rollout", "guarded-change": "guarded_change", "policy-hierarchy": "policy_hierarchy", "rule-order": "rule_order", "overlay": "overlay"}
# /api/pending-confirmations/<policy|accounts>/<kind>/<id>/revert: the object the revert belongs to, by its own kind
_REVERT_KINDS = frozenset({"rule", "alias", "category", "port_forward", "one_to_one", "npt", "outbound_nat", "policy_hierarchy", "fw_account", "fw_group"})


def audit_event(path: str, method: str) -> tuple[list[str], str | None, dict]:
    """``(parts, kind, event)`` of a request for the audit trail; ``kind`` None = no entry from here. Only path segments are used."""
    parts = path.strip("/").split("/")
    if len(parts) > 1 and parts[1] in _SECURITY_KINDS:
        event = {**_security_event(parts, method), "details": {"method": method, "path": path}}
        return parts, event["kind"], event
    kind = _KINDS.get(parts[1]) if len(parts) > 1 else None
    host_id = None
    # Paths with a collection word before the id are shortened, so that the id and the action stand where they do everywhere else.
    if kind == "ids_profile" and len(parts) > 2 and parts[2] == "profiles":
        parts = parts[:2] + parts[3:]          # /api/ids/profiles/{id}/deploy reads like /api/npt/{id}/deploy
    elif kind == "ids_profile" and len(parts) > 2 and parts[2] == "rollouts":
        kind, parts = "ids_rollout", parts[:2] + parts[3:]       # /api/ids/rollouts/{id}/start reads like /api/setting-rollouts/{id}/start
    elif kind == "policy_hierarchy" and len(parts) > 2 and parts[2] in ("rules", "groups"):
        parts = parts[:2] + parts[3:]
        if len(parts) > 4 and parts[3] == "deployments":
            host_id = parts[4]
    elif kind == "overlay" and len(parts) > 2 and parts[2] == "peers":
        parts = parts[:2] + parts[3:]
    elif kind == "rule_order" and len(parts) > 3 and parts[2] == "hosts":
        host_id, parts = parts[3], parts[:2] + parts[3:]
    elif len(parts) > 2 and parts[1] == "logs" and parts[2] == "settings":
        parts = ["api", "settings", "logs"]    # reads like any other settings page (/api/settings/<name>)
    elif len(parts) > 5 and parts[1] == "pending-confirmations" and parts[3] in _REVERT_KINDS:
        kind, parts = parts[3], ["api", parts[1], parts[4], *parts[5:]]
    if len(parts) > 2 and parts[1] == "settings":
        kind = "settings"  # where OPNexus stores/sends things (own prefs at /api/settings stay unaudited)
    # a last segment that is an object id is no action name (PUT /api/guarded-change/profiles/<id> used to log the id)
    named = len(parts) > 3 and not _UUID_SEGMENT.match(parts[-1])
    action = ("delete" if method == "DELETE" else parts[-1] if named else "edit" if method in ("PUT", "PATCH") else "create")
    entity = parts[2] if len(parts) > 2 and kind != "config" and parts[2] != "bulk" else None
    if kind == "rule_order":
        entity = None                          # the id in the path is the firewall (host_id), not an object
    event = {"kind": kind, "action": action, "entity_id": entity,
             "host_id": parts[2] if kind == "host" and len(parts) > 2 else host_id,
             "details": {"method": method, "path": path}}
    if kind == "host" and len(parts) > 3 and parts[3] == "baseline":
        if method == "DELETE":
            event["action"] = "baseline_off"   # RV7 B3: ending a baseline reads "Baseline ended", not "Delete" (which sounds like deleting the firewall)
        kind = event["kind"] = "backup"        # RV6 (V1 U4): "Compare now" / set / end of a baseline is filed with the backups and baselines, not under host maintenance
    elif kind == "host" and method == "POST" and len(parts) == 4 and parts[3] == "backups":
        kind = event["kind"] = "backup"        # RV7 A1: "Back up now" is filed with the backups and baselines like "Compare now" and "Download"
    return parts, kind, event


class AuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path in _PUBLIC_PATHS or request.url.path.startswith("/api/ha/standby/"):
            # The standby's own door has a sign-in of its own (a signed cookie, no session row: the database is read-only there).
            return await call_next(request)
        if request.url.path.startswith("/internal/gui/"):
            # GUI gateway only: never routed by the proxy, authenticated by the
            # shared gateway token inside routers/gui_access.py.
            return await call_next(request)

        api_token = None
        bearer = api_token_service.bearer_from_header(request.headers.get("authorization", ""))
        token = session_token(request)
        if bearer is not None:
            # An API token wins over a cookie; a bad one never falls back to it.
            async with SessionLocal() as db:
                resolved = await api_token_service.resolve(db, bearer, client_ip(request))
            user, api_token = resolved if resolved is not None else (None, None)
            token = bearer
        elif token:
            async with SessionLocal() as db:
                user = await auth_service.resolve_session(db, token, activity=auth_service.counts_as_activity(request))
            if (user is not None and auth_service.second_factor_missing(user)
                    and (request.method, route_index.route_path(request.scope)) not in _SECOND_FACTOR_SETUP):
                return JSONResponse(status_code=403, content={"detail": {"code": ErrorCode.SECOND_FACTOR_SETUP_REQUIRED.value, "params": {}}})
        if token:
            held: frozenset[str] = frozenset()
            role_perms: frozenset[str] = frozenset()
            entry = None
            if user is not None:
                entry = route_index.resolve(request.app, request.method, route_index.route_path(request.scope))
                if entry is None and route_index.routed(request.app, request.scope):
                    # The router would serve this request but the route index found no row: deny by default, never "unchecked".
                    return JSONResponse(status_code=403, content={"detail": {"code": ErrorCode.PERMISSION_MISSING.value,
                                                                              "params": {"permission": "unmapped"}}})
                async with SessionLocal() as pdb:
                    role_perms = await permission_service.role_permissions(pdb, user.role)
                scope = api_token.scope if api_token is not None else None
                held = permissions.effective(role_perms, scope)
                if entry is not None:
                    verdict = permissions.decide(held, scope, request.method, entry.permission, entry.flags)
                    if not verdict.allowed and api_token is not None and _token_is_the_reason(entry, api_token.scope, request.method):
                        # What the token itself cannot do (its scope, or "browser session only"): no audit entry, as before.
                        return JSONResponse(
                            status_code=403,
                            content={"detail": {"code": ErrorCode.API_TOKEN_SCOPE_FORBIDDEN.value, "params": {"scope": api_token.scope}}},
                        )
            if user is not None:
                parts, kind, event = audit_event(request.url.path, request.method)
                writing = request.method in ("POST", "PUT", "PATCH", "DELETE")
                # A path that matches no route (a typo, a probe) is answered 404 and is not an entry: otherwise anybody signed in could fill the audit trail with
                # rows of a kind the pages read (late review L4). Refused calls to real routes (entry is not None) are written below as before.
                tracked = kind and writing and entry is not None and not request.url.path.endswith(("/preview", "/carp-preview", "/revisions", "/import/plan", "/network/exists", "/start-notes"))
                # Asking for the permission of a secret action (POST .../secret-tickets) WITHOUT an approval claim is only the check "does this need a permission?": the interface
                # makes it each time it opens the request dialog, and nothing is granted or changed. Only the call the executor makes for an approved request (it carries the
                # claim) is an entry ("permission granted"). A refused attempt (no right) is still written below.
                quiet_check = bool(tracked) and request.method == "POST" and request.url.path.startswith("/api/fw-accounts/") \
                    and request.url.path.endswith("/secret-tickets") and not request.headers.get("x-opnexus-approval")
                if request.url.path == "/api/settings/dashboard":
                    tracked = False  # the own dashboard layout is a display setting like the theme (A-15): no audit entry; a default for others is audited by its route

                if entry is not None and not verdict.allowed:
                    code, message, status_code = _role_denial(user.role, request.method, entry, role_perms, verdict)
                    if tracked or entry.permission == "backups.download":
                        # Refused attempts at security-relevant writes (and at the raw backup download) stay attributable.
                        denied = event if tracked else {"kind": "backup", "action": "download", "entity_id": parts[-1][:36],
                                                        "host_id": parts[2] if len(parts) > 2 else None, "details": {"method": request.method}}
                        ctx = audit_service.context.set({"actor": user.username if api_token is None else f"{user.username} (API: {api_token.name})"[:150], "id": str(uuid.uuid4()), "action": denied["action"]})
                        try:
                            await audit_service.persist(**denied, status="denied", message=message)
                        finally:
                            audit_service.context.reset(ctx)
                    return JSONResponse(status_code=status_code, content={"detail": {"code": code.value, "params": _denial_params(code, entry)}})
                request.state.user = user
                request.state.permissions = held
                request.state.role_permissions = role_perms
                request.state.api_token = api_token
                actor = user.username if api_token is None else f"{user.username} (API: {api_token.name})"[:150]
                # user_id, permissions and the approval claim are for the approval gate (services/approval_gate.py); they are never written to the log.
                token = audit_service.context.set({"actor": actor, "id": await _operation_id(parts), "action": event["action"], "user_id": str(user.id),
                                                   "permissions": held, "approval_claim": request.headers.get("x-opnexus-approval")})
                try:
                    if tracked and not quiet_check:
                        await audit_service.persist(**event, status="requested")
                    response = await call_next(request)
                    if tracked and not quiet_check:
                        # A VPN change has no deployment row of its own: the request entry carries what was acknowledged (R12b-2).
                        done = audit_service.context.get() or {}
                        acknowledged, approval = done.get("management_ack"), done.get("approval")
                        capacity = done.get("capacity")      # the numbers of an alias rollout near or over the table limit (R19)
                        exempt = done.get("approval_exempt")   # the rule cleanup ran although the approval duty applies to the firewall (R18)
                        extra = {**({"management_ack": acknowledged} if acknowledged else {}), **({"capacity": capacity} if capacity else {}),
                                 **({"approval": approval} if approval else {}), **({"approval_exempt": exempt} if exempt else {}),
                                 **({"test_target": done["test_target"]} if done.get("test_target") else {})}     # RV2-1: where a notification test went (host:port only)
                        # A call that waits for the approval of a second person (APPROVAL_REQUIRED) is not a rejection: its own word, a neutral badge in the audit list.
                        held = response.status_code == 409 and bool(done.get("approval_required"))
                        # A secret action turned away by a rule (no permission yet, an HA receiver) was not "rejected" by anybody: "refused".
                        refused = response.status_code == 409 and bool(done.get("refused_by_rule"))
                        try:
                            await audit_service.persist(**{**event, "details": {**event["details"], **extra}},
                                                        status="accepted" if response.status_code < 400 else "awaiting_approval" if held else "refused" if refused else "rejected",
                                                        message=f"HTTP {response.status_code}")
                        except Exception:
                            if request.url.path.split("/")[2] not in _CLOSING_ENTRY_OPTIONAL:
                                raise
                            logger.warning("Closing audit entry of %s %s not written", request.method, request.url.path, exc_info=True)
                    idle = auth_service.idle_timeout() if api_token is None else None
                    if idle is not None:
                        response.headers[auth_service.IDLE_HEADER] = str(int(idle.total_seconds()))
                    return response
                except Exception:
                    if tracked and not quiet_check:
                        await audit_service.persist(**event, status="interrupted", message="Anfrage nicht abgeschlossen; Zustand vor Wiederholung prüfen.")
                    raise
                finally:
                    audit_service.context.reset(token)

        return JSONResponse(status_code=401, content={"detail": {"code": ErrorCode.NICHT_AUTHENTIFIZIERT.value, "params": {}}})
