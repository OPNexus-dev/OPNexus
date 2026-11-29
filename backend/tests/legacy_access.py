"""The access rules as they were before R29 (1.41.2), frozen: the yardstick the new route table is measured against.

Copied from api_token_service.py, auth_middleware.py and the routers' own checks; do not "improve" this file. When a
difference between it and the table is intended it goes into ``INTENDED`` in test_permissions_equivalence.py with the reason.
"""
import re

_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
_SESSION_ONLY = re.compile(r"^/api/(tokens|auth)(/|$)|^/api/hosts/[^/]+/gui-ticket$|^/api/hosts/[^/]+/rule-cleanup/[^/]+/confirm/?$|^/api/rule-order/hosts/[^/]+/confirm/?$")
_ADMIN_SCOPE_READS = re.compile(r"^/api/hosts/[^/]+/backups/[^/]+$|^/api/notifications(/|$)|^/api/settings/|^/api/overlay/peers/[^/]+/instructions$")
_READ_ONLY_POSTS = ("/api/mcp", "/api/config/import/plan")
_ADMIN_ONLY_WRITES = re.compile(
    r"^/api/(users|settings|system|notifications|overlay|roles)(/|$)"   # roles: new in 1.42, written as the old rules would have had to say it
    r"|^/api/logs/settings$"
    r"|^/api/hosts(/tls-probe|/[^/]+)?$"
    r"|^/api/hosts/[^/]+/gui-ticket$"
    r"|^/api/hosts/[^/]+/gateways/[^/]+/alert$"
    r"|^/api/config/import/apply$"
)
_ADMIN_ONLY_CLEANUP = re.compile(r"^/api/hosts/[^/]+/rule-cleanup/([^/]+/(deploy|retry)|items/[^/]+/restore)/?$")
_ROLLOUT_POST = re.compile(
    r"/(deploy|push|sign|poll|register|reassert-ordering"
    r"|deployments/[^/]+/(remove|retry-rollback)"
    r"|rule-cleanup/[^/]+/(revert|retry)"
    r"|rule-order/hosts/[^/]+/(move|revert)"
    r"|maintenance/(execute|carp-execute|schedule)"
    r"|network/changes"
    r"|snapshots"
    r"|services/[^/]+/(start|stop|restart)"
    r"|rollouts/plans/[^/]+/(start|activate)"
    r"|rollouts/runs/[^/]+/(resume|approve|skip-host|abort))$"
)
_ROLLOUT_DELETE = re.compile(
    r"^/api/(rules|aliases|port-forward|one-to-one|outbound-nat|policy-hierarchy/rules|ipsec/tunnels|openvpn/instances"
    r"|wireguard/tunnels|certificates/managed|acme/accounts|acme/certificates)/[^/]+$"
    r"|^/api/hosts/[^/]+/(snapshots|maintenance/schedule)/[^/]+$"
)
_ROLLOUT_ANY_WRITE = re.compile(r"^/api/maintenance-windows(/|$)")

_READ_ONLY_ALLOWED_WRITES = {
    "/api/auth/change-password", "/api/settings", "/api/mcp", "/api/config/import/plan",
    "/api/auth/2fa/setup", "/api/auth/2fa/enable", "/api/auth/2fa/disable",
}
_PUBLIC_PATHS = {"/api/auth/login", "/api/auth/logout", "/api/auth/me", "/api/health", "/api/auth/oidc/config", "/api/auth/oidc/start", "/api/auth/oidc/callback"}

# The routers refused these reads to every account but an administrator on their own, after the middleware had let them through.
INLINE_ADMIN_GETS = {
    "/api/system/update-check", "/api/system/updater", "/api/system/ha", "/api/system/web-certificate", "/api/system/ha/job",
    "/api/settings/audit-export", "/api/settings/backups", "/api/settings/gui-access", "/api/settings/oidc",
    "/api/overlay/peers/{peer_id}/instructions", "/api/hosts/{host_id}/backups/{backup_id}",
}


# The router refused a token on these (the settings of the browser access to the firewalls need a person at a browser).
INLINE_SESSION_ONLY = {("GET", "/api/settings/gui-access"), ("PUT", "/api/settings/gui-access")}


def token_denies(scope: str, method: str, path: str) -> bool:
    if _SESSION_ONLY.match(path):
        return True
    if path in _READ_ONLY_POSTS:
        return False
    if method in _SAFE_METHODS:
        return scope != "admin" and bool(_ADMIN_SCOPE_READS.match(path))
    if scope == "read":
        return True
    if scope == "deploy" and (_ADMIN_ONLY_WRITES.match(path) or _ADMIN_ONLY_CLEANUP.match(path)):
        return True
    return False


def operator_denies(method: str, path: str) -> bool:
    return method not in _SAFE_METHODS and path != "/api/settings" and bool(_ADMIN_ONLY_WRITES.match(path) or _ADMIN_ONLY_CLEANUP.match(path))


def is_rollout(method: str, path: str) -> bool:
    if method in ("POST", "PUT", "PATCH", "DELETE") and _ROLLOUT_ANY_WRITE.match(path):
        return True
    if method == "POST":
        return bool(_ROLLOUT_POST.search(path))
    return method == "DELETE" and bool(_ROLLOUT_DELETE.match(path))


def allowed(role: str, scope: str | None, operators_may_deploy: bool, method: str, template: str, sample: str) -> bool:
    """What the middleware plus the routers' own admin checks decided, for one request. ``template`` is the route as FastAPI
    registers it, ``sample`` the same with real-looking ids (the old regular expressions work on those)."""
    if sample in _PUBLIC_PATHS or sample.startswith("/api/ha/standby/") or sample.startswith("/internal/gui/"):
        return True
    if scope is not None and token_denies(scope, method, sample):
        return False
    if scope is not None and (method, template) in INLINE_SESSION_ONLY:
        return False
    if role == "read_only" and method not in _SAFE_METHODS and sample not in _READ_ONLY_ALLOWED_WRITES and not sample.startswith("/api/tokens"):
        return False
    if role == "operator" and operator_denies(method, sample):
        return False
    if role == "operator" and is_rollout(method, sample) and not operators_may_deploy:
        return False
    if method == "GET" and template in INLINE_ADMIN_GETS and role != "admin":
        return False
    return True
