"""Questions about the access rules, answered from the route table the middleware uses (R29).

These replace the old ``api_token_service.denies / operator_denies / is_rollout`` helpers in tests that pin a path's rule.
A path that no route matches is answered "allowed / not a rollout": the router then says 404, as it always did.
"""
from app import permissions, route_index
from app.main import app


def _entry(method: str, path: str):
    return route_index.resolve(app, method, path)


def denies(scope: str, method: str, path: str) -> bool:
    """Would a token of this scope, held by an administrator, be refused?"""
    entry = _entry(method, path)
    if entry is None:
        return False
    held = permissions.effective(permissions.ALL, scope)
    return not permissions.decide(held, scope, method, entry.permission, entry.flags).allowed


def operator_denies(method: str, path: str, *, may_deploy: bool = True) -> bool:
    entry = _entry(method, path)
    if entry is None:
        return False
    held = permissions.builtin_permissions("operator", operators_may_deploy=may_deploy)
    return not permissions.decide(held, None, method, entry.permission, entry.flags).allowed


def is_rollout(method: str, path: str) -> bool:
    """Does the route need a deploy-tier permission (a change that goes onto the fleet)?"""
    entry = _entry(method, path)
    if entry is None or entry.permission in (None, permissions.PUBLIC, permissions.SELF, permissions.INTERNAL):
        return False
    perm = permissions.BY_NAME.get(entry.permission)
    return perm is not None and perm.tier == "deploy"
