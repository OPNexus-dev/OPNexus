"""R29: the route table decides exactly what the old regular expressions and inline checks decided (docs/DESIGN-RBAC.md 9.2).

For every route, every built-in role (the operator with the governance switch on and off) and every token scope an account of
that role can hold, the new decision is compared with the frozen old one (legacy_access.py). A difference fails the test unless it is
listed in INTENDED with its reason.
"""
import re
import uuid

import pytest
from fastapi.routing import APIRoute

from app import permissions
from app.main import app
from app.route_permissions import ROUTES
from tests import legacy_access

# (method, template, role, scope, may_deploy) -> why the new answer differs on purpose
INTENDED: dict[tuple, str] = {}

# Which token scopes an account of a role can create (routers/tokens.py): the role caps the scope.
SCOPES = {"admin": (None, "read", "deploy", "admin"), "operator": (None, "read", "deploy"), "read_only": (None, "read")}


def _flatten(routes, prefix=""):
    for route in routes:
        if isinstance(route, APIRoute):
            yield prefix + route.path, route
        elif hasattr(route, "original_router"):
            context = getattr(route, "include_context", None)
            yield from _flatten(route.original_router.routes, prefix + (getattr(context, "prefix", "") or ""))


def registered() -> list[tuple[str, str]]:
    seen = []
    for path, route in _flatten(app.routes):
        for method in sorted(route.methods - {"HEAD"}):
            seen.append((method, path))
    return seen


def _sample(template: str) -> str:
    return re.sub(r"\{[^}]+\}", str(uuid.UUID(int=1)), template)


TABLE = {(m, p): (perm, flags) for m, p, perm, flags in ROUTES}


def test_every_route_has_a_row():
    missing = [f"{m} {p}" for m, p in registered() if (m, p) not in TABLE]
    assert not missing, "routes without a permission (deny by default): " + ", ".join(missing)


def test_no_row_without_a_route():
    real = set(registered())
    stale = [f"{m} {p}" for (m, p) in TABLE if (m, p) not in real]
    assert not stale, "rows that point at no route: " + ", ".join(stale)


def test_every_row_names_a_known_permission_and_no_row_is_listed_twice():
    assert len(TABLE) == len(ROUTES), "a method and path is listed twice"
    unknown = [f"{m} {p}: {perm}" for (m, p), (perm, _) in TABLE.items()
               if perm not in (permissions.PUBLIC, permissions.SELF, permissions.INTERNAL) and perm not in permissions.BY_NAME]
    assert not unknown, unknown
    assert all(set(flags) <= set("sra") for _, flags in TABLE.values())


@pytest.mark.parametrize("role", ["admin", "operator", "read_only"])
def test_the_table_decides_what_the_old_rules_decided(role):
    differences = []
    for method, template in registered():
        sample = _sample(template)
        perm, flags = TABLE.get((method, template), (None, ""))
        for scope in SCOPES[role]:
            for may_deploy in ((True, False) if role == "operator" else (True,)):
                held = permissions.effective(permissions.builtin_permissions(role, operators_may_deploy=may_deploy), scope)
                new = permissions.decide(held, scope, method, perm, flags).allowed
                old = legacy_access.allowed(role, scope, may_deploy, method, template, sample)
                if new != old and (method, template, role, scope, may_deploy) not in INTENDED:
                    differences.append(f"{role:9} scope={scope!s:6} deploy-switch={may_deploy!s:5} {method:6} {template}: old={'allow' if old else 'deny'} new={'allow' if new else 'deny'}")
    assert not differences, f"{len(differences)} differences:\n" + "\n".join(differences[:60])


def test_a_route_that_is_not_in_the_table_is_refused():
    assert not permissions.decide(permissions.ALL, None, "GET", None).allowed
    assert permissions.decide(permissions.ALL, None, "GET", None).reason == "unmapped"
