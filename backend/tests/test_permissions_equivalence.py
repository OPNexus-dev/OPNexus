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
INTENDED: dict[tuple, str] = {
    # R22 (1.43): routes the old rules never knew. Setting or moving an automatic expiry is a decision about a firewall: with
    # "operators may deploy" off only an administrator makes it (the old rules had no way to say so for a path that is no deploy).
    **{("PUT" if path.endswith("/expiry") else "POST", path, "operator", scope, False): "expiry decisions need policy.deploy"
       for path in ("/api/rules/{rule_id}/lifecycle/expiry", "/api/rules/{rule_id}/lifecycle/retry-expiry") for scope in (None, "deploy")},
}

# R20 (1.43): the preview of a new firewall's set-up is a POST that only reads (it carries no body and changes nothing): whoever may read may
# ask it, and so may a read token. The old rules know the path as nothing.
INTENDED.update({("POST", "/api/blueprint-runs/{run_id}/preview", role, scope, may_deploy): "a POST that only reads (R20 preview)"
                 for role, scopes in (("admin", ("read",)), ("operator", ("read",)), ("read_only", (None, "read"))) for scope in scopes for may_deploy in (True, False)})

# R20 (1.43): the steps of a set-up run (start, advance, confirm, verify, abort) are a person's decisions: session only, so no token of any scope
# may take them (the old rules let a deploy or admin token do any write below /api). Start, advance, verify and abort also need policy.deploy,
# so with "operators may deploy" off only an administrator takes them (the old rules had no way to say so for a path that is no deploy).
_RUN_STEPS = ("start", "advance", "confirm", "verify", "abort")
INTENDED.update({("POST", f"/api/blueprint-runs/{{run_id}}/{step}", role, scope, may_deploy): "a set-up run is decided by a person (session only)"
                 for step in _RUN_STEPS for role, scopes in (("admin", ("deploy", "admin")), ("operator", ("deploy",))) for scope in scopes
                 for may_deploy in (True, False)})
INTENDED.update({("POST", f"/api/blueprint-runs/{{run_id}}/{step}", "operator", None, False): "set-up steps need policy.deploy"
                 for step in ("start", "advance", "verify", "abort")})

# Which token scopes an account of a role can create (routers/tokens.py): the role caps the scope.
SCOPES = {"admin": (None, "read", "deploy", "admin"), "operator": (None, "read", "deploy"), "read_only": (None, "read")}

# R18: whoever may read sees whether a change needs a second person (approvals.read is a read right); the old rules kept /api/settings/* for admins.
INTENDED.update({("GET", "/api/settings/approvals", role, scope, may_deploy): "approvals.read is a read-tier right (DESIGN-APPROVAL 4)"
                 for role in SCOPES for scope in SCOPES[role] for may_deploy in (True, False)})

# R18 (fix round F1): the duty's own switch is a person's decision (session only): the old rules let an admin-scope token write below /api/settings.
INTENDED.update({("PUT", "/api/settings/approvals", "admin", "admin", True): "the approval duty's switch is session only (F1)"})

# R18: deciding needs approvals.decide (administrators) and a browser session (a script is not a second pair of eyes, DESIGN-APPROVAL 7.4);
# the old rules treated a POST below /api like any other write.
INTENDED.update({("POST", f"/api/approvals/{{approval_id}}/{what}", role, scope, may_deploy): "approve and reject: approvals.decide, session only"
                 for what in ("approve", "reject") for role in SCOPES for scope in SCOPES[role] for may_deploy in (True, False)})

# R30 (1.44, WP-12a): "Update now" on the DNS page is a POST that only reads (OPNexus reads the firewall again, throttled to once a minute, and
# changes nothing on it): whoever may read hosts may ask it, and so may a read token. The old rules know the path as an ordinary write.
INTENDED.update({("POST", "/api/hosts/{host_id}/dns/refresh", role, scope, may_deploy): "a POST that only reads (R30-1 refresh)"
                 for role, scopes in (("admin", ("read",)), ("operator", ("read",)), ("read_only", (None, "read"))) for scope in scopes for may_deploy in (True, False)})

# R31 (1.44, WP-14): the lease table is personal data (MAC addresses, device names). The permission hosts.leases is "secret": every built-in role
# holds it in a browser session (read_only included, as it already sees the reservations with their MAC), but no token below scope admin does,
# so a script with a read or deploy token (Grafana, an MCP client) never gets the device list. The old rules let any token read any GET.
INTENDED.update({("GET", path, role, scope, may_deploy): "leases are personal data: tokens below admin never hold them (F2)"
                 for path in ("/api/hosts/{host_id}/dhcp/leases", "/api/hosts/{host_id}/dns/localdata", "/api/addresses/leases",
                         "/api/hosts/{host_id}/csv/kea_reservation", "/api/hosts/{host_id}/csv/dhcp_host", "/api/hosts/{host_id}/csv/isc_staticmap")      # P2-19: the CSV exports of devices; P2-12: the effective local data holds DHCP client names too; /api/addresses/leases is the live lease search of the address overview (P2-11)
                 for role in SCOPES for scope in ("read", "deploy") if scope in SCOPES[role] for may_deploy in (True, False)})

# P2-06 (1.44): the bulk change writes like a single network change (policy.deploy, an approval-register route), so with "operators may deploy"
# off only an administrator makes it. The old rules do not know the path (they list network/changes) and let an operator write below /api.
INTENDED.update({("POST", "/api/hosts/{host_id}/network/batches", "operator", scope, False): "a batch writes like a network change: needs policy.deploy"
                 for scope in (None, "deploy")})

# 1.45 K2: applying a saved batch (the second step of "save without applying") is the deploy of that batch: with "operators may deploy" off only an
# administrator does it, like the batch itself. The old rules do not know the path.
INTENDED.update({("POST", "/api/hosts/{host_id}/network/batches/{batch_id}/apply", "operator", scope, False): "applying a saved batch deploys it like the batch: needs policy.deploy"
                 for scope in (None, "deploy")})

# 1.45 K3: triggering the sync writes to the partner like a network change (an approval-register route), so with "operators may deploy" off only an
# administrator does it. The old rules do not know the path and let an operator write below /api.
INTENDED.update({("POST", "/api/hosts/{host_id}/ha-sync/restart", "operator", scope, False): "the sync writes to the partner like a network change: needs policy.deploy"
                 for scope in (None, "deploy")})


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
