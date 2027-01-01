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

# 1.48: the bulk delete of rules writes to firewalls and needs policy.deploy like the single delete (the old rules had no way to say so for this path).
INTENDED.update({("POST", "/api/rules/bulk/delete", "operator", scope, False): "deleting rules takes them off firewalls" for scope in (None, "deploy")})

# 1.47 (B-4): starting and resuming a plugin job writes to firewalls: it needs maintenance.execute (deploy tier), so with "operators may deploy" off
# only an administrator does it (the old rules had no way to say so for a path that is no deploy).
INTENDED.update({("POST", f"/api/plugin-jobs/{{job_id}}/{step}", "operator", scope, False): "plugin jobs are started and resumed with maintenance.execute"
                 for step in ("start", "resume") for scope in (None, "deploy")})

# 1.47 (A-13): the same for a settings roll-out: the start and the resume write to firewalls and need hosts.operate (deploy tier).
INTENDED.update({("POST", f"/api/setting-rollouts/{{job_id}}/{step}", "operator", scope, False): "settings roll-outs are started and resumed with hosts.operate"
                 for step in ("start", "resume") for scope in (None, "deploy")})

# 1.47 B-3b: an IDS/IPS roll-out in waves and "load rules now" write to firewalls (ids.deploy): with "operators may deploy" off only an administrator
# starts, advances, resumes or aborts a run or loads rules; the old rules know no such path below /api/ids or /api/hosts/.../ids.
INTENDED.update({("POST", f"/api/ids/rollouts/{{job_id}}/{step}", "operator", scope, False): "IDS roll-outs in waves need ids.deploy"
                 for step in ("start", "advance", "resume", "abort") for scope in (None, "deploy")})
INTENDED.update({("POST", "/api/hosts/{host_id}/ids/rules-update", "operator", scope, False): "loading IDS rules now needs ids.deploy" for scope in (None, "deploy")})

# R20 (1.43): the preview of a new firewall's set-up is a POST that only reads (it carries no body and changes nothing): whoever may read may
# ask it, and so may a read token. The old rules know the path as nothing.
INTENDED.update({("POST", "/api/blueprint-runs/{run_id}/preview", role, scope, may_deploy): "a POST that only reads (R20 preview)"
                 for role, scopes in (("admin", ("read",)), ("operator", ("read",)), ("read_only", (None, "read"))) for scope in scopes for may_deploy in (True, False)})

# RV29: "does this object exist on the firewall" is a POST that only reads (one live search, it carries the fields only to compare them): whoever may read the network
# may ask it, a read token too. The old rules know the path as nothing.
INTENDED.update({("POST", "/api/hosts/{host_id}/network/exists", role, scope, may_deploy): "a POST that only reads (RV29 exists check)"
                 for role, scope, may_deploy in (("admin", "read", True), ("operator", "read", True), ("operator", "read", False), ("read_only", None, True), ("read_only", "read", True))})

# R20 (1.43): the steps of a set-up run (start, advance, confirm, verify, abort) are a person's decisions: session only, so no token of any scope
# may take them (the old rules let a deploy or admin token do any write below /api). Start, advance, verify and abort also need policy.deploy,
# so with "operators may deploy" off only an administrator takes them (the old rules had no way to say so for a path that is no deploy).
_RUN_STEPS = ("start", "advance", "confirm", "verify", "abort")
INTENDED.update({("POST", f"/api/blueprint-runs/{{run_id}}/{step}", role, scope, may_deploy): "a set-up run is decided by a person (session only)"
                 for step in _RUN_STEPS for role, scopes in (("admin", ("deploy", "admin")), ("operator", ("deploy",))) for scope in scopes
                 for may_deploy in (True, False)})
INTENDED.update({("POST", f"/api/blueprint-runs/{{run_id}}/{step}", "operator", None, False): "set-up steps need policy.deploy"
                 for step in ("start", "advance", "verify", "abort")})

# 1.47 B-6: NPTv6 is a new kind of central NAT rule. Deleting one takes the rule off the firewalls (policy.deploy), so with "operators may deploy"
# off only an administrator does it, like the other NAT kinds' deploy; the old rules list the kinds of NAT by name and do not know this path.
INTENDED.update({("DELETE", "/api/npt/{rule_id}", "operator", scope, False): "deleting an NPTv6 rule rolls out to the firewalls: needs policy.deploy"
                 for scope in (None, "deploy")})

# 1.47 B-1a: the same for a category (the central object of the firewall's categories).
INTENDED.update({("DELETE", "/api/categories/{category_id}", "operator", scope, False): "deleting a category takes it off the firewalls: needs policy.deploy"
                 for scope in (None, "deploy")})

# 1.47 B-3: an IDS/IPS profile is rolled out with ids.deploy. Undoing a confirmed roll-out writes the firewall again, so it needs ids.deploy too and with
# "operators may deploy" off only an administrator does it; the old rules know no path ending in /undo below /api/ids.
INTENDED.update({("POST", "/api/ids/profiles/{profile_id}/deployments/{host_id}/undo", "operator", scope, False): "undoing an IDS/IPS roll-out writes the firewall: needs ids.deploy"
                 for scope in (None, "deploy")})

# 1.47 A-12: fixing a deviation from the baseline writes to the firewalls (policy.deploy), so with "operators may deploy" off only an administrator
# does it; the old rules list the rollout paths by name and do not know this one.
INTENDED.update({("POST", "/api/hosts/{host_id}/baseline/fix", "operator", scope, False): "fixing a deviation rolls out to the firewall: needs policy.deploy"
                 for scope in (None, "deploy")})

# 1.48 N2: ending the open connections of a blocked address acts on the firewalls: policy.deploy (the old rules know the path as nothing).
INTENDED.update({("POST", "/api/blocklist/end-connections", "operator", scope, False): "ending connections of a blocked address needs policy.deploy"
                 for scope in (None, "deploy")})

# 1.48 A1: taking an unconfirmed account or group change back now is a write to the firewall like its confirmation: accounts.deploy (admin only, not held by a deploy token).
INTENDED.update({("POST", "/api/pending-confirmations/accounts/{kind}/{entity_id}/revert", role, scope, may_deploy): "accounts.deploy, like confirming the change"
                 for role, scope, may_deploy in (("admin", "deploy", True), ("operator", None, True), ("operator", None, False), ("operator", "deploy", True), ("operator", "deploy", False))})

# Which token scopes an account of a role can create (routers/tokens.py): the role caps the scope.
SCOPES = {"admin": (None, "read", "deploy", "admin"), "operator": (None, "read", "deploy"), "read_only": (None, "read")}

# 1.47 B-2a: the firewall accounts and groups. Reading them is personal data (hosts.accounts, "secret": no token below admin holds it); changing a draft is accounts.write
# (prepare tier, "secret" too: a deploy token does not hold it); everything that changes a firewall is accounts.deploy (admin only: not even an operator with the governance
# switch on, "secret" too). The old rules let every role read every GET and let any write token write anywhere below /api.
_ACCOUNT_GET = [("GET", p) for p in (
    "/api/fw-accounts", "/api/fw-accounts/fleet", "/api/fw-accounts/unmanaged", "/api/fw-accounts/{account_id}", "/api/fw-accounts/{account_id}/preview",
    "/api/fw-accounts/{account_id}/revisions", "/api/fw-accounts/{account_id}/target-check", "/api/fw-accounts/{account_id}/hosts/{host_id}/api-keys",
    "/api/fw-accounts/{account_id}/secret-tickets",
    "/api/fw-groups", "/api/fw-groups/{group_id}/preview", "/api/fw-groups/{group_id}/revisions", "/api/fw-groups/{group_id}/target-check",
    "/api/hosts/{host_id}/accounts/live", "/api/hosts/{host_id}/accounts/privileges")]
_ACCOUNT_WRITE = [("POST", "/api/fw-accounts"), ("POST", "/api/fw-accounts/adopt"), ("POST", "/api/fw-accounts/adopt-all"), ("PUT", "/api/fw-accounts/{account_id}"),
                  ("DELETE", "/api/fw-accounts/{account_id}"), ("POST", "/api/fw-accounts/{account_id}/deployments/{host_id}/release"), ("POST", "/api/fw-groups"),
                  ("PUT", "/api/fw-groups/{group_id}"), ("DELETE", "/api/fw-groups/{group_id}"), ("POST", "/api/fw-groups/{group_id}/ensure"),
                  ("POST", "/api/fw-groups/{group_id}/deployments/{host_id}/release")]
_ACCOUNT_DEPLOY = [("POST", f"/api/fw-accounts/{{account_id}}/{p}") for p in ("deploy", "confirm", "deployments/{host_id}/remove", "deployments/{host_id}/retry-rollback",
                                                                             "scramble-password", "otp/remove", "hosts/{host_id}/api-keys/revoke",
                                                                             "password", "otp/new", "hosts/{host_id}/api-keys", "secret-tickets")] \
    + [("POST", f"/api/fw-groups/{{group_id}}/{p}") for p in ("deploy", "confirm", "deployments/{host_id}/remove", "deployments/{host_id}/retry-rollback")]
INTENDED.update({(m, p, role, scope, may_deploy): "firewall account names are personal data: tokens below admin never hold hosts.accounts (B-2a)"
                 for m, p in _ACCOUNT_GET for role in SCOPES for scope in ("read", "deploy") if scope in SCOPES[role] for may_deploy in (True, False)})
INTENDED.update({(m, p, "admin", "deploy", True): "accounts.write is secret: a deploy token does not hold it (B-2a)" for m, p in _ACCOUNT_WRITE})
INTENDED.update({(m, p, "operator", "deploy", may_deploy): "accounts.write is secret: a deploy token does not hold it (B-2a)" for m, p in _ACCOUNT_WRITE for may_deploy in (True, False)})
INTENDED.update({(m, p, "admin", "deploy", True): "accounts.deploy is secret: a deploy token does not hold it (B-2a)" for m, p in _ACCOUNT_DEPLOY})
INTENDED.update({(m, p, "operator", scope, may_deploy): "rolling accounts out is for administrators only (B-2a, F-B2-3)"
                 for m, p in _ACCOUNT_DEPLOY for scope in (None, "deploy") for may_deploy in (True, False)})

# 1.47 B-2b: a password, a new second-factor seed and a new API key are a person's act at a browser: session only (route flag s), so not even an admin-scope token takes them
# (the old rules let an admin token write anywhere below /api). The ticket for such an action (B-2c) holds no secret and is an ordinary accounts.deploy route.
INTENDED.update({("POST", p, "admin", "admin", True): "a secret action is session only (B-2b)"
                 for p in ("/api/fw-accounts/{account_id}/password", "/api/fw-accounts/{account_id}/otp/new", "/api/fw-accounts/{account_id}/hosts/{host_id}/api-keys")})

# Guarded Change alpha (routes that did not exist before R29, so the frozen old rules cannot know them):
_GUARDED_CHANGE_INTENDED = {
    ("POST", "/api/guarded-change/hosts/{host_id}/operations"): "starts a guarded change on a firewall: deploy tier like every rollout",
    ("POST", "/api/guarded-change/operations/{op_id}/abort"): "rolls a firewall change back now: deploy tier",
    ("POST", "/api/guarded-change/operations/{op_id}/keep"): "makes a firewall change final: deploy tier, like its start",
    ("POST", "/api/guarded-change/rollouts"): "starts guarded changes on several firewalls: deploy tier",
    ("POST", "/api/guarded-change/operations/{op_id}/acknowledge"):
        "records that a person saw a conflict/failure: a person at a browser, never a token (session only)",
    ("POST", "/api/guarded-change/operations/{op_id}/resolve"):
        "manual resolution verified by the firewall, releases the write lock: a person at a browser (session only)",
    ("POST", "/api/guarded-change/alerts/{alert_id}/acknowledge"):
        "r6: Kenntnisnahme of a firewall alarm, changes nothing: a person at a browser (session only)",
    ("POST", "/api/guarded-change/alerts/{alert_id}/verify"):
        "r6: the firewall verifies the protection state and clears blocking alarms: a person at a browser (session only)",
    ("POST", "/api/guarded-change/hosts/{host_id}/selftest"):
        "Beta 1.6: the version self-test briefly adds and removes TEST-NET rules on the firewall: admin tier "
        "(hosts.manage), a person at a browser (session only)",
    ("POST", "/api/guarded-change/operations/{op_id}/release-unverified"):
        "release without proof (r5: two steps, lock kept until the firewall journal is reconciled): admin tier "
        "(hosts.manage), a person at a browser (session only)",
}
for (_m, _t), _why in _GUARDED_CHANGE_INTENDED.items():
    for _role, _scopes in SCOPES.items():
        for _scope in _scopes:
            for _may in (True, False):
                INTENDED[(_m, _t, _role, _scope, _may)] = _why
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

# 1.47 A-7: the user and group names of the firewalls (the fleet settings matrix) are personal data like the lease table: hosts.accounts is "secret", so no token below
# scope admin holds it (the old rules let any token read any GET).
INTENDED.update({("GET", "/api/fleet-settings/accounts", role, scope, may_deploy): "firewall account names are personal data: tokens below admin never hold them (A-7)"
                 for role in SCOPES for scope in ("read", "deploy") if scope in SCOPES[role] for may_deploy in (True, False)})

# 1.47 A-8: the planned reports hold recipient addresses: reports.read is "secret", so no token below scope admin holds it (the old rules let any token read any GET).
INTENDED.update({("GET", path, role, scope, may_deploy): "report recipients are personal data: tokens below admin never hold them (A-8)"
                 for path in ("/api/report-schedules", "/api/report-schedules/summary")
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

# 1.46 (A5): acknowledging an alarm and muting a firewall belong to the new right notifications.ack (prepare tier), so an operator and a
# token of scope deploy may do it; the old rules kept every write below /api/notifications for administrators. A read token and the
# read-only role still may not.
_ACK_ROUTES = (("POST", "/api/notifications/problems/{problem_id}/ack"), ("DELETE", "/api/notifications/problems/{problem_id}/ack"),
               ("POST", "/api/notifications/mutes"), ("DELETE", "/api/notifications/mutes/{mute_id}"))
INTENDED.update({(method, path, "operator", scope, may_deploy): "notifications.ack is a prepare-tier right (A5)"
                 for method, path in _ACK_ROUTES for scope in (None, "deploy") for may_deploy in (True, False)})
INTENDED.update({(method, path, "admin", "deploy", True): "notifications.ack is a prepare-tier right (A5)" for method, path in _ACK_ROUTES})
# 1.46 K6: forgetting a Kea lease writes to the firewall like a network change (an approval-register route), so with "operators may deploy" off only an
# administrator does it. The preview (hosts.leases, read tier) writes nothing. The old rules do not know the path and let an operator write below /api.
INTENDED.update({("POST", "/api/hosts/{host_id}/dhcp/leases/delete", "operator", scope, False): "forgetting a lease writes to the firewall like a network change: needs policy.deploy"
                 for scope in (None, "deploy")})
# ... and its preview only reads the lease table (hosts.leases: every role in a browser session, no token below admin), like the lease table itself; the old
# rules know it as a write below /api.
INTENDED.update({("POST", "/api/hosts/{host_id}/dhcp/leases/delete/preview", role, scope, may_deploy): "the preview reads the lease table (personal data, secret right)"
                 for role in SCOPES for scope in SCOPES[role] for may_deploy in (True, False)})


# 1.47 A-15: the own dashboard layout is a display setting like the theme (SELF): every role reads and saves its own, also with a token that may
# read or write display settings; the old rules kept everything below /api/settings/ for administrators.
INTENDED.update({(method, "/api/settings/dashboard", role, scope, may_deploy): "the own dashboard layout is self-service (A-15)"
                 for method in ("GET", "PUT") for role in SCOPES for scope in SCOPES[role] for may_deploy in (True, False)})

# ... and the stored defaults for roles and everyone are read with settings.view (the old rules let any session read a GET below /api/settings).
INTENDED.update({("GET", "/api/settings/dashboard-defaults", role, scope, may_deploy): "the dashboard defaults need settings.view (A-15)"
                 for role in SCOPES for scope in SCOPES[role] for may_deploy in (True, False)})

# 1.47 A-11: the Git export settings show the address of the remote: settings.view (administrators only), like the other settings pages. The old rules
# kept the settings pages they list by name for administrators and let any session read a GET below /api/settings that they do not know.
INTENDED.update({("GET", "/api/settings/git-export", role, scope, may_deploy): "the Git export settings need settings.view (A-11)"
                 for role in SCOPES for scope in SCOPES[role] for may_deploy in (True, False)})

# 1.48 P0-4: replacing the API key of a firewall needs hosts.manage like adding one; the old rules do not know the path and let an operator (and an
# admin token of scope deploy) write below /api/hosts/{id}.
INTENDED.update({("PUT", "/api/hosts/{host_id}/api-credentials", "operator", scope, may_deploy): "new credentials need hosts.manage, like adding a firewall"
                 for scope in (None, "deploy") for may_deploy in (True, False)})
INTENDED.update({("PUT", "/api/hosts/{host_id}/api-credentials", "admin", "deploy", True): "new credentials need hosts.manage, like adding a firewall"})

# 1.48 S1: the addresses and ports of OPNexus are read with system.status (administrators only), like the web certificate; the old rules do not
# know the paths and let every role read any GET.
INTENDED.update({("GET", path, role, scope, may_deploy): "addresses and ports of OPNexus need system.status"
                 for path in ("/api/system/proxy", "/api/system/proxy/pending") for role in SCOPES for scope in SCOPES[role] for may_deploy in (True, False)})

# ... and changing them is a person's act at a browser (session only): the old rules let an admin-scope token write anywhere below /api.
INTENDED.update({("POST", f"/api/system/proxy/{step}", "admin", "admin", True): "changing addresses and ports is session only (1.48)" for step in ("plan", "apply", "confirm", "revert")})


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
