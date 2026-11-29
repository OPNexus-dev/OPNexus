"""R29: the catalogue, the built-in roles and the decision, without a web request."""
import pytest

from app import permissions as p
from app.route_permissions import ROUTES


def test_the_catalogue_is_consistent():
    names = [x.name for x in p.CATALOGUE]
    assert len(names) == len(set(names)), "a permission is listed twice"
    assert all(x.tier in p.TIERS and x.name.startswith(x.area + ".") for x in p.CATALOGUE)
    assert all(x.admin_only for x in p.CATALOGUE if x.tier == "admin")           # an admin-tier permission is never in a built-in non-admin role


def test_every_permission_is_used_by_a_route_and_every_route_names_a_known_one():
    used = {perm for _, _, perm, _ in ROUTES} - {p.PUBLIC, p.SELF, p.INTERNAL}
    assert used <= set(p.BY_NAME)
    used |= p.CHECKED_IN_CODE
    assert set(p.BY_NAME) - used == set(), "permissions no route needs: " + ", ".join(sorted(set(p.BY_NAME) - used))


def test_the_built_in_roles():
    admin = p.builtin_permissions("admin", operators_may_deploy=True)
    operator_on = p.builtin_permissions("operator", operators_may_deploy=True)
    operator_off = p.builtin_permissions("operator", operators_may_deploy=False)
    reader = p.builtin_permissions("read_only", operators_may_deploy=True)
    assert admin == p.ALL
    assert reader < operator_off < operator_on < admin
    assert {"policy.deploy", "hosts.operate", "vpn.deploy", "certificates.deploy", "maintenance.execute"} <= operator_on
    assert not {"policy.deploy", "hosts.operate", "vpn.deploy"} & operator_off                # the governance switch only affects deploying
    assert {"policy.write", "hosts.prepare", "vpn.write"} <= operator_off
    assert not {"policy.write", "hosts.prepare", "vpn.write", "policy.deploy"} & reader      # read only reads
    for name in ("users.manage", "settings.write", "hosts.manage", "policy.cleanup", "audit.export", "system.update", "ha.manage", "logs.settings", "config.apply"):
        assert name in admin and name not in operator_on and name not in reader
    for name in ("settings.view", "system.status", "ha.status", "backups.download"):    # what only an administrator may see
        assert name in admin and name not in operator_on and name not in reader
    assert p.builtin_permissions("whatever", operators_may_deploy=True) == frozenset()          # an unknown role holds nothing


def test_a_token_only_narrows_what_its_account_may_do():
    admin = p.builtin_permissions("admin", operators_may_deploy=True)
    reader = p.builtin_permissions("read_only", operators_may_deploy=True)
    assert p.effective(admin, None) == admin
    assert p.effective(admin, "admin") == admin
    on_read = p.effective(admin, "read")
    assert on_read and all(p.BY_NAME[n].tier == "read" and not p.BY_NAME[n].secret for n in on_read)
    on_deploy = p.effective(admin, "deploy")
    assert on_read < on_deploy and all(p.BY_NAME[n].tier != "admin" and not p.BY_NAME[n].secret for n in on_deploy)
    assert "policy.deploy" in on_deploy and "users.manage" not in on_deploy
    # a read only account's token can never do more than the account, whatever its scope says
    assert p.effective(reader, "deploy") == p.effective(reader, "read") - {n for n in p.effective(reader, "read") if p.BY_NAME[n].secret}
    assert p.effective(reader, "admin") == reader
    assert p.effective(admin, "no-such-scope") == frozenset()


@pytest.mark.parametrize("held,scope,method,perm,flags,allowed,reason", [
    (frozenset({"policy.read"}), None, "GET", "policy.read", "", True, ""),
    (frozenset({"policy.read"}), None, "GET", "policy.write", "", False, "no_permission"),
    (frozenset(), None, "GET", None, "", False, "unmapped"),                                   # deny by default
    (frozenset(), None, "GET", p.PUBLIC, "", True, ""),
    (frozenset(), None, "POST", p.INTERNAL, "", True, ""),
    (frozenset(), None, "POST", p.SELF, "s", True, ""),                                       # own account: any signed-in person
    (frozenset(), "admin", "POST", p.SELF, "s", False, "session_only"),                       # ... but never with a token
    (frozenset(), "read", "PUT", p.SELF, "a", False, "token_scope"),
    (frozenset(), "deploy", "PUT", p.SELF, "a", False, "token_scope"),
    (frozenset(), "admin", "PUT", p.SELF, "a", True, ""),
    (frozenset({"policy.write"}), "read", "POST", "policy.write", "", False, "token_scope"),   # a read token does not write
    (frozenset({"mcp.use"}), "read", "POST", "mcp.use", "r", True, ""),                        # ... except a POST that only reads
    (frozenset({"policy.read"}), "read", "GET", "policy.read", "s", False, "session_only"),
    (frozenset({"policy.write"}), "deploy", "POST", "policy.write", "", True, ""),
])
def test_the_decision(held, scope, method, perm, flags, allowed, reason):
    verdict = p.decide(held, scope, method, perm, flags)
    assert (verdict.allowed, verdict.reason) == (allowed, reason)


# ── Finding the table row of a request (app/route_index.py) ────────────────────────────────────────────────────

def test_a_path_finds_the_route_template_it_would_be_routed_to():
    from app import route_index
    from app.main import app
    hit = route_index.resolve(app, "GET", "/api/hosts/abc-123/backups")
    assert hit is not None and hit.template == "/api/hosts/{host_id}/backups"
    assert route_index.resolve(app, "HEAD", "/api/hosts/abc-123/backups") is hit                   # HEAD is routed like GET
    # the first route that fits wins, as in the router: a fixed segment before a parameter
    fixed = route_index.resolve(app, "POST", "/api/hosts/tls-probe")
    assert fixed is not None and fixed.template == "/api/hosts/tls-probe"
    assert route_index.resolve(app, "GET", "/api/no-such-route") is None
    assert route_index.resolve(app, "PATCH", "/api/rules") is None                                  # no route takes the method
    # every route of the application is found again by its own sample path and carries a row of the table
    assert all(route_index.TABLE.get((m, p)) is not None for m, p in [(e.methods and next(iter(e.methods)), e.template) for e in route_index.build(app)])
