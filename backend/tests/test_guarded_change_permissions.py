"""Guarded Change's own rights: guarded_change.read / guarded_change.write / guarded_change.operate (tiers read / prepare / deploy)."""
import importlib.util
import uuid
from pathlib import Path

from app import permissions
from app.route_permissions import ROUTES
from tests.test_r29c_gaps import _role_account
from tests.test_guarded_change import make_host, make_profile


def test_the_rights_are_in_the_catalogue_with_their_tiers():
    assert {p: permissions.BY_NAME[p].tier for p in ("guarded_change.read", "guarded_change.write", "guarded_change.operate")} == \
        {"guarded_change.read": "read", "guarded_change.write": "prepare", "guarded_change.operate": "deploy"}
    assert "guarded_change.read" in permissions.builtin_permissions("read_only", operators_may_deploy=True)
    assert {"guarded_change.read", "guarded_change.write"} <= permissions.builtin_permissions("operator", operators_may_deploy=False)
    assert "guarded_change.operate" not in permissions.builtin_permissions("operator", operators_may_deploy=False)
    assert "guarded_change.operate" in permissions.builtin_permissions("operator", operators_may_deploy=True)


def test_every_guarded_change_route_asks_for_a_guarded_change_right_except_the_admin_ones():
    rows = {(m, p): perm for m, p, perm, _ in ROUTES if p.startswith("/api/guarded-change/")}
    assert rows and all(perm.startswith("guarded_change.") or perm == "hosts.manage" for perm in rows.values()), rows
    assert rows[("POST", "/api/guarded-change/hosts/{host_id}/operations")] == "guarded_change.operate"
    assert rows[("PUT", "/api/guarded-change/profiles/{profile_id}")] == "guarded_change.write"
    assert rows[("POST", "/api/guarded-change/hosts/{host_id}/preview")] == "guarded_change.write"
    assert rows[("GET", "/api/guarded-change/operations")] == "guarded_change.read"
    assert rows[("POST", "/api/guarded-change/hosts/{host_id}/selftest")] == "hosts.manage"


def test_the_migration_gives_custom_roles_what_their_policy_rights_allowed():
    path = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0075_guarded_change_permissions.py"
    spec = importlib.util.spec_from_file_location("m0051", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.granted(["hosts.read", "policy.read"]) == ["hosts.read", "policy.read", "guarded_change.read"]
    assert m.granted(["policy.read", "policy.write", "policy.deploy"])[-3:] == ["guarded_change.read", "guarded_change.write", "guarded_change.operate"]
    assert m.granted(["policy.read", "guarded_change.read"]) == ["policy.read", "guarded_change.read"]       # nothing twice
    assert m.granted(["vpn.read"]) == ["vpn.read"]


async def test_a_read_role_sees_operations_but_cannot_change_profiles(client):
    c = await _role_account(client, "gc-reader", ["guarded_change.read"])
    assert (await c.get("/api/guarded-change/operations")).status_code == 200
    r = await c.post("/api/guarded-change/profiles", json={})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "PERMISSION_MISSING"


async def test_deploying_an_opnexus_rule_guarded_needs_policy_deploy_too(client):
    host = await make_host()
    prof = await make_profile(host)
    body = {"profile_id": str(prof.id), "change": {"op": "add", "rule": {"action": "block"}}, "source_rule_id": str(uuid.uuid4())}
    c = await _role_account(client, "gc-operator", ["guarded_change.read", "guarded_change.write", "guarded_change.operate"])
    r = await c.post(f"/api/guarded-change/hosts/{host.id}/operations", json=body)
    assert r.status_code == 403 and r.json()["detail"]["params"]["permission"] == "policy.deploy", r.text
    c2 = await _role_account(client, "gc-rule-operator", ["guarded_change.read", "guarded_change.operate", "policy.read", "policy.deploy"])
    r2 = await c2.post(f"/api/guarded-change/hosts/{host.id}/operations", json=body)
    assert r2.status_code == 404, r2.text            # past the right check: the (random) rule does not exist
    r3 = await c.get(f"/api/guarded-change/hosts/{host.id}/rules/{uuid.uuid4()}/change")
    assert r3.status_code == 403 and r3.json()["detail"]["params"]["permission"] == "policy.read"


async def test_guarded_change_never_gives_more_rights_than_the_area_has(client):
    """Review B6R-08: on top of guarded_change.operate a change needs the deploy right of its area."""
    host = await make_host()
    prof = await make_profile(host)
    c = await _role_account(client, "gc-only", ["guarded_change.read", "guarded_change.operate"])
    for change, right in (({"op": "add", "rule": {"action": "block"}}, "policy.deploy"),
                          ({"type": "gateway", "op": "delete", "uuid": str(uuid.uuid4())}, "hosts.operate"),
                          ({"type": "wireguard_peer", "op": "delete", "uuid": str(uuid.uuid4())}, "vpn.deploy"),
                          ({"type": "changeset", "op": "apply", "parts": [{"type": "route", "op": "delete", "uuid": str(uuid.uuid4())},
                                                                  {"op": "delete", "uuid": str(uuid.uuid4())}]}, "hosts.operate")):
        r = await c.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": str(prof.id), "change": change})
        assert r.status_code == 403 and r.json()["detail"]["params"]["permission"] == right, (change, r.text)
    r = await c.post("/api/guarded-change/rollouts", json={"steps": [{"profile_id": str(prof.id), "change": {"type": "vip", "op": "delete", "uuid": str(uuid.uuid4())}}]})
    assert r.status_code == 403 and r.json()["detail"]["params"]["permission"] == "hosts.operate"
