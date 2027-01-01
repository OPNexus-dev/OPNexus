"""R29c: three gaps in the custom roles (docs/DESIGN-SCOPE.md 2.4, B1 to B3).

B1  the search needs hosts.read for the route, but each kind of hit needs the read permission of its own page
B2  the dashboard needs hosts.read for the route, but the audit trail and each kind of open action need their own read permission
B3  a scheduled maintenance does not run when the account that planned it may no longer execute maintenance (status "skipped")

The built-in roles must not notice any of it: the equality tests compare what admin, operator and read_only get.
"""
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from app import permissions
from app.database import SessionLocal
from app.models import HostOperation
from app.models.alias_deployment import AliasDeployment
from app.models.audit import AuditEvent
from app.models.network_inventory import NetworkInventory
from app.models.ipsec_tunnel_deployment import IpsecTunnelDeployment
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.models.scheduled_maintenance import ScheduledMaintenance
from app.models.user import AdminUser
from app.route_permissions import ROUTES
from app.schemas.dns import DnsOverride, HostDnsData
from app.routers import dashboard, search
from app.services import audit_service, notification_checks, scheduled_maintenance_service
from tests.test_api_tokens import PASSWORD, _bearer, _login
from tests.test_maintenance import mock_reads
from tests.test_mcp import _call
from tests.test_rules import _create_host

PW = "r29c-role-password-1"
WORD = "zebra"
CATEGORIES = set(search.CATEGORY_PERMISSION) - {"plugin-jobs"}      # the plugin jobs need a job to be found: tests/test_plugin_job_footprint.py


async def _account(client, username, role):
    resp = await client.post("/api/users", json={"username": username, "password": PW, "role": role})
    assert resp.status_code == 201, resp.text
    return await _login(username, PW)


async def _role_account(client, key, perms):
    resp = await client.post("/api/roles", json={"name": key, "permissions": list(perms)})
    assert resp.status_code == 201, resp.text
    return await _account(client, f"user-{key}", key)


def _categories(hits) -> set[str]:
    return {h["category"] for h in hits}


# ── B1: search ───────────────────────────────────────────────────────────────────────────────────────────

async def _seed_search(client, respx_mock) -> dict:
    """One object of every kind the search knows, each with "zebra" in a searched column."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, f"{WORD}-fw", "https://fw1.test")
    posts = [
        ("/api/rules", {"description": f"{WORD} rule", "interface": "lan", "direction": "in", "protocol": "tcp", "action": "pass",
                        "source_net": "any", "destination_net": "10.10.10.5", "destination_port": "22", "target_host_ids": [host["id"]]}),
        ("/api/aliases", {"name": f"{WORD}_alias", "type": "host", "content": "10.0.1.10", "description": "", "target_host_ids": [host["id"]]}),
        ("/api/port-forward", {"description": f"{WORD} forward", "interface": "wan", "protocol": "tcp", "source_net": "any",
                               "destination_net": "wan_address", "destination_port": "443", "target": "10.0.1.20", "local_port": "8443",
                               "target_host_ids": [host["id"]]}),
        ("/api/ipsec/tunnels", {"description": f"{WORD} tunnel", "local_address": "203.0.113.1", "remote_address": "198.51.100.1",
                                "ike_version": "ikev2", "proposal": "default", "local_identity": "203.0.113.1", "remote_identity": "198.51.100.1",
                                "local_networks": "10.10.0.0/24", "remote_networks": "10.20.0.0/24", "esp_proposal": "default", "enabled": True,
                                "target_host_ids": [], "target_group_ids": [], "pre_shared_key": "correct-horse-battery-staple"}),
        ("/api/certificates/managed", {"host_id": host["id"], "action": "import", "description": f"{WORD} cert", "commonname": "", "country": "DE",
                                       "state": "", "city": "", "organization": "", "email": "", "key_type": "2048", "digest": "sha256",
                                       "cert_type": "server_cert", "lifetime": 397, "caref": None, "csr_payload": None,
                                       "crt_payload": "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----", "private_key": "FAKE-PRIVATE-KEY"}),
        ("/api/groups", {"name": f"{WORD}-group", "host_ids": [host["id"]]}),
        ("/api/ids/profiles", {"name": f"{WORD}-ids", "mode": "ids", "interfaces": ["lan"], "rulesets": [], "target_host_ids": [host["id"]]}),
        ("/api/fw-accounts", {"username": f"{WORD}-user", "full_name": "", "email": "", "comment": "", "disabled": False, "expires": None, "shell": "", "privileges": [],
                              "admin_group": False, "memberships_managed": True, "ssh_keys_managed": True, "ssh_keys": [], "group_ids": [], "ensure": "present",
                              "target_host_ids": [host["id"]]}),
    ]
    for path, body in posts:
        resp = await client.post(path, json=body)
        assert resp.status_code == 201, (path, resp.text)
    root = await client.post("/api/policy-hierarchy/groups", json={"name": "Root", "description": "", "parent_id": None})
    assert root.status_code == 201, root.text
    resp = await client.post("/api/policy-hierarchy/rules", json={
        "hierarchy_group_id": root.json()["id"], "rulebase": "pre", "description": f"{WORD} hierarchy", "interface": "lan", "direction": "in",
        "protocol": "any", "action": "block", "source_net": "any", "destination_net": "any"})
    assert resp.status_code == 201, resp.text
    # the DNS cache of the firewall (WP-13): the category "dns" reads it and needs hosts.read like the page it links to
    async with SessionLocal() as db:
        override = DnsOverride(uuid=str(uuid.uuid4()), hostname=f"{WORD}-name", domain="example.test", server="192.0.2.10")
        db.add(NetworkInventory(host_id=uuid.UUID(host["id"]), area="dns", data=HostDnsData(overrides=[override]).model_dump(mode="json"),
                                fetched_at=datetime.now(timezone.utc)))
        await db.commit()
    return host


@pytest.mark.asyncio
async def test_a_role_with_only_hosts_read_finds_firewalls_and_nothing_else(client, respx_mock):
    await _seed_search(client, respx_mock)
    assert _categories((await client.get("/api/search", params={"q": WORD})).json()) == CATEGORIES      # the administrator finds all
    narrow = await _role_account(client, "hostsonly", ["hosts.read"])
    try:
        hits = (await narrow.get("/api/search", params={"q": WORD})).json()
        assert _categories(hits) == {"hosts", "dns", "addresses", "ids"}      # the DNS names of the firewalls belong to hosts.read (WP-13), so do their addresses (P2-11)
        assert all(WORD in h["title"] for h in hits if h["category"] != "addresses") and all(WORD in (h["subtitle"] or "") for h in hits if h["category"] == "addresses")
        # nothing of the other kinds leaks into the titles, subtitles or links either
        assert not [h for h in hits if h["category"] == "hosts" and h["href"].split("?")[0] != f"/hosts/{h['id']}"]
        assert not [h for h in hits if h["category"] == "dns" and not h["href"].startswith("/network/dns?host=")]
        assert not [h for h in hits if h["category"] == "addresses" and not h["href"].startswith("/addresses?q=")]
    finally:
        await narrow.aclose()


@pytest.mark.parametrize("perm,expected", [
    ("policy.read", {"rules", "aliases", "nat", "groups", "policy-hierarchy"}),
    ("vpn.read", {"vpn"}),
    ("certificates.read", {"certificates"}),
])
@pytest.mark.asyncio
async def test_each_kind_of_hit_follows_its_own_read_permission(client, respx_mock, perm, expected):
    await _seed_search(client, respx_mock)
    account = await _role_account(client, "r" + perm.replace(".", ""), ["hosts.read", perm])
    try:
        assert _categories((await account.get("/api/search", params={"q": WORD})).json()) == {"hosts", "dns", "addresses", "ids"} | expected
    finally:
        await account.aclose()


@pytest.mark.asyncio
async def test_the_mcp_search_tool_and_a_token_see_what_the_account_sees(client, respx_mock):
    await _seed_search(client, respx_mock)
    account = await _role_account(client, "mcphosts", ["hosts.read", "mcp.use"])
    try:
        token = (await account.post("/api/tokens", json={"name": "ai", "scope": "read", "current_password": PW})).json()
        async with _bearer(token["token"]) as api:
            assert _categories((await api.get("/api/search", params={"q": WORD})).json()) == {"hosts", "dns", "addresses", "ids"}
            result = await _call(api, "search", q=WORD)
            assert result["isError"] is False
            assert _categories(json.loads(result["content"][0]["text"])) == {"hosts"}      # WP-13b: the MCP search has no DNS group
    finally:
        await account.aclose()
    # the same tool for an administrator token still finds every group but DNS
    admin_token = (await client.post("/api/tokens", json={"name": "ai", "scope": "read", "current_password": PASSWORD})).json()
    async with _bearer(admin_token["token"]) as api:
        assert _categories(json.loads((await _call(api, "search", q=WORD))["content"][0]["text"])) == CATEGORIES - {"dns", "addresses", "ids", "accounts"}       # the MCP search has no DNS, address and IDS group


@pytest.mark.asyncio
async def test_the_built_in_roles_search_exactly_as_before(client, respx_mock):
    await _seed_search(client, respx_mock)
    expected = (await client.get("/api/search", params={"q": WORD})).json()
    assert _categories(expected) == CATEGORIES
    for role in ("operator", "read_only"):
        account = await _account(client, f"builtin-{role}", role)
        try:
            assert (await account.get("/api/search", params={"q": WORD})).json() == expected, role
        finally:
            await account.aclose()
    # a read token of the administrator keeps the read tier: the same hits
    token = (await client.post("/api/tokens", json={"name": "t", "scope": "read", "current_password": PASSWORD})).json()
    async with _bearer(token["token"]) as api:
        assert (await api.get("/api/search", params={"q": WORD})).json() == [h for h in expected if h["category"] != "accounts"]      # hosts.accounts is "secret": no token below scope admin holds it


def _route_permission(method: str, path: str) -> str:
    return next(perm for m, p, perm, _ in ROUTES if (m, p) == (method, path))


def test_the_search_categories_use_the_permissions_of_the_pages_they_link_to():
    list_routes = {
        "hosts": "/api/hosts", "rules": "/api/rules", "aliases": "/api/aliases", "nat": "/api/port-forward", "vpn": "/api/ipsec/tunnels",
        "certificates": "/api/certificates/managed", "groups": "/api/groups", "policy-hierarchy": "/api/policy-hierarchy/rules",
        "dns": "/api/dns/records",      # the page the hits link to reads the same cache (WP-12a)
        "addresses": "/api/addresses",   # P2-11: the page the hits link to
        "plugin-jobs": "/api/plugin-jobs",   # 1.47 B-4
        "ids": "/api/ids/profiles",
        "accounts": "/api/fw-accounts",   # 1.47 B-2a: the page the hits link to
    }
    assert set(list_routes) == CATEGORIES | {"plugin-jobs"}
    for category, path in list_routes.items():
        assert search.CATEGORY_PERMISSION[category] == _route_permission("GET", path), category
        assert permissions.BY_NAME[search.CATEGORY_PERMISSION[category]].tier == "read"
    # nat has three queryable models: all of their list routes need the same permission
    for path in ("/api/one-to-one", "/api/outbound-nat"):
        assert _route_permission("GET", path) == search.CATEGORY_PERMISSION["nat"]
    for path in ("/api/openvpn/instances", "/api/wireguard/tunnels"):
        assert _route_permission("GET", path) == search.CATEGORY_PERMISSION["vpn"]
    # the route itself is unchanged: hosts.read opens it
    assert _route_permission("GET", "/api/search") == "hosts.read"


def test_every_category_a_hit_can_have_is_in_the_table():
    source = Path(search.__file__).read_text()
    called = set(re.findall(r'^        "([a-z-]+)",\n        request,\n    \)', source, flags=re.M))
    called |= set(re.findall(r'_search_(?:addresses|accounts)\(db, q, limit, "([a-z-]+)", request\)', source))      # P2-11: the one that is called on a single line
    called |= set(re.findall(r'"([a-z-]+)" in wanted:\n\s+hits \+= await _search_plugin_jobs', source))    # 1.47 B-4
    assert set(re.findall(r'category="([a-z-]+)"', source)) == CATEGORIES | {"plugin-jobs"} and called == CATEGORIES | {"plugin-jobs"}


# ── B2: dashboard ────────────────────────────────────────────────────────────────────────────────────────

async def _seed_dashboard(client, respx_mock) -> None:
    mock_reads(respx_mock)
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-dash", "https://fw-dash.test")
    host_id = uuid.UUID(host["id"])
    rule = await client.post("/api/rules", json={"description": "dash rule", "interface": "lan", "direction": "in", "protocol": "tcp", "action": "pass",
                                                 "source_net": "any", "destination_net": "any", "target_host_ids": []})
    assert rule.status_code == 201, rule.text
    alias = await client.post("/api/aliases", json={"name": "dash_alias", "type": "host", "content": "10.0.0.1", "description": "", "target_host_ids": []})
    assert alias.status_code == 201, alias.text
    tunnel = await client.post("/api/ipsec/tunnels", json={
        "description": "dash tunnel", "local_address": "203.0.113.1", "remote_address": "198.51.100.1", "ike_version": "ikev2", "proposal": "default",
        "local_identity": "203.0.113.1", "remote_identity": "198.51.100.1", "local_networks": "10.10.0.0/24", "remote_networks": "10.20.0.0/24",
        "esp_proposal": "default", "enabled": True, "target_host_ids": [], "target_group_ids": [], "pre_shared_key": "correct-horse-battery-staple"})
    assert tunnel.status_code == 201, tunnel.text
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=uuid.UUID(rule.json()["id"]), host_id=host_id, status="error", message="x"))
        db.add(AliasDeployment(alias_id=uuid.UUID(alias.json()["id"]), host_id=host_id, status="pending"))
        db.add(IpsecTunnelDeployment(tunnel_id=uuid.UUID(tunnel.json()["id"]), host_id=host_id, status="error", message="y"))
        db.add(HostOperation(host_id=host_id, host_name="fw-dash", actor="admin", action="reboot", expires_at=datetime.now(timezone.utc),
                             fingerprint="", snapshot={}, status="submitted", started_at=datetime.now(timezone.utc)))
        await db.commit()


def _kinds(body) -> set[str]:
    return {a["kind"] for a in body["pending_actions"]}


@pytest.mark.asyncio
async def test_a_role_with_only_hosts_read_gets_neither_audit_trail_nor_open_actions(client, respx_mock):
    await _seed_dashboard(client, respx_mock)
    full = (await client.get("/api/dashboard")).json()
    assert _kinds(full) == {"rule", "alias", "ipsec", "host_operation"} and len(full["recent_activity"]) > 0
    narrow = await _role_account(client, "dashhosts", ["hosts.read"])
    try:
        body = (await narrow.get("/api/dashboard")).json()
        assert [h["name"] for h in body["hosts"]] == ["fw-dash"]          # the fleet itself is what hosts.read is for
        assert body["pending_actions"] == [] and body["recent_activity"] == []
    finally:
        await narrow.aclose()


@pytest.mark.parametrize("perm,kinds", [
    ("policy.read", {"rule", "alias"}),
    ("vpn.read", {"ipsec"}),
    ("maintenance.read", {"host_operation"}),
    ("audit.read", set()),
])
@pytest.mark.asyncio
async def test_each_open_action_and_the_audit_trail_follow_their_own_read_permission(client, respx_mock, perm, kinds):
    await _seed_dashboard(client, respx_mock)
    account = await _role_account(client, "d" + perm.replace(".", ""), ["hosts.read", perm])
    try:
        body = (await account.get("/api/dashboard")).json()
        assert _kinds(body) == kinds
        assert (len(body["recent_activity"]) > 0) == (perm == "audit.read")
    finally:
        await account.aclose()


@pytest.mark.asyncio
async def test_the_built_in_roles_get_the_same_dashboard_as_before(client, respx_mock):
    await _seed_dashboard(client, respx_mock)
    expected = (await client.get("/api/dashboard")).json()
    assert len(expected["pending_actions"]) == 4 and len(expected["recent_activity"]) > 0
    for role in ("operator", "read_only"):
        account = await _account(client, f"dash-{role}", role)
        try:
            body = (await account.get("/api/dashboard")).json()
            assert body["pending_actions"] == expected["pending_actions"], role
            async with SessionLocal() as db:
                newest = (await db.scalars(select(AuditEvent).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(60))).all()
                # (U3b: one row per operation instead of the newest 15 rows; a role that may read the audit trail gets the same list as before)
                shown = [str(row.id) for row, _, _ in dashboard._one_row_per_operation(newest)[:15]]
            assert [a["id"] for a in body["recent_activity"]] == shown and len(shown) > 0, role
        finally:
            await account.aclose()


@pytest.mark.asyncio
async def test_the_metrics_still_count_every_kind_of_open_action(client, respx_mock):
    await _seed_dashboard(client, respx_mock)
    async with SessionLocal() as db:
        assert {a.kind for a in await dashboard.collect_pending_actions(db)} == {"rule", "alias", "ipsec", "host_operation"}
        assert {a.kind for a in await dashboard.collect_pending_actions(db, frozenset())} == set()


def test_every_kind_of_open_action_names_a_read_permission_that_a_page_needs():
    source = Path(dashboard.__file__).read_text()
    wanted = set(re.findall(r'wanted\("([a-z_]+)"\)', source))
    assert wanted == set(dashboard.KIND_PERMISSION)
    pages = {"policy.read": "/api/rules", "vpn.read": "/api/ipsec/tunnels", "maintenance.read": "/api/maintenance-windows", "hosts.read": "/api/ids/profiles", "hosts.accounts": "/api/fw-accounts"}
    for perm in set(dashboard.KIND_PERMISSION.values()):
        assert permissions.BY_NAME[perm].tier == "read"
        assert _route_permission("GET", pages[perm]) == perm
    assert _route_permission("GET", "/api/audit") == "audit.read"
    assert _route_permission("GET", "/api/dashboard") == "hosts.read"


# ── B3: scheduled maintenance ────────────────────────────────────────────────────────────────────────────

async def _due(h, actor, origin="manual"):
    async with SessionLocal() as db:
        sched = ScheduledMaintenance(
            host_id=uuid.UUID(h["id"]), host_name="fw1", action="reboot", run_at=datetime.now(timezone.utc) - timedelta(minutes=1),
            actor=actor, created_at=datetime.now(timezone.utc), origin=origin,
        )
        db.add(sched)
        await db.commit()
        return sched.id


async def _make_user(client, username, role):
    resp = await client.post("/api/users", json={"username": username, "password": PW, "role": role})
    assert resp.status_code == 201, resp.text


async def _fire(sched_id):
    async with SessionLocal() as db:
        result = await scheduled_maintenance_service.fire_due(db)
        return result, await db.get(ScheduledMaintenance, sched_id)


@pytest.mark.asyncio
async def test_a_plan_whose_creator_is_gone_is_skipped_and_nothing_reaches_the_firewall(client, respx_mock):
    mock_reads(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    reboot = respx_mock.post("https://fw1.test/api/core/system/reboot").respond(200, json={"status": "ok"})
    sched_id = await _due(h, "someone-deleted")
    result, sched = await _fire(sched_id)
    assert sched.status == "skipped"
    assert result == {"due": 1, "fired": 0, "blocked_or_failed": 1, "postponed": 0}
    assert sched.result["skipped"] == "creator_no_permission" and sched.result["error"] == scheduled_maintenance_service.SKIPPED_NO_PERMISSION
    assert reboot.call_count == 0
    async with SessionLocal() as db:
        assert (await db.scalars(select(HostOperation))).all() == []           # not even an operation row, so no lock either
        event = (await db.scalars(select(AuditEvent).where(AuditEvent.entity_id == str(sched_id)))).one()
    assert event.status == "denied" and event.actor == "someone-deleted (geplant)" and event.details["skipped"] == "creator_no_permission"


@pytest.mark.asyncio
async def test_a_plan_whose_creator_lost_the_right_is_skipped_and_reported_through_the_notification_channel(client, respx_mock):
    mock_reads(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    reboot = respx_mock.post("https://fw1.test/api/core/system/reboot").respond(200, json={"status": "ok"})
    role = await client.post("/api/roles", json={"name": "planner", "permissions": ["hosts.read", "maintenance.read", "maintenance.plan", "maintenance.execute"]})
    assert role.status_code == 201, role.text
    await _make_user(client, "planner-pat", "planner")
    sched_id = await _due(h, "planner-pat")
    # the right is withdrawn after the plan was made: the role loses maintenance.execute
    assert (await client.put("/api/roles/planner", json={"name": "planner", "permissions": ["hosts.read", "maintenance.read", "maintenance.plan"]})).status_code == 200
    _, sched = await _fire(sched_id)
    assert sched.status == "skipped" and reboot.call_count == 0
    async with SessionLocal() as db:
        problems = await notification_checks.check_scheduled_maintenance_failed(db)
    assert problems[str(sched_id)]["message"] == scheduled_maintenance_service.SKIPPED_NO_PERMISSION
    # shown in the list of the host as such
    listed = (await client.get(f"/api/hosts/{h['id']}/maintenance/schedule")).json()
    assert [(s["status"], s["result"]["skipped"]) for s in listed] == [("skipped", "creator_no_permission")]


@pytest.mark.asyncio
async def test_a_plan_whose_creator_has_a_role_that_was_removed_is_skipped(client, respx_mock):
    mock_reads(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    async with SessionLocal() as db:
        db.add(AdminUser(username="orphan", password_hash="x", role="vanished"))
        await db.commit()
    _, sched = await _fire(await _due(h, "orphan"))
    assert sched.status == "skipped"


@pytest.mark.parametrize("role,perms", [
    ("admin", None),
    ("operator", None),
    ("custom", ["hosts.read", "maintenance.execute"]),
])
@pytest.mark.asyncio
async def test_a_plan_whose_creator_may_still_execute_runs_as_before(client, respx_mock, role, perms):
    mock_reads(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    reboot = respx_mock.post("https://fw1.test/api/core/system/reboot").respond(200, json={"status": "ok"})
    if perms is not None:
        assert (await client.post("/api/roles", json={"name": "runner", "permissions": perms})).status_code == 201
        role = "runner"
    username = "admin" if role == "admin" else f"creator-{role}"
    if role != "admin":
        await _make_user(client, username, role)
    result, sched = await _fire(await _due(h, username))
    assert result == {"due": 1, "fired": 1, "blocked_or_failed": 0, "postponed": 0}
    assert sched.status == "succeeded" and reboot.call_count == 1


@pytest.mark.asyncio
async def test_an_operator_plan_is_skipped_when_operators_may_no_longer_deploy(client, respx_mock):
    mock_reads(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    reboot = respx_mock.post("https://fw1.test/api/core/system/reboot").respond(200, json={"status": "ok"})
    await _make_user(client, "olga-operator", "operator")
    sched_id = await _due(h, "olga-operator")
    async with SessionLocal() as db:
        from app.services import permission_service
        assert "maintenance.execute" in await permission_service.role_permissions(db, "operator", may_deploy=True)
        assert "maintenance.execute" not in await permission_service.role_permissions(db, "operator", may_deploy=False)
    resp = await client.put("/api/settings/governance", json={"operators_may_deploy": False})
    assert resp.status_code == 200, resp.text
    _, sched = await _fire(sched_id)
    assert sched.status == "skipped" and reboot.call_count == 0


@pytest.mark.asyncio
async def test_a_rollout_step_is_not_judged_by_the_creator_name(client, respx_mock):
    """Its permission check is the rollout engine's (may_roll_out against whoever started the run); fire_due leaves it to that."""
    mock_reads(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    reboot = respx_mock.post("https://fw1.test/api/core/system/reboot").respond(200, json={"status": "ok"})
    _, sched = await _fire(await _due(h, "no-such-account", origin="rollout"))
    assert sched.status == "succeeded" and reboot.call_count == 1


def test_the_skipped_text_is_known_to_the_frontend_translation_table():
    path = Path(__file__).resolve().parents[2] / "frontend" / "lib" / "i18n" / "serverMessages.ts"
    if not path.exists():
        pytest.skip("the frontend is not part of the backend test image (scripts/check_server_texts.py covers it there)")
    table = path.read_text()
    assert json.dumps(scheduled_maintenance_service.SKIPPED_NO_PERMISSION, ensure_ascii=False) in table


def test_the_central_permission_table_is_unchanged_in_shape():
    """The catalogue and the three built-in roles keep their shape: 47 permissions of 1.42, the three of the approvals (R18), policy.recertify (R22) and hosts.leases (R31)."""
    assert permissions.TIERS == ("read", "prepare", "deploy", "admin")
    assert len(permissions.CATALOGUE) == len(permissions.ALL) == 64   # 47 + approvals.read/request/decide (R18) + policy.recertify (R22) + hosts.leases (R31, 1.44) + notifications.ack (A5, 1.46) + backups.baseline (A-3, 1.47) + hosts.accounts (A-7, 1.47) + reports.read/reports.plan (A-8, 1.47) + ids.write/ids.deploy (B-3, 1.47) + accounts.write/accounts.deploy (B-2a, 1.47) + guarded_change.read/write/operate (1.48)
    assert permissions.builtin_permissions("admin", operators_may_deploy=True) == permissions.ALL
    read = permissions.builtin_permissions("read_only", operators_may_deploy=True)
    for needed in ("hosts.read", "policy.read", "vpn.read", "certificates.read", "maintenance.read", "audit.read"):
        assert needed in read and needed in permissions.builtin_permissions("operator", operators_may_deploy=False)
    assert "maintenance.execute" in permissions.builtin_permissions("operator", operators_may_deploy=True)
    assert "maintenance.execute" not in permissions.builtin_permissions("operator", operators_may_deploy=False)
