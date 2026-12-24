"""1.47 A-15: the defaults of the administrators for the dashboard (global and per role): rights, scope, version, audit, clean-up with the role."""
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.preferences import DashboardLayoutDefault
from tests.test_api_tokens import _bearer, _login, _make

PW = "a15-defaults-password-1"
LAYOUT = {"v": 1, "tiles": ["hosts"], "cards": ["fleet", "gateways"]}


async def _role_account(client, key, perms):
    resp = await client.post("/api/roles", json={"name": key, "permissions": list(perms)})
    assert resp.status_code == 201, resp.text
    resp = await client.post("/api/users", json={"username": f"user-{key}", "password": PW, "role": key})
    assert resp.status_code == 201, resp.text
    return await _login(f"user-{key}", PW)


@pytest.mark.asyncio
async def test_defaults_start_empty_and_the_answer_carries_the_factory_layout_and_a_version(client):
    body = (await client.get("/api/settings/dashboard-defaults")).json()
    assert body["defaults"] == [] and body["factory"]["cards"][0] == "fleet" and len(body["version"]) == 16


@pytest.mark.asyncio
async def test_an_administrator_sets_changes_and_removes_a_default(client):
    first = await client.put("/api/settings/dashboard-defaults/global", json={"layout": LAYOUT})
    assert first.status_code == 200 and first.json()["defaults"][0]["scope"] == "global" and first.json()["defaults"][0]["layout"] == LAYOUT
    assert first.json()["defaults"][0]["updated_by"] and first.json()["defaults"][0]["updated_at"]
    again = await client.put("/api/settings/dashboard-defaults/global", json={"layout": {"v": 1, "tiles": [], "cards": ["activity"]}, "expected_version": first.json()["version"]})
    assert again.status_code == 200 and again.json()["version"] != first.json()["version"] and len(again.json()["defaults"]) == 1
    removed = await client.delete("/api/settings/dashboard-defaults/global")
    assert removed.status_code == 200 and removed.json()["defaults"] == []
    assert (await client.delete("/api/settings/dashboard-defaults/global")).status_code == 200      # nothing there: still fine


@pytest.mark.asyncio
async def test_a_stale_version_is_refused_and_nothing_is_changed(client):
    first = (await client.put("/api/settings/dashboard-defaults/global", json={"layout": LAYOUT})).json()
    await client.put("/api/settings/dashboard-defaults/role:operator", json={"layout": LAYOUT})                      # somebody else saved in between
    resp = await client.put("/api/settings/dashboard-defaults/global", json={"layout": {"v": 1, "tiles": [], "cards": []}, "expected_version": first["version"]})
    assert resp.status_code == 409
    async with SessionLocal() as db:
        assert (await db.get(DashboardLayoutDefault, "global")).layout == LAYOUT


@pytest.mark.parametrize("scope", ["everybody", "role:", "role:UPPER", "role:a b", "role:" + "x" * 41, "global2", "Global"])
@pytest.mark.asyncio
async def test_only_global_or_a_role_key_is_a_scope(client, scope):
    resp = await client.put(f"/api/settings/dashboard-defaults/{scope}", json={"layout": LAYOUT})
    assert resp.status_code == 422 and resp.json()["detail"]["params"] == {"field": "scope", "reason": "scope_format"}
    assert (await client.delete(f"/api/settings/dashboard-defaults/{scope}")).status_code == 422


@pytest.mark.asyncio
async def test_the_role_must_exist_built_in_or_custom(client):
    assert (await client.put("/api/settings/dashboard-defaults/role:read_only", json={"layout": LAYOUT})).status_code == 200
    assert (await client.put("/api/settings/dashboard-defaults/role:admin", json={"layout": LAYOUT})).status_code == 200
    assert (await client.put("/api/settings/dashboard-defaults/role:operator", json={"layout": LAYOUT})).status_code == 200
    resp = await client.put("/api/settings/dashboard-defaults/role:ghost", json={"layout": LAYOUT})
    assert resp.status_code == 422 and resp.json()["detail"]["params"] == {"field": "scope", "reason": "unknown_role"}
    assert (await client.post("/api/roles", json={"name": "Plain", "permissions": ["hosts.read"]})).status_code == 201
    assert (await client.put("/api/settings/dashboard-defaults/role:plain", json={"layout": LAYOUT})).status_code == 200


@pytest.mark.asyncio
async def test_a_default_is_checked_like_an_own_layout(client):
    resp = await client.put("/api/settings/dashboard-defaults/global", json={"layout": {"v": 3, "tiles": [], "cards": []}})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "DASHBOARD_LAYOUT_INVALID"
    assert (await client.put("/api/settings/dashboard-defaults/global", json={"layout": None})).status_code == 422
    body = (await client.put("/api/settings/dashboard-defaults/global", json={"layout": {"v": 1, "tiles": ["x", "hosts"], "cards": ["fleet", "fleet"]}})).json()
    assert body["defaults"][0]["layout"] == {"v": 1, "tiles": ["hosts"], "cards": ["fleet"]}


@pytest.mark.asyncio
async def test_a_role_without_the_settings_rights_neither_reads_nor_writes_defaults(client):
    plain = await _role_account(client, "dashplain", ["hosts.read"])
    try:
        assert (await plain.get("/api/settings/dashboard-defaults")).status_code == 403
        assert (await plain.put("/api/settings/dashboard-defaults/global", json={"layout": LAYOUT})).status_code == 403
        assert (await plain.delete("/api/settings/dashboard-defaults/global")).status_code == 403
        assert (await plain.get("/api/settings/dashboard")).status_code == 200            # the own layout needs no right but a session
    finally:
        await plain.aclose()
    viewer = await _role_account(client, "dashview", ["hosts.read", "settings.view"])
    try:
        assert (await viewer.get("/api/settings/dashboard-defaults")).status_code == 200
        assert (await viewer.put("/api/settings/dashboard-defaults/global", json={"layout": LAYOUT})).status_code == 403
    finally:
        await viewer.aclose()
    writer = await _role_account(client, "dashwrite", ["hosts.read", "settings.write"])
    try:
        assert (await writer.put("/api/settings/dashboard-defaults/global", json={"layout": LAYOUT})).status_code == 200
    finally:
        await writer.aclose()


@pytest.mark.asyncio
async def test_a_token_below_the_right_cannot_write_defaults(client):
    token = await _make(client, "read", "defaults-read")
    reader = _bearer(token["token"])
    try:
        assert (await reader.put("/api/settings/dashboard-defaults/global", json={"layout": LAYOUT})).status_code in (401, 403)
    finally:
        await reader.aclose()


@pytest.mark.asyncio
async def test_setting_and_removing_a_default_is_audited_with_scope_and_keys(client):
    await client.put("/api/settings/dashboard-defaults/role:operator", json={"layout": LAYOUT})
    await client.delete("/api/settings/dashboard-defaults/role:operator")
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "settings", AuditEvent.entity_id == "role:operator").order_by(AuditEvent.created_at))).all()
    set_event = next(e for e in events if e.action == "dashboard_default")
    assert set_event.details == {"scope": "role:operator", "tiles": ["hosts"], "cards": ["fleet", "gateways"]}
    assert any(e.action == "dashboard_default_removed" for e in events)


@pytest.mark.asyncio
async def test_deleting_a_custom_role_deletes_its_default_and_no_other(client):
    assert (await client.post("/api/roles", json={"name": "Temp", "permissions": ["hosts.read"]})).status_code == 201
    await client.put("/api/settings/dashboard-defaults/role:temp", json={"layout": LAYOUT})
    await client.put("/api/settings/dashboard-defaults/global", json={"layout": LAYOUT})
    assert (await client.delete("/api/roles/temp")).status_code == 204
    scopes = [d["scope"] for d in (await client.get("/api/settings/dashboard-defaults")).json()["defaults"]]
    assert scopes == ["global"]


@pytest.mark.asyncio
async def test_a_default_with_a_card_the_role_cannot_read_is_stored_as_it_is(client):
    """A layout holds no rights: the lock is decided when the card is shown, and the data comes from an endpoint with its own right."""
    assert (await client.post("/api/roles", json={"name": "Narrow", "permissions": ["hosts.read"]})).status_code == 201
    saved = await client.put("/api/settings/dashboard-defaults/role:narrow", json={"layout": {"v": 1, "tiles": ["approvals"], "cards": ["activity", "approvals"]}})
    assert saved.status_code == 200
    narrow = await _login_for_role(client, "narrow")
    try:
        assert (await narrow.get("/api/settings/dashboard")).json()["layout"]["cards"] == ["activity", "approvals"]
        assert (await narrow.get("/api/approvals/summary")).status_code == 403
        assert (await narrow.get("/api/dashboard")).json()["recent_activity"] == []
    finally:
        await narrow.aclose()


async def _login_for_role(client, key):
    resp = await client.post("/api/users", json={"username": f"user-{key}", "password": PW, "role": key})
    assert resp.status_code == 201, resp.text
    return await _login(f"user-{key}", PW)
