"""1.47 A-15: the layout of the dashboard of one account (GET/PUT /api/settings/dashboard) and the rules for what a layout may contain."""
import json

import pytest
from sqlalchemy import select, text

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.preferences import DashboardLayoutDefault, UserPreferences
from app.models.user import AdminUser
from app.services import dashboard_layout_service as service
from tests.test_api_tokens import _bearer, _login, _make

PW = "a15-layout-password-1"
OWN = {"v": 1, "tiles": ["online", "hosts"], "cards": ["gateways", "fleet", "approvals"]}


async def _account(client, username, role="operator"):
    resp = await client.post("/api/users", json={"username": username, "password": PW, "role": role})
    assert resp.status_code == 201, resp.text
    return await _login(username, PW)


@pytest.mark.asyncio
async def test_an_account_that_never_customized_gets_the_factory_layout(client):
    body = (await client.get("/api/settings/dashboard")).json()
    assert body["source"] == "factory" and body["role"] == "admin"
    assert body["layout"] == service.FACTORY_LAYOUT_V1


def test_the_factory_layout_is_frozen_and_holds_no_new_entry():
    """A later update never adds an entry to it: a different factory layout would be a V2 and a decision about everybody who never customized."""
    assert service.FACTORY_LAYOUT_V1 == {
        "v": 1,
        "tiles": ["hosts", "online", "pending", "warnings"],
        "cards": ["fleet", "gateways", "posture", "pending", "warnings", "activity"],
    }
    assert not set(service.NEW_IN_147) & (set(service.FACTORY_LAYOUT_V1["tiles"]) | set(service.FACTORY_LAYOUT_V1["cards"]))
    assert set(service.FACTORY_LAYOUT_V1["tiles"]) <= set(service.TILE_KEYS) and set(service.FACTORY_LAYOUT_V1["cards"]) <= set(service.CARD_KEYS)
    assert service.factory() is not service.FACTORY_LAYOUT_V1 and service.factory()["cards"] is not service.FACTORY_LAYOUT_V1["cards"]    # a copy: nobody edits the frozen one


@pytest.mark.asyncio
async def test_the_own_layout_is_kept_applies_to_nobody_else_and_can_be_restored(client):
    other = await _account(client, "someone-else")
    try:
        saved = await client.put("/api/settings/dashboard", json={"layout": OWN})
        assert saved.status_code == 200 and saved.json()["source"] == "user" and saved.json()["layout"] == OWN
        assert (await client.get("/api/settings/dashboard")).json()["layout"] == OWN
        assert (await other.get("/api/settings/dashboard")).json() == {"layout": service.factory(), "source": "factory", "role": "operator"}
        restored = await client.put("/api/settings/dashboard", json={"layout": None})
        assert restored.json()["source"] == "factory" and restored.json()["layout"] == service.factory()
        async with SessionLocal() as db:
            row = (await db.scalars(select(UserPreferences))).first()
            assert row is not None and row.dashboard_layout is None
            assert (await db.execute(text("SELECT dashboard_layout IS NULL FROM user_preferences"))).scalar() is True      # SQL NULL, not a JSON null
    finally:
        await other.aclose()


@pytest.mark.asyncio
async def test_saving_the_layout_leaves_theme_and_language_alone_and_the_other_way_round(client):
    assert (await client.put("/api/settings", json={"theme": "dark", "language": "de"})).status_code == 200
    assert (await client.put("/api/settings/dashboard", json={"layout": OWN})).status_code == 200
    settings = (await client.get("/api/settings")).json()
    assert settings["theme"] == "dark" and settings["language"] == "de"
    assert (await client.put("/api/settings", json={"theme": "light"})).status_code == 200
    assert (await client.get("/api/settings/dashboard")).json()["layout"] == OWN


@pytest.mark.asyncio
async def test_a_layout_without_a_preferences_row_creates_one_with_the_usual_defaults(client):
    async with SessionLocal() as db:
        assert (await db.scalars(select(UserPreferences))).first() is None
    assert (await client.put("/api/settings/dashboard", json={"layout": OWN})).status_code == 200
    settings = (await client.get("/api/settings")).json()
    assert settings["theme"] == "system" and settings["language"] is None and settings["setup_done"] is False


@pytest.mark.asyncio
async def test_unknown_keys_are_dropped_and_doubles_removed_when_saving(client):
    layout = {"v": 1, "tiles": ["hosts", "nonsense", "hosts", "online"], "cards": ["fleet", "fleet", "removed_card", "activity"], "color": "red"}
    body = (await client.put("/api/settings/dashboard", json={"layout": layout})).json()
    assert body["layout"] == {"v": 1, "tiles": ["hosts", "online"], "cards": ["fleet", "activity"]}        # first one stays, other fields are not stored
    async with SessionLocal() as db:
        assert "color" not in (await db.scalars(select(UserPreferences))).first().dashboard_layout


@pytest.mark.asyncio
async def test_empty_lists_are_allowed_everything_may_be_hidden(client):
    body = (await client.put("/api/settings/dashboard", json={"layout": {"v": 1, "tiles": [], "cards": []}})).json()
    assert body["layout"] == {"v": 1, "tiles": [], "cards": []} and body["source"] == "user"


@pytest.mark.parametrize("layout,field,reason", [
    ({"v": 2, "tiles": [], "cards": []}, "v", "unsupported_version"),
    ({"tiles": [], "cards": []}, "v", "unsupported_version"),
    ({"v": True, "tiles": [], "cards": []}, "v", "unsupported_version"),
    ({"v": 1, "tiles": "hosts", "cards": []}, "tiles", "not_a_list"),
    ({"v": 1, "tiles": [], "cards": None}, "cards", "not_a_list"),
    ({"v": 1, "tiles": [], "cards": ["fleet"] * 17}, "cards", "too_many"),
    ({"v": 1, "tiles": ["Hosts"], "cards": []}, "tiles", "key_format"),
    ({"v": 1, "tiles": [], "cards": ["a" * 33]}, "cards", "key_format"),
    ({"v": 1, "tiles": [5], "cards": []}, "tiles", "key_format"),
    ({"v": 1, "tiles": [], "cards": [], "note": "x" * 2100}, "layout", "too_large"),
])
@pytest.mark.asyncio
async def test_what_cannot_be_a_layout_is_refused_with_field_and_reason(client, layout, field, reason):
    resp = await client.put("/api/settings/dashboard", json={"layout": layout})
    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "DASHBOARD_LAYOUT_INVALID" and detail["params"] == {"field": field, "reason": reason}
    assert (await client.get("/api/settings/dashboard")).json()["source"] == "factory"      # nothing was stored


@pytest.mark.asyncio
async def test_a_body_without_the_layout_field_or_a_layout_that_is_not_an_object_is_refused(client):
    assert (await client.put("/api/settings/dashboard", json={})).status_code == 422
    resp = await client.put("/api/settings/dashboard", json={"layout": ["fleet"]})
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["reason"] == "not_an_object"


@pytest.mark.asyncio
async def test_a_stored_layout_of_another_version_counts_as_not_set_and_keys_that_vanished_are_left_out_without_rewriting_the_row(client):
    me = (await client.get("/api/auth/me")).json()["username"]
    async with SessionLocal() as db:
        user = (await db.scalars(select(AdminUser).where(AdminUser.username == me))).one()
        db.add(UserPreferences(user_id=user.id, theme="system", setup_done=False, dashboard_layout={"v": 7, "tiles": ["hosts"], "cards": ["fleet"]}))
        await db.commit()
        user_id = user.id
    assert (await client.get("/api/settings/dashboard")).json()["source"] == "factory"
    stored = {"v": 1, "tiles": ["hosts", "gone_tile"], "cards": ["gone_card", "fleet", "fleet"]}
    async with SessionLocal() as db:
        (await db.get(UserPreferences, user_id)).dashboard_layout = stored
        await db.commit()
    body = (await client.get("/api/settings/dashboard")).json()
    assert body["layout"] == {"v": 1, "tiles": ["hosts"], "cards": ["fleet"]} and body["source"] == "user"
    async with SessionLocal() as db:
        assert (await db.get(UserPreferences, user_id)).dashboard_layout == stored        # reading never rewrites the row


@pytest.mark.asyncio
async def test_a_new_card_is_in_no_stored_layout_so_an_update_does_not_show_it(client):
    """The rule "new cards are off" without any code of its own: a layout lists what is shown, and a card that came later is in no list."""
    body = (await client.put("/api/settings/dashboard", json={"layout": {"v": 1, "tiles": ["hosts"], "cards": ["fleet"]}})).json()
    assert "approvals" not in body["layout"]["cards"] and "approvals" not in body["layout"]["tiles"]
    assert (await client.get("/api/settings/dashboard")).json()["layout"] == {"v": 1, "tiles": ["hosts"], "cards": ["fleet"]}


@pytest.mark.asyncio
async def test_precedence_own_then_role_then_everybody_then_factory(client):
    operator = await _account(client, "op-precedence")
    try:
        global_layout = {"v": 1, "tiles": ["hosts"], "cards": ["fleet"]}
        role_layout = {"v": 1, "tiles": ["online"], "cards": ["gateways"]}
        assert (await client.put("/api/settings/dashboard-defaults/global", json={"layout": global_layout})).status_code == 200
        body = (await operator.get("/api/settings/dashboard")).json()
        assert body["source"] == "global" and body["layout"] == global_layout
        assert (await client.put("/api/settings/dashboard-defaults/role:operator", json={"layout": role_layout})).status_code == 200
        body = (await operator.get("/api/settings/dashboard")).json()
        assert body["source"] == "role" and body["layout"] == role_layout
        assert (await client.get("/api/settings/dashboard")).json()["source"] == "global"          # the admin has no default of its own role: everybody's
        assert (await operator.put("/api/settings/dashboard", json={"layout": OWN})).json()["source"] == "user"
        # a default that changes later reaches only those who never customized
        assert (await client.put("/api/settings/dashboard-defaults/role:operator", json={"layout": {"v": 1, "tiles": [], "cards": ["activity"]}})).status_code == 200
        assert (await operator.get("/api/settings/dashboard")).json()["layout"] == OWN
        assert (await operator.put("/api/settings/dashboard", json={"layout": None})).json()["layout"] == {"v": 1, "tiles": [], "cards": ["activity"]}
        assert (await client.delete("/api/settings/dashboard-defaults/role:operator")).status_code == 200
        assert (await operator.get("/api/settings/dashboard")).json()["source"] == "global"
        assert (await client.delete("/api/settings/dashboard-defaults/global")).status_code == 200
        assert (await operator.get("/api/settings/dashboard")).json()["source"] == "factory"
    finally:
        await operator.aclose()


@pytest.mark.asyncio
async def test_the_own_layout_is_a_display_setting_without_an_audit_entry(client):
    async def count() -> int:
        async with SessionLocal() as db:
            return len((await db.scalars(select(AuditEvent))).all())

    before = await count()
    assert (await client.put("/api/settings/dashboard", json={"layout": OWN})).status_code == 200
    assert (await client.put("/api/settings/dashboard", json={"layout": None})).status_code == 200
    assert await count() == before


@pytest.mark.asyncio
async def test_a_token_needs_the_admin_scope_to_save_the_own_layout_like_the_other_display_settings(client):
    token = await _make(client, "read", "layout-read")
    admin = await _make(client, "admin", "layout-admin")
    reader, owner = _bearer(token["token"]), _bearer(admin["token"])
    try:
        assert (await reader.get("/api/settings/dashboard")).status_code == 200
        assert (await reader.put("/api/settings/dashboard", json={"layout": OWN})).status_code in (401, 403)
        assert (await owner.put("/api/settings/dashboard", json={"layout": OWN})).status_code == 200
    finally:
        await reader.aclose()
        await owner.aclose()


@pytest.mark.asyncio
async def test_signed_out_nobody_reads_a_layout(anon_client):
    assert (await anon_client.get("/api/settings/dashboard")).status_code == 401
    assert (await anon_client.put("/api/settings/dashboard", json={"layout": None})).status_code == 401


def test_the_stored_default_of_a_row_is_read_with_the_same_rules():
    row = DashboardLayoutDefault(scope="global", layout=json.loads('{"v": 1, "tiles": ["x"], "cards": ["fleet"]}'))
    assert service.read_stored(row.layout) == {"v": 1, "tiles": [], "cards": ["fleet"]}
    assert service.read_stored(None) is None and service.read_stored({"v": 2, "tiles": [], "cards": []}) is None and service.read_stored({"v": 1}) is None
