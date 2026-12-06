"""R23 rest, settings: every settings form reads a ``version`` and sends it back as ``expected_version``; a save over somebody
else's change is refused with 409 (``EDIT_CONFLICT_BY`` with name and time where the audit trail knows them, the generic code
where it does not), a refused save changes nothing, and a client that sends no version keeps working as before."""
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import pytest

from app.config import settings
from app.services import overlay_service
from tests.test_edit_version_rest_objects import BY, GENERIC

FEED_A, FEED_B = "https://updates.example.test/a.json", "https://updates.example.test/b.json"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch):
    # the overlay writes its hub files; the update check must not be managed by the server
    root = Path(settings.overlay_dir)
    if root.exists():
        for f in root.iterdir():
            f.unlink()
    overlay_service._active_network = None
    monkeypatch.setattr(settings, "update_check_url", "")
    yield
    overlay_service._active_network = None


@dataclass
class Form:
    name: str
    url: str                                  # PUT here
    read: str                                 # GET here
    body_a: dict
    body_b: dict
    version: callable                         # from a GET answer
    shown: callable                           # what the form shows of the change (must stay as it was after a refused save)
    named: bool = True                        # False: the audit trail has no entry for these settings, so no name to give
    put_version: callable = field(default=lambda body: body["version"])   # from the PUT answer


def _system_shown(answer):
    return next(i["value"] for i in answer["settings"] if i["key"] == "deploy_confirm_window_seconds")


FORMS = [
    Form("governance", "/api/settings/governance", "/api/settings/governance", {"cleanup_max_rules": 5}, {"cleanup_max_rules": 6},
         lambda a: a["version"], lambda a: a["cleanup_max_rules"]),
    Form("notifications", "/api/notifications/settings", "/api/notifications/settings", {"rule_drift_enabled": False}, {"carp_health_enabled": False},
         lambda a: a["version"], lambda a: (a["rule_drift_enabled"], a["carp_health_enabled"])),
    Form("sso", "/api/settings/oidc", "/api/settings/oidc", {"display_name": "SSO A"}, {"display_name": "SSO B"},
         lambda a: a["version"], lambda a: a["display_name"]),
    Form("system", "/api/settings/system", "/api/settings/system", {"values": {"deploy_confirm_window_seconds": 120}},
         {"values": {"deploy_confirm_window_seconds": 180}}, lambda a: a["version"], _system_shown),
    Form("gui-access", "/api/settings/gui-access", "/api/settings/gui-access",
         {"enabled": False, "idle_timeout_minutes": 10, "absolute_timeout_minutes": 60, "slot_count": 2},
         {"enabled": False, "idle_timeout_minutes": 12, "absolute_timeout_minutes": 60, "slot_count": 2},
         lambda a: a["version"], lambda a: a["idle_timeout_minutes"]),
    Form("backups", "/api/settings/backups", "/api/settings/backups", {"keep_count": 10}, {"keep_count": 11},
         lambda a: a["version"], lambda a: a["keep_count"]),
    Form("audit-export", "/api/settings/audit-export", "/api/settings/audit-export", {"syslog_port": 515}, {"syslog_port": 516},
         lambda a: a["version"], lambda a: a["syslog_port"]),
    Form("logs", "/api/logs/settings", "/api/logs/settings", {"retention_days": 10}, {"retention_days": 11},
         lambda a: a["version"], lambda a: a["retention_days"], named=False),
    Form("overlay", "/api/overlay/settings", "/api/overlay", {"listen_port": 51821}, {"listen_port": 51822},
         lambda a: a["settings"]["version"], lambda a: a["settings"]["listen_port"], named=False),
    Form("update-check", "/api/system/update-check", "/api/system/update-check", {"feed_url": FEED_A}, {"feed_url": FEED_B},
         lambda a: a["version"], lambda a: a["feed_url"]),
]
IDS = [f.name for f in FORMS]


@pytest.mark.asyncio
@pytest.mark.parametrize("form", FORMS, ids=IDS)
async def test_matching_version_saves_and_the_answer_carries_the_new_one(client, form):
    v0 = form.version((await client.get(form.read)).json())
    assert v0
    saved = await client.put(form.url, json={**form.body_a, "expected_version": v0})
    assert saved.status_code == 200, saved.text
    now = (await client.get(form.read)).json()
    assert form.version(now) != v0                                    # the version follows the values
    assert form.put_version(saved.json()) == form.version(now)        # and the answer to the save already carries it


@pytest.mark.asyncio
@pytest.mark.parametrize("form", FORMS, ids=IDS)
async def test_a_stale_version_is_refused_with_who_and_when_and_changes_nothing(client, form):
    v0 = form.version((await client.get(form.read)).json())
    assert (await client.put(form.url, json={**form.body_a, "expected_version": v0})).status_code == 200
    before = (await client.get(form.read)).json()
    stale = await client.put(form.url, json={**form.body_b, "expected_version": v0})
    assert stale.status_code == 409, stale.text
    detail = stale.json()["detail"]
    if form.named:
        assert detail["code"] == BY and detail["params"]["by"] == "admin"
        datetime.fromisoformat(detail["params"]["at"])
    else:
        assert detail == {"code": GENERIC, "params": {}}
    after = (await client.get(form.read)).json()
    assert form.shown(after) == form.shown(before) and form.version(after) == form.version(before)   # the refused save wrote nothing
    # with the fresh version the same save goes through
    assert (await client.put(form.url, json={**form.body_b, "expected_version": form.version(after)})).status_code == 200
    assert form.shown((await client.get(form.read)).json()) != form.shown(before)


@pytest.mark.asyncio
@pytest.mark.parametrize("form", FORMS, ids=IDS)
async def test_without_a_version_nothing_is_checked(client, form):
    await client.get(form.read)
    assert (await client.put(form.url, json=form.body_a)).status_code == 200
    assert (await client.put(form.url, json=form.body_b)).status_code == 200                 # still as before, whatever changed in between
    assert (await client.put(form.url, json={**form.body_a, "expected_version": None})).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("form", FORMS, ids=IDS)
async def test_reading_twice_gives_the_same_version(client, form):
    assert form.version((await client.get(form.read)).json()) == form.version((await client.get(form.read)).json())


# ── what is not a plain column ───────────────────────────────────────────────────────────────────────────────

SECRET_FORMS = [
    ("notifications", "/api/notifications/settings", "/api/notifications/settings", "smtp_password", lambda a: a["version"]),
    ("sso", "/api/settings/oidc", "/api/settings/oidc", "client_secret", lambda a: a["version"]),
    ("backups", "/api/settings/backups", "/api/settings/backups", "s3_secret_key", lambda a: a["version"]),
    ("audit-export", "/api/settings/audit-export", "/api/settings/audit-export", "webhook_signing_secret", lambda a: a["version"]),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("name,url,read,field_name,version", SECRET_FORMS, ids=[s[0] for s in SECRET_FORMS])
async def test_a_changed_secret_changes_the_version_without_showing_it(client, name, url, read, field_name, version):
    v0 = version((await client.get(read)).json())
    first = await client.put(url, json={field_name: "secret-value-one-123"})
    assert first.status_code == 200, first.text
    v1 = version((await client.get(read)).json())
    assert v1 != v0
    second = await client.put(url, json={field_name: "secret-value-two-123"})
    v2 = version((await client.get(read)).json())
    assert v2 not in (v0, v1)                                                          # a different secret is a different version
    stale = await client.put(url, json={field_name: "secret-value-three-123", "expected_version": v1})
    assert stale.status_code == 409
    for text in (first.text, second.text, (await client.get(read)).text, stale.text):
        assert "secret-value" not in text                                              # not in the answers, not in the version
    again = await client.put(url, json={field_name: "secret-value-two-123"})
    assert version((await client.get(read)).json()) == v2                              # writing the same secret again is no change


@pytest.mark.asyncio
async def test_a_secret_address_in_the_operation_settings_counts_as_a_hash(client):
    v0 = (await client.get("/api/settings/system")).json()["version"]
    assert (await client.put("/api/settings/system", json={"values": {"heartbeat_url": "https://hb.example.test/ping/one"}})).status_code == 200
    v1 = (await client.get("/api/settings/system")).json()["version"]
    assert (await client.put("/api/settings/system", json={"values": {"heartbeat_url": "https://hb.example.test/ping/two"}})).status_code == 200
    v2 = (await client.get("/api/settings/system")).json()["version"]
    assert len({v0, v1, v2}) == 3
    assert "hb.example.test" not in str((await client.get("/api/settings/system")).json())


@pytest.mark.asyncio
async def test_sso_group_rows_move_the_version_on_their_own(client):
    v0 = (await client.get("/api/settings/oidc")).json()["version"]
    one = await client.put("/api/settings/oidc", json={"role_mappings": [{"group": "ops", "role": "operator"}], "expected_version": v0})
    assert one.status_code == 200 and one.json()["version"] != v0                       # only the rows of their own table changed
    two = await client.put("/api/settings/oidc", json={"role_mappings": [{"group": "ops", "role": "read_only"}], "expected_version": one.json()["version"]})
    assert two.json()["version"] not in (v0, one.json()["version"])
    # a further row for a role that already has one: the three old fields do not move, only the rows do
    first = (await client.get("/api/settings/oidc")).json()
    third = await client.put("/api/settings/oidc", json={"role_mappings": [{"group": "ops", "role": "read_only"}, {"group": "ops-2", "role": "read_only"}]})
    assert (third.json()["admin_group"], third.json()["operator_group"], third.json()["read_only_group"]) == \
        (first["admin_group"], first["operator_group"], first["read_only_group"])
    assert third.json()["version"] != first["version"]
    stale = await client.put("/api/settings/oidc", json={"role_mappings": [], "expected_version": one.json()["version"]})
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == BY
    assert (await client.get("/api/settings/oidc")).json()["role_mappings"] == [{"group": "ops", "role": "read_only"}, {"group": "ops-2", "role": "read_only"}]


@pytest.mark.asyncio
async def test_governance_lists_move_the_version(client):
    v0 = (await client.get("/api/settings/governance")).json()["version"]
    one = await client.put("/api/settings/governance", json={"cleanup_management_sources": ["10.0.0.5"], "cleanup_management_ports": [8443]})
    assert one.json()["version"] != v0
    two = await client.put("/api/settings/governance", json={"cleanup_management_ports": [8444]})
    assert two.json()["version"] != one.json()["version"]


@pytest.mark.asyncio
async def test_gui_access_names_the_editor_from_its_own_columns(client):
    v0 = (await client.get("/api/settings/gui-access")).json()["version"]
    body = {"enabled": False, "idle_timeout_minutes": 10, "absolute_timeout_minutes": 60, "slot_count": 2}
    assert (await client.put("/api/settings/gui-access", json={**body, "expected_version": v0})).status_code == 200
    stale = await client.put("/api/settings/gui-access", json={**body, "slot_count": 3, "expected_version": v0})
    assert stale.status_code == 409 and stale.json()["detail"]["params"]["by"] == "admin"
    assert (await client.get("/api/settings/gui-access")).json()["slot_count"] == 2


@pytest.mark.asyncio
async def test_a_stale_version_is_refused_before_a_gui_access_rule_is_judged(client):
    """Somebody else's change comes first: the answer is "changed in the meantime", not a verdict on this save."""
    v0 = (await client.get("/api/settings/gui-access")).json()["version"]
    body = {"enabled": False, "idle_timeout_minutes": 10, "absolute_timeout_minutes": 60, "slot_count": 2}
    assert (await client.put("/api/settings/gui-access", json={**body, "expected_version": v0})).status_code == 200
    stale = await client.put("/api/settings/gui-access", json={**body, "enabled": True, "expected_version": v0})
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == BY


# ── overlay peers ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_overlay_peer_edit_over_someone_elses_change_is_refused(client):
    assert (await client.put("/api/overlay/settings", json={"enabled": True, "endpoint": "vpn.example.com"})).status_code == 200
    created = (await client.post("/api/overlay/peers", json={"name": "branch-1"})).json()
    peer = (await client.get("/api/overlay")).json()["peers"][0]
    assert peer["id"] == created["id"] and peer["version"]
    key_one = overlay_service.public_from_private(overlay_service.generate_private_key())
    key_two = overlay_service.public_from_private(overlay_service.generate_private_key())
    url = f"/api/overlay/peers/{peer['id']}"
    assert (await client.patch(url, json={"public_key": key_one, "expected_version": peer["version"]})).status_code == 200
    after = (await client.get("/api/overlay")).json()["peers"][0]
    assert after["version"] != peer["version"] and after["public_key"] == key_one
    stale = await client.patch(url, json={"public_key": key_two, "expected_version": peer["version"]})
    assert stale.status_code == 409 and stale.json()["detail"] == {"code": GENERIC, "params": {}}
    assert (await client.get("/api/overlay")).json()["peers"][0]["public_key"] == key_one          # nothing was written
    assert (await client.patch(url, json={"public_key": key_two})).status_code == 200              # no version: as before


@pytest.mark.asyncio
async def test_the_overlay_settings_version_ignores_the_hub_state(client):
    first = (await client.get("/api/overlay")).json()["settings"]["version"]
    assert (await client.get("/api/overlay")).json()["settings"]["version"] == first
    assert (await client.put("/api/overlay/settings", json={"listen_port": 51830})).json()["version"] != first


@pytest.mark.asyncio
async def test_update_check_that_the_server_manages_is_still_refused_first(client, monkeypatch):
    monkeypatch.setattr(settings, "update_check_url", "https://feed.example.test/latest")
    v = (await client.get("/api/system/update-check")).json()["version"]
    refused = await client.put("/api/system/update-check", json={"feed_url": FEED_A, "expected_version": "stale-stale-0000"})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "UPDATE_CHECK_MANAGED_BY_SERVER" and v
