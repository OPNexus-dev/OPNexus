"""IDS/IPS (1.47 B-3, S13): the places every central object has to be known: host delete, group delete, search, dashboard, audit.
Pattern: tests/test_npt_footprint.py."""
import pytest

from tests.helpers import delete_host
from tests.test_ids_deploy import _quiet, roll_out, settle, world  # noqa: F401  (_quiet is an autouse fixture)
from tests.test_ids_profiles import BASE, _profile
from tests.test_rules import _create_host


@pytest.mark.asyncio
async def test_a_firewall_with_an_ids_deployment_cannot_be_deleted_until_it_is_removed(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    blocked = await delete_host(client, host["id"])
    assert blocked.status_code == 409 and blocked.json()["detail"]["code"] == "HOST_HAT_NOCH_IDS_PROFIL", blocked.text
    token = (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()["token"]
    removed = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove", json={"preview_token": token, "restore": "keep"})
    assert removed.status_code == 200, removed.text
    assert (await delete_host(client, host["id"])).status_code == 204


@pytest.mark.asyncio
async def test_a_group_an_ids_profile_targets_cannot_be_deleted(client, respx_mock):
    from tests.ids_support import FakeIds
    FakeIds(BASE).install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    group = (await client.post("/api/groups", json={"name": "IDS group", "description": "", "host_ids": [host["id"]]})).json()
    resp = await client.post("/api/ids/profiles", json=_profile([], target_group_ids=[group["id"]]))
    assert resp.status_code == 201, resp.text
    assert resp.json()["effective_host_ids"] == [host["id"]]
    blocked = await client.delete("/api/groups/" + group["id"])
    assert blocked.status_code == 409 and blocked.json()["detail"]["code"] == "GRUPPE_WIRD_NOCH_VON_IDS_PROFILEN_VERWENDET", blocked.text


@pytest.mark.asyncio
async def test_search_and_dashboard_and_audit_know_ids_profiles(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    hits = (await client.get("/api/search", params={"q": profile["name"]})).json()
    assert any(hit.get("href") == f"/ids/profiles/{profile['id']}" for hit in hits), hits
    assert (await roll_out(client, profile, host)).status_code == 200                      # an unconfirmed rollout wants attention
    pending = (await client.get("/api/dashboard")).json()["pending_actions"]
    assert any(item["kind"] == "ids_profile" and item["link"] == f"/ids/profiles/{profile['id']}" for item in pending), pending
    events = (await client.get("/api/audit", params={"kind": "ids_profile"})).json()
    items = events["items"] if isinstance(events, dict) else events
    assert items and all(e["kind"] == "ids_profile" for e in items)
