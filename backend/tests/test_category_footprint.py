"""Categories (1.47, B-1a): the places every central object has to be known (group guards and impact, host delete, search, dashboard, audit). Pattern: test_npt_footprint.py."""
import httpx
import pytest

from tests.helpers import delete_host
from tests.test_categories import _mock_live, _mock_push
from tests.test_rules import _create_host

BASE = "https://fw1.test"


@pytest.mark.asyncio
async def test_groups_host_delete_dashboard_and_search_know_categories(client, respx_mock):
    _mock_live(respx_mock, BASE)
    h = await _create_host(client, "fw1", BASE)
    g = (await client.post("/api/groups", json={"name": "Cat group", "description": "", "host_ids": [h["id"]]})).json()
    resp = await client.post("/api/categories", json={"name": "Group category", "color": "ff0000", "target_group_ids": [g["id"]]})
    assert resp.status_code == 201, resp.text
    category = resp.json()
    assert category["effective_host_ids"] == [h["id"]]
    assert (await client.delete("/api/groups/" + g["id"])).status_code == 409          # a group a category still uses

    hits = (await client.get("/api/search", params={"q": "Group category"})).json()
    assert any(hit["subtitle"] == "Category" and hit["href"] == f"/categories?category={category['id']}" for hit in hits), hits

    _mock_push(respx_mock, BASE)
    assert (await client.post(f"/api/categories/{category['id']}/deploy")).status_code == 200
    assert (await delete_host(client, h["id"])).status_code == 409                       # deployments keep the host

    pending = (await client.get("/api/dashboard")).json()["pending_actions"]
    assert any(item["kind"] == "category" for item in pending), pending

    impact = (await client.post(f"/api/groups/{g['id']}/preview", json={"name": "Cat group", "description": "", "host_ids": []})).json()
    assert impact["categories"][0]["category_id"] == category["id"] and impact["categories"][0]["retained_host_ids"] == [h["id"]]

    assert (await client.post(f"/api/categories/{category['id']}/confirm")).status_code == 200
    put = await client.put(f"/api/groups/{g['id']}", json={"name": "Cat group", "description": "", "host_ids": [], "preview_token": impact["token"]})
    assert put.status_code == 200, put.text
    assert (await client.get("/api/categories")).json()[0]["workflow_state"] == "cleanup"

    preview = (await client.get(f"/api/categories/{category['id']}/preview")).json()
    removed = await client.post(f"/api/categories/{category['id']}/deployments/{h['id']}/remove", json={"preview_token": preview["token"]})
    assert removed.status_code == 204, removed.text
    assert (await delete_host(client, h["id"])).status_code == 204


@pytest.mark.asyncio
async def test_the_audit_trail_filters_by_the_category_kind(client, respx_mock):
    _mock_live(respx_mock, BASE)
    h = await _create_host(client, "fw1", BASE)
    await client.post("/api/categories", json={"name": "Audit me", "color": "", "target_host_ids": [h["id"]]})
    _mock_push(respx_mock, BASE)
    await client.post(f"/api/categories/{(await client.get('/api/categories')).json()[0]['id']}/deploy")
    events = (await client.get("/api/audit", params={"kind": "category"})).json()
    items = events["items"] if isinstance(events, dict) else events
    assert items and all(e["kind"] == "category" for e in items)
