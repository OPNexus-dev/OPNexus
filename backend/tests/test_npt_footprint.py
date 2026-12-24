"""NPTv6 (1.47, B-6): the places every kind of central NAT rule has to be known (group guards, host delete, search, dashboard, audit).
Pattern: tests/test_nat_integration.py."""
import httpx
import pytest

from tests.helpers import delete_host
from tests.test_npt import EXTERNAL, INTERNAL, _mock_live
from tests.test_rules import _create_host

BASE = "https://fw1.test"


@pytest.mark.asyncio
async def test_groups_host_delete_dashboard_and_search_know_npt(client, respx_mock):
    _mock_live(respx_mock, BASE)
    h = await _create_host(client, "fw1", BASE)
    g = (await client.post("/api/groups", json={"name": "NAT group", "description": "", "host_ids": [h["id"]]})).json()
    resp = await client.post("/api/npt", json={"description": "NPT group rule", "interface": "wan", "source_net": INTERNAL,
                                               "destination_net": EXTERNAL, "target_group_ids": [g["id"]]})
    assert resp.status_code == 201, resp.text
    rule = resp.json()
    assert rule["effective_host_ids"] == [h["id"]]
    assert (await client.delete("/api/groups/" + g["id"])).status_code == 409          # a group an NPT rule still uses

    hits = (await client.get("/api/search", params={"q": "NPT group rule"})).json()
    assert any(hit["subtitle"] == "NPTv6" and hit["href"] == f"/nat?type=npt&rule={rule['id']}" for hit in hits), hits

    respx_mock.post(f"{BASE}/api/firewall/npt/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "npt1"}))
    respx_mock.post(f"{BASE}/api/firewall/npt/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    assert (await client.post(f"/api/npt/{rule['id']}/deploy")).status_code == 200
    assert (await delete_host(client, h["id"])).status_code == 409                       # deployments keep the host

    pending = (await client.get("/api/dashboard")).json()["pending_actions"]
    assert any(item["kind"] == "npt" for item in pending), pending

    impact = (await client.post(f"/api/groups/{g['id']}/preview", json={"name": "NAT group", "description": "", "host_ids": []})).json()
    assert impact["nat"][0]["kind"] == "npt" and impact["nat"][0]["retained_host_ids"] == [h["id"]]

    assert (await client.post(f"/api/npt/{rule['id']}/confirm")).status_code == 200
    put = await client.put(f"/api/groups/{g['id']}", json={"name": "NAT group", "description": "", "host_ids": [], "preview_token": impact["token"]})
    assert put.status_code == 200, put.text
    assert (await client.get("/api/npt")).json()[0]["workflow_state"] == "cleanup"

    respx_mock.post(f"{BASE}/api/firewall/npt/delRule/npt1").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    preview = (await client.get(f"/api/npt/{rule['id']}/preview")).json()
    removed = await client.post(f"/api/npt/{rule['id']}/deployments/{h['id']}/remove", json={"preview_token": preview["token"]})
    assert removed.status_code == 204, removed.text
    assert (await delete_host(client, h["id"])).status_code == 204


@pytest.mark.asyncio
async def test_the_audit_trail_filters_by_the_npt_kind(client, respx_mock):
    _mock_live(respx_mock, BASE)
    h = await _create_host(client, "fw1", BASE)
    (await client.post("/api/npt", json={"description": "Audit me", "interface": "wan", "source_net": INTERNAL,
                                                "destination_net": EXTERNAL, "target_host_ids": [h["id"]]})).json()
    events = (await client.get("/api/audit", params={"kind": "npt"})).json()
    items = events["items"] if isinstance(events, dict) else events
    assert items and all(e["kind"] == "npt" for e in items)
    assert {e["action"] for e in items}, items          # the middleware names the kind of the route: /api/npt -> "npt"
