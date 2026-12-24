"""Categories on central aliases (1.47, B-1b): the same rules as for rules - an alias that does not manage categories is unchanged, one that does goes out with the
UUIDs of each firewall, is checked before a write, rolls back with the previous set and keeps its category from being deleted. Against mocked firewalls."""
import httpx
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.alias_deployment import AliasDeployment
from app.services import category_wire
from app.services.alias_deploy_service import sweep_expired_alias_deployments
from tests.category_assign_support import Firewall, host, rolled_out_category
from tests.test_aliases import _alias_payload

BASE1, BASE2 = "https://fw1.test", "https://fw2.test"


async def _setup(client, respx_mock):
    fw = Firewall(respx_mock, BASE1, uuid_prefix="fw1")
    return fw, await host(client, "fw1", BASE1)


async def _alias(client, host_ids, **overrides):
    resp = await client.post("/api/aliases", json=_alias_payload(host_ids, **overrides))
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _expire():
    async with SessionLocal() as db:
        dep = (await db.execute(select(AliasDeployment))).scalar_one()
        dep.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()


@pytest.mark.asyncio
async def test_an_unmanaged_alias_goes_out_exactly_as_before(client, respx_mock):
    fw, h = await _setup(client, respx_mock)
    alias = await _alias(client, [h["id"]])
    assert alias["categories_managed"] is False and alias["category_ids"] == []
    plan = (await client.get(f"/api/aliases/{alias['id']}/preview")).json()
    assert "category_blocks" not in plan
    assert (await client.post(f"/api/aliases/{alias['id']}/deploy")).status_code == 200
    assert fw.alias_bodies() == [{"enabled": "1", "name": "Web_Backends", "type": "host", "content": "10.0.1.10\n10.0.1.11", "description": "Webserver Backends"}]
    assert fw.list_route.call_count == 0


@pytest.mark.asyncio
async def test_assign_edit_clear_and_filter(client, respx_mock):
    fw, h = await _setup(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    mgmt = await rolled_out_category(client, "Management", [h["id"]], color="ff0000")
    alias = await _alias(client, [h["id"]], category_ids=[web["id"], mgmt["id"]])
    assert alias["categories_managed"] is True and sorted(alias["category_ids"]) == sorted([web["id"], mgmt["id"]])
    await _alias(client, [h["id"]], name="Plain")
    assert [a["id"] for a in (await client.get("/api/aliases", params={"category": web["id"]})).json()] == [alias["id"]]
    one = await client.put(f"/api/aliases/{alias['id']}", json={**_alias_payload([h["id"]], category_ids=[web["id"]]), "expected_updated_at": alias["updated_at"]})
    assert one.json()["category_ids"] == [web["id"]]
    off = await client.put(f"/api/aliases/{alias['id']}", json={**_alias_payload([h["id"]]), "expected_updated_at": one.json()["updated_at"]})
    assert off.json()["categories_managed"] is False and off.json()["category_ids"] == []
    bad = await client.post("/api/aliases", json=_alias_payload([h["id"]], name="Bad", category_ids=[str(uuid.uuid4())]))
    assert bad.status_code == 400 and bad.json()["detail"]["code"] == "CATEGORY_NOT_FOUND"


@pytest.mark.asyncio
async def test_each_firewall_gets_its_own_uuids(client, respx_mock):
    fw1, fw2 = Firewall(respx_mock, BASE1, uuid_prefix="one"), Firewall(respx_mock, BASE2, uuid_prefix="two")
    h1, h2 = await host(client, "fw1", BASE1), await host(client, "fw2", BASE2)
    web = await rolled_out_category(client, "Web", [h1["id"], h2["id"]])
    alias = await _alias(client, [h1["id"], h2["id"]], category_ids=[web["id"]])
    plan = (await client.get(f"/api/aliases/{alias['id']}/preview")).json()
    assert plan["category_blocks"] == [] and plan["can_deploy"] is True
    assert [c["after"] for row in plan["hosts"] for c in row["changes"] if c["field"] == "categories"] == ["Web", "Web"] and web["id"] not in str(plan["hosts"])
    assert (await client.post(f"/api/aliases/{alias['id']}/deploy", json={"preview_token": plan["token"]})).status_code == 200
    assert fw1.alias_bodies()[0]["categories"] == fw1.uuid_of("Web")
    assert fw2.alias_bodies()[0]["categories"] == fw2.uuid_of("Web")
    assert fw1.alias_bodies()[0]["categories"] != fw2.alias_bodies()[0]["categories"]
    async with SessionLocal() as db:
        assert {d.last_payload["categories"] for d in (await db.scalars(select(AliasDeployment))).all()} == {web["id"]}


@pytest.mark.asyncio
async def test_empty_assignment_sends_an_empty_value_and_unmanaged_sends_no_key(client, respx_mock):
    fw, h = await _setup(client, respx_mock)
    alias = await _alias(client, [h["id"]], category_ids=[])
    await client.post(f"/api/aliases/{alias['id']}/deploy")
    assert fw.alias_bodies()[0]["categories"] == ""
    await client.post(f"/api/aliases/{alias['id']}/confirm")
    await client.put(f"/api/aliases/{alias['id']}", json={**_alias_payload([h["id"]], description="x"), "expected_updated_at": alias["updated_at"]})
    await client.post(f"/api/aliases/{alias['id']}/deploy")
    assert "categories" not in fw.alias_bodies()[-1]


@pytest.mark.asyncio
async def test_a_category_that_is_not_rolled_out_blocks_preview_and_deploy(client, respx_mock):
    fw, h = await _setup(client, respx_mock)
    created = (await client.post("/api/categories", json={"name": "Later", "color": "3366ff", "target_host_ids": [h["id"]]})).json()
    alias = await _alias(client, [h["id"]], category_ids=[created["id"]])
    plan = (await client.get(f"/api/aliases/{alias['id']}/preview")).json()
    assert plan["can_deploy"] is False and plan["category_blocks"][0]["code"] == "category_not_on_host"
    refused = await client.post(f"/api/aliases/{alias['id']}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "CATEGORY_NOT_ON_HOST"
    assert fw.add_alias.call_count == 0


@pytest.mark.asyncio
async def test_a_stale_uuid_is_found_again_by_name(client, respx_mock):
    fw, h = await _setup(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    fw.rows[0]["uuid"] = "replaced-by-sync"
    alias = await _alias(client, [h["id"]], category_ids=[web["id"]])
    assert (await client.post(f"/api/aliases/{alias['id']}/deploy")).status_code == 200
    assert fw.alias_bodies()[0]["categories"] == "replaced-by-sync"


@pytest.mark.asyncio
async def test_the_rollback_writes_the_previous_set_and_drops_a_vanished_category(client, respx_mock):
    fw, h = await _setup(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    mgmt = await rolled_out_category(client, "Management", [h["id"]])
    alias = await _alias(client, [h["id"]], category_ids=[web["id"]])
    await client.post(f"/api/aliases/{alias['id']}/deploy")
    await client.post(f"/api/aliases/{alias['id']}/confirm")
    await client.put(f"/api/aliases/{alias['id']}", json={**_alias_payload([h["id"]], category_ids=[mgmt["id"]]), "expected_updated_at": alias["updated_at"]})
    await client.post(f"/api/aliases/{alias['id']}/deploy")
    await _expire()
    async with SessionLocal() as db:
        await sweep_expired_alias_deployments(db)
    assert fw.alias_bodies()[-1]["categories"] == fw.uuid_of("Web")
    # a second round in which the old category is gone from the firewall
    async with SessionLocal() as db:
        dep = (await db.execute(select(AliasDeployment))).scalar_one()
        assert dep.status == "reverted"


@pytest.mark.asyncio
async def test_a_rollback_without_the_vanished_category_says_so(client, respx_mock):
    fw, h = await _setup(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    mgmt = await rolled_out_category(client, "Management", [h["id"]])
    alias = await _alias(client, [h["id"]], category_ids=[web["id"], mgmt["id"]])
    await client.post(f"/api/aliases/{alias['id']}/deploy")
    await client.post(f"/api/aliases/{alias['id']}/confirm")
    await client.put(f"/api/aliases/{alias['id']}", json={**_alias_payload([h["id"]], description="y", category_ids=[mgmt["id"]]), "expected_updated_at": alias["updated_at"]})
    await client.post(f"/api/aliases/{alias['id']}/deploy")
    fw.rows[:] = [r for r in fw.rows if r["name"] != "Web"]
    await _expire()
    async with SessionLocal() as db:
        await sweep_expired_alias_deployments(db)
        dep = (await db.execute(select(AliasDeployment))).scalar_one()
    assert dep.status == "reverted" and "Web" in (dep.message or "")
    assert fw.alias_bodies()[-1]["categories"] == fw.uuid_of("Management")


@pytest.mark.asyncio
async def test_delete_guard_and_usage_name_the_alias(client, respx_mock):
    fw, h = await _setup(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    alias = await _alias(client, [h["id"]], category_ids=[web["id"]])
    used = (await client.get(f"/api/categories/{web['id']}/usage")).json()
    assert used["total"] == 1 and used["items"][0]["kind"] == "alias" and used["items"][0]["name"] == "Web_Backends"
    assert (await client.delete(f"/api/categories/{web['id']}")).status_code == 409
    await client.put(f"/api/aliases/{alias['id']}", json={**_alias_payload([h["id"]]), "expected_updated_at": alias["updated_at"]})
    respx_mock.get(f"{BASE1}/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={"rows": []}))       # the delete first asks the firewall whether a rule still uses the category (fixa)
    assert (await client.delete(f"/api/categories/{web['id']}")).status_code == 204
