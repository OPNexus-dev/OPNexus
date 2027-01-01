"""The bar on every page (1.48 A1): what waits for "keep it", and "take back now" as nothing more than the automatic revert
brought forward."""
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.rule_deployment import RuleDeployment
from app.services.rule_deploy_service import sweep_expired_deployments
from tests.test_policy_hierarchy import mock_status
from tests.test_rules import _create_host, _rule_payload

FW = "https://fw1.test/api/firewall/filter"


async def _deployed_rule(client, respx_mock) -> tuple[dict, dict]:
    mock_status(respx_mock)
    host = await _create_host(client, "fw1", "https://fw1.test")
    rule = (await client.post("/api/rules", json=_rule_payload([host["id"]]))).json()
    respx_mock.post(f"{FW}/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "uuid-1"}))
    respx_mock.post(f"{FW}/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    resp = await client.post(f"/api/rules/{rule['id']}/deploy")
    assert resp.status_code == 200, resp.text
    return rule, host


async def _items(client) -> list[dict]:
    resp = await client.get("/api/pending-confirmations")
    assert resp.status_code == 200, resp.text
    assert resp.json()["now"]
    return resp.json()["items"]


@pytest.mark.asyncio
async def test_a_rolled_out_rule_is_listed_until_it_is_confirmed(client, respx_mock):
    assert await _items(client) == []
    rule, _host = await _deployed_rule(client, respx_mock)
    [item] = await _items(client)
    assert (item["kind"], item["id"], item["name"], item["hosts"]) == ("rule", rule["id"], "Allow SSH", ["fw1"])
    assert datetime.fromisoformat(item["deadline"]) > datetime.now(timezone.utc)
    assert item["link"] == f"/rules?rule={rule['id']}"
    assert item["confirm_path"] == f"/rules/{rule['id']}/confirm"
    assert item["revert_path"] == f"/pending-confirmations/policy/rule/{rule['id']}/revert"
    assert (await client.post(f"/api{item['confirm_path']}")).status_code == 200
    assert await _items(client) == []


@pytest.mark.asyncio
async def test_take_back_now_leaves_the_revert_to_the_sweeper(client, respx_mock):
    rule, _host = await _deployed_rule(client, respx_mock)
    removed = respx_mock.post(f"{FW}/delRule/uuid-1").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    resp = await client.post(f"/api/pending-confirmations/policy/rule/{rule['id']}/revert")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"count": 1}
    assert not removed.called      # nothing is written by the call itself
    async with SessionLocal() as db:
        row = (await db.scalars(select(RuleDeployment))).one()
        assert row.status == "pending" and row.revert_deadline <= datetime.now(timezone.utc)
    # The time is up, so a confirmation that arrives now changes nothing.
    await client.post(f"/api/rules/{rule['id']}/confirm")
    async with SessionLocal() as db:
        assert (await db.scalars(select(RuleDeployment))).one().status == "pending"
        await sweep_expired_deployments(db)
    assert removed.called
    assert await _items(client) == []


@pytest.mark.asyncio
async def test_take_back_of_a_confirmed_or_unknown_object_changes_nothing(client, respx_mock):
    rule, _host = await _deployed_rule(client, respx_mock)
    await client.post(f"/api/rules/{rule['id']}/confirm")
    for entity in (rule["id"], str(uuid.uuid4())):
        resp = await client.post(f"/api/pending-confirmations/policy/rule/{entity}/revert")
        assert resp.json() == {"count": 0}
    async with SessionLocal() as db:
        row = (await db.scalars(select(RuleDeployment))).one()
        assert row.status == "success" and row.revert_deadline is None
    assert (await client.post(f"/api/pending-confirmations/policy/fw_account/{rule['id']}/revert")).status_code == 422


@pytest.mark.asyncio
async def test_the_earliest_deadline_counts_for_one_object_on_several_firewalls(client, respx_mock):
    rule, host = await _deployed_rule(client, respx_mock)
    second = await _create_host(client, "fw0", "https://fw0.test")
    early = datetime.now(timezone.utc) + timedelta(seconds=30)
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=uuid.UUID(rule["id"]), host_id=uuid.UUID(second["id"]), status="pending", revert_deadline=early))
        await db.commit()
    [item] = await _items(client)
    assert item["hosts"] == ["fw0", "fw1"]
    assert datetime.fromisoformat(item["deadline"]) == early
