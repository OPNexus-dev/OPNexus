"""Category deploy safety (1.47, B-1a): pending state, confirm, unchanged redeploy, sweeper revert, and the TAKE-OVER rules:
a category that is already on the firewall under that name is taken over (only the colour changes), the rollback puts the old colour back and never deletes it;
a category the HA sync replaced is found again by its name."""
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.category import CategoryDeployment
from app.services.category_deploy_service import sweep_expired_category_deployments
from app.services.deploy_flow import REVERTED_MESSAGE

from tests.test_categories import BASE, _category_payload, _mock_live, _mock_push
from tests.test_rules import _create_host


async def _category(client, respx_mock, live_rows=None, **overrides):
    _mock_live(respx_mock, BASE, rows=live_rows)
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/categories", json=_category_payload([host["id"]], **overrides))
    assert resp.status_code == 201, resp.text
    return host, resp.json()["id"]


async def _expire():
    async with SessionLocal() as db:
        deployment = (await db.execute(select(CategoryDeployment))).scalar_one()
        deployment.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()


async def _only_deployment() -> CategoryDeployment:
    async with SessionLocal() as db:
        return (await db.execute(select(CategoryDeployment))).scalar_one()


@pytest.mark.asyncio
async def test_deploy_starts_pending_and_confirm_makes_it_permanent(client, respx_mock):
    _, category_id = await _category(client, respx_mock)
    _mock_push(respx_mock, BASE)
    dep = (await client.post(f"/api/categories/{category_id}/deploy")).json()["deployments"][0]
    assert dep["status"] == "pending" and dep["revert_deadline"] is not None
    dep = (await client.post(f"/api/categories/{category_id}/confirm")).json()["deployments"][0]
    assert dep["status"] == "success" and dep["revert_deadline"] is None
    assert (await _only_deployment()).created_by_opnexus is True


@pytest.mark.asyncio
async def test_unchanged_redeploy_writes_nothing(client, respx_mock):
    _, category_id = await _category(client, respx_mock)
    add, set_, _ = _mock_push(respx_mock, BASE)
    await client.post(f"/api/categories/{category_id}/deploy")
    await client.post(f"/api/categories/{category_id}/confirm")
    dep = (await client.post(f"/api/categories/{category_id}/deploy")).json()["deployments"][0]
    assert dep["status"] == "success" and dep["revert_deadline"] is None
    assert add.call_count == 1 and set_.call_count == 0


@pytest.mark.asyncio
async def test_sweep_deletes_a_fresh_deploy(client, respx_mock):
    _, category_id = await _category(client, respx_mock)
    _, _, delete = _mock_push(respx_mock, BASE)
    await client.post(f"/api/categories/{category_id}/deploy")
    _mock_live(respx_mock, BASE, rows=[{"uuid": "cat-uuid-1", "name": "Office", "color": "3366ff", "auto": "0"}])
    await _expire()
    async with SessionLocal() as db:
        await sweep_expired_category_deployments(db)
        assert (await db.execute(select(CategoryDeployment))).scalar_one_or_none() is None
    assert delete.call_count == 1


@pytest.mark.asyncio
async def test_sweep_restores_the_previous_payload(client, respx_mock):
    host, category_id = await _category(client, respx_mock, live_rows=[{"uuid": "existing-uuid", "name": "Office", "color": "111111", "auto": "0"}])
    old = {"name": "Office", "color": "111111", "auto": "0"}
    new = {**old, "color": "3366ff"}
    set_route = respx_mock.post(f"{BASE}/api/firewall/category/setItem/existing-uuid").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    async with SessionLocal() as db:
        db.add(CategoryDeployment(category_id=uuid.UUID(category_id), host_id=uuid.UUID(host["id"]), status="pending", opnsense_category_uuid="existing-uuid",
                                  previous_payload=old, last_payload=new, revert_deadline=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
        reverted = await sweep_expired_category_deployments(db)
        assert len(reverted) == 1 and reverted[0].status == "reverted" and reverted[0].last_payload == old
        assert reverted[0].message == REVERTED_MESSAGE, "live finding 5: the person sees that it was rolled back automatically"
    assert json.loads(set_route.calls.last.request.content)["category"] == old


@pytest.mark.asyncio
async def test_sweep_marks_revert_failed_when_the_firewall_is_unreachable(client, respx_mock):
    _, category_id = await _category(client, respx_mock)
    _, _, delete = _mock_push(respx_mock, BASE)
    await client.post(f"/api/categories/{category_id}/deploy")
    _mock_live(respx_mock, BASE, rows=[{"uuid": "cat-uuid-1", "name": "Office", "color": "3366ff", "auto": "0"}])
    delete.mock(side_effect=httpx.ConnectError("connection refused"))
    await _expire()
    async with SessionLocal() as db:
        reverted = await sweep_expired_category_deployments(db)
        assert len(reverted) == 1 and reverted[0].status == "revert_failed" and reverted[0].message


@pytest.mark.asyncio
async def test_a_category_that_is_gone_from_the_firewall_counts_as_reverted(client, respx_mock):
    _, category_id = await _category(client, respx_mock)
    _, _, delete = _mock_push(respx_mock, BASE)
    await client.post(f"/api/categories/{category_id}/deploy")
    _mock_live(respx_mock, BASE, rows=[])
    await _expire()
    async with SessionLocal() as db:
        await sweep_expired_category_deployments(db)
        assert (await db.execute(select(CategoryDeployment))).scalar_one_or_none() is None
    assert not delete.called


@pytest.mark.asyncio
async def test_retry_rollback_and_remove_need_the_current_token(client, respx_mock):
    host, category_id = await _category(client, respx_mock)
    assert (await client.post(f"/api/categories/{category_id}/deployments/{host['id']}/remove", json={"preview_token": "0" * 64})).status_code == 409
    assert (await client.post(f"/api/categories/{category_id}/deployments/{host['id']}/retry-rollback", json={"preview_token": "0" * 64})).status_code == 409


# ── take over instead of overwrite ───────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_category_of_the_same_name_is_taken_over_and_only_its_colour_changes(client, respx_mock):
    _, category_id = await _category(client, respx_mock, live_rows=[{"uuid": "theirs", "name": "Office", "color": "111111", "auto": "0"}])
    add, set_, _ = _mock_push(respx_mock, BASE, uuid_="theirs")
    dep = (await client.post(f"/api/categories/{category_id}/deploy")).json()["deployments"][0]
    assert dep["status"] == "pending"
    assert add.call_count == 0 and set_.call_count == 1                                  # no second category, no overwrite of the uuid
    row = await _only_deployment()
    assert row.opnsense_category_uuid == "theirs" and row.created_by_opnexus is False and row.previous_payload["color"] == "111111"


@pytest.mark.asyncio
async def test_the_preview_says_a_same_name_category_is_taken_over(client, respx_mock):
    _, category_id = await _category(client, respx_mock, live_rows=[{"uuid": "theirs", "name": "Office", "color": "111111", "auto": "0"}])
    check = (await client.get(f"/api/categories/{category_id}/target-check")).json()
    codes = {w["code"] for r in check["hosts"] for w in r["warnings"]}
    assert "category_will_link" in codes
    link = next(w for r in check["hosts"] for w in r["warnings"] if w["code"] == "category_will_link")
    assert link["params"]["same"] == "no"                                                  # another colour: the sentence says the colour changes


@pytest.mark.asyncio
async def test_the_preview_of_a_same_name_same_colour_category_says_nothing_changes(client, respx_mock):
    """RV33: "only its colour changes" was shown also when the colour was identical."""
    _, category_id = await _category(client, respx_mock, live_rows=[{"uuid": "theirs", "name": "Office", "color": "111111", "auto": "0"}], color="111111")
    check = (await client.get(f"/api/categories/{category_id}/target-check")).json()
    link = next(w for r in check["hosts"] for w in r["warnings"] if w["code"] == "category_will_link")
    assert link["params"]["same"] == "yes"


@pytest.mark.asyncio
async def test_rollback_of_a_taken_over_category_restores_the_colour_and_never_deletes(client, respx_mock):
    _, category_id = await _category(client, respx_mock, live_rows=[{"uuid": "theirs", "name": "Office", "color": "111111", "auto": "0"}])
    _, set_, delete = _mock_push(respx_mock, BASE, uuid_="theirs")
    await client.post(f"/api/categories/{category_id}/deploy")
    await _expire()
    async with SessionLocal() as db:
        reverted = await sweep_expired_category_deployments(db)
        assert reverted[0].status == "reverted"
    assert json.loads(set_.calls.last.request.content)["category"] == {"name": "Office", "color": "111111", "auto": "0"}
    assert delete.call_count == 0


@pytest.mark.asyncio
async def test_removing_a_taken_over_category_only_lets_go(client, respx_mock):
    host, category_id = await _category(client, respx_mock, live_rows=[{"uuid": "theirs", "name": "Office", "color": "111111", "auto": "0"}])
    _, _, delete = _mock_push(respx_mock, BASE, uuid_="theirs")
    await client.post(f"/api/categories/{category_id}/deploy")
    await client.post(f"/api/categories/{category_id}/confirm")
    assert (await client.delete(f"/api/categories/{category_id}")).status_code == 204
    assert delete.call_count == 0 and (await client.get("/api/categories")).json() == []


@pytest.mark.asyncio
async def test_an_hasync_replacement_is_found_again_by_name(client, respx_mock):
    """The pair's sync replaced the categories: the stored UUID is gone, the category of the same name has another one. No second category."""
    host, category_id = await _category(client, respx_mock)
    add, set_, _ = _mock_push(respx_mock, BASE)
    await client.post(f"/api/categories/{category_id}/deploy")
    await client.post(f"/api/categories/{category_id}/confirm")
    async with SessionLocal() as db:
        row = (await db.execute(select(CategoryDeployment))).scalar_one()
        row.last_payload = {**row.last_payload, "color": "999999"}                       # force a write on the next deploy
        await db.commit()
    _mock_live(respx_mock, BASE, rows=[{"uuid": "synced-uuid", "name": "Office", "color": "999999", "auto": "0"}])
    respx_mock.post(f"{BASE}/api/firewall/category/setItem/synced-uuid").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    dep = (await client.post(f"/api/categories/{category_id}/deploy")).json()["deployments"][0]
    assert dep["status"] in ("pending", "success")
    assert add.call_count == 1                                                            # only the very first deploy added
    assert (await _only_deployment()).opnsense_category_uuid == "synced-uuid"
