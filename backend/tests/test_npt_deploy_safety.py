"""NPTv6 deploy safety (1.47, B-6): pending state, confirm, unchanged redeploy, sweeper revert (delete / restore / failed). Pattern: test_one_to_one_deploy_safety.py."""
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.npt import NptDeployment
from app.services.deploy_flow import REVERTED_MESSAGE
from app.services.npt_deploy_service import sweep_expired_npt_deployments

from tests.test_npt import _mock_live, _mock_npt_push, _npt_payload
from tests.test_rules import _create_host

BASE = "https://fw1.test"


async def _rule(client, respx_mock, live_rows=None):
    _mock_live(respx_mock, BASE, rows=live_rows)
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/npt", json=_npt_payload([host["id"]]))
    assert resp.status_code == 201, resp.text
    return host, resp.json()["id"]


async def _expire():
    async with SessionLocal() as db:
        deployment = (await db.execute(select(NptDeployment))).scalar_one()
        deployment.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()


@pytest.mark.asyncio
async def test_deploy_starts_pending_and_confirm_makes_it_permanent(client, respx_mock):
    _, rule_id = await _rule(client, respx_mock)
    _mock_npt_push(respx_mock, BASE)
    dep = (await client.post(f"/api/npt/{rule_id}/deploy")).json()["deployments"][0]
    assert dep["status"] == "pending" and dep["revert_deadline"] is not None
    dep = (await client.post(f"/api/npt/{rule_id}/confirm")).json()["deployments"][0]
    assert dep["status"] == "success" and dep["revert_deadline"] is None


@pytest.mark.asyncio
async def test_unchanged_redeploy_writes_nothing(client, respx_mock):
    _, rule_id = await _rule(client, respx_mock)
    add = respx_mock.post(f"{BASE}/api/firewall/npt/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "npt-uuid-1"}))
    respx_mock.post(f"{BASE}/api/firewall/npt/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    await client.post(f"/api/npt/{rule_id}/deploy")
    await client.post(f"/api/npt/{rule_id}/confirm")
    dep = (await client.post(f"/api/npt/{rule_id}/deploy")).json()["deployments"][0]
    assert dep["status"] == "success" and dep["revert_deadline"] is None
    assert add.call_count == 1


@pytest.mark.asyncio
async def test_sweep_deletes_a_fresh_deploy(client, respx_mock):
    _, rule_id = await _rule(client, respx_mock)
    _mock_npt_push(respx_mock, BASE)
    await client.post(f"/api/npt/{rule_id}/deploy")
    _mock_live(respx_mock, BASE, rows=[{"uuid": "npt-uuid-1"}])
    delete = respx_mock.post(f"{BASE}/api/firewall/npt/delRule/npt-uuid-1").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    await _expire()
    async with SessionLocal() as db:
        await sweep_expired_npt_deployments(db)
        assert (await db.execute(select(NptDeployment))).scalar_one_or_none() is None
    assert delete.called


@pytest.mark.asyncio
async def test_sweep_restores_the_previous_payload(client, respx_mock):
    host, rule_id = await _rule(client, respx_mock, live_rows=[{"uuid": "existing-uuid"}])
    old = {"description": "old", "interface": "wan", "source_net": "fd00:1::/48", "destination_net": "2001:db8:1::/48", "trackif": "", "enabled": "1", "log": "0"}
    new = {**old, "description": "new"}
    set_route = respx_mock.post(f"{BASE}/api/firewall/npt/setRule/existing-uuid").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.post(f"{BASE}/api/firewall/npt/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    async with SessionLocal() as db:
        db.add(NptDeployment(npt_id=uuid.UUID(rule_id), host_id=uuid.UUID(host["id"]), status="pending", opnsense_npt_uuid="existing-uuid",
                             previous_payload=old, last_payload=new, revert_deadline=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
        reverted = await sweep_expired_npt_deployments(db)
        assert len(reverted) == 1 and reverted[0].status == "reverted" and reverted[0].last_payload == old
        assert reverted[0].message == REVERTED_MESSAGE, "live finding 5: the person sees that it was rolled back automatically"
    assert json.loads(set_route.calls.last.request.content)["rule"] == old


@pytest.mark.asyncio
async def test_sweep_marks_revert_failed_when_the_firewall_is_unreachable(client, respx_mock):
    _, rule_id = await _rule(client, respx_mock)
    _mock_npt_push(respx_mock, BASE)
    await client.post(f"/api/npt/{rule_id}/deploy")
    _mock_live(respx_mock, BASE, rows=[{"uuid": "npt-uuid-1"}])
    respx_mock.post(f"{BASE}/api/firewall/npt/delRule/npt-uuid-1").mock(side_effect=httpx.ConnectError("connection refused"))
    await _expire()
    async with SessionLocal() as db:
        reverted = await sweep_expired_npt_deployments(db)
        assert len(reverted) == 1 and reverted[0].status == "revert_failed" and reverted[0].message
        assert (await db.execute(select(NptDeployment))).scalar_one().status == "revert_failed"


@pytest.mark.asyncio
async def test_a_rule_that_is_gone_from_the_firewall_counts_as_reverted(client, respx_mock):
    """The firewall does not list the rule any more (somebody deleted it): the revert has nothing to delete and is done, no error."""
    _, rule_id = await _rule(client, respx_mock)
    _mock_npt_push(respx_mock, BASE)
    await client.post(f"/api/npt/{rule_id}/deploy")
    _mock_live(respx_mock, BASE, rows=[])
    delete = respx_mock.post(f"{BASE}/api/firewall/npt/delRule/npt-uuid-1").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    await _expire()
    async with SessionLocal() as db:
        await sweep_expired_npt_deployments(db)
        assert (await db.execute(select(NptDeployment))).scalar_one_or_none() is None
    assert not delete.called


@pytest.mark.asyncio
async def test_retry_rollback_and_remove_need_the_current_token(client, respx_mock):
    host, rule_id = await _rule(client, respx_mock)
    stale = await client.post(f"/api/npt/{rule_id}/deployments/{host['id']}/remove", json={"preview_token": "0" * 64})
    assert stale.status_code == 409
    stale = await client.post(f"/api/npt/{rule_id}/deployments/{host['id']}/retry-rollback", json={"preview_token": "0" * 64})
    assert stale.status_code == 409


@pytest.mark.asyncio
async def test_deleting_a_rule_with_an_open_deployment_is_refused(client, respx_mock):
    _, rule_id = await _rule(client, respx_mock)
    _mock_npt_push(respx_mock, BASE)
    await client.post(f"/api/npt/{rule_id}/deploy")
    resp = await client.delete(f"/api/npt/{rule_id}")
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_a_roll_out_that_was_taken_back_stays_visible_on_the_rule_until_the_next_one(client, respx_mock):
    """U25: the first roll-out of a rule that is not confirmed leaves no deployment row behind; the card must still say it was taken back."""
    _, rule_id = await _rule(client, respx_mock)
    _mock_npt_push(respx_mock, BASE)
    await client.post(f"/api/npt/{rule_id}/deploy")
    listed = {r["id"]: r for r in (await client.get("/api/npt")).json()}
    assert listed[rule_id]["rolled_back_at"] is None                    # pending: the roll-out is the news
    _mock_live(respx_mock, BASE, rows=[{"uuid": "npt-uuid-1"}])
    respx_mock.post(f"{BASE}/api/firewall/npt/delRule/npt-uuid-1").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    await _expire()
    async with SessionLocal() as db:
        await sweep_expired_npt_deployments(db)
        await db.commit()
    listed = {r["id"]: r for r in (await client.get("/api/npt")).json()}
    assert listed[rule_id]["deployments"] == [] and listed[rule_id]["rolled_back_at"] is not None
    history = (await client.get(f"/api/npt/{rule_id}/events")).json()
    assert [(e["action"], e["status"]) for e in history] == [("rollback", "removed"), ("deploy", "pending")], history
    assert all(set(e) == {"id", "created_at", "actor", "action", "status", "host_name", "message"} for e in history)      # no details
    _mock_live(respx_mock, BASE)                                          # the rule is gone from the firewall again
    _mock_npt_push(respx_mock, BASE)
    assert (await client.post(f"/api/npt/{rule_id}/deploy")).status_code == 200      # the next roll-out clears the hint
    assert {r["id"]: r for r in (await client.get("/api/npt")).json()}[rule_id]["rolled_back_at"] is None


@pytest.mark.asyncio
async def test_the_events_of_an_unknown_rule_are_404(client, respx_mock):
    assert (await client.get(f"/api/npt/{uuid.uuid4()}/events")).status_code == 404
