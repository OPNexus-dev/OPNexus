"""NPTv6 and the HA config sync (1.47, B-6): a node that only receives the item "NAT" is refused, a source warns about the copy it makes,
and after a sync the rule is found again under the partner's UUID (npt_link). Decisions of 2026-12-18: block the pure receiver, re-link for NPT only."""
import uuid as uuidlib

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.npt import NptDeployment
from app.services import npt_link

from tests import opnsense_fixtures as fx
from tests.test_ha_sync_service import A, B, _add, _hasync, _to
from tests.test_npt import _mock_live, _mock_npt_push, _npt_payload
from tests.test_rules import _create_host


async def _pair(client, respx_mock):
    """fw-a syncs the item "NAT" (and others) to fw-b: fw-b only receives it."""
    a = await _add(client, respx_mock, "fw-a", A)
    b = await _add(client, respx_mock, "fw-b", B)
    _hasync(respx_mock, A, _to(fx.load("core_hasync_get_source"), B))
    _hasync(respx_mock, B, fx.load("core_hasync_get_receiver"))
    for base in (A, B):
        _mock_live(respx_mock, base)
    return a, b


def _by_name(check):
    return {h["host_name"]: h for h in check["hosts"]}


def _codes(entries):
    return {e["code"] for e in entries}


@pytest.mark.asyncio
async def test_a_standalone_firewall_is_never_blocked_by_the_sync_check(client, respx_mock):
    _mock_live(respx_mock, "https://fw1.test")
    host = await _create_host(client, "fw1", "https://fw1.test")
    rule_id = (await client.post("/api/npt", json=_npt_payload([host["id"]]))).json()["id"]
    check = (await client.get(f"/api/npt/{rule_id}/target-check")).json()
    assert check["hosts"][0]["blocks"] == []


@pytest.mark.asyncio
async def test_a_pure_receiver_is_refused_by_the_deploy(client, respx_mock):
    _, b = await _pair(client, respx_mock)
    rule_id = (await client.post("/api/npt", json=_npt_payload([b]))).json()["id"]
    _mock_npt_push(respx_mock, B)
    resp = await client.post(f"/api/npt/{rule_id}/deploy")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "NPT_HA_SYNC_RECEIVER"
    assert not any(c.request.url.path.endswith("addRule") for c in respx_mock.calls)


@pytest.mark.asyncio
async def test_the_target_check_blocks_the_receiver_and_warns_for_the_source(client, respx_mock):
    a, b = await _pair(client, respx_mock)
    only_b = (await client.post("/api/npt", json=_npt_payload([b]))).json()["id"]
    check = _by_name((await client.get(f"/api/npt/{only_b}/target-check")).json())
    assert "npt_ha_sync_receiver" in _codes(check["fw-b"]["blocks"])
    only_a = (await client.post("/api/npt", json=_npt_payload([a], description="Only A"))).json()["id"]
    check = _by_name((await client.get(f"/api/npt/{only_a}/target-check")).json())
    assert check["fw-a"]["blocks"] == []
    assert "npt_sync_copies_to_partner" in _codes(check["fw-a"]["warnings"])


@pytest.mark.asyncio
async def test_both_nodes_as_targets_are_allowed(client, respx_mock):
    a, b = await _pair(client, respx_mock)
    rule_id = (await client.post("/api/npt", json=_npt_payload([a, b]))).json()["id"]
    check = _by_name((await client.get(f"/api/npt/{rule_id}/target-check")).json())
    assert check["fw-a"]["blocks"] == [] and check["fw-b"]["blocks"] == []
    assert "npt_sync_copies_to_partner" not in _codes(check["fw-a"]["warnings"])


@pytest.mark.asyncio
async def test_the_target_check_blocks_a_firewall_without_nptv6(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-old", "https://fw-old.test")
    respx_mock.get("https://fw-old.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(404, json={}))
    rule_id = (await client.post("/api/npt", json=_npt_payload([host["id"]]))).json()["id"]
    check = (await client.get(f"/api/npt/{rule_id}/target-check")).json()
    assert "npt_unsupported" in _codes(check["hosts"][0]["blocks"])


@pytest.mark.asyncio
async def test_the_target_check_blocks_a_missing_api_right(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-lim", "https://fw-lim.test")
    respx_mock.get("https://fw-lim.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(403, json={}))
    rule_id = (await client.post("/api/npt", json=_npt_payload([host["id"]]))).json()["id"]
    check = (await client.get(f"/api/npt/{rule_id}/target-check")).json()
    assert "npt_forbidden" in _codes(check["hosts"][0]["blocks"])


@pytest.mark.asyncio
async def test_the_target_check_warns_about_an_overlapping_rule(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    row = {"uuid": "other", "enabled": "1", "sequence": "1", "interface": "wan", "log": "0", "description": "Other",
           "source_net": "fd00:1234:5678:1::/64", "destination_net": "2001:db8:ffff:1::/64", "trackif": ""}
    respx_mock.get("https://fw1.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [row]}))
    rule_id = (await client.post("/api/npt", json=_npt_payload([host["id"]]))).json()["id"]
    check = (await client.get(f"/api/npt/{rule_id}/target-check")).json()
    assert "npt_overlap" in _codes(check["hosts"][0]["warnings"])


@pytest.mark.asyncio
async def test_relink_finds_the_copy_the_sync_made_under_the_partners_uuid(client, respx_mock):
    a, b = await _pair(client, respx_mock)
    respx_mock.get(f"{A}/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "uuid-a", "interface": "wan", "log": "0"}]}))
    respx_mock.get(f"{B}/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "uuid-a", "interface": "wan", "log": "0"}]}))
    rule_id = uuidlib.UUID((await client.post("/api/npt", json=_npt_payload([a, b]))).json()["id"])
    async with SessionLocal() as db:
        db.add(NptDeployment(npt_id=rule_id, host_id=uuidlib.UUID(a), status="success", opnsense_npt_uuid="uuid-a", last_payload={"description": "x"}))
        db.add(NptDeployment(npt_id=rule_id, host_id=uuidlib.UUID(b), status="success", opnsense_npt_uuid="uuid-b-old", last_payload={"description": "x"}))
        await db.commit()
        host_b = await db.get(OpnsenseHost, uuidlib.UUID(b))
        resolved = await npt_link.resolve_uuid(db, rule_id, host_b, "uuid-b-old")
    assert resolved.uuid == "uuid-a" and resolved.relinked_from == "fw-a" and resolved.verified is True


@pytest.mark.asyncio
async def test_a_deploy_after_a_sync_writes_to_the_new_uuid_and_audits_the_relink(client, respx_mock):
    a, b = await _pair(client, respx_mock)
    respx_mock.get(url__regex=r".*/firewall/filter/getRule").mock(return_value=httpx.Response(200, json={"rule": {"interface": {"wan": {"value": "WAN"}}}}))
    respx_mock.get(url__regex=r".*/firewall/alias/searchItem").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(f"{A}/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "uuid-a", "interface": "wan", "log": "0"}]}))
    respx_mock.get(f"{B}/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "uuid-a", "interface": "wan", "log": "0"}]}))
    set_a = respx_mock.post(f"{A}/api/firewall/npt/setRule/uuid-a").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    set_b = respx_mock.post(f"{B}/api/firewall/npt/setRule/uuid-a").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.post(f"{A}/api/firewall/npt/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    respx_mock.post(f"{B}/api/firewall/npt/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    rule_id = uuidlib.UUID((await client.post("/api/npt", json=_npt_payload([a, b]))).json()["id"])
    async with SessionLocal() as db:
        db.add(NptDeployment(npt_id=rule_id, host_id=uuidlib.UUID(a), status="success", opnsense_npt_uuid="uuid-a", last_payload={"description": "old"}))
        db.add(NptDeployment(npt_id=rule_id, host_id=uuidlib.UUID(b), status="success", opnsense_npt_uuid="uuid-b-old", last_payload={"description": "old"}))
        await db.commit()
    resp = await client.post(f"/api/npt/{rule_id}/deploy")
    assert resp.status_code == 200, resp.text
    assert set_a.called and set_b.called
    deployments = {d["host_name"]: d for d in resp.json()["deployments"]}
    assert deployments["fw-b"]["status"] == "pending" and "fw-a" in (deployments["fw-b"]["message"] or "")
    events = (await client.get("/api/audit", params={"kind": "npt"})).json()
    actions = {e["action"] for e in (events["items"] if isinstance(events, dict) else events)}
    assert "relink" in actions


@pytest.mark.asyncio
async def test_resolve_keeps_the_stored_uuid_when_the_list_cannot_be_read(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get("https://fw1.test/api/firewall/npt/searchRule").mock(side_effect=httpx.ConnectError("down"))
    async with SessionLocal() as db:
        resolved = await npt_link.resolve_uuid(db, uuidlib.uuid4(), await db.get(OpnsenseHost, uuidlib.UUID(host["id"])), "stored")
    assert resolved.uuid == "stored" and resolved.verified is False and resolved.relinked_from is None


@pytest.mark.asyncio
async def test_resolve_says_gone_when_neither_uuid_is_listed(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get("https://fw1.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "other"}]}))
    async with SessionLocal() as db:
        resolved = await npt_link.resolve_uuid(db, uuidlib.uuid4(), await db.get(OpnsenseHost, uuidlib.UUID(host["id"])), "stored")
    assert resolved.uuid is None and resolved.verified is True
