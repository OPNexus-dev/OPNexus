"""IDS/IPS (1.47 B-3, S11): adopt a firewall's setup into a profile, link a firewall to a profile, the live view. None of these writes a firewall."""
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.ids_profile import IdsProfileDeployment
from tests.ids_support import FakeIds
from tests.test_ids_deploy import picture, roll_out, row, world  # noqa: F401  (world and roll_out are used below)
from tests.test_ids_profiles import BASE, _profile
from tests.test_rules import _create_host


def seeded(**kw) -> FakeIds:
    fake = FakeIds(BASE, mode="pcap", enabled=True, interfaces=("lan",), **kw)
    fake.rulesets["emerging-scan.rules"][0] = True
    fake.add_local_policy("scans", action="alert", new_action="drop", rulesets=("emerging-scan.rules",))
    fake.add_local_override(2000001, action="drop")
    return fake


@pytest.mark.asyncio
async def test_adopt_makes_a_profile_out_of_the_firewall_and_writes_nothing(client, respx_mock):
    fake = seeded().install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/ids/profiles/adopt", json={"host_id": host["id"], "name": "Adopted"})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["name"] == "Adopted" and body["mode"] == "ids" and body["interfaces"] == ["lan"] and body["rulesets"] == ["emerging-scan.rules"]
    assert [p["description"] for p in body["policies"]] == ["scans"] and body["overrides"] == [{"sid": 2000001, "action": "drop"}]
    assert body["target_host_ids"] == [host["id"]]
    assert fake.calls == []                                                   # nothing was written to the firewall
    saved = await row()
    assert saved.status == "success" and saved.item_uuids["policies"] and saved.item_uuids["overrides"] == {"2000001": next(iter(fake.overrides))}
    assert saved.previous_payload is None


@pytest.mark.asyncio
async def test_a_rollout_of_the_adopted_profile_writes_nothing(client, respx_mock):
    fake = seeded().install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    profile = (await client.post("/api/ids/profiles/adopt", json={"host_id": host["id"], "name": "Adopted"})).json()
    before = picture(fake)
    resp = await roll_out(client, profile, host, acknowledged_risks=["ids_new_drop"])
    assert resp.status_code == 200, resp.text
    assert fake.calls == [] and picture(fake) == before
    assert (await row()).status == "success"


@pytest.mark.asyncio
async def test_adopt_needs_a_free_name_and_a_free_firewall(client, respx_mock):
    seeded().install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    assert (await client.post("/api/ids/profiles/adopt", json={"host_id": host["id"], "name": "Adopted"})).status_code == 201
    again = await client.post("/api/ids/profiles/adopt", json={"host_id": host["id"], "name": "Other"})
    assert again.status_code == 409 and again.json()["detail"]["code"] == "IDS_HOST_HAS_OTHER_PROFILE"
    same = await client.post("/api/ids/profiles/adopt", json={"host_id": host["id"], "name": "ADOPTED"})
    assert same.status_code == 409


@pytest.mark.asyncio
async def test_adopt_refuses_a_firewall_without_ids_and_an_unknown_firewall(client, respx_mock):
    FakeIds(BASE).install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    missing = await client.post("/api/ids/profiles/adopt", json={"host_id": "00000000-0000-0000-0000-000000000000", "name": "x"})
    assert missing.status_code == 404
    assert host["id"]


@pytest.mark.asyncio
async def test_link_takes_over_the_matching_items_only(client, respx_mock):
    fake = seeded().install(respx_mock)
    fake.add_local_policy("something else", rulesets=("emerging-scan.rules",))
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], policies=[
        {"key": "scan", "description": "scans", "enabled": True, "prio": 1, "action": ["alert"], "rulesets": ["emerging-scan.rules"], "content": [], "new_action": "drop"}],
        user_rules=[], overrides=[{"sid": 2000001, "action": "drop"}], rulesets=["emerging-scan.rules"]))
    profile = resp.json()
    linked = await client.post(f"/api/ids/profiles/{profile['id']}/link", json={"host_id": host["id"]})
    assert linked.status_code == 200, linked.text
    saved = await row()
    assert list(saved.item_uuids["policies"]) == ["scan"] and len(fake.policies) == 2 and fake.calls == []
    assert saved.status == "success"


@pytest.mark.asyncio
async def test_link_refuses_a_firewall_that_is_no_target(client, respx_mock):
    FakeIds(BASE).install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    profile = (await client.post("/api/ids/profiles", json=_profile([]))).json()
    resp = await client.post(f"/api/ids/profiles/{profile['id']}/link", json={"host_id": host["id"]})
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_the_live_view_marks_what_opnexus_owns_and_shows_the_drift(client, respx_mock):
    fake = seeded().install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    profile = (await client.post("/api/ids/profiles/adopt", json={"host_id": host["id"], "name": "Adopted"})).json()
    fake.add_local_policy("local only", rulesets=("emerging-scan.rules",))              # added by hand after the adoption: stays local
    view = (await client.get(f"/api/ids/hosts/{host['id']}/live")).json()
    assert view["profile"]["name"] == "Adopted" and view["status"] == "success"
    assert {p["description"]: p["owned"] for p in view["policies"]} == {"scans": True, "local only": False}
    assert view["drift"]["in_sync"] is True and view["overrides"][0]["owned"] is True
    fake.general["homenet"] = "203.0.113.0/24"                                  # somebody changes the firewall by hand
    drifted = (await client.get(f"/api/ids/hosts/{host['id']}/live")).json()
    assert drifted["drift"]["in_sync"] is False and "homenet" in drifted["drift"]["general"]
    assert profile["id"] and fake.calls == []


@pytest.mark.asyncio
async def test_the_live_view_of_a_firewall_without_a_profile(client, respx_mock):
    seeded().install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    view = (await client.get(f"/api/ids/hosts/{host['id']}/live")).json()
    assert view["profile"] is None and view["drift"] is None and all(p["owned"] is False for p in view["policies"])
    async with SessionLocal() as db:
        assert (await db.execute(select(IdsProfileDeployment))).first() is None
