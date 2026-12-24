"""1.47 B-3b: the live findings of the IDS/IPS profiles that are fixed in the first package: a new drop is a risk only where Suricata can drop (IPS), a rolled-back
deployment says why and when, the cron job IDS registered cannot be deleted (the preview says so)."""
from types import SimpleNamespace

import pytest

from app.services import network_change_service as ncs
from app.services import ids_profile_deploy_service as deploy
from tests.test_ids_deploy import expire, guard_says, observe, roll_out, row, settle, sweep, world


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    async def none_down(host):
        return []
    monkeypatch.setattr(deploy, "_gateways_down", none_down)


async def check_of(client, profile) -> dict:
    return (await client.get(f"/api/ids/profiles/{profile['id']}/target-check")).json()["hosts"][0]


@pytest.mark.asyncio
async def test_a_drop_in_ids_mode_is_a_warning_and_never_a_risk(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)                       # IDS mode with a drop adjustment
    check = await check_of(client, profile)
    assert "ids_new_drop" not in {r["code"] for r in check["risks"]}
    assert "ids_drop_in_ids_mode" in {w["code"] for w in check["warnings"]}
    assert (await roll_out(client, profile, host, acknowledged_risks=[])).status_code == 200      # nothing to acknowledge in IDS mode


@pytest.mark.asyncio
async def test_a_drop_in_ips_mode_is_a_risk_that_must_be_acknowledged(client, respx_mock, monkeypatch):
    guard_says(monkeypatch)
    fake, host, profile = await world(client, respx_mock, mode="ips")
    check = await check_of(client, profile)
    assert "ids_new_drop" in {r["code"] for r in check["risks"]} and "ids_drop_in_ids_mode" not in {w["code"] for w in check["warnings"]}
    refused = await roll_out(client, profile, host, confirm_name="Edge IDS", acknowledged_risks=["ids_mode_to_ips", "ids_management_unclear"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "IDS_RISK_NOT_ACKNOWLEDGED" and "ids_new_drop" in refused.json()["detail"]["params"]["codes"]
    assert fake.calls == []


@pytest.mark.asyncio
async def test_a_download_is_information_not_a_risk(client, respx_mock):
    fake, host, profile = await world(client, respx_mock, rulesets=["emerging-malware.rules"], policies=[], user_rules=[], overrides=[])
    check = await check_of(client, profile)
    assert "ids_download_needs_internet" in {w["code"] for w in check["warnings"]} and not {r["code"] for r in check["risks"]}


@pytest.mark.asyncio
async def test_a_second_rollout_that_expires_keeps_its_row_with_reason_and_time(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    edit = {k: v for k, v in profile.items() if k in ("name", "description", "enabled", "mode", "interfaces", "rulesets", "policies", "user_rules", "overrides", "target_host_ids")}
    fresh = (await client.get("/api/ids/profiles")).json()[0]
    edit.update({"expected_updated_at": fresh["updated_at"], "rulesets": ["abuse.ch.sslbl.rules"], "policies": [], "overrides": [], "target_host_ids": [host["id"]]})
    assert (await client.put(f"/api/ids/profiles/{profile['id']}", json=edit)).status_code == 200
    assert (await roll_out(client, profile, host)).status_code == 200
    await expire()
    assert len(await sweep()) == 1
    saved = await row()
    assert saved.status == "reverted" and saved.observe["rolled_back"]["reason"] == "expired" and saved.message.startswith("Rolled back at ") and "confirmation window" in saved.message
    shown = (await client.get("/api/ids/profiles")).json()[0]["deployments"][0]
    assert shown["rolled_back_reason"] == "expired" and shown["rolled_back_at"] is not None


@pytest.mark.asyncio
async def test_revert_now_and_a_failed_check_say_why_too(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    fresh = (await client.get("/api/ids/profiles")).json()[0]
    edit = {k: fresh[k] for k in ("name", "description", "enabled", "mode", "interfaces", "rulesets", "policies", "user_rules", "overrides")}
    edit.update({"expected_updated_at": fresh["updated_at"], "target_host_ids": [host["id"]], "rulesets": ["abuse.ch.sslbl.rules"], "policies": [], "overrides": []})
    assert (await client.put(f"/api/ids/profiles/{profile['id']}", json=edit)).status_code == 200
    assert (await roll_out(client, profile, host)).status_code == 200
    done = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/revert-now")
    shown = done.json()["deployments"][0]
    assert shown["status"] == "reverted" and shown["rolled_back_reason"] == "manual" and shown["message"].startswith("Rolled back at ") and "a person" in shown["message"]
    # and the observation that fails: the reason of the check is in it
    assert (await roll_out(client, profile, host)).status_code == 200
    fake.running = False
    async with __import__("app.database", fromlist=["SessionLocal"]).SessionLocal() as db:
        from sqlalchemy import select
        from app.models.ids_profile import IdsProfileDeployment
        d = (await db.execute(select(IdsProfileDeployment))).scalar_one()
        d.observe = {**d.observe, "started_at": "2020-01-01T00:00:00+00:00"}
        await db.commit()
        await observe.run_pending_observations(db)
    after = (await client.get("/api/ids/profiles")).json()[0]["deployments"][0]
    assert after["status"] == "reverted" and after["rolled_back_reason"] == "observation_failed" and "suricata_not_running" in (after["message"] or "")


def _net():
    return SimpleNamespace(management_device=None, interfaces=[], unavailable=set())


def test_the_cron_job_a_service_registered_cannot_be_deleted_and_the_preview_says_so():
    before = {"command": "ids update", "parameters": "", "description": "ids rule updates"}
    risks, warnings, blocks = ncs.assess("cron_job", "del", "uuid-1", before, {}, _net(), set(), [], {"cron_origin": "IDS"})
    assert [b["code"] for b in blocks] == ["cron_service_job"] and blocks[0]["params"]["origin"] == "IDS"
    risks, warnings, blocks = ncs.assess("cron_job", "del", "uuid-1", before, {}, _net(), set(), [], {"cron_origin": "cron"})
    assert blocks == []                                                             # a job somebody made by hand is deletable
    risks, warnings, blocks = ncs.assess("cron_job", "del", "uuid-1", before, {}, _net(), set(), [], {"cron_origin": ""})
    assert blocks == []


def test_the_schedule_of_a_service_job_can_change_its_command_cannot():
    before = {"command": "ids update", "parameters": "", "minutes": "0", "hours": "3"}
    only_time = {**before, "hours": "4"}
    assert ncs.assess("cron_job", "set", "u", before, only_time, _net(), set(), [], {"cron_origin": "IDS"})[2] == []
    other_command = {**before, "command": "something else"}
    codes = [b["code"] for b in ncs.assess("cron_job", "set", "u", before, other_command, _net(), set(), [], {"cron_origin": "IDS"})[2]]
    assert codes == ["cron_service_job_command"]
