"""IDS/IPS roll-out over several firewalls, in waves (1.47 B-3b, design 3.11): canary first, a decision after each wave, the soak time and the health check before the
next one, a pair BACKUP before MASTER, the abort, the way the job follows its deployments."""
import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.fleet_job import FleetJob, FleetJobItem
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.services import fleet_job_runner as runner, ha_sync_service, ids_observe_service as observe, ids_profile_deploy_service as deploy, ids_rollout_service as svc
from app.services import plugin_job_service
from tests.ids_support import FakeIds
from tests.test_ids_profiles import _profile
from tests.test_rules import _create_host


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    async def none_down(host):
        return []
    monkeypatch.setattr(deploy, "_gateways_down", none_down)

    async def no_sync(db, host, item):
        return ha_sync_service.SyncRole("none")
    monkeypatch.setattr(ha_sync_service, "sync_role", no_sync)


async def fleet(client, respx_mock, names=("fw1", "fw2"), clusters=None, **overrides):
    """One fake IDS per firewall and a profile that targets all of them. Returns (fakes by name, host ids by name, the profile)."""
    fakes, ids = {}, {}
    for name in names:
        base = f"https://{name}.test"
        fakes[name] = FakeIds(base).install(respx_mock)
        resp = await client.post("/api/hosts", json={"name": name, "base_url": base, "api_key": "k", "api_secret": "s", **({"cluster_name": clusters[name]} if clusters and name in clusters else {})})
        assert resp.status_code == 201, resp.text
        ids[name] = resp.json()["id"]
    resp = await client.post("/api/ids/profiles", json=_profile(list(ids.values()), **overrides))
    assert resp.status_code == 201, resp.text
    return fakes, ids, resp.json()


async def draft(client, profile) -> dict:
    resp = await client.post("/api/ids/rollouts", json={"profile_id": profile["id"]})
    assert resp.status_code == 201, resp.text
    return resp.json()


async def start(client, job_id: str, **extra):
    plan = (await client.get(f"/api/ids/rollouts/{job_id}/preview")).json()
    body = {"preview_token": plan["token"], "acknowledged_risks": plan["acknowledge"], **extra}
    return await client.post(f"/api/ids/rollouts/{job_id}/start", json=body)


async def view(client, job_id: str) -> dict:
    return (await client.get(f"/api/ids/rollouts/{job_id}")).json()


def states(v: dict) -> dict:
    return {i["host_name"]: i["status"] for i in v["items"]}


async def tick(times: int = 1) -> int:
    running = 0
    for _ in range(times):
        async with SessionLocal() as db:
            running = await runner.advance(db)
    return running


async def settle(limit: int = 12) -> None:
    """Rounds of the runner and of the reconcile loop until nothing is running (done, paused, waiting for a decision)."""
    for _ in range(limit):
        if await tick() == 0:
            break
    async with SessionLocal() as db:
        await svc.reconcile(db)


async def pass_observation(*names) -> None:
    """The observation of every open deployment, finished: the time is up and nothing was found."""
    async with SessionLocal() as db:
        for d in (await db.scalars(select(IdsProfileDeployment).where(IdsProfileDeployment.status == "pending"))).all():
            d.observe = {**d.observe, "seconds": 0}
        await db.commit()
        await observe.run_pending_observations(db)
        await svc.reconcile(db)


async def waves(client, profile, host_ids, soak=0):
    """The profile's own waves: one firewall per wave."""
    current = (await client.get("/api/ids/profiles")).json()
    mine = next(p for p in current if p["id"] == profile["id"])
    body = {**{k: mine[k] for k in ("name", "description", "enabled", "mode", "ips_engine", "interfaces", "promisc", "homenet", "mpm_algo", "detect_profile", "logging", "rulesets",
                                    "policies", "user_rules", "overrides", "probes", "observe_seconds", "schedule")},
            "waves": [{"label": f"w{i}", "host_ids": [h], "soak_minutes": soak} for i, h in enumerate(host_ids)] if not isinstance(host_ids[0], list)
            else [{"label": f"w{i}", "host_ids": h, "soak_minutes": soak} for i, h in enumerate(host_ids)],
            "target_host_ids": mine["target_host_ids"], "target_group_ids": [], "expected_updated_at": mine["updated_at"]}
    resp = await client.put(f"/api/ids/profiles/{profile['id']}", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_the_default_plan_is_a_canary_of_one_firewall_then_the_rest(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock, ("fw1", "fw2", "fw3"))
    job = await draft(client, profile)
    assert [len(w["host_ids"]) for w in job["waves"]] == [1, 2] and job["waves"][0]["host_ids"] == [ids["fw1"]]
    assert job["status"] == "draft" and states(job) == {"fw1": "queued", "fw2": "queued", "fw3": "queued"}
    assert fakes["fw1"].names() == []                                       # a draft writes (and reads) nothing from a firewall


@pytest.mark.asyncio
async def test_two_firewalls_in_the_first_wave_of_a_profile_that_can_drop_are_refused(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock)
    await waves(client, profile, [[ids["fw1"], ids["fw2"]]])
    job = await draft(client, profile)
    plan = (await client.get(f"/api/ids/rollouts/{job['id']}/preview")).json()
    assert "ids_canary_required" in {b["code"] for b in plan["blocks"]} and plan["can_execute"] is False
    refused = await client.post(f"/api/ids/rollouts/{job['id']}/start", json={"preview_token": plan["token"], "acknowledged_risks": []})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "IDS_BLOCKED"
    assert fakes["fw1"].names() == [] and fakes["fw2"].names() == []


@pytest.mark.asyncio
async def test_a_profile_that_only_alerts_may_start_with_two_firewalls(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock, overrides=[])
    await waves(client, profile, [[ids["fw1"], ids["fw2"]]])
    job = await draft(client, profile)
    plan = (await client.get(f"/api/ids/rollouts/{job['id']}/preview")).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_the_start_needs_the_token_of_the_preview(client, respx_mock):
    _fakes, _ids, profile = await fleet(client, respx_mock)
    job = await draft(client, profile)
    stale = await client.post(f"/api/ids/rollouts/{job['id']}/start", json={"preview_token": "0" * 64, "acknowledged_risks": []})
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "IDS_PREVIEW_STALE"
    assert (await view(client, job["id"]))["status"] == "draft"


@pytest.mark.asyncio
async def test_wave_by_wave_canary_first_confirm_only_after_the_observation_then_advance(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock)
    job = await draft(client, profile)
    assert (await start(client, job["id"])).status_code == 200
    await settle()
    v = await view(client, job["id"])
    assert v["status"] == "awaiting_confirm" and states(v) == {"fw1": "pending_confirm", "fw2": "queued"}
    assert "reconfigure" in fakes["fw1"].names() and fakes["fw2"].names() == []                    # the canary alone is written
    early = await client.post(f"/api/ids/rollouts/{job['id']}/confirm")                           # the observation has not passed
    assert early.status_code == 409 and early.json()["detail"]["code"] == "IDS_OBSERVATION_NOT_PASSED"
    await pass_observation()
    assert (await client.post(f"/api/ids/rollouts/{job['id']}/confirm")).status_code == 200
    await settle()
    v = await view(client, job["id"])
    assert v["status"] == "paused" and v["pause_reason"] == "wave_done" and states(v) == {"fw1": "confirmed", "fw2": "queued"}
    assert fakes["fw2"].names() == []                                                              # the next wave waits for a person
    soaking = await client.post(f"/api/ids/rollouts/{job['id']}/advance")                         # a risky profile soaks 30 minutes by default
    assert soaking.status_code == 409 and "soak" in soaking.json()["detail"]["params"]["reason"]
    async with SessionLocal() as db:
        for item in (await db.scalars(select(FleetJobItem).where(FleetJobItem.status == "confirmed"))).all():
            item.finished_at = datetime.now(timezone.utc) - timedelta(minutes=31)
        await db.commit()
    adv = await client.post(f"/api/ids/rollouts/{job['id']}/advance")
    assert adv.status_code == 200, adv.text
    await settle()
    assert states(await view(client, job["id"])) == {"fw1": "confirmed", "fw2": "pending_confirm"}
    await pass_observation()
    assert (await client.post(f"/api/ids/rollouts/{job['id']}/confirm")).status_code == 200
    await settle()
    v = await view(client, job["id"])
    assert v["status"] == "done" and states(v) == {"fw1": "confirmed", "fw2": "confirmed"}
    async with SessionLocal() as db:
        assert {d.status for d in (await db.scalars(select(IdsProfileDeployment))).all()} == {"success"}


@pytest.mark.asyncio
async def test_a_draft_leaves_out_firewalls_that_follow_the_profile_already_and_is_refused_when_none_is_left(client, respx_mock):
    """RV30 (audit 7): a wave plan for firewalls that would all end "already there" is wasted effort: they are left out, and an empty draft is refused with its own sentence."""
    fakes, ids, profile = await fleet(client, respx_mock, overrides=[])
    first = await draft(client, profile)
    assert (await start(client, first["id"])).status_code == 200
    await settle()
    await pass_observation()
    assert (await client.post(f"/api/ids/rollouts/{first['id']}/confirm")).status_code == 200
    await settle()
    async with SessionLocal() as db:
        for item in (await db.scalars(select(FleetJobItem).where(FleetJobItem.status == "confirmed"))).all():
            item.finished_at = datetime.now(timezone.utc) - timedelta(minutes=31)
        await db.commit()
    if (await view(client, first["id"]))["status"] == "paused":
        assert (await client.post(f"/api/ids/rollouts/{first['id']}/advance")).status_code == 200
        await settle()
        await pass_observation()
        assert (await client.post(f"/api/ids/rollouts/{first['id']}/confirm")).status_code == 200
        await settle()
    assert (await view(client, first["id"]))["status"] == "done"
    again = await client.post("/api/ids/rollouts", json={"profile_id": profile["id"]})
    assert again.status_code == 409 and again.json()["detail"]["code"] == "IDS_NOTHING_TO_CHANGE"
    # one firewall that no longer follows the profile (its deployment was taken back) is the only one in the new draft
    async with SessionLocal() as db:
        dep = (await db.scalars(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == uuid.UUID(ids["fw2"])))).one()
        dep.observe = {**(dep.observe or {}), "rolled_back": {"reason": "manual", "at": datetime.now(timezone.utc).isoformat()}}
        await db.commit()
    job = await draft(client, profile)
    assert [i["host_name"] for i in job["items"]] == ["fw2"]


@pytest.mark.asyncio
async def test_the_next_wave_waits_for_the_soak_time(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock)
    await waves(client, profile, [ids["fw1"], ids["fw2"]], soak=30)
    job = await draft(client, profile)
    assert (await start(client, job["id"])).status_code == 200
    await settle()
    await pass_observation()
    assert (await client.post(f"/api/ids/rollouts/{job['id']}/confirm")).status_code == 200
    await settle()
    early = await client.post(f"/api/ids/rollouts/{job['id']}/advance")
    assert early.status_code == 409 and early.json()["detail"]["code"] == "IDS_WAVE_NOT_READY" and "soak" in early.json()["detail"]["params"]["reason"]
    # 1.47 R-C C8: the reason carries the instant (ISO, UTC) the web interface shows in local time; the job view says when "next wave" opens
    reason = early.json()["detail"]["params"]["reason"]
    assert re.fullmatch(r"soak until \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", reason), reason
    waiting = (await view(client, job["id"]))["advance_not_before"]
    assert waiting is not None and datetime.fromisoformat(waiting.replace("Z", "+00:00")) > datetime.now(timezone.utc) + timedelta(minutes=25)
    assert reason.endswith(datetime.fromisoformat(waiting.replace("Z", "+00:00")).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    async with SessionLocal() as db:                                  # 31 minutes later
        for item in (await db.scalars(select(FleetJobItem).where(FleetJobItem.status == "confirmed"))).all():
            item.finished_at = datetime.now(timezone.utc) - timedelta(minutes=31)
        await db.commit()
    past = (await view(client, job["id"]))["advance_not_before"]
    assert datetime.fromisoformat(past.replace("Z", "+00:00")) < datetime.now(timezone.utc)
    assert (await client.post(f"/api/ids/rollouts/{job['id']}/advance")).status_code == 200
    assert (await view(client, job["id"]))["advance_not_before"] is None                 # no waiting for a next wave any more


@pytest.mark.asyncio
async def test_a_change_of_the_profile_after_the_start_stops_the_next_wave(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock)
    await waves(client, profile, [ids["fw1"], ids["fw2"]])
    job = await draft(client, profile)
    assert (await start(client, job["id"])).status_code == 200
    await settle()
    await pass_observation()
    assert (await client.post(f"/api/ids/rollouts/{job['id']}/confirm")).status_code == 200
    await settle()
    async with SessionLocal() as db:
        row = await db.get(IdsProfile, uuid.UUID(profile["id"]))
        row.description = "changed after the start"
        await db.commit()
    changed = await client.post(f"/api/ids/rollouts/{job['id']}/advance")
    assert changed.status_code == 409 and changed.json()["detail"]["code"] == "IDS_PREVIEW_STALE"
    assert fakes["fw2"].names() == []


@pytest.mark.asyncio
async def test_a_firewall_that_got_worse_stops_the_next_wave(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock)
    await waves(client, profile, [ids["fw1"], ids["fw2"]])
    job = await draft(client, profile)
    assert (await start(client, job["id"])).status_code == 200
    await settle()
    await pass_observation()
    assert (await client.post(f"/api/ids/rollouts/{job['id']}/confirm")).status_code == 200
    await settle()
    fakes["fw1"].running = False                                      # Suricata of the canary stopped meanwhile
    worse = await client.post(f"/api/ids/rollouts/{job['id']}/advance")
    assert worse.status_code == 409 and worse.json()["detail"]["code"] == "IDS_WAVE_NOT_READY" and "fw1" in worse.json()["detail"]["params"]["reason"]
    assert fakes["fw2"].names() == []


@pytest.mark.asyncio
async def test_abort_takes_back_what_is_not_confirmed_and_leaves_the_rest_untouched(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock)
    job = await draft(client, profile)
    assert (await start(client, job["id"])).status_code == 200
    await settle()
    assert states(await view(client, job["id"]))["fw1"] == "pending_confirm" and fakes["fw1"].general["enabled"] == "1"
    resp = await client.post(f"/api/ids/rollouts/{job['id']}/abort")
    assert resp.status_code == 200, resp.text
    v = resp.json()
    assert v["status"] == "cancelled" and v["end_reason"] == "reverted" and states(v) == {"fw1": "reverted", "fw2": "skipped"}
    assert fakes["fw1"].general["enabled"] == "0" and fakes["fw2"].names() == []
    async with SessionLocal() as db:
        assert (await db.scalars(select(IdsProfileDeployment))).all() == []             # a first roll-out that was taken back leaves no row


@pytest.mark.asyncio
async def test_an_observation_that_fails_takes_the_firewall_back_and_stops_the_job(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock)
    job = await draft(client, profile)
    assert (await start(client, job["id"])).status_code == 200
    await settle()
    fakes["fw1"].running = False
    async with SessionLocal() as db:                                  # the grace period for the start is over
        d = (await db.scalars(select(IdsProfileDeployment))).one()
        d.observe = {**d.observe, "started_at": (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()}
        await db.commit()
        await observe.run_pending_observations(db)
        await svc.reconcile(db)
    v = await view(client, job["id"])
    assert v["status"] == "paused" and v["pause_reason"] == "item_failed" and states(v) == {"fw1": "failed", "fw2": "queued"}
    item = v["items"][0]
    assert item["code"] == "rolled_back" and item["params"]["reason"] == "observation_failed" and fakes["fw2"].names() == []
    # the retry loads the rule files again: the one that is on the firewall may be the broken one (live test D2)
    assert fakes["fw1"].names().count("updateRules") == 1                      # a first roll-out loads its rule sets
    fakes["fw1"].running = True
    assert (await client.post(f"/api/ids/rollouts/{job['id']}/resume")).status_code == 200
    await settle()
    assert fakes["fw1"].names().count("updateRules") == 2


@pytest.mark.asyncio
async def test_a_queued_item_does_not_show_the_status_of_an_earlier_deployment(client, respx_mock):
    """Live test D2: a firewall that had a confirmed roll-out from an earlier run showed `success` / `passed` while it still waited in the new run."""
    fakes, ids, profile = await fleet(client, respx_mock)
    token = (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()["token"]
    resp = await client.post(f"/api/ids/profiles/{profile['id']}/deploy", json={"host_id": ids["fw2"], "preview_token": token, "acknowledged_risks": []})
    assert resp.status_code == 200, resp.text
    await pass_observation()
    assert (await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": ids["fw2"]})).status_code == 200
    async with SessionLocal() as db:      # RV30: a firewall that follows the profile already is left out of a draft; this one stands for "an earlier deployment of an older profile"
        dep = (await db.scalars(select(IdsProfileDeployment).where(IdsProfileDeployment.host_id == uuid.UUID(ids["fw2"])))).one()
        dep.last_payload = {"older": True}
        await db.commit()
    job = await draft(client, profile)
    assert (await start(client, job["id"])).status_code == 200
    await settle()
    items = {i["host_name"]: i for i in (await view(client, job["id"]))["items"]}
    assert items["fw2"]["status"] == "queued" and items["fw2"]["deployment_status"] is None and items["fw2"]["observe_state"] is None


@pytest.mark.asyncio
async def test_the_single_rollout_stays_out_of_a_firewall_a_roll_out_holds(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock)
    job = await draft(client, profile)
    assert (await start(client, job["id"])).status_code == 200
    token = (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()["token"]
    resp = await client.post(f"/api/ids/profiles/{profile['id']}/deploy", json={"host_id": ids["fw2"], "preview_token": token, "acknowledged_risks": []})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "IDS_ROLLOUT_HOST_BUSY"
    second = await client.post("/api/ids/rollouts", json={"profile_id": profile["id"]})
    assert second.status_code == 409 and second.json()["detail"]["code"] == "IDS_ROLLOUT_HOST_BUSY"


@pytest.mark.asyncio
async def test_the_backup_node_is_written_first_and_the_master_waits_for_its_observation(client, respx_mock, monkeypatch):
    fakes, ids, profile = await fleet(client, respx_mock, ("fw-a", "fw-b"), clusters={"fw-a": "pair-1", "fw-b": "pair-1"}, overrides=[])

    async def roles(hosts):
        return {h.id: ("MASTER" if h.name == "fw-a" else "BACKUP") for h in hosts}
    monkeypatch.setattr(plugin_job_service, "roles_of", roles)
    await waves(client, profile, [[ids["fw-a"], ids["fw-b"]]])
    job = await draft(client, profile)
    assert job["waves"][0]["host_ids"] == [ids["fw-b"], ids["fw-a"]]                               # BACKUP before MASTER
    assert (await start(client, job["id"])).status_code == 200
    await tick(3)
    v = await view(client, job["id"])
    assert states(v)["fw-b"] == "pending_confirm" and states(v)["fw-a"] == "queued" and fakes["fw-a"].names() == []
    await pass_observation()
    await settle()
    assert states(await view(client, job["id"]))["fw-a"] == "pending_confirm" and "reconfigure" in fakes["fw-a"].names()


@pytest.mark.asyncio
async def test_an_old_log_warning_from_before_the_roll_out_does_not_stop_the_next_wave_but_a_new_one_does(client, respx_mock):
    fakes, ids, profile = await fleet(client, respx_mock)
    old = {"timestamp": "2026-12-17T08:00:00", "severity": "Warning", "line": "1 rule files specified, but no rules were loaded!"}
    fakes["fw1"].log_rows = [old]                                      # there long before the roll-out started
    await waves(client, profile, [ids["fw1"], ids["fw2"]])
    job = await draft(client, profile)
    assert (await start(client, job["id"])).status_code == 200
    await settle()
    await pass_observation()
    assert (await client.post(f"/api/ids/rollouts/{job['id']}/confirm")).status_code == 200
    await settle()
    new = {"timestamp": "2026-12-23T08:00:00", "severity": "Error", "line": "rule file could not be loaded: broken"}
    fakes["fw1"].log_rows = [old, new]                                 # a real finding after the write
    worse = await client.post(f"/api/ids/rollouts/{job['id']}/advance")
    assert worse.status_code == 409 and worse.json()["detail"]["code"] == "IDS_WAVE_NOT_READY"
    fakes["fw1"].log_rows = [old]
    assert (await client.post(f"/api/ids/rollouts/{job['id']}/advance")).status_code == 200
