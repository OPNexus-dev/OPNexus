"""IDS/IPS profile rollout to one firewall (1.47 B-3, S4/S5/S6/S7): order of the writes, one reconfigure, intent before the first write, refusals, lost answers, the way back
(general first), observation, confirm, undo, remove, IPS switch and the management-path guard. Everything against the stateful mock of tests/ids_support.py."""
import copy
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.ids_profile import IdsProfileDeployment
from app.services import ids_management_guard, ids_observe_service as observe, ids_profile_deploy_service as deploy
from tests.ids_support import FakeIds
from tests.test_ids_profiles import BASE, _profile
from tests.test_rules import _create_host


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    async def none_down(host):
        return []
    monkeypatch.setattr(deploy, "_gateways_down", none_down)


def guard_says(monkeypatch, risk="none", findings=(), carp=()):
    async def check(db, host, desired, selected):
        return {"host_id": str(host.id), "host_name": host.name, "status": "ok", "risk": risk, "opnexus_address_known": True, "findings": list(findings), "carp_interfaces": list(carp)}
    monkeypatch.setattr(ids_management_guard, "check", check)


async def world(client, respx_mock, fake: FakeIds | None = None, **overrides):
    fake = (fake or FakeIds(BASE)).install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], **overrides))
    assert resp.status_code == 201, resp.text
    return fake, host, resp.json()


async def current_token(client, profile) -> str:
    return (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()["token"]


async def roll_out(client, profile, host, **body):
    body.setdefault("acknowledged_risks", ["ids_new_drop"])           # the standard profile of these tests has a drop adjustment
    if "preview_token" not in body:                                   # a roll-out always names the preview it was shown (1.47 review L1)
        body["preview_token"] = await current_token(client, profile)
    return await client.post(f"/api/ids/profiles/{profile['id']}/deploy", json={"host_id": host["id"], **body})


async def row():
    async with SessionLocal() as db:
        return (await db.execute(select(IdsProfileDeployment))).scalar_one_or_none()


async def expire():
    async with SessionLocal() as db:
        d = (await db.execute(select(IdsProfileDeployment))).scalar_one()
        d.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()


async def sweep():
    async with SessionLocal() as db:
        return await deploy.sweep_expired_ids_deployments(db)


async def pass_the_check():
    """The observation of the rollout, finished: the time is up and nothing was found."""
    async with SessionLocal() as db:
        d = (await db.execute(select(IdsProfileDeployment))).scalar_one()
        d.observe = {**d.observe, "seconds": 0}
        await db.commit()
        await observe.run_pending_observations(db)
        assert (await db.execute(select(IdsProfileDeployment))).scalar_one().observe["state"] == "passed"


async def settle(client, profile, host, **body):
    resp = await roll_out(client, profile, host, **body)
    assert resp.status_code == 200, resp.text
    await pass_the_check()
    done = await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})
    assert done.status_code == 200, done.text
    return done.json()


def picture(fake: FakeIds):
    return copy.deepcopy((fake.mode, sorted(fake.interfaces), {k: list(v) for k, v in fake.rulesets.items()}, fake.general, list(fake.policies.values()),
                          list(fake.user_rules.values()), list(fake.overrides.values())))


def same_state(a, b) -> bool:
    """The picture without the uuids the firewall hands out: an item that was deleted and written again is the same item with a new uuid."""
    def bare(pic):
        return [[{k: v for k, v in row.items() if k != "uuid"} if isinstance(row, dict) else row for row in part] if isinstance(part, list) and i >= 4 else part
                for i, part in enumerate(pic)]
    return bare(a) == bare(b)


# ── the write ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_rollout_writes_in_order_general_last_and_reconfigures_once(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 200, resp.text
    names = fake.names()
    assert names[0] == "toggleRuleset" and names[-1] == "reconfigure" and names.count("reconfigure") == 1
    assert names.index("set_general") == len(names) - 2                                # general is the last write, then the one reconfigure
    assert names.index("addPolicy") < names.index("addUserRule") < names.index("addPolicyRule") < names.index("set_general")
    assert fake.rulesets["abuse.ch.sslbl.rules"][0] and fake.rulesets["emerging-scan.rules"][0]
    assert fake.interfaces == ["lan"] and fake.general["enabled"] == "1" and fake.mode == "pcap"
    (policy,) = fake.policies.values()
    assert policy["rulesets"] == fake.node_uuid("emerging-scan.rules")                  # the uuid of the rule set node, never the file name
    dep = resp.json()["deployments"][0]
    assert dep["status"] == "pending" and dep["observe_state"] == "running" and dep["revert_deadline"] is not None
    saved = await row()
    assert set(saved.item_uuids["policies"]) == {"scan-alert"} and set(saved.item_uuids["user_rules"]) == {"mgmt-pass"} and set(saved.item_uuids["overrides"]) == {"2000001"}
    assert saved.previous_payload["enabled"] is False and saved.original_payload == saved.previous_payload


@pytest.mark.asyncio
async def test_a_set_that_was_never_downloaded_is_downloaded_first(client, respx_mock):
    fake, host, profile = await world(client, respx_mock, rulesets=["emerging-malware.rules"], policies=[], user_rules=[], overrides=[])
    check = (await client.get(f"/api/ids/profiles/{profile['id']}/target-check")).json()["hosts"][0]
    assert "ids_download_needs_internet" in {w["code"] for w in check["warnings"]} and "ids_download_needs_internet" not in {r["code"] for r in check["risks"]}
    assert (await roll_out(client, profile, host, acknowledged_risks=[])).status_code == 200      # a warning is read, never acknowledged (design 3.4)
    assert fake.names().index("toggleRuleset") < fake.names().index("updateRules") < fake.names().index("set_general")
    assert fake.rulesets["emerging-malware.rules"] == [True, True]


@pytest.mark.asyncio
async def test_the_intent_survives_a_lost_first_answer(client, respx_mock):
    """The first call is lost: the row with the armed deadline, the intended state and the way back is already there (it was committed before that call)."""
    fake, host, profile = await world(client, respx_mock)
    fake.fail["toggleRuleset"] = httpx.ReadTimeout("slow")
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 200, resp.text
    saved = await row()
    assert saved.status == "error" and saved.revert_deadline is not None and saved.previous_payload is not None and saved.last_payload is not None
    assert saved.original_payload is not None and saved.observe["first"] is True


@pytest.mark.asyncio
async def test_an_unchanged_redeploy_writes_nothing(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    fake.calls.clear()
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 200 and resp.json()["deployments"][0]["status"] == "success"
    assert fake.calls == []


@pytest.mark.asyncio
async def test_a_second_firewall_state_change_is_a_diff_not_a_rewrite(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    fake.calls.clear()
    edit = {**_profile([host["id"]], overrides=[{"sid": 2000001, "action": "alert"}]), "expected_updated_at": profile["updated_at"]}
    done = await client.put(f"/api/ids/profiles/{profile['id']}", json=edit)
    assert done.status_code == 200, done.text
    assert (await roll_out(client, profile, host)).status_code == 200
    assert fake.names() == ["setPolicyRule", "reconfigure"]


# ── confirm and observation ────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_confirm_needs_a_passed_check(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await roll_out(client, profile, host)
    early = await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})
    assert early.status_code == 409 and early.json()["detail"]["code"] == "IDS_OBSERVATION_NOT_PASSED"
    await pass_the_check()
    done = await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})
    assert done.status_code == 200 and done.json()["deployments"][0]["status"] == "success"
    again = await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})
    assert again.status_code == 409 and again.json()["detail"]["code"] == "IDS_NOT_PENDING"
    saved = await row()
    assert saved.revert_deadline is None and saved.confirmed_at is not None


@pytest.mark.asyncio
async def test_a_failed_check_reverts_by_itself(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    await roll_out(client, profile, host)
    fake.running = False                                                              # Suricata does not run after the start
    async with SessionLocal() as db:
        d = (await db.execute(select(IdsProfileDeployment))).scalar_one()
        d.observe = {**d.observe, "started_at": (datetime.now(timezone.utc) - timedelta(seconds=200)).isoformat()}
        await db.commit()
        await observe.run_pending_observations(db)
    assert await row() is None                                                        # a first rollout ends with no row
    assert picture(fake) == before


@pytest.mark.asyncio
async def test_three_failed_api_probes_in_a_row_revert_at_once(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    await roll_out(client, profile, host)
    fake.fail_always["status"] = httpx.ConnectError("refused")
    async with SessionLocal() as db:
        for _ in range(2):
            await observe.run_pending_observations(db)
        assert (await db.execute(select(IdsProfileDeployment))).scalar_one().observe["failures"] == 2
        assert (await db.execute(select(IdsProfileDeployment))).scalar_one().status == "pending"
        await observe.run_pending_observations(db)
    fake.fail_always.pop("status")
    assert await row() is None and picture(fake) == before


# ── refusals and lost answers ──────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_last_write_is_refused_and_everything_is_rolled_back_at_once(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    fake.fail["set"] = httpx.Response(200, json={"result": "failed", "validations": {"ids.general.interfaces": "no"}})
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "UPSTREAM_REJECTED"
    assert picture(fake) == before
    assert await row() is None
    assert fake.names()[-1] == "reconfigure" and "delPolicy" in fake.names()


@pytest.mark.asyncio
async def test_a_refusal_in_the_middle_rolls_the_earlier_writes_back(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    fake.fail["addUserRule"] = httpx.Response(200, json={"result": "failed", "validations": {"rule.source": "bad"}})
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 502
    assert picture(fake) == before and await row() is None


@pytest.mark.asyncio
async def test_a_lost_answer_keeps_the_deadline_armed_and_the_sweeper_brings_it_back(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    fake.fail["reconfigure"] = httpx.ReadTimeout("no answer")
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 200, resp.text
    dep = resp.json()["deployments"][0]
    assert dep["status"] == "error" and "outcome unknown" in dep["message"] and dep["revert_deadline"] is not None
    await expire()
    reverted = await sweep()
    assert len(reverted) == 1
    assert picture(fake) == before and await row() is None


@pytest.mark.asyncio
async def test_the_way_back_writes_general_first_then_the_rest(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    await roll_out(client, profile, host)
    fake.calls.clear()
    await expire()
    await sweep()
    names = fake.names()
    assert names[0] == "set_general" and names[-1] == "reconfigure" and names.count("reconfigure") == 1
    assert names.index("delPolicy") > 0 and names.index("toggleRuleset") > names.index("delPolicy")
    assert picture(fake) == before


@pytest.mark.asyncio
async def test_an_unreachable_firewall_makes_the_revert_fail_and_retry_works(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    await roll_out(client, profile, host)
    await expire()
    fake.fail_always["get"] = httpx.ConnectError("down")
    await sweep()
    saved = await row()
    assert saved.status == "revert_failed" and saved.revert_deadline is None
    fake.fail_always.pop("get")
    preview = (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()
    assert [h["can_retry_rollback"] for h in preview["hosts"]] == [True]
    stale = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/retry-rollback", json={"preview_token": "0" * 64})
    assert stale.status_code == 409
    done = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/retry-rollback", json={"preview_token": preview["token"]})
    assert done.status_code == 200, done.text
    assert picture(fake) == before and await row() is None


@pytest.mark.asyncio
async def test_no_backup_no_write(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    fake.backup_ok = False
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BACKUP_FAILED"
    assert fake.calls == [] and await row() is None


@pytest.mark.asyncio
async def test_an_open_deployment_blocks_the_next_one_and_edits(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await roll_out(client, profile, host)
    again = await roll_out(client, profile, host)
    assert again.status_code == 409 and again.json()["detail"]["code"] == "IDS_OPEN_DEPLOYMENT"
    edit = {**_profile([host["id"]], description="x"), "expected_updated_at": profile["updated_at"]}
    assert (await client.put(f"/api/ids/profiles/{profile['id']}", json=edit)).status_code == 409
    assert (await client.delete(f"/api/ids/profiles/{profile['id']}")).status_code == 409


@pytest.mark.asyncio
async def test_the_preview_token_must_be_current_and_the_firewall_named(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    stale = await roll_out(client, profile, host, preview_token="0" * 64)
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "IDS_PREVIEW_STALE"
    token = (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()["token"]
    assert (await roll_out(client, profile, host, preview_token=token)).status_code == 200


@pytest.mark.asyncio
async def test_a_rollout_without_a_firewall_takes_the_only_target_of_a_profile_and_asks_for_one_when_there_are_several(client, respx_mock):
    """Live finding of 1.47 B-3: with ONE target the firewall is no question; with several it is still asked for."""
    fake, host, profile = await world(client, respx_mock)
    token = await current_token(client, profile)
    one = await client.post(f"/api/ids/profiles/{profile['id']}/deploy", json={"preview_token": token, "acknowledged_risks": ["ids_new_drop"]})
    assert one.status_code == 200 and one.json()["deployments"][0]["host_id"] == host["id"] and one.json()["deployments"][0]["status"] == "pending"
    fake2 = FakeIds("https://fw2.test").install(respx_mock)
    second = await _create_host(client, "fw2", "https://fw2.test")
    edit = {**_profile([host["id"], second["id"]]), "expected_updated_at": one.json()["updated_at"]}
    # an open deployment blocks edits: take it back first
    assert (await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/revert-now")).status_code == 200
    profile_now = (await client.get("/api/ids/profiles")).json()[0]
    edit["expected_updated_at"] = profile_now["updated_at"]
    assert (await client.put(f"/api/ids/profiles/{profile['id']}", json=edit)).status_code == 200
    token = await current_token(client, profile)
    many = await client.post(f"/api/ids/profiles/{profile['id']}/deploy", json={"preview_token": token})
    assert many.status_code == 422 and many.json()["detail"]["code"] == "IDS_HOST_REQUIRED" and fake2.calls == []


@pytest.mark.asyncio
async def test_a_rollout_without_a_preview_token_is_refused(client, respx_mock):
    """1.47 review L1: the token is what ties the call to the draft the person saw; a call without one used to skip the check."""
    fake, host, profile = await world(client, respx_mock)
    resp = await client.post(f"/api/ids/profiles/{profile['id']}/deploy", json={"host_id": host["id"], "acknowledged_risks": ["ids_new_drop"]})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "IDS_PREVIEW_STALE"
    assert fake.calls == [] and await row() is None


# ── undo, revert-now, remove ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_revert_now_does_not_wait_for_the_deadline(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    await roll_out(client, profile, host)
    done = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/revert-now")
    assert done.status_code == 200 and done.json()["deployments"] == []
    assert picture(fake) == before


async def undo(client, profile, host, **body):
    body.setdefault("preview_token", await current_token(client, profile))
    return await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/undo", json=body)


async def settle_over_ips(client, respx_mock):
    """A firewall that had IPS switched ON before OPNexus came; the profile (IDS only) is rolled out and confirmed. Returns (fake, host, profile, picture before)."""
    fake = FakeIds(BASE, mode="netmap", enabled=True)
    fake, host, profile = await world(client, respx_mock, fake)
    before = picture(fake)
    check = (await client.get(f"/api/ids/profiles/{profile['id']}/target-check")).json()["hosts"][0]
    await settle(client, profile, host, acknowledged_risks=[r["code"] for r in check["risks"]])
    assert fake.mode == "pcap"
    return fake, host, profile, before


@pytest.mark.asyncio
async def test_undo_takes_a_confirmed_rollout_back_like_a_rollout(client, respx_mock):
    """1.47 review H1: the undo is a forward change (backup, write, watching, a window to confirm), not an instant way back."""
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    await settle(client, profile, host)
    assert picture(fake) != before
    nothing = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/revert-now")
    assert nothing.status_code == 409 and nothing.json()["detail"]["code"] == "IDS_NOT_PENDING"
    done = await undo(client, profile, host)
    assert done.status_code == 200, done.text
    dep = done.json()["deployments"][0]
    assert dep["status"] == "pending" and dep["observe_state"] == "running" and dep["revert_deadline"] is not None      # not an instant "reverted"
    assert picture(fake) == before and (await row()).observe["release"] is True
    await pass_the_check()
    confirmed = await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})
    assert confirmed.status_code == 200 and confirmed.json()["deployments"] == [] and await row() is None             # the first roll-out is gone for good


@pytest.mark.asyncio
async def test_a_failed_check_after_an_undo_goes_back_to_the_profile_state(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    deployed = picture(fake)
    assert (await undo(client, profile, host)).status_code == 200
    await expire()
    await sweep()
    assert same_state(picture(fake), deployed)
    saved = await row()
    assert saved is not None and saved.status == "reverted"                           # the link stays: the undo was not confirmed


@pytest.mark.asyncio
async def test_undo_is_a_gated_change_the_approval_duty_stops_it(client, respx_mock):
    from tests.approval_support import set_mode
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    fake.calls.clear()
    await set_mode("all", applies_to="everyone")
    resp = await undo(client, profile, host)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "APPROVAL_REQUIRED"
    assert fake.calls == [] and (await row()).status == "success"
    await set_mode("all", applies_to="everyone", exempt_areas=["ids"])
    assert (await undo(client, profile, host)).status_code == 200


@pytest.mark.asyncio
async def test_undo_names_the_preview_it_was_shown_and_writes_nothing_without(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    fake.calls.clear()
    stale = await undo(client, profile, host, preview_token="0" * 64)
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "IDS_PREVIEW_STALE"
    none = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/undo", json={})
    assert none.status_code == 422
    assert fake.calls == [] and (await row()).status == "success"


@pytest.mark.asyncio
async def test_undo_to_a_state_with_ips_on_runs_the_management_guard(client, respx_mock, monkeypatch):
    """1.47 review H1: an undo that would switch IPS ON again (the old state) is checked like the roll-out of an IPS profile; the sure finding cannot be overridden."""
    guard_says(monkeypatch)
    fake, host, profile, before = await settle_over_ips(client, respx_mock)
    fake.calls.clear()
    finding = {"who": "opnexus", "port": None, "interface": "lan", "verdict": "block", "reason": "management_interface", "sure": True}
    guard_says(monkeypatch, risk="blocks", findings=[finding])
    refused = await undo(client, profile, host, acknowledged_risks=["ids_management_unclear"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert fake.calls == [] and fake.mode == "pcap" and (await row()).status == "success"
    guard_says(monkeypatch, risk="unknown", findings=[{**finding, "verdict": "unknown", "sure": False}])
    unclear = await undo(client, profile, host)
    assert unclear.status_code == 409 and unclear.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and fake.calls == []
    done = await undo(client, profile, host, acknowledged_risks=["ids_management_unclear"])
    assert done.status_code == 200, done.text
    assert done.json()["deployments"][0]["status"] == "pending" and picture(fake) == before


@pytest.mark.asyncio
async def test_undo_is_only_for_a_confirmed_rollout(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await roll_out(client, profile, host)                                              # still pending
    resp = await undo(client, profile, host)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "IDS_ROLLBACK_NOT_POSSIBLE"


@pytest.mark.asyncio
async def test_remove_keep_forgets_the_link_and_leaves_the_firewall(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    after = picture(fake)
    fake.calls.clear()
    token = (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()["token"]
    done = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove", json={"preview_token": token, "restore": "keep"})
    assert done.status_code == 200 and done.json()["deployments"] == []
    assert fake.calls == [] and picture(fake) == after and await row() is None


@pytest.mark.asyncio
async def test_remove_original_writes_back_what_the_firewall_had(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    await settle(client, profile, host)
    token = (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()["token"]
    done = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove", json={"preview_token": token, "restore": "original"})
    assert done.status_code == 200, done.text
    assert picture(fake) == before and await row() is None
    stale = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove", json={"preview_token": token, "restore": "keep"})
    assert stale.status_code in (404, 409)


@pytest.mark.asyncio
async def test_an_outcome_unknown_row_with_an_armed_deadline_is_open_and_keeps_its_way_back(client, respx_mock):
    """1.47 review M2: a lost answer leaves ``error`` with the revert deadline armed. A second roll-out over it would compute the way back from the possibly half-written
    firewall (and drop ``first``): it is refused like a pending one, so are the edit and the remove, until the sweeper or a person has brought the firewall back."""
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    fake.fail["reconfigure"] = httpx.ReadTimeout("no answer")
    assert (await roll_out(client, profile, host)).status_code == 200
    saved = await row()
    assert saved.status == "error" and saved.revert_deadline is not None
    previous, first = copy.deepcopy(saved.previous_payload), saved.observe["first"]
    again = await roll_out(client, profile, host)
    assert again.status_code == 409 and again.json()["detail"]["code"] == "IDS_OPEN_DEPLOYMENT"
    edit = {**_profile([host["id"]], description="x"), "expected_updated_at": profile["updated_at"]}
    assert (await client.put(f"/api/ids/profiles/{profile['id']}", json=edit)).status_code == 409
    preview = (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()
    assert preview["can_deploy"] is False and [h["can_remove"] for h in preview["hosts"]] == [False]
    removal = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove", json={"preview_token": preview["token"], "restore": "keep"})
    assert removal.status_code == 409 and removal.json()["detail"]["code"] == "IDS_OPEN_DEPLOYMENT"
    after = await row()
    assert after.previous_payload == previous and after.observe["first"] is first and after.status == "error"
    await expire()
    await sweep()
    assert picture(fake) == before and await row() is None                             # the original way back still works


@pytest.mark.asyncio
async def test_let_go_with_the_original_state_runs_the_guard_when_that_state_has_ips_on(client, respx_mock, monkeypatch):
    """1.47 review M3: ``restore=original`` over an old IPS state is written as a pending deployment (backup, watching, deadline) behind the management guard."""
    guard_says(monkeypatch)
    fake, host, profile, before = await settle_over_ips(client, respx_mock)
    fake.calls.clear()
    finding = {"who": "opnexus", "port": None, "interface": "lan", "verdict": "block", "reason": "management_interface", "sure": True}
    guard_says(monkeypatch, risk="blocks", findings=[finding])
    token = await current_token(client, profile)
    refused = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove", json={"preview_token": token, "restore": "original"})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert fake.calls == [] and (await row()).status == "success"
    guard_says(monkeypatch)
    done = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove", json={"preview_token": token, "restore": "original"})
    assert done.status_code == 200, done.text
    dep = done.json()["deployments"][0]
    assert dep["status"] == "pending" and dep["revert_deadline"] is not None and dep["observe_state"] == "running"      # not deleted at once
    assert picture(fake) == before
    await pass_the_check()
    assert (await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})).status_code == 200
    assert await row() is None                                                         # confirmed: the firewall is let go


@pytest.mark.asyncio
async def test_a_failed_check_after_letting_go_with_ips_brings_the_profile_state_back(client, respx_mock, monkeypatch):
    guard_says(monkeypatch)
    fake, host, profile, _before = await settle_over_ips(client, respx_mock)
    deployed = picture(fake)
    token = await current_token(client, profile)
    assert (await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove", json={"preview_token": token, "restore": "original"})).status_code == 200
    await expire()
    await sweep()
    assert same_state(picture(fake), deployed) and (await row()).status == "reverted"


@pytest.mark.asyncio
async def test_the_gate_comes_before_the_token_check_of_a_remove(client, respx_mock):
    """1.47 review L3: a stale token under the duty must say APPROVAL_REQUIRED (the gate), not IDS_PREVIEW_STALE."""
    from tests.approval_support import set_mode
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    await set_mode("all", applies_to="everyone")
    resp = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove", json={"preview_token": "0" * 64, "restore": "keep"})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "APPROVAL_REQUIRED"


# ── the observation loop and the lease ────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_observation_skips_a_firewall_somebody_else_works_on(client, respx_mock):
    """1.47 review M4: the loop takes the ``ids`` lease (try-semantics) like revert-now, undo and deploy; busy means this round is skipped."""
    from app.services.deploy_lease import resource_lease
    fake, host, profile = await world(client, respx_mock)
    await roll_out(client, profile, host)
    async with SessionLocal() as db:
        d = (await db.execute(select(IdsProfileDeployment))).scalar_one()
        d.observe = {**d.observe, "seconds": 0}
        await db.commit()
        async with resource_lease("ids", d.host_id):
            assert await observe.run_pending_observations(db) == 1
        assert (await db.execute(select(IdsProfileDeployment))).scalar_one().observe["state"] == "running"       # not touched
        await observe.run_pending_observations(db)
        assert (await db.execute(select(IdsProfileDeployment))).scalar_one().observe["state"] == "passed"


@pytest.mark.asyncio
async def test_the_observation_reads_the_row_again_after_the_slow_probes(client, respx_mock, monkeypatch):
    """1.47 review M4: a revert-now that ran while the probes were out is not overwritten (and not reverted a second time) by the stale row."""
    fake, host, profile = await world(client, respx_mock)
    before = picture(fake)
    await roll_out(client, profile, host)
    real = observe.collect

    async def collect_and_meanwhile_revert(host_, observe_, profile_, *, since):
        out = await real(host_, observe_, profile_, since=since)
        assert (await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/revert-now")).status_code == 200
        return {**out, "api": False}
    monkeypatch.setattr(observe, "collect", collect_and_meanwhile_revert)
    async with SessionLocal() as db:
        d = (await db.execute(select(IdsProfileDeployment))).scalar_one()
        d.observe = {**d.observe, "failures": 2}                                       # one more failed API probe would revert
        await db.commit()
        await observe.run_pending_observations(db)                                     # must not raise (the row is gone) nor write
    assert await row() is None and picture(fake) == before
    assert fake.names().count("reconfigure") == 2


# ── what is not OPNexus' ──────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_local_policies_stay_and_an_owned_one_that_leaves_the_profile_is_deleted(client, respx_mock):
    fake = FakeIds(BASE)
    local = fake.add_local_policy(description="mine", rulesets=())
    fake, host, profile = await world(client, respx_mock, fake)
    await settle(client, profile, host)
    assert local in fake.policies and len(fake.policies) == 2
    edit = {**_profile([host["id"]], policies=[]), "expected_updated_at": (await client.get("/api/ids/profiles")).json()[0]["updated_at"]}
    assert (await client.put(f"/api/ids/profiles/{profile['id']}", json=edit)).status_code == 200
    assert (await roll_out(client, profile, host)).status_code == 200
    assert list(fake.policies) == [local]                                             # only OPNexus' own policy went


@pytest.mark.asyncio
async def test_a_local_signature_adjustment_is_taken_over_and_given_back(client, respx_mock):
    fake = FakeIds(BASE)
    fake.add_local_override(2000001, action="alert")
    fake, host, profile = await world(client, respx_mock, fake)
    await roll_out(client, profile, host)
    (override,) = fake.overrides.values()
    assert override["action"] == "drop" and fake.names().count("addPolicyRule") == 0 and "setPolicyRule" in fake.names()
    await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/revert-now")
    (override,) = fake.overrides.values()
    assert override["action"] == "alert"                                              # it was a local adjustment before: it stays one, as it was


# ── IPS ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_switch_to_ips_needs_the_name_and_the_risks(client, respx_mock, monkeypatch):
    guard_says(monkeypatch)
    fake, host, profile = await world(client, respx_mock, mode="ips", policies=[], overrides=[])
    first = await roll_out(client, profile, host)
    assert first.status_code == 409 and first.json()["detail"]["code"] == "IDS_CONFIRM_NAME_REQUIRED"
    second = await roll_out(client, profile, host, confirm_name="Edge IDS")
    assert second.status_code == 409 and second.json()["detail"]["code"] == "IDS_RISK_NOT_ACKNOWLEDGED"
    assert "ids_mode_to_ips" in second.json()["detail"]["params"]["codes"] and fake.calls == []
    wrong = await roll_out(client, profile, host, confirm_name="edge ids ", acknowledged_risks=["ids_mode_to_ips"])
    assert wrong.status_code == 409 and wrong.json()["detail"]["code"] == "IDS_CONFIRM_NAME_REQUIRED"
    done = await roll_out(client, profile, host, confirm_name="Edge IDS", acknowledged_risks=["ids_mode_to_ips"])
    assert done.status_code == 200, done.text
    general = [c[1] for c in fake.calls if c[0] == "set_general"][0]
    assert general["mode"] == "netmap" and "ips" not in general and fake.mode == "netmap"


@pytest.mark.asyncio
async def test_the_old_firewall_form_gets_ips_never_mode(client, respx_mock, monkeypatch):
    guard_says(monkeypatch)
    fake, host, profile = await world(client, respx_mock, FakeIds(BASE, shape="ips"), mode="ips", policies=[], overrides=[])
    done = await roll_out(client, profile, host, confirm_name="Edge IDS", acknowledged_risks=["ids_mode_to_ips"])
    assert done.status_code == 200, done.text
    general = [c[1] for c in fake.calls if c[0] == "set_general"][0]
    assert general["ips"] == "1" and "mode" not in general and fake.mode == "netmap"


@pytest.mark.asyncio
async def test_divert_is_refused_on_the_old_form(client, respx_mock, monkeypatch):
    guard_says(monkeypatch)
    fake, host, profile = await world(client, respx_mock, FakeIds(BASE, shape="ips"), mode="ips", ips_engine="divert", policies=[], overrides=[])
    resp = await roll_out(client, profile, host, confirm_name="Edge IDS", acknowledged_risks=["ids_mode_to_ips", "ids_management_unclear"])
    assert resp.status_code == 409 and "ids_divert_unsupported" in resp.json()["detail"]["params"]["codes"]
    assert fake.calls == []


@pytest.mark.asyncio
async def test_ips_on_the_management_path_is_blocked_and_cannot_be_acknowledged(client, respx_mock, monkeypatch):
    finding = {"who": "opnexus", "port": None, "interface": "lan", "verdict": "block", "reason": "management_interface", "sure": True}
    guard_says(monkeypatch, risk="blocks", findings=[finding])
    fake, host, profile = await world(client, respx_mock, mode="ips", policies=[], overrides=[])
    resp = await roll_out(client, profile, host, confirm_name="Edge IDS", acknowledged_risks=["ids_mode_to_ips", "ids_management_unclear", "ids_new_drop"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "IDS_BLOCKED"
    assert "ids_ips_on_management_path" in resp.json()["detail"]["params"]["codes"]
    assert fake.calls == [] and await row() is None


@pytest.mark.asyncio
async def test_an_unclear_management_path_needs_its_own_acknowledgement(client, respx_mock, monkeypatch):
    finding = {"who": "opnexus", "port": None, "interface": "lan", "verdict": "unknown", "reason": "path_unclear", "sure": False}
    guard_says(monkeypatch, risk="unknown", findings=[finding])
    fake, host, profile = await world(client, respx_mock, mode="ips", policies=[], overrides=[])
    resp = await roll_out(client, profile, host, confirm_name="Edge IDS", acknowledged_risks=["ids_mode_to_ips"])
    assert resp.status_code == 409 and "ids_management_unclear" in resp.json()["detail"]["params"]["codes"]
    assert fake.calls == []
    done = await roll_out(client, profile, host, confirm_name="Edge IDS", acknowledged_risks=["ids_mode_to_ips", "ids_management_unclear"])
    assert done.status_code == 200, done.text


@pytest.mark.asyncio
async def test_the_way_back_is_never_guarded(client, respx_mock, monkeypatch):
    guard_says(monkeypatch)
    fake, host, profile = await world(client, respx_mock, mode="ips", policies=[], overrides=[])
    before = picture(fake)
    assert (await roll_out(client, profile, host, confirm_name="Edge IDS", acknowledged_risks=["ids_mode_to_ips"])).status_code == 200
    finding = {"who": "opnexus", "port": None, "interface": "lan", "verdict": "block", "reason": "management_interface", "sure": True}
    guard_says(monkeypatch, risk="blocks", findings=[finding])                         # whatever the guard says now: the revert goes through
    done = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/revert-now")
    assert done.status_code == 200 and picture(fake) == before
    assert [c[1] for c in fake.calls if c[0] == "set_general"][-1]["mode"] == "pcap"


# ── approval, maintenance, rights ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_approval_duty_stops_the_rollout_and_an_exempt_area_does_not(client, respx_mock):
    from tests.approval_support import set_mode
    fake, host, profile = await world(client, respx_mock)
    await set_mode("all", applies_to="everyone")
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "APPROVAL_REQUIRED"
    assert fake.calls == [] and await row() is None
    await set_mode("all", applies_to="everyone", exempt_areas=["ids"])
    assert (await roll_out(client, profile, host)).status_code == 200


@pytest.mark.asyncio
async def test_the_unknown_host_and_a_foreign_host_are_refused(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    other = await _create_host(client, "fw2", "https://fw2.test")
    resp = await roll_out(client, profile, other)
    assert resp.status_code == 404
    assert fake.calls == []


# ---- RV33: the normal Suricata statistics line "Errors 0" is not an error -----------------------------------------------------------------------------------------

STATS_ZERO = "(W-8000) Treated: Pkts 0, Bytes 0, Errors 0"


@pytest.mark.parametrize("row,bad", [
    ({"severity": "Notice", "line": STATS_ZERO}, False),
    ({"severity": "Error", "line": STATS_ZERO}, False),                                  # an error severity on the statistics line of a stop
    ({"severity": "Info", "line": "<Notice> -- (W-8000) Treated: Pkts 120, Bytes 9000, Errors: 0"}, False),
    ({"severity": "Notice", "line": "engine started, 0 errors"}, False),
    ({"severity": "Notice", "line": "(W-8000) Treated: Pkts 5, Bytes 300, Errors 3"}, True),     # a counter above 0 is a real finding
    ({"severity": "Error", "line": "error opening interface vtnet1"}, True),
    ({"severity": "Error", "line": "Errors 0, but: failed to open the rule file (error)"}, True),
    ({"severity": "Critical", "line": "engine stopped"}, True),
    ({"severity": "Notice", "line": "no rules were loaded"}, True),
    ({"severity": "Notice", "line": "rules loaded, nothing to report"}, False),
])
def test_is_bad_log_row_reads_only_real_errors(row, bad):
    assert (observe.is_bad_log_row(row) is not None) is bad, row


@pytest.mark.asyncio
async def test_collect_ignores_the_zero_error_statistics_line(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    fake.log_rows = [{"timestamp": "2026-12-17T10:00:00", "severity": "Error", "line": STATS_ZERO}]
    async with SessionLocal() as db:
        from app.models.host import OpnsenseHost
        import uuid as _uuid
        h = await db.get(OpnsenseHost, _uuid.UUID(host["id"]))
        got = await observe.collect(h, {"log_seen": []}, None, since=None)
        assert got["api"] is True and got["log_error"] is None
        fake.log_rows = [*fake.log_rows, {"timestamp": "2026-12-17T10:05:00", "severity": "Notice", "line": "(W-8000) Treated: Pkts 1, Bytes 1, Errors 2"}]
        got = await observe.collect(h, {"log_seen": []}, None, since=None)
        assert got["log_error"] and "Errors 2" in got["log_error"]
