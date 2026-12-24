"""IDS/IPS download plan, token and "load rules now" (1.47 B-3b, design 3.10 / 3.12): the update job is timed per firewall (stagger, canary earlier), written after the first
reconfigure through the whole job, put back by the way back; the token is a write-only secret that never reaches the database, an audit entry, a log or an answer."""
import json
import uuid

import httpx
import pytest
from sqlalchemy import select, text

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.services import ids_download_plan as plan
from tests.ids_support import FakeIds
from tests.test_ids_deploy import current_token, guard_says, observe, pass_the_check, roll_out, row, settle, world  # noqa: F401 - guard_says: used by the IPS tests of the same helpers

SCHEDULE = {"enabled": True, "hour": 3, "minute": 30, "stagger_minutes": 7, "canary_earlier_hours": 2}
SECRET = "tok-9f3a1c77d2b84e6aa1c0"


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    from app.services import ids_profile_deploy_service as deploy

    async def none_down(host):
        return []
    monkeypatch.setattr(deploy, "_gateways_down", none_down)


# ── the plan (pure) ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_each_firewall_gets_its_own_time_by_name_and_the_canary_fetches_earlier():
    hosts = [("3", "fw-c"), ("1", "fw-a"), ("2", "fw-b")]
    plain = plan.times({"enabled": True, "hour": 3, "minute": 30, "stagger_minutes": 7}, hosts)
    assert [(plain[i]["hour"], plain[i]["minute"]) for i in ("1", "2", "3")] == [(3, 30), (3, 37), (3, 44)]
    early = plan.times({"enabled": True, "hour": 3, "minute": 30, "stagger_minutes": 7, "canary_earlier_hours": 2}, hosts, canary={"1"})
    assert (early["1"]["hour"], early["1"]["minute"]) == (1, 30) and (early["2"]["hour"], early["2"]["minute"]) == (3, 37)


def test_the_times_wrap_around_midnight():
    out = plan.times({"enabled": True, "hour": 23, "minute": 50, "stagger_minutes": 20}, [("1", "a"), ("2", "b")])
    assert (out["2"]["hour"], out["2"]["minute"]) == (0, 10)
    early = plan.times({"enabled": True, "hour": 1, "minute": 0, "canary_earlier_hours": 2}, [("1", "a")], canary={"1"})
    assert early["1"]["hour"] == 23


def test_the_validation_of_the_schedule():
    assert plan.validate({}) == {}
    ok = plan.validate({"enabled": True, "hour": "3", "minute": 5, "token_property": "abuse.ch.token"})
    assert ok == {"enabled": True, "hour": 3, "minute": 5, "stagger_minutes": 0, "canary_earlier_hours": 0, "token_property": "abuse.ch.token"}
    for bad in ({"hour": 24}, {"hour": 3, "minute": 60}, {"hour": 3, "stagger_minutes": 121}, {"hour": 3, "canary_earlier_hours": 13}, {"hour": 3, "token_property": "a b"},
                {"hour": 3, "enabled": "yes"}, {"hour": 3, "other": 1}, {"minute": 3}):
        with pytest.raises(ValueError):
            plan.validate(bad)


@pytest.mark.asyncio
async def test_a_bad_schedule_is_a_422_with_the_field(client, respx_mock):
    _fake, _host, _profile = None, None, None
    FakeIds("https://fw1.test").install(respx_mock)
    from tests.test_ids_profiles import _profile as body
    from tests.test_rules import _create_host
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/ids/profiles", json=body([host["id"]], schedule={"enabled": True, "hour": 30}))
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "IDS_PROFILE_INVALID" and resp.json()["detail"]["params"]["field"] == "schedule.hour"


# ── writing the update job ─────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_update_job_is_timed_after_the_first_reconfigure_with_the_whole_job(client, respx_mock):
    fake, host, profile = await world(client, respx_mock, schedule=SCHEDULE)
    assert fake.update_cron is None                                          # the firewall has no job before its first reconfigure
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 200, resp.text
    names = fake.names()
    assert names.index("reconfigure") < names.index("set_cron") < names.index("cron_reconfigure")
    (job,) = fake.cron_jobs.values()
    assert (job["enabled"], job["hours"], job["minutes"]) == ("1", "3", "30") and job["command"] == "ids update" and job["origin"] == "IDS"     # a one-host profile: index 0, no canary


@pytest.mark.asyncio
async def test_the_way_back_puts_the_job_as_it_was(client, respx_mock):
    fake, host, profile = await world(client, respx_mock, schedule=SCHEDULE)
    assert (await roll_out(client, profile, host)).status_code == 200
    back = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/revert-now")
    assert back.status_code == 200, back.text
    (job,) = fake.cron_jobs.values()
    assert (job["enabled"], job["hours"], job["minutes"]) == ("0", "0", "0")      # what the first reconfigure made: switched off


@pytest.mark.asyncio
async def test_a_schedule_that_is_already_right_is_not_written_again(client, respx_mock):
    fake = FakeIds("https://fw1.test")
    fake.update_cron = "cron-existing"
    fake.cron_jobs[fake.update_cron] = {"uuid": fake.update_cron, "origin": "IDS", "enabled": "1", "minutes": "30", "hours": "3", "days": "*", "months": "*", "weekdays": "*",
                                         "who": "root", "command": "ids update", "parameters": "", "description": "ids rule updates"}
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule=SCHEDULE)
    assert (await roll_out(client, profile, host)).status_code == 200
    assert "set_cron" not in fake.names()


@pytest.mark.asyncio
async def test_a_firewall_without_the_cron_right_keeps_its_schedule_and_the_check_says_so(client, respx_mock):
    fake = FakeIds("https://fw1.test")
    fake.cron_allowed = False
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule=SCHEDULE)
    check = (await client.get(f"/api/ids/profiles/{profile['id']}/target-check")).json()["hosts"][0]
    assert "ids_schedule_unreadable" in {w["code"] for w in check["warnings"]} and check["blocks"] == []
    assert (await roll_out(client, profile, host)).status_code == 200
    assert "set_cron" not in fake.names()


@pytest.mark.asyncio
async def test_a_schedule_that_is_not_one_fixed_daily_time_is_replaced_with_a_warning(client, respx_mock):
    fake = FakeIds("https://fw1.test")
    fake.update_cron = "cron-existing"
    fake.cron_jobs[fake.update_cron] = {"uuid": fake.update_cron, "origin": "IDS", "enabled": "1", "minutes": "*/15", "hours": "*", "days": "*", "months": "*", "weekdays": "*",
                                         "who": "root", "command": "ids update", "parameters": "", "description": "ids rule updates"}
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule=SCHEDULE)
    check = (await client.get(f"/api/ids/profiles/{profile['id']}/target-check")).json()["hosts"][0]
    replaced = [w for w in check["warnings"] if w["code"] == "ids_schedule_replaced"]
    assert replaced and replaced[0]["params"]["wanted"] == "03:30" and "*/15" in replaced[0]["params"]["current"]
    assert (await roll_out(client, profile, host)).status_code == 200
    assert fake.cron_jobs["cron-existing"]["minutes"] == "30"


# ── the token ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def everything_stored() -> str:
    """Every row of the tables a token could leak into, as one text."""
    out = []
    async with SessionLocal() as db:
        for model in (IdsProfile, IdsProfileDeployment, AuditEvent):
            for r in (await db.scalars(select(model))).all():
                out.append(json.dumps({c.name: getattr(r, c.name) for c in model.__table__.columns}, default=str))
    return "\n".join(out)


@pytest.mark.asyncio
async def test_the_token_is_written_to_the_firewall_and_nowhere_else(client, respx_mock, caplog):
    fake = FakeIds("https://fw1.test")
    fake.property_names = {"abuse.ch.token"}
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule={**SCHEDULE, "token_property": "abuse.ch.token"})
    saved = await client.put(f"/api/ids/profiles/{profile['id']}/token", json={"token": SECRET})
    assert saved.status_code == 200 and saved.json()["token_set"] is True and SECRET not in saved.text
    assert (await client.get("/api/ids/profiles")).json()[0]["token_set"] is True
    assert SECRET not in (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).text
    assert SECRET not in (await client.get(f"/api/ids/profiles/{profile['id']}/target-check")).text
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 200, resp.text
    assert SECRET not in resp.text
    assert fake.properties["abuse.ch.token"] == SECRET                          # the firewall got it
    assert fake.names().index("setRulesetproperties") < fake.names().index("set_general")
    assert [c for c in fake.calls if c[0] == "setRulesetproperties"] == [("setRulesetproperties", ["abuse.ch.token"])]      # the call record holds the name only
    assert SECRET not in await everything_stored()
    assert SECRET not in caplog.text
    # the file next to the other secrets has mode 0600
    import os
    from app.config import settings
    path = os.path.join(settings.notification_secret_dir, f"ids-token-{profile['id']}.secret")
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"


async def _removed(client, profile, host, restore="original"):
    return await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/remove",
                             json={"preview_token": await current_token(client, profile), "restore": restore})


@pytest.mark.asyncio
async def test_removing_the_profile_puts_the_token_it_wrote_back_to_empty(client, respx_mock):
    """Live test D2: the token stayed in the firewall's configuration after the profile was taken off."""
    fake = FakeIds("https://fw1.test")
    fake.property_names = {"abuse.ch.token"}
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule={**SCHEDULE, "token_property": "abuse.ch.token"})
    await client.put(f"/api/ids/profiles/{profile['id']}/token", json={"token": SECRET})
    await settle(client, profile, host)
    assert fake.properties["abuse.ch.token"] == SECRET
    resp = await _removed(client, profile, host)
    assert resp.status_code == 200, resp.text
    assert fake.properties["abuse.ch.token"] == ""
    assert SECRET not in await everything_stored()


@pytest.mark.asyncio
async def test_a_token_that_was_there_before_or_is_not_ours_is_left_alone(client, respx_mock):
    other = "someone-elses-token-0001"
    fake = FakeIds("https://fw1.test")
    fake.property_names = {"abuse.ch.token"}
    fake.properties["abuse.ch.token"] = other                                      # was set before OPNexus came
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule={**SCHEDULE, "token_property": "abuse.ch.token"})
    await client.put(f"/api/ids/profiles/{profile['id']}/token", json={"token": SECRET})
    await settle(client, profile, host)
    assert fake.properties["abuse.ch.token"] == SECRET                              # the profile's token replaced it (the firewall keeps one value)
    fake.properties["abuse.ch.token"] = other                                       # changed by somebody else meanwhile
    assert (await _removed(client, profile, host)).status_code == 200
    assert fake.properties["abuse.ch.token"] == other


@pytest.mark.asyncio
async def test_a_rollout_that_is_taken_back_clears_the_token_it_wrote(client, respx_mock):
    fake = FakeIds("https://fw1.test")
    fake.property_names = {"abuse.ch.token"}
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule={**SCHEDULE, "token_property": "abuse.ch.token"})
    await client.put(f"/api/ids/profiles/{profile['id']}/token", json={"token": SECRET})
    assert (await roll_out(client, profile, host)).status_code == 200
    assert fake.properties["abuse.ch.token"] == SECRET
    back = await client.post(f"/api/ids/profiles/{profile['id']}/deployments/{host['id']}/revert-now")
    assert back.status_code == 200, back.text
    assert fake.properties["abuse.ch.token"] == ""


@pytest.mark.asyncio
async def test_the_preview_says_what_a_removal_leaves_on_the_firewall(client, respx_mock):
    fake = FakeIds("https://fw1.test")
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule=SCHEDULE)
    await settle(client, profile, host)
    preview = (await client.get(f"/api/ids/profiles/{profile['id']}/preview")).json()
    assert "removal_leftovers" in {w["code"] for w in preview["warnings"]}


@pytest.mark.asyncio
async def test_a_removal_after_an_ha_sync_finds_the_items_the_partner_copied(client, respx_mock):
    """Live test D2: after a real sync the receiver holds the items under other ids; the removal left them behind."""
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    assert fake.policies or fake.user_rules
    for table in (fake.policies, fake.user_rules):                                  # the sync replaced the rows by copies with other uuids
        for old in list(table):
            row = table.pop(old)
            new = f"synced-{old}"
            table[new] = {**row, "uuid": new}
    assert (await _removed(client, profile, host)).status_code == 200
    assert fake.user_rules == {} and fake.policies == {}                            # nothing of the profile is left behind


@pytest.mark.asyncio
async def test_a_token_the_firewall_already_holds_is_not_written_again(client, respx_mock):
    fake = FakeIds("https://fw1.test")
    fake.property_names = {"abuse.ch.token"}
    fake.properties["abuse.ch.token"] = SECRET
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule={**SCHEDULE, "token_property": "abuse.ch.token"})
    await client.put(f"/api/ids/profiles/{profile['id']}/token", json={"token": SECRET})
    assert (await roll_out(client, profile, host)).status_code == 200
    assert "setRulesetproperties" not in fake.names()


@pytest.mark.asyncio
async def test_a_property_the_firewall_does_not_know_and_a_missing_token_are_warnings(client, respx_mock):
    fake = FakeIds("https://fw1.test")
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule={**SCHEDULE, "token_property": "abuse.ch.token"})
    check = (await client.get(f"/api/ids/profiles/{profile['id']}/target-check")).json()["hosts"][0]
    assert "ids_token_missing" in {w["code"] for w in check["warnings"]}
    await client.put(f"/api/ids/profiles/{profile['id']}/token", json={"token": SECRET})
    check = (await client.get(f"/api/ids/profiles/{profile['id']}/target-check")).json()["hosts"][0]
    assert "ids_token_property_unknown" in {w["code"] for w in check["warnings"]} and "ids_token_missing" not in {w["code"] for w in check["warnings"]}
    assert (await roll_out(client, profile, host)).status_code == 200            # a warning, never a stop


@pytest.mark.asyncio
async def test_the_names_of_the_properties_are_offered_never_their_values(client, respx_mock):
    fake = FakeIds("https://fw1.test")
    fake.property_names = {"abuse.ch.token", "other.key"}
    fake.properties["abuse.ch.token"] = SECRET
    fake, host, profile = await world(client, respx_mock, fake=fake)
    resp = await client.get(f"/api/ids/hosts/{host['id']}/properties")
    assert resp.status_code == 200 and SECRET not in resp.text
    assert resp.json()["properties"] == [{"name": "abuse.ch.token", "set": True}, {"name": "other.key", "set": False}]


@pytest.mark.asyncio
async def test_forgetting_the_token_removes_the_file_and_the_flag(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await client.put(f"/api/ids/profiles/{profile['id']}/token", json={"token": SECRET})
    assert plan.read_token(profile["id"]) == SECRET
    resp = await client.delete(f"/api/ids/profiles/{profile['id']}/token")
    assert resp.status_code == 200 and resp.json()["token_set"] is False and plan.read_token(profile["id"]) is None


@pytest.mark.asyncio
async def test_a_bad_token_is_refused_without_echoing_it(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    for bad in ("q7q7", "has space in it 1234", "x" * 600):
        resp = await client.put(f"/api/ids/profiles/{profile['id']}/token", json={"token": bad})
        assert resp.status_code == 422 and bad not in resp.text


# ── load the rules now ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_rules_now_downloads_observes_once_and_never_reverts(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    resp = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert resp.status_code == 200, resp.text
    assert resp.json()["ok"] is True and resp.json()["state"] == "passed" and "updateRules" in fake.names() and "reconfigure" not in fake.names()


@pytest.mark.asyncio
async def test_rules_now_reports_a_firewall_that_is_not_fine_afterwards(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    fake.log_on_update = [{"timestamp": "2999-01-01T00:00:00", "severity": "Error", "line": "no rules were loaded"}]      # appears WHILE the rules are loaded
    resp = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert resp.status_code == 200 and resp.json()["ok"] is False and resp.json()["reason"] == "log_error"
    assert fake.names().count("updateRules") == 1 and "set_general" not in fake.names()          # nothing is taken back: there is no old rule state


@pytest.mark.asyncio
async def test_an_old_error_line_of_the_log_is_not_counted(client, respx_mock):
    """Live test D2: the firewall's log answers timestamps WITHOUT a time zone, so a line of an earlier attempt must be told apart by what the log held at the start."""
    fake, host, profile = await world(client, respx_mock)
    fake.log_rows = [{"timestamp": "2026-12-19T19:29:56", "severity": "Error", "line": "invalid sid in the old rule file"}]
    resp = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert resp.status_code == 200 and resp.json()["ok"] is True and resp.json()["state"] == "passed"


@pytest.mark.asyncio
async def test_a_retry_is_not_failed_by_the_error_line_of_the_first_attempt(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    fake.log_rows = [{"timestamp": "2026-12-19T19:29:56", "severity": "Error", "line": "invalid sid in the old rule file"}]
    assert (await roll_out(client, profile, host)).status_code == 200
    await pass_the_check()                                                       # asserts observe.state == passed
    assert (await row()).observe["log_seen"] and (await row()).observe["state"] == "passed"


@pytest.mark.asyncio
async def test_a_new_error_line_during_the_observation_still_fails_it(client, respx_mock):
    from app.services import ids_observe_service as obs
    fake, host, profile = await world(client, respx_mock)
    fake.log_rows = [{"timestamp": "2026-12-19T19:29:56", "severity": "Error", "line": "old"}]
    assert (await roll_out(client, profile, host)).status_code == 200
    fake.log_rows = [*fake.log_rows, {"timestamp": "2026-12-19T19:40:00", "severity": "Error", "line": "new error of this run"}]
    async with SessionLocal() as db:
        d = (await db.scalars(select(IdsProfileDeployment))).one()
        d.observe = {**d.observe, "started_at": "2020-01-01T00:00:00+00:00"}
        await db.commit()
        await obs.run_pending_observations(db)
    assert (await row()) is None or (await row()).status != "pending"         # a first roll-out that fails ends with no row


@pytest.mark.asyncio
async def test_rules_now_says_when_nothing_was_downloaded(client, respx_mock):
    """Live test D2: `ids update` answers OK without internet and keeps the old files: that is not a passed check."""
    fake, host, profile = await world(client, respx_mock)
    fake.rulesets["abuse.ch.sslbl.rules"][0] = True
    ok = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert ok.json()["state"] == "passed" and ok.json()["downloaded"] is True
    fake.update_downloads = False
    resp = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert resp.status_code == 200 and resp.json()["state"] == "unverified" and resp.json()["downloaded"] is False and resp.json()["ok"] is True


@pytest.mark.asyncio
async def test_a_download_in_the_same_minute_is_seen_by_the_other_signals(client, respx_mock):
    """Live test D3: the time of a rule file has the resolution of a minute; the rule count and the download lines of the log tell a second download apart."""
    fake, host, profile = await world(client, respx_mock)
    fake.rulesets["abuse.ch.sslbl.rules"][0] = True
    fake.stamp_moves = False
    unchanged = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert unchanged.json()["state"] == "unverified"                                  # nothing at all changed
    fake.rule_total_on_update = 12
    by_count = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert by_count.json()["state"] == "passed" and by_count.json()["downloaded"] is True
    fake.rule_total_on_update = 0
    fake.log_on_update = [{"timestamp": "2026-12-19T21:13:45", "severity": "Notice", "line": "downloading emerging-scan.rules from the mirror"}]
    by_log = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert by_log.json()["state"] == "passed" and by_log.json()["downloaded"] is True


@pytest.mark.asyncio
async def test_a_download_completed_line_of_the_rule_updater_counts_even_when_nothing_changed(client, respx_mock):
    """Live test D4: the same rule text of the same size in the same minute changes nothing the other signals see; the rule updater writes `download completed` to the system log."""
    fake, host, profile = await world(client, respx_mock)
    fake.rulesets["abuse.ch.sslbl.rules"][0] = True
    fake.stamp_moves = False
    assert (await client.post(f"/api/hosts/{host['id']}/ids/rules-update")).json()["state"] == "unverified"
    fake.system_log_on_update = [{"timestamp": "2026-12-20T09:13:45", "severity": "Notice", "line": "rule-updater.py: download completed for https://mirror.example.com/a.rules.tar.gz"}]
    again = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert again.json()["state"] == "passed" and again.json()["downloaded"] is True


@pytest.mark.asyncio
async def test_the_answer_says_already_current_when_the_firewall_log_says_same_version(client, respx_mock):
    """1.47 R-C C13: `download skipped <file>, same version` is the firewall saying it holds the rules already; without such a line the answer stays "unverified" only."""
    fake, host, profile = await world(client, respx_mock)
    fake.rulesets["abuse.ch.sslbl.rules"][0] = True
    fake.update_downloads = False
    silent = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert silent.json()["state"] == "unverified" and silent.json()["already_current"] is False
    fake.system_log_on_update = [{"timestamp": "2026-12-20T18:13:45", "severity": "Notice", "line": "rule-updater.py: download skipped emerging-icmp.rules, same version"}]
    said = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert said.json()["state"] == "unverified" and said.json()["downloaded"] is False and said.json()["already_current"] is True
    async with SessionLocal() as db:
        entry = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "rules_update"))).all()[-1]
    assert entry.details["already_current"] is True


@pytest.mark.asyncio
async def test_the_audit_entry_of_a_failed_update_has_one_language(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    fake.fail["updateRules"] = httpx.Response(500, text="no dns")
    assert (await client.post(f"/api/hosts/{host['id']}/ids/rules-update")).status_code == 502
    async with SessionLocal() as db:
        entry = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "rules_update"))).all()[-1]
    assert entry.status == "failed" and "IDS: download rules" not in (entry.message or "")


@pytest.mark.asyncio
async def test_the_audit_entry_of_an_unverified_update_says_unverified(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    fake.rulesets["abuse.ch.sslbl.rules"][0] = True
    fake.update_downloads = False
    assert (await client.post(f"/api/hosts/{host['id']}/ids/rules-update")).json()["state"] == "unverified"
    async with SessionLocal() as db:
        entry = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "rules_update"))).all()[-1]
    assert entry.details["state"] == "unverified" and entry.details["downloaded"] is False


def test_a_failed_download_gets_one_sentence_in_the_language_of_the_server_texts():
    from app.services import ids_rules_update_service as svc
    from app.services.opnsense_client import OpnsenseAPIError
    assert svc._reason(OpnsenseAPIError("IDS: download rules: Keine auswertbare Bestätigung der Firewall")).startswith("Die Firewall hat keine auswertbare Antwort")
    assert svc._reason(OpnsenseAPIError("IDS: download rules von Firewall nicht bestätigt: no dns")) == "Die Firewall hat das Laden der Regeln nicht bestätigt: no dns"
    assert svc._reason(OpnsenseAPIError("timeout")) == "timeout"


@pytest.mark.asyncio
async def test_a_plain_deploy_after_a_failed_first_rollout_loads_the_rule_files_again(client, respx_mock):
    """Live test D3: the first roll-out that was taken back leaves no row to remember it, so a first roll-out always loads its rule sets."""
    fake, host, profile = await world(client, respx_mock)
    assert (await roll_out(client, profile, host)).status_code == 200
    assert fake.names().count("updateRules") == 1                                      # a first roll-out loads (the file on the firewall may be stale or broken)
    fake.running = False
    async with SessionLocal() as db:
        d = (await db.scalars(select(IdsProfileDeployment))).one()
        d.observe = {**d.observe, "started_at": "2020-01-01T00:00:00+00:00"}
        await db.commit()
        await observe.run_pending_observations(db)
    assert await row() is None                                                           # taken back: no row left
    fake.running = True
    assert (await roll_out(client, profile, host)).status_code == 200
    assert fake.names().count("updateRules") == 2


@pytest.mark.asyncio
async def test_a_confirmed_deployment_does_not_load_the_files_again_for_a_small_change(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    assert fake.names().count("updateRules") == 1
    edit = (await client.get("/api/ids/profiles")).json()[0]
    body = {k: edit[k] for k in ("name", "description", "enabled", "mode", "interfaces", "rulesets", "policies", "user_rules", "overrides", "target_host_ids")}
    body.update({"expected_updated_at": edit["updated_at"], "description": "changed"})
    assert (await client.put(f"/api/ids/profiles/{profile['id']}", json=body)).status_code == 200
    assert (await roll_out(client, profile, host)).status_code in (200, 409)
    assert fake.names().count("updateRules") == 1


@pytest.mark.asyncio
async def test_the_update_job_of_a_receiver_is_found_by_its_command_when_the_link_names_the_sources_job(client, respx_mock):
    """Live test D3: after an HA sync with the IDS item ticked the receiver's `UpdateCron` points at the cron uuid of the SOURCE; the job of the receiver itself is the one that
    runs `ids update`."""
    fake = FakeIds("https://fw1.test")
    fake.update_cron = "cron-of-the-source"
    fake.cron_jobs["cron-own"] = {"uuid": "cron-own", "origin": "IDS", "enabled": "1", "minutes": "10", "hours": "3", "days": "*", "months": "*", "weekdays": "*", "who": "root",
                                  "command": "ids update", "parameters": "", "description": "ids rule updates"}
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule={**SCHEDULE, "enabled": False})
    await settle(client, profile, host)
    assert fake.cron_jobs["cron-own"]["enabled"] == "0" and fake.cron_jobs["cron-own"]["hours"] == "3"           # the receiver's own job was switched off
    assert (await _removed(client, profile, host)).status_code == 200
    assert fake.cron_jobs["cron-own"]["enabled"] == "1" and fake.cron_jobs["cron-own"]["minutes"] == "10"        # and put back as it was


@pytest.mark.asyncio
async def test_the_receivers_own_job_is_switched_off_again_when_its_list_shows_no_selected_option(client, respx_mock):
    """Live test D4: the real firewall lists only its OWN jobs in `UpdateCron` and marks none of them when the stored link names the source's job, so the link reads as empty. The
    way back must still switch the receiver's own job off (before: it stayed enabled)."""
    fake = FakeIds("https://fw1.test")
    fake.update_cron = "cron-of-the-source"
    fake.update_cron_unlisted = True
    fake.cron_jobs["cron-own"] = {"uuid": "cron-own", "origin": "IDS", "enabled": "1", "minutes": "10", "hours": "3", "days": "*", "months": "*", "weekdays": "*", "who": "root",
                                  "command": "ids update", "parameters": "", "description": "ids rule updates"}
    fake, host, profile = await world(client, respx_mock, fake=fake, schedule={**SCHEDULE, "enabled": False})
    await settle(client, profile, host)
    assert fake.cron_jobs["cron-own"]["enabled"] == "0" and fake.cron_jobs["cron-own"]["hours"] == "3"
    assert (await _removed(client, profile, host)).status_code == 200
    assert fake.cron_jobs["cron-own"]["enabled"] == "1" and fake.cron_jobs["cron-own"]["minutes"] == "10"


@pytest.mark.asyncio
async def test_rules_now_failure_of_the_download_is_a_502_with_the_host(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    fake.fail["updateRules"] = httpx.Response(500, text="no dns")
    resp = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "IDS_RULES_UPDATE_FAILED" and resp.json()["detail"]["params"]["host"] == "fw1"


@pytest.mark.asyncio
async def test_rules_now_is_refused_while_a_rollout_is_watched(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    assert (await roll_out(client, profile, host)).status_code == 200
    resp = await client.post(f"/api/hosts/{host['id']}/ids/rules-update")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "IDS_OPEN_DEPLOYMENT"


# ── HA: the rows a sync copied are ours again ──────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_after_a_sync_the_copied_rows_are_linked_again_instead_of_written_twice(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    for store in (fake.policies, fake.user_rules):                  # what an HA sync does: the rows come back under the uuids of the source
        for old, rowdata in list(store.items()):
            new = f"synced-{old}"
            store[new] = {**rowdata, "uuid": new}
            del store[old]
    async with SessionLocal() as db:                                 # the profile changes a little, so there is something to write
        p = await db.get(IdsProfile, uuid.UUID(profile["id"]))
        p.user_rules = [{**p.user_rules[0], "source": "192.0.2.77"}]
        await db.commit()
    fake.calls.clear()
    resp = await roll_out(client, profile, host)
    assert resp.status_code == 200, resp.text
    assert "addUserRule" not in fake.names() and "addPolicy" not in fake.names() and len(fake.user_rules) == 1 and len(fake.policies) == 1
    saved = await row()
    assert all(u.startswith("synced-") for u in saved.item_uuids["user_rules"].values())
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "link_renewed"))).all()
        assert len(events) >= 1
