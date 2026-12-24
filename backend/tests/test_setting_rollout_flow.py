"""1.47 A-13: the roll-out of one setting in waves: canary first, a decision after each wave, the deadline, the ways back (docs/PLAN-1.47-DESIGN-B5.md 3.7)."""
import pytest

from app.services import tunable_health
from tests.setting_rollout_support import (ICMP, TARGET, TARGET_KEY, add_own, draft, expire, fleet, job, job_row, preview, run_until_idle, spec, start, status_of, sweep,
                                           tick, tunable_spec)
from tests.test_system_ha_sync import pair

SYNCOOKIES = "net.inet.tcp.syncookies"


@pytest.fixture(autouse=True)
def no_pause(monkeypatch):
    monkeypatch.setattr(tunable_health, "RETRY_PAUSE_SECONDS", 0)
BOOT = "vm.pmap.pti"


def writes(fw) -> dict[str, list[str]]:
    return {name: system.item_writes for _, system, name in fw}


async def started(client, fw, body=None, **options):
    created = await draft(client, body or tunable_spec([f[0] for f in fw], **options))
    assert (await start(client, created["id"])).status_code == 200
    return created["id"]


@pytest.mark.asyncio
async def test_the_canary_alone_first_then_a_decision_then_the_rest(client, respx_mock):
    fw = await fleet(client, respx_mock, 3)
    job_id = await started(client, fw)
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "awaiting_confirm" and view["pause_detail"] == {"wave": 0} and view["confirm_deadline"] is not None
    assert status_of(view) == {"fw-1": "pending_confirm", "fw-2": "queued", "fw-3": "queued"}
    assert [len(w) for w in (writes(fw)["fw-1"], writes(fw)["fw-2"], writes(fw)["fw-3"])] == [1, 0, 0] and fw[0][1].value_of(ICMP) == "250"
    await tick(3)                                                                          # nobody decided: the runner does nothing more
    assert writes(fw)["fw-2"] == [] and (await job(client, job_id))["status"] == "awaiting_confirm"
    assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "awaiting_confirm" and status_of(view) == {"fw-1": "confirmed", "fw-2": "pending_confirm", "fw-3": "pending_confirm"}
    assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "done" and set(status_of(view).values()) == {"confirmed"}
    assert {f[1].value_of(ICMP) for f in fw} == {"250"}


@pytest.mark.asyncio
async def test_the_canary_can_be_chosen_and_the_default_is_the_first_firewall_that_changes(client, respx_mock):
    fw = await fleet(client, respx_mock, 3)
    add_own(fw[0][1], ICMP, "250")                                                         # fw-1 has it already: not the canary
    created = await draft(client, tunable_spec([f[0] for f in fw]))
    assert created["options"]["canary_host_id"] == fw[1][0] and [(i["host_name"], i["wave"]) for i in created["items"]] == [("fw-2", 0), ("fw-3", 1)]
    chosen = await draft(client, tunable_spec([f[0] for f in fw], canary_host_id=fw[2][0]))
    assert [(i["host_name"], i["wave"]) for i in chosen["items"]] == [("fw-3", 0), ("fw-2", 1)]
    sized = await draft(client, tunable_spec([f[0] for f in fw], wave_size=1))
    assert [i["wave"] for i in sized["items"]] == [0, 1]          # fw-1 has it already and is left out: two firewalls, one per wave


@pytest.mark.asyncio
async def test_a_test_firewall_that_is_already_as_wanted_is_replaced_by_the_next_valid_one_not_rejected(client, respx_mock):
    """S2-B1: the chosen first firewall is left out (already as wanted): preview and draft both name the next valid one, the draft is not a 422."""
    fw = await fleet(client, respx_mock, 3)
    add_own(fw[0][1], ICMP, "250")                                                         # fw-1 has it already: it is left out
    body = tunable_spec([f[0] for f in fw], canary_host_id=fw[0][0])
    plan = (await preview(client, body)).json()
    assert plan["options"]["canary_host_id"] == fw[1][0] and plan["skipped_unchanged"] == ["fw-1"]
    assert [(r["host_name"], r["wave"]) for r in plan["rows"]] == [("fw-2", 0), ("fw-3", 1)]
    created = await draft(client, body)
    assert created["options"]["canary_host_id"] == fw[1][0] and [(i["host_name"], i["wave"]) for i in created["items"]] == [("fw-2", 0), ("fw-3", 1)]
    saved = (await client.get(f"/api/setting-rollouts/{created['id']}/preview")).json()
    assert saved["token"] == plan["token"]
    # a canary that is not among the chosen firewalls at all stays a precise error
    other = await preview(client, tunable_spec([fw[1][0], fw[2][0]], canary_host_id=fw[0][0]))
    assert other.status_code == 422 and other.json()["detail"]["code"] == "SETTING_ROLLOUT_INVALID" and other.json()["detail"]["params"]["field"] == "canary_host_id"


@pytest.mark.asyncio
async def test_a_wave_nobody_decides_is_taken_back_when_its_deadline_passes(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    await run_until_idle()
    assert fw[0][1].value_of(ICMP) == "250"
    assert await sweep() == []                                                              # not due yet
    await expire(job_id)
    assert len(await sweep()) == 1
    view = await job(client, job_id)
    assert view["status"] == "cancelled" and status_of(view) == {"fw-1": "reverted", "fw-2": "skipped"}
    assert fw[0][1].own_rows() == [] and fw[0][1].value_of(ICMP) == "200" and writes(fw)["fw-2"] == []
    assert await sweep() == []                                                              # and nothing the second time


@pytest.mark.asyncio
async def test_a_person_can_revert_the_wave_and_the_confirm_after_the_deadline_is_refused(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    await run_until_idle()
    await expire(job_id)
    late = await client.post(f"/api/setting-rollouts/{job_id}/confirm")
    assert late.status_code == 409 and late.json()["detail"]["params"]["state"] == "expired"
    assert fw[0][1].own_rows() != []
    reverted = await client.post(f"/api/setting-rollouts/{job_id}/revert")
    assert reverted.status_code == 200 and reverted.json()["status"] == "cancelled" and fw[0][1].own_rows() == []


@pytest.mark.asyncio
async def test_a_revert_is_refused_for_a_firewall_that_changed_since_and_the_job_cannot_be_resumed(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    await run_until_idle()
    fw[0][1].rows[fw[0][1].own_uuid(ICMP)]["value"] = "999"                                 # somebody edited it by hand
    reverted = await client.post(f"/api/setting-rollouts/{job_id}/revert")
    view = reverted.json()
    assert reverted.status_code == 200 and view["status"] == "paused" and view["pause_reason"] == "revert_failed"
    assert status_of(view)["fw-1"] == "revert_failed" and view["items"][0]["code"] == "revert_refused" and fw[0][1].value_of(ICMP) == "999"
    refused = await client.post(f"/api/setting-rollouts/{job_id}/resume")
    assert refused.status_code == 409 and refused.json()["detail"]["params"]["state"] == "revert_failed"
    assert (await client.post(f"/api/setting-rollouts/{job_id}/cancel")).status_code == 200
    await run_until_idle()
    assert (await job(client, job_id))["status"] == "cancelled" and writes(fw)["fw-2"] == []


@pytest.mark.asyncio
async def test_cancel_while_a_wave_waits_writes_nothing_and_leaves_what_was_written(client, respx_mock):
    fw = await fleet(client, respx_mock, 3)
    job_id = await started(client, fw)
    await run_until_idle()
    before = [len(s.calls) for _, s, _ in fw]
    assert (await client.post(f"/api/setting-rollouts/{job_id}/cancel")).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "cancelled" and status_of(view) == {"fw-1": "confirmed", "fw-2": "skipped", "fw-3": "skipped"} and view["items"][0]["code"] == "kept_on_cancel"
    assert fw[0][1].value_of(ICMP) == "250" and [len(s.calls) for _, s, _ in fw] == before


@pytest.mark.asyncio
async def test_a_firewall_that_changed_between_draft_and_start_makes_the_start_refuse(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    created = await draft(client, tunable_spec([f[0] for f in fw]))
    add_own(fw[1][1], ICMP, "123")
    refused = await start(client, created["id"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"
    assert (await job(client, created["id"]))["status"] == "draft" and all(f[1].item_writes == [] for f in fw)


@pytest.mark.asyncio
async def test_a_firewall_that_changed_after_the_start_stops_the_job_without_a_write(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    await run_until_idle()
    assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    add_own(fw[1][1], ICMP, "123")                                                          # between the waves
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "paused" and view["pause_reason"] == "item_failed" and status_of(view)["fw-2"] == "blocked"
    assert view["items"][1]["code"] == "changed_since_preview" and fw[1][1].value_of(ICMP) == "123" and writes(fw)["fw-2"] == []


@pytest.mark.asyncio
async def test_a_value_that_is_already_there_ends_unchanged_without_a_write(client, respx_mock):
    """The sync of a source can copy the value to its partner before the partner's turn; a person can do it by hand too."""
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    await run_until_idle()
    assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    add_own(fw[1][1], ICMP, "250")
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "done" and status_of(view)["fw-2"] == "unchanged" and writes(fw)["fw-2"] == []


@pytest.mark.asyncio
async def test_risks_that_were_not_acknowledged_when_the_job_started_stop_the_step(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    created = await draft(client, spec("tunable", SYNCOOKIES, "apply", [f[0] for f in fw], {"tunable": SYNCOOKIES, "value": "0"}))
    plan = (await client.get(f"/api/setting-rollouts/{created['id']}/preview")).json()
    assert plan["acknowledge"] == ["tunable_change", "tunable_risky_area"]
    nothing = await start(client, created["id"], acknowledge=False)
    assert nothing.status_code == 409 and nothing.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"
    assert (await start(client, created["id"])).status_code == 200
    from sqlalchemy import update
    from app.database import SessionLocal
    from app.models.fleet_job import FleetJob
    import uuid
    async with SessionLocal() as db:
        await db.execute(update(FleetJob).where(FleetJob.id == uuid.UUID(created["id"])).values(acknowledged_risks=[]))
        await db.commit()
    await run_until_idle()
    view = await job(client, created["id"])
    assert view["status"] == "paused" and view["items"][0]["code"] == "ack_stale" and all(f[1].item_writes == [] for f in fw)


@pytest.mark.asyncio
async def test_a_firewall_that_answers_disturbed_after_the_write_is_rolled_back_by_the_single_path_and_stops_the_wave(client, respx_mock):
    fw = await fleet(client, respx_mock, 3)
    fw[1][1].poison.add((ICMP, "250"))
    job_id = await started(client, fw, wave_size=1, canary_host_id=fw[0][0])
    await run_until_idle()
    assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "paused" and status_of(view) == {"fw-1": "confirmed", "fw-2": "failed", "fw-3": "queued"}
    assert view["items"][1]["code"] == "reverted_unhealthy" and fw[1][1].own_rows() == [] and fw[1][1].poisoned is False and writes(fw)["fw-3"] == []


@pytest.mark.asyncio
async def test_a_refusal_by_the_firewall_stops_the_wave_and_the_resume_tries_that_firewall_again(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    fw[0][1].reject_names.add(ICMP)
    job_id = await started(client, fw)
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "paused" and status_of(view)["fw-1"] == "failed"
    fw[0][1].reject_names.clear()
    assert (await client.post(f"/api/setting-rollouts/{job_id}/resume")).status_code == 200
    await run_until_idle()
    assert (await job(client, job_id))["status"] == "awaiting_confirm" and fw[0][1].value_of(ICMP) == "250"


@pytest.mark.asyncio
async def test_a_blocked_name_cannot_be_started_and_nothing_is_written(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    created = await draft(client, spec("tunable", "net.inet.ip.forwarding", "apply", [f[0] for f in fw], {"tunable": "net.inet.ip.forwarding", "value": "0"}))
    refused = await start(client, created["id"])
    assert refused.status_code == 409 and "tunable_blocked" in refused.json()["detail"]["params"]["reasons"]
    assert all(f[1].item_writes == [] for f in fw)


@pytest.mark.asyncio
async def test_a_boot_tunable_needs_its_reboot_hint_and_is_not_health_checked(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    created = await draft(client, spec("tunable", BOOT, "apply", [f[0] for f in fw], {"tunable": BOOT, "value": "0"}))
    plan = (await client.get(f"/api/setting-rollouts/{created['id']}/preview")).json()
    assert plan["boot_tunable"] is True and {"tunable_boot_after_reboot", "tunable_boot_risky"} <= set(plan["acknowledge"])
    assert (await start(client, created["id"])).status_code == 200
    await run_until_idle()
    view = await job(client, created["id"])
    assert view["boot_tunable"] is True and view["items"][0]["reboot_needed"] is True and view["items"][0]["health"] is None
    assert fw[0][1].backup_downloads == 1                                                    # only the backup before the change: no health check


@pytest.mark.asyncio
async def test_a_log_target_is_rolled_out_and_removed_everywhere(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    body = spec("syslog_destination", TARGET_KEY, "apply", [f[0] for f in fw], TARGET)
    job_id = await started(client, fw, body)
    for _ in range(2):
        await run_until_idle()
        assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    assert (await job(client, job_id))["status"] == "done" and all(len(f[1].dests) == 1 for f in fw)
    removal = await started(client, fw, spec("syslog_destination", TARGET_KEY, "remove", [f[0] for f in fw]))
    for _ in range(2):
        await run_until_idle()
        assert (await client.post(f"/api/setting-rollouts/{removal}/confirm")).status_code == 200
    await run_until_idle()
    assert (await job(client, removal))["status"] == "done" and all(f[1].dests == {} for f in fw)


@pytest.mark.asyncio
async def test_the_way_back_is_a_new_draft_with_the_old_values_and_skips_a_firewall_that_changed(client, respx_mock):
    fw = await fleet(client, respx_mock, 3)
    add_own(fw[0][1], ICMP, "100", "old")                                                    # fw-1: a set; fw-2 and fw-3: an add
    job_id = await started(client, fw)
    for _ in range(2):
        await run_until_idle()
        assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    assert (await job(client, job_id))["status"] == "done"
    fw[2][1].rows[fw[2][1].own_uuid(ICMP)]["value"] = "777"                                  # changed afterwards: not taken back
    undo = await client.post(f"/api/setting-rollouts/{job_id}/undo")
    assert undo.status_code == 201
    body = undo.json()
    assert body["mode"] == "undo" and body["undo_of"] == job_id and body["skipped_changed"] == ["fw-3"]
    assert {i["host_name"]: i["action"] for i in body["items"]} == {"fw-1": "set", "fw-2": "del"}
    assert (await start(client, body["id"])).status_code == 200
    await run_until_idle()
    assert (await job(client, body["id"]))["status"] == "awaiting_confirm"
    assert (await client.post(f"/api/setting-rollouts/{body['id']}/confirm")).status_code == 200
    await run_until_idle()
    assert (await job(client, body["id"]))["status"] == "done"
    assert fw[0][1].value_of(ICMP) == "100" and fw[1][1].own_rows() == [] and fw[2][1].value_of(ICMP) == "777"


@pytest.mark.asyncio
async def test_a_second_click_on_take_back_hands_out_the_same_draft_and_a_running_one_is_named(client, respx_mock):
    """RV30 (audit 7): no second undo draft; the list marks the job whose take-back is waiting; a take-back that already runs is refused with its own sentence."""
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    for _ in range(2):
        await run_until_idle()
        assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    first = (await client.post(f"/api/setting-rollouts/{job_id}/undo")).json()
    again = await client.post(f"/api/setting-rollouts/{job_id}/undo")
    assert again.status_code == 201 and again.json()["id"] == first["id"]
    listed = {j["id"]: j for j in (await client.get("/api/setting-rollouts")).json()["jobs"]}
    assert listed[job_id]["undo_pending"] is True and listed[first["id"]]["undo_pending"] is False
    assert (await start(client, first["id"])).status_code == 200
    refused = await client.post(f"/api/setting-rollouts/{job_id}/undo")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "SETTING_ROLLOUT_UNDO_RUNNING"


@pytest.mark.asyncio
async def test_there_is_nothing_to_take_back_before_the_job_is_over(client, respx_mock):
    fw = await fleet(client, respx_mock, 1)
    job_id = await started(client, fw)
    await run_until_idle()
    refused = await client.post(f"/api/setting-rollouts/{job_id}/undo")
    assert refused.status_code == 409 and refused.json()["detail"]["params"]["state"] == "awaiting_confirm"


@pytest.mark.asyncio
async def test_a_firewall_is_held_by_one_job_at_a_time(client, respx_mock):
    fw = await fleet(client, respx_mock, 1)
    first = await started(client, fw)
    second = await draft(client, tunable_spec([fw[0][0]], value="300"))
    refused = await start(client, second["id"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "SETTING_ROLLOUT_HOST_BUSY" and first


@pytest.mark.asyncio
async def test_in_a_pair_the_source_is_written_before_its_receiver_and_a_receiver_alone_is_refused(client, respx_mock):
    a_id, b_id, a_sys, b_sys = await pair(client, respx_mock)
    both = await draft(client, tunable_spec([b_id, a_id], wave_size=1))
    assert [(i["host_name"], i["wave"]) for i in both["items"]] == [("fw-a", 0), ("fw-b", 0)]
    assert (await start(client, both["id"])).status_code == 200
    await run_until_idle()
    assert a_sys.value_of(ICMP) == "250" and b_sys.value_of(ICMP) == "250"
    assert (await client.post(f"/api/setting-rollouts/{both['id']}/confirm")).status_code == 200
    await run_until_idle()
    assert (await job(client, both["id"]))["status"] == "done"
    receiver_only = await draft(client, tunable_spec([b_id], value="300"))
    refused = await start(client, receiver_only["id"])
    assert refused.status_code == 409 and "system_ha_sync_receiver" in refused.json()["detail"]["params"]["reasons"]
    assert b_sys.item_writes and len(b_sys.item_writes) == 1                                  # only the first job wrote on the receiver


# ── 1.47 review: H2, M1, M5 ────────────────────────────────────────────────────────────────────────────────────────

async def _set_item(job_id: str, host_name: str, **changes) -> None:
    import uuid
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models.fleet_job import FleetJobItem
    async with SessionLocal() as db:
        item = (await db.scalars(select(FleetJobItem).where(FleetJobItem.job_id == uuid.UUID(job_id), FleetJobItem.host_name == host_name))).one()
        for name, value in changes.items():
            setattr(item, name, {**(item.after or {}), **value} if name == "after" else value)         # ``after`` is merged: the real ``send`` stays
        await db.commit()


@pytest.mark.asyncio
async def test_a_failed_way_back_through_the_api_cannot_be_resumed_the_value_would_spread(client, respx_mock):
    """Review H2: the health check failed AND the automatic revert failed: the firewall still holds the value. The item is ``revert_failed`` (resume refuses), so the job
    never moves on to the next firewalls with a value nobody took back."""
    fw = await fleet(client, respx_mock, 2, poison={(ICMP, "250")}, dead_when_poisoned=True)
    job_id = await started(client, fw)
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "paused" and status_of(view)["fw-1"] == "revert_failed" and view["items"][0]["code"] == "revert_failed_api"
    fw[0][1].dead_when_poisoned, fw[0][1].poisoned = False, False                        # the API answers again, the value is still there
    refused = await client.post(f"/api/setting-rollouts/{job_id}/resume")
    assert refused.status_code == 409 and refused.json()["detail"]["params"]["state"] == "revert_failed"
    await run_until_idle()
    assert (await job(client, job_id))["status"] == "paused" and writes(fw)["fw-2"] == [] and fw[0][1].value_of(ICMP) == "250"


@pytest.mark.asyncio
async def test_an_item_that_may_have_been_written_cannot_be_resumed_but_one_that_never_reached_the_firewall_can(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    fw[0][1].reject_names.add(ICMP)
    job_id = await started(client, fw)
    await run_until_idle()
    assert status_of(await job(client, job_id))["fw-1"] == "failed"
    for written in (True, None):                                                           # written, or not known after a cut-off
        await _set_item(job_id, "fw-1", after={"written": written})
        refused = await client.post(f"/api/setting-rollouts/{job_id}/resume")
        assert refused.status_code == 409 and refused.json()["detail"]["params"]["state"] == "written"
    await _set_item(job_id, "fw-1", after={"written": False})
    fw[0][1].reject_names.clear()
    assert (await client.post(f"/api/setting-rollouts/{job_id}/resume")).status_code == 200


@pytest.mark.asyncio
async def test_a_written_item_is_never_called_unchanged_when_its_goal_is_there(client, respx_mock):
    """Review H2 (defence): even if such an item gets back into the queue, the step does not turn OUR write into "already there"."""
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    await run_until_idle()
    assert fw[0][1].value_of(ICMP) == "250"
    await _set_item(job_id, "fw-1", status="queued", phase=None)                           # (its ``after`` says: written)
    await _set_job_running(job_id)
    await run_until_idle()
    assert status_of(await job(client, job_id))["fw-1"] == "unclear"


async def _set_job_running(job_id: str) -> None:
    import uuid
    from app.database import SessionLocal
    from app.models.fleet_job import FleetJob
    async with SessionLocal() as db:
        row = await db.get(FleetJob, uuid.UUID(job_id))
        row.status, row.pause_reason = "running", None
        await db.commit()


async def _paused_with_a_written_firewall(client, respx_mock):
    """Wave 1 holds fw-2 (written, waits for its decision) and fw-3 (refused by the firewall): the job pauses with fw-2 still undecided."""
    fw = await fleet(client, respx_mock, 3)
    fw[2][1].reject_names.add(ICMP)
    job_id = await started(client, fw)
    await run_until_idle()
    assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "paused" and status_of(view) == {"fw-1": "confirmed", "fw-2": "pending_confirm", "fw-3": "failed"}
    return fw, job_id


@pytest.mark.asyncio
async def test_the_deadline_of_a_written_firewall_in_a_paused_job_still_ends_in_a_way_back(client, respx_mock):
    """Review M1: the sweeper looked at ``awaiting_confirm`` only, so this value stayed on fw-2 for ever."""
    fw, job_id = await _paused_with_a_written_firewall(client, respx_mock)
    assert fw[1][1].value_of(ICMP) == "250" and await sweep() == []                       # not due yet
    await expire(job_id)
    assert len(await sweep()) == 1
    view = await job(client, job_id)
    assert status_of(view)["fw-2"] == "reverted" and view["status"] == "cancelled" and fw[1][1].own_rows() == []


@pytest.mark.asyncio
async def test_a_person_can_take_back_the_written_firewall_of_a_paused_job(client, respx_mock):
    fw, job_id = await _paused_with_a_written_firewall(client, respx_mock)
    reverted = await client.post(f"/api/setting-rollouts/{job_id}/revert")
    assert reverted.status_code == 200 and status_of(reverted.json())["fw-2"] == "reverted" and fw[1][1].own_rows() == []
    nothing = await client.post(f"/api/setting-rollouts/{job_id}/revert")
    assert nothing.status_code == 409                                                       # nothing undecided is left


@pytest.mark.asyncio
async def test_a_way_back_cut_off_by_a_restart_is_revert_failed_not_skipped(client, respx_mock):
    """Review M5: a restart in the middle of the wave revert left the item ``running`` / ``revert``: the next revert dropped it as "skipped"."""
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    await run_until_idle()
    await _set_item(job_id, "fw-1", status="running", phase="revert")
    reverted = await client.post(f"/api/setting-rollouts/{job_id}/revert")
    view = reverted.json()
    assert reverted.status_code == 200 and status_of(view)["fw-1"] == "revert_failed" and view["items"][0]["code"] == "interrupted"
    assert view["status"] == "paused" and view["pause_reason"] == "revert_failed"
    assert fw[0][1].value_of(ICMP) == "250"                                                 # nothing was guessed: the person looks at it


@pytest.mark.asyncio
async def test_the_sweeper_finds_an_item_stuck_in_a_way_back(client, respx_mock):
    from datetime import datetime, timedelta, timezone
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    await run_until_idle()
    await _set_item(job_id, "fw-1", status="running", phase="revert", phase_since=datetime.now(timezone.utc) - timedelta(minutes=30))
    assert len(await sweep()) == 1
    view = await job(client, job_id)
    assert status_of(view)["fw-1"] == "revert_failed" and view["status"] == "paused"


@pytest.mark.asyncio
async def test_a_start_without_the_preview_token_is_refused(client, respx_mock):
    """Review L1: the token ties the start to the draft that was shown; without it the check used to be skipped."""
    fw = await fleet(client, respx_mock, 1)
    created = await draft(client, tunable_spec([f[0] for f in fw]))
    refused = await client.post(f"/api/setting-rollouts/{created['id']}/start", json={"acknowledged_risks": []})
    assert refused.status_code == 422
    assert (await job(client, created["id"]))["status"] == "draft" and fw[0][1].item_writes == []


# ── 1.47 R-C C2: a protected setting cannot be taken back (the draft could never be started) ───────────────────────────────────

KTLS = "kern.ipc.tls.enable"


@pytest.mark.asyncio
async def test_the_take_back_of_the_protected_ktls_setting_is_refused_with_a_reason_and_makes_no_draft(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    body = spec("tunable", KTLS, "apply", [f[0] for f in fw], {"tunable": KTLS, "value": "0"})
    job_id = await started(client, fw, body)
    for _ in range(2):
        await run_until_idle()
        assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "done" and view["undo_protected"] is True
    before = len((await client.get("/api/setting-rollouts")).json()["jobs"])
    refused = await client.post(f"/api/setting-rollouts/{job_id}/undo")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "SETTING_ROLLOUT_PROTECTED", refused.text
    assert len((await client.get("/api/setting-rollouts")).json()["jobs"]) == before          # no draft was made


@pytest.mark.asyncio
async def test_an_ordinary_setting_is_not_marked_as_protected(client, respx_mock):
    fw = await fleet(client, respx_mock, 1)
    job_id = await started(client, fw)
    assert (await job(client, job_id))["undo_protected"] is False


def test_the_guard_says_which_changes_of_the_protected_row_are_blocked():
    from app.services import tunable_guard as g
    zero = {"tunable": g.KTLS, "value": "0"}
    assert g.ktls_blocks("del", zero, {}) is True                                   # the way back of an added row: removing it
    assert g.ktls_blocks("set", zero, {"tunable": g.KTLS, "value": "1"}) is True    # the way back of a changed row: the old value
    assert g.ktls_blocks("add", {}, {"tunable": g.KTLS, "value": "1"}) is True
    assert g.ktls_blocks("add", {}, zero) is False and g.ktls_blocks("set", {"tunable": g.KTLS, "value": "1"}, zero) is False
    assert g.ktls_blocks("del", {"tunable": "net.inet.icmp.icmplim", "value": "1"}, {}) is False


# ── 1.47 R-C C12: the cluster hint of a setting roll-out ─────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_cluster_hint_is_not_shown_when_the_partner_is_in_the_same_roll_out_and_has_no_vip_sentence(client, respx_mock):
    from tests.setting_rollout_support import preview
    a_id, b_id, a_sys, b_sys = await pair(client, respx_mock)
    both = (await preview(client, tunable_spec([a_id, b_id]))).json()
    assert "cluster_peers_setting" not in [w["code"] for w in both["warnings"]] and "cluster_peers" not in [w["code"] for w in both["warnings"]]
    alone = (await preview(client, tunable_spec([a_id]))).json()
    hint = [w for w in alone["warnings"] if w["code"] in ("cluster_peers", "cluster_peers_setting")]
    assert [w["code"] for w in hint] == ["cluster_peers_setting"] and hint[0]["params"]["hosts"] == "fw-b"      # the sentence about VIPs and gateways is another code


@pytest.mark.asyncio
async def test_two_take_backs_in_the_same_instant_make_one_draft(client, respx_mock):
    """RV33: two tabs press "Take back" at the same moment: the check and the insert run one after another per job, both get the same draft."""
    import asyncio
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    for _ in range(2):
        await run_until_idle()
        assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    answers = await asyncio.gather(*[client.post(f"/api/setting-rollouts/{job_id}/undo") for _ in range(4)])
    assert [a.status_code for a in answers] == [201] * 4, [a.text for a in answers]
    assert len({a.json()["id"] for a in answers}) == 1
    jobs = (await client.get("/api/setting-rollouts")).json()["jobs"]
    assert len([j for j in jobs if j.get("undo_of") == job_id]) == 1


@pytest.mark.asyncio
async def test_take_back_with_nothing_left_says_so_with_a_named_sentence(client, respx_mock):
    """RV33: every firewall changed since the roll-out: the refusal has its own code (not the generic "not possible in the current state")."""
    fw = await fleet(client, respx_mock, 1)
    job_id = await started(client, fw)
    for _ in range(1):
        await run_until_idle()
        assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    assert (await job(client, job_id))["status"] == "done"
    fw[0][1].rows[fw[0][1].own_uuid(ICMP)]["value"] = "777"
    refused = await client.post(f"/api/setting-rollouts/{job_id}/undo")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "SETTING_ROLLOUT_NOTHING_TO_UNDO"
