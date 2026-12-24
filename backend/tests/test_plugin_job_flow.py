"""1.47 B-4: the steps of one plugin job on one firewall, against a fake firmware API that fails silently (tests/plugin_job_support.py).

The API answers "ok" to every install, remove, lock and unlock, whatever happens. A step is only finished by what the firewall shows afterwards."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host_operation import HostOperation
from app.services import notification_checks
from tests.plugin_job_support import FakeFirewall, backdate, draft, fresh_caches, job, make_host, run_until_idle, start, tick  # noqa: F401

BASE = "https://198.51.100.31"


async def _operations() -> list[HostOperation]:
    async with SessionLocal() as db:
        return list((await db.scalars(select(HostOperation).order_by(HostOperation.created_at))).all())


async def _one(client, respx_mock, kind="plugin_install", **fw_args):
    fw = FakeFirewall(respx_mock, BASE, **fw_args)
    host = await make_host(client, "fw-a", BASE)
    created = await draft(client, kind, "os-x", [host])
    return fw, host, created["id"]


async def _until_phase(client, job_id: str, phase: str, limit: int = 12) -> dict:
    for _ in range(limit):
        await tick()
        view = await job(client, job_id)
        if view["items"][0]["phase"] == phase:
            return view
    raise AssertionError(f"never reached phase {phase}: {await job(client, job_id)}")


@pytest.mark.asyncio
async def test_c_the_plugin_shows_after_the_action_the_step_is_done_and_the_operation_acknowledged(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    assert (await start(client, job_id)).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "done" and view["items"][0]["status"] == "done" and view["items"][0]["code"] == "ok"
    assert fw.writes == ["install/os-x"] and fw.installed("os-x")
    assert view["items"][0]["before"]["installed"] is False and view["items"][0]["after"]["installed"] is True
    (op,) = await _operations()
    assert op.action == "plugin_install" and op.status == "acknowledged"


@pytest.mark.asyncio
async def test_the_operation_exists_before_the_call_goes_out(client, respx_mock):
    """Consume first: when the call is made the operation already stands in the database (a crash right after cannot lose the trace)."""
    seen = []
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    original = fw._effect

    def spy(action, name):
        import asyncio
        seen.append(action)
        original(action, name)
    fw._effect = spy
    assert (await start(client, job_id)).status_code == 200
    await _until_phase(client, job_id, "sent")
    assert seen == ["install"]
    (op,) = await _operations()
    assert op.status == "submitted" and op.snapshot["plugin"] == "os-x" and op.snapshot["job_id"] == job_id


@pytest.mark.asyncio
async def test_a_busy_firewall_gets_no_call_the_step_waits_and_after_the_patience_it_is_blocked(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"], busy=True)
    assert (await start(client, job_id)).status_code == 200
    await tick(3)
    view = await job(client, job_id)
    assert view["items"][0]["status"] == "waiting" and fw.writes == [] and await _operations() == []
    # the firewall stays busy: after the patience nothing was sent and the step is blocked, the job waits for a person
    await backdate(job_id, result={"wait_since": (datetime.now(timezone.utc) - timedelta(minutes=11)).isoformat()})
    await tick(2)
    view = await job(client, job_id)
    assert view["items"][0]["status"] == "blocked" and view["items"][0]["code"] == "firmware_busy"
    assert view["status"] == "paused" and view["pause_reason"] == "item_failed" and fw.writes == []


@pytest.mark.asyncio
async def test_a_firewall_that_becomes_ready_is_written_after_waiting(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"], busy=True)
    assert (await start(client, job_id)).status_code == 200
    await tick(2)
    assert fw.writes == []
    fw.busy = False
    await run_until_idle()
    assert (await job(client, job_id))["status"] == "done" and fw.writes == ["install/os-x"]


@pytest.mark.asyncio
async def test_b_the_log_says_core_outdated_and_the_plugin_is_missing_so_the_step_failed(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"], effect="fails")
    assert (await start(client, job_id)).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    item = view["items"][0]
    assert item["status"] == "failed" and item["code"] == "core_outdated" and view["status"] == "paused"
    assert any("out of date" in line.lower() for line in item["log_excerpt"])
    assert not fw.installed("os-x") and fw.writes == ["install/os-x"]
    (op,) = await _operations()
    assert op.status == "cancelled"


@pytest.mark.asyncio
async def test_the_log_says_done_but_the_plugin_list_does_not_show_it_the_proof_wins(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"], effect="wrong")
    assert (await start(client, job_id)).status_code == 200
    await run_until_idle()
    item = (await job(client, job_id))["items"][0]
    assert item["status"] == "failed" and item["code"] == "other"       # never "done" because of a log


@pytest.mark.asyncio
async def test_d_the_firewall_never_took_the_job_nothing_changed_so_it_is_not_started(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"], effect="silent")
    assert (await start(client, job_id)).status_code == 200
    await _until_phase(client, job_id, "sent")
    await tick(2)
    assert (await job(client, job_id))["items"][0]["phase"] == "sent"      # not ready to judge: the start grace is not over
    await backdate(job_id, phase_since_minutes=3)
    await run_until_idle()
    view = await job(client, job_id)
    assert view["items"][0]["status"] == "not_started" and view["status"] == "paused"
    assert fw.writes == ["install/os-x"]
    (op,) = await _operations()
    assert op.status == "cancelled"


@pytest.mark.asyncio
async def test_e_info_stays_unreadable_so_the_outcome_is_unclear_and_the_operation_locks_and_alarms(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    assert (await start(client, job_id)).status_code == 200
    await _until_phase(client, job_id, "verify")
    fw.info_down = True
    await tick(2)
    assert (await job(client, job_id))["items"][0]["status"] == "verifying"       # still waiting for the proof
    await backdate(job_id, phase_since_minutes=20)
    await tick(2)
    view = await job(client, job_id)
    assert view["items"][0]["status"] == "unclear" and view["items"][0]["code"] == "unverified" and view["status"] == "paused"
    (op,) = await _operations()
    assert op.status == "unknown"
    async with SessionLocal() as db:
        problems = await notification_checks.check_maintenance_unknown(db)
        fleet = await notification_checks.check_fleet_jobs(db)
    assert str(op.id) in problems and list(fleet) == [job_id] and fleet[job_id]["plugin"] == "os-x"
    assert fw.writes == ["install/os-x"]


@pytest.mark.asyncio
@pytest.mark.parametrize("error", ["500", "timeout"])
async def test_f_a_lost_answer_to_the_call_is_never_repeated_the_step_goes_on_watching(client, respx_mock, error):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    fw.post_error = error
    assert (await start(client, job_id)).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    assert fw.writes == ["install/os-x"]                                  # one POST, however many rounds it took
    assert view["items"][0]["status"] == "done"                           # the proof from `info` decided


@pytest.mark.asyncio
async def test_a_call_that_never_went_out_is_a_failure_with_nothing_changed(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    fw.post_error = "connect"
    assert (await start(client, job_id)).status_code == 200
    await run_until_idle()
    item = (await job(client, job_id))["items"][0]
    assert item["status"] == "failed" and item["code"] == "rejected" and not fw.installed("os-x")
    (op,) = await _operations()
    assert op.status == "cancelled"


@pytest.mark.asyncio
async def test_a_forbidden_call_is_a_failure_and_names_the_right(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    fw.forbid_action = True
    assert (await start(client, job_id)).status_code == 200
    await run_until_idle()
    item = (await job(client, job_id))["items"][0]
    assert item["status"] == "failed" and item["code"] == "forbidden"


@pytest.mark.asyncio
async def test_g_a_restart_the_firewall_asks_for_is_reported_and_never_done_by_opnexus(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    original = fw._effect

    def with_reboot(action, name):
        original(action, name)
        fw.log += "***REBOOT***\n"
        fw.fw_status = "reboot"
    fw._effect = with_reboot
    assert (await start(client, job_id)).status_code == 200
    await run_until_idle()
    item = (await job(client, job_id))["items"][0]
    assert item["status"] == "done" and item["code"] == "reboot_required"
    assert all("reboot" not in path.split("/")[0] for path in fw.writes) and fw.writes == ["install/os-x"]


@pytest.mark.asyncio
async def test_h_the_wanted_state_is_already_there_the_start_is_refused_and_nothing_is_sent(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, installed=["os-x"])
    response = await start(client, job_id)
    assert response.status_code == 409 and response.json()["detail"]["code"] == "PLUGIN_JOB_BLOCKED"
    assert fw.writes == [] and await _operations() == []


@pytest.mark.asyncio
async def test_the_plugin_was_installed_by_somebody_in_between_so_the_step_ends_unchanged(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    assert (await start(client, job_id)).status_code == 200
    fw.rows["os-x"].update(installed="1", configured="1")        # an administrator installs it by hand before the step reads
    await run_until_idle()
    assert (await job(client, job_id))["items"][0]["status"] == "unchanged" and fw.writes == [] and await _operations() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,installed,locked,wanted", [
    ("plugin_remove", ["os-x"], [], lambda fw: not fw.installed("os-x")),
    ("plugin_lock", ["os-x"], [], lambda fw: fw.locked("os-x")),
    ("plugin_unlock", ["os-x"], ["os-x"], lambda fw: fw.installed("os-x") and not fw.locked("os-x")),
])
async def test_remove_lock_and_unlock_are_proven_by_the_list_too(client, respx_mock, kind, installed, locked, wanted):
    fw, _, job_id = await _one(client, respx_mock, kind=kind, installed=installed, locked=locked)
    assert (await start(client, job_id)).status_code == 200
    await run_until_idle()
    assert (await job(client, job_id))["items"][0]["status"] == "done" and wanted(fw)


@pytest.mark.asyncio
async def test_lock_on_a_plugin_that_is_not_installed_fails_without_a_call(client, respx_mock):
    """The preview refuses a lock of what is not installed (live test D2); a plugin that goes away between the start and the step still ends as a failed item."""
    fw, _, job_id = await _one(client, respx_mock, kind="plugin_lock", installed=["os-x"])
    assert (await start(client, job_id)).status_code == 200
    fw.rows["os-x"]["installed"] = "0"
    await run_until_idle()
    item = (await job(client, job_id))["items"][0]
    assert item["status"] == "failed" and item["code"] == "not_installed" and fw.writes == []


@pytest.mark.asyncio
async def test_an_offline_firewall_is_blocked_without_a_call(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    assert (await start(client, job_id)).status_code == 200
    fw.offline = True
    await run_until_idle()
    item = (await job(client, job_id))["items"][0]
    assert item["status"] == "blocked" and item["code"] == "plugin_host_offline" and fw.writes == []


@pytest.mark.asyncio
async def test_the_info_read_on_the_firewall_that_refuses_it_is_a_block_with_the_missing_right(client, respx_mock):
    import httpx
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"])
    assert (await start(client, job_id)).status_code == 200
    respx_mock.get(f"{BASE}/api/core/firmware/info").mock(return_value=httpx.Response(403, json={"errorMessage": "Forbidden"}))
    await run_until_idle()
    item = (await job(client, job_id))["items"][0]
    assert item["status"] == "blocked" and item["code"] == "plugin_forbidden" and fw.writes == []


@pytest.mark.asyncio
async def test_the_audit_trail_names_the_job_and_never_the_log(client, respx_mock):
    fw, _, job_id = await _one(client, respx_mock, available=["os-x"], effect="fails")
    assert (await start(client, job_id)).status_code == 200
    await run_until_idle()
    from app.models.audit import AuditEvent
    async with SessionLocal() as db:
        rows = list((await db.scalars(select(AuditEvent).where(AuditEvent.kind == "plugin_job"))).all())
    assert {r.action for r in rows} >= {"create", "start", "item", "pause"}
    own = [r for r in rows if (r.details or {}).get("job_id") == job_id]                      # what the job writes itself (the request log of the middleware is another row)
    assert {r.action for r in own} >= {"create", "start", "item", "pause"} and all(r.entity_name == "os-x" for r in own)
    assert "ERROR" not in str([r.details for r in rows])
