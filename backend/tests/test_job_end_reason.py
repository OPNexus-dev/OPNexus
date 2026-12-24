"""1.47 B-3b (live findings of the settings roll-outs): a job that is over says WHY it ended, and a cancel is answered at once (cancelled, or cancelling while the runner
finishes a step), never with a job that still looks like it is running."""
import pytest

from tests.setting_rollout_support import draft, expire, fleet, job, run_until_idle, start, sweep, tunable_spec
from tests.test_setting_rollout_flow import started


@pytest.mark.asyncio
async def test_a_wave_taken_back_by_a_person_ends_as_reverted_and_one_nobody_confirmed_as_expired(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    first = await started(client, fw)
    await run_until_idle()
    reverted = await client.post(f"/api/setting-rollouts/{first}/revert")
    assert reverted.status_code == 200 and reverted.json()["status"] == "cancelled" and reverted.json()["end_reason"] == "reverted"
    second = await started(client, fw)                  # the same firewalls: the wave was taken back, they hold the old value again
    await run_until_idle()
    await expire(second)
    assert len(await sweep()) == 1
    view = await job(client, second)
    assert view["status"] == "cancelled" and view["end_reason"] == "expired"


@pytest.mark.asyncio
async def test_a_cancel_of_a_waiting_job_is_answered_as_cancelled_with_that_reason(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)
    await run_until_idle()
    cancelled = await client.post(f"/api/setting-rollouts/{job_id}/cancel")
    assert cancelled.status_code == 200 and cancelled.json()["status"] == "cancelled" and cancelled.json()["end_reason"] == "cancelled"
    assert cancelled.json()["finished_at"] is not None


@pytest.mark.asyncio
async def test_a_cancel_of_a_running_job_is_answered_as_cancelling_until_the_runner_has_finished_it(client, respx_mock):
    fw = await fleet(client, respx_mock, 2)
    job_id = await started(client, fw)                     # started, the runner has not taken a step yet
    cancelled = await client.post(f"/api/setting-rollouts/{job_id}/cancel")
    assert cancelled.status_code == 200 and cancelled.json()["status"] == "cancelling" and cancelled.json()["end_reason"] is None
    await run_until_idle()
    done = await job(client, job_id)
    assert done["status"] == "cancelled" and done["end_reason"] == "cancelled"


@pytest.mark.asyncio
async def test_a_draft_that_is_cancelled_says_cancelled_at_once(client, respx_mock):
    fw = await fleet(client, respx_mock, 1)
    created = await draft(client, tunable_spec([f[0] for f in fw]))
    cancelled = await client.post(f"/api/setting-rollouts/{created['id']}/cancel")
    assert cancelled.status_code == 200 and cancelled.json()["status"] == "cancelled" and cancelled.json()["end_reason"] == "cancelled"


@pytest.mark.asyncio
async def test_a_job_that_is_done_has_no_end_reason(client, respx_mock):
    fw = await fleet(client, respx_mock, 1)
    job_id = await started(client, fw)
    await run_until_idle()
    assert (await client.post(f"/api/setting-rollouts/{job_id}/confirm")).status_code == 200
    await run_until_idle()
    view = await job(client, job_id)
    assert view["status"] == "done" and view["end_reason"] is None
