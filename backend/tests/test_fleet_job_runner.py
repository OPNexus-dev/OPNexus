"""1.47 B-4: the runner of fleet jobs (services/fleet_job_runner.py), with a stepper of the tests' own: waves, one step per job per round, pause on a failure,
resume, cancel, a cut-off step. The state lives in rows only, so a second leader carries on where the first stopped."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.fleet_job import FleetJob, FleetJobItem
from app.services import fleet_job_runner as runner


@pytest.fixture
def stepper():
    """Registers the kind prefix "probe_": the stepper records every call and finishes the item as the test says (``outcome[host_name]``)."""
    calls, outcome, interrupted = [], {}, []

    async def step(db, job, item):
        calls.append(item.host_name)
        status = outcome.get(item.host_name, "done")
        if status == "done":
            runner.finish_item(item, "done", "ok")
        elif status == "failed":
            runner.finish_item(item, "failed", "boom")
        elif status == "keep":
            item.status, item.phase, item.phase_since = "running", "sent", datetime.now(timezone.utc)

    async def on_interrupted(db, job, item):
        interrupted.append(item.host_name)

    saved = dict(runner._STEPPERS), dict(runner._ON_INTERRUPTED)
    runner.register("probe_", step, on_interrupted)
    yield type("Stepper", (), {"calls": calls, "outcome": outcome, "interrupted": interrupted})
    runner._STEPPERS.clear(), runner._ON_INTERRUPTED.clear()
    runner._STEPPERS.update(saved[0]), runner._ON_INTERRUPTED.update(saved[1])


async def _make(names_waves: list[tuple[str, int]], *, status="running", options=None) -> uuid.UUID:
    async with SessionLocal() as db:
        job = FleetJob(kind="probe_run", subject={"plugin": "os-probe"}, status=status, options=options or {}, acknowledged_risks=[], created_by="t")
        db.add(job)
        await db.flush()
        items = [FleetJobItem(job_id=job.id, host_id=None, host_name=name, wave=wave, position=n, action="probe", status="queued", result={}, before={}, after={})
                 for n, (name, wave) in enumerate(names_waves)]
        db.add_all(items)
        await db.flush()
        job.fingerprint = runner.fingerprint_of(job, items)
        await db.commit()
        return job.id


async def _round() -> int:
    async with SessionLocal() as db:
        return await runner.advance(db)


async def _state(job_id: uuid.UUID):
    async with SessionLocal() as db:
        job = await db.get(FleetJob, job_id, populate_existing=True)
        items = await runner.items_of(db, job_id)
        return job, {i.host_name: i for i in items}


@pytest.mark.asyncio
async def test_one_item_per_job_per_round_in_wave_order(stepper):
    job_id = await _make([("a", 0), ("b", 0), ("c", 1)])
    assert await _round() == 1 and stepper.calls == ["a"]
    assert await _round() == 1 and stepper.calls == ["a", "b"]
    assert await _round() == 1 and stepper.calls == ["a", "b", "c"]
    assert await _round() == 0                       # the round after the last item closes the job
    job, items = await _state(job_id)
    assert job.status == "done" and job.finished_at is not None and job.current_wave == 1 and {i.status for i in items.values()} == {"done"}


@pytest.mark.asyncio
async def test_two_jobs_each_take_a_step_in_the_same_round(stepper):
    await _make([("a1", 0), ("a2", 0)])
    await _make([("b1", 0), ("b2", 0)])
    await _round()
    assert sorted(stepper.calls) == ["a1", "b1"]


@pytest.mark.asyncio
async def test_a_draft_and_a_paused_job_are_not_stepped(stepper):
    await _make([("d", 0)], status="draft")
    await _make([("p", 0)], status="paused")
    assert await _round() == 0 and stepper.calls == []


@pytest.mark.asyncio
async def test_a_failed_item_pauses_the_job_and_nothing_after_it_is_stepped(stepper):
    stepper.outcome["b"] = "failed"
    job_id = await _make([("a", 0), ("b", 0), ("c", 0)])
    for _ in range(5):
        await _round()
    job, items = await _state(job_id)
    assert job.status == "paused" and job.pause_reason == "item_failed" and job.pause_detail["host"] == "b" and job.pause_detail["code"] == "boom"
    assert stepper.calls == ["a", "b"] and items["c"].status == "queued"


@pytest.mark.asyncio
async def test_resume_queues_the_failed_item_again_and_the_job_goes_on(stepper):
    stepper.outcome["b"] = "failed"
    job_id = await _make([("a", 0), ("b", 0), ("c", 0)])
    for _ in range(4):
        await _round()
    stepper.outcome.clear()
    async with SessionLocal() as db:
        job = await db.get(FleetJob, job_id)
        again = await runner.resume_job(db, job)
        await db.commit()
        assert [i.host_name for i in again] == ["b"]
    for _ in range(5):
        await _round()
    job, items = await _state(job_id)
    assert job.status == "done" and {i.status for i in items.values()} == {"done"}
    assert items["b"].result["attempts"] == 1 and items["b"].result["previous"]["code"] == "boom"


@pytest.mark.asyncio
async def test_the_job_can_stop_after_every_wave(stepper):
    job_id = await _make([("a", 0), ("b", 1)], options={"pause_after_wave": True})
    for _ in range(4):
        await _round()
    job, items = await _state(job_id)
    assert job.status == "paused" and job.pause_reason == "wave_done" and stepper.calls == ["a"] and items["b"].status == "queued"
    async with SessionLocal() as db:
        await runner.resume_job(db, await db.get(FleetJob, job_id))
        await db.commit()
    for _ in range(4):
        await _round()
    assert (await _state(job_id))[0].status == "done" and stepper.calls == ["a", "b"]


@pytest.mark.asyncio
async def test_cancel_before_a_step_starts_writes_nothing_and_skips_the_rest(stepper):
    job_id = await _make([("a", 0), ("b", 0)])
    async with SessionLocal() as db:
        runner.request_cancel(await db.get(FleetJob, job_id))
        await db.commit()
    for _ in range(3):
        await _round()
    job, items = await _state(job_id)
    assert job.status == "cancelled" and stepper.calls == [] and {i.status for i in items.values()} == {"skipped"}


@pytest.mark.asyncio
async def test_cancel_lets_a_step_under_way_end_and_then_stops(stepper):
    stepper.outcome["a"] = "keep"
    job_id = await _make([("a", 0), ("b", 0)])
    await _round()                                                      # a is under way (phase sent)
    async with SessionLocal() as db:
        runner.request_cancel(await db.get(FleetJob, job_id))
        await db.commit()
    await _round()
    assert stepper.calls == ["a", "a"]                                  # the step under way is watched on
    stepper.outcome["a"] = "done"
    for _ in range(3):
        await _round()
    job, items = await _state(job_id)
    assert job.status == "cancelled" and items["a"].status == "done" and items["b"].status == "skipped" and stepper.calls[-1] == "a" and "b" not in stepper.calls


@pytest.mark.asyncio
async def test_a_step_cut_off_before_the_answer_is_unclear_and_never_repeated(stepper):
    job_id = await _make([("a", 0), ("b", 0)])
    async with SessionLocal() as db:
        item = (await runner.items_of(db, job_id))[0]
        item.status, item.phase, item.phase_since = "running", "consume", datetime.now(timezone.utc) - timedelta(minutes=30)
        await db.commit()
    await _round()
    job, items = await _state(job_id)
    assert items["a"].status == "unclear" and items["a"].result["code"] == "interrupted" and stepper.interrupted == ["a"] and stepper.calls == []
    await _round()
    assert (await _state(job_id))[0].status == "paused" and stepper.calls == []


@pytest.mark.asyncio
async def test_a_step_that_is_only_slow_is_not_taken_for_cut_off(stepper):
    job_id = await _make([("a", 0)])
    async with SessionLocal() as db:
        item = (await runner.items_of(db, job_id))[0]
        item.status, item.phase, item.phase_since = "running", "consume", datetime.now(timezone.utc) - timedelta(minutes=2)
        await db.commit()
    await _round()
    assert stepper.calls == ["a"]


@pytest.mark.asyncio
async def test_an_error_in_one_step_does_not_stop_the_other_jobs(stepper):
    async def broken(db, job, item):
        raise RuntimeError("boom")
    runner.register("broken_", broken)
    async with SessionLocal() as db:
        bad = FleetJob(kind="broken_x", subject={}, status="running", options={}, acknowledged_risks=[], created_by="t")
        db.add(bad)
        await db.flush()
        db.add(FleetJobItem(job_id=bad.id, host_id=None, host_name="x", wave=0, position=0, action="a", status="queued", result={}, before={}, after={}))
        await db.commit()
    await _make([("a", 0)])
    await _round()
    assert stepper.calls == ["a"]
    runner._STEPPERS.pop("broken_", None)


@pytest.mark.asyncio
async def test_a_kind_without_a_stepper_pauses_instead_of_looping(stepper):
    async with SessionLocal() as db:
        job = FleetJob(kind="unknown_kind", subject={}, status="running", options={}, acknowledged_risks=[], created_by="t")
        db.add(job)
        await db.flush()
        db.add(FleetJobItem(job_id=job.id, host_id=None, host_name="x", wave=0, position=0, action="a", status="queued", result={}, before={}, after={}))
        await db.commit()
        job_id = job.id
    await _round()
    assert (await _state(job_id))[0].pause_reason == "no_stepper"


@pytest.mark.asyncio
async def test_the_fingerprint_changes_with_the_targets_not_with_the_progress(stepper):
    job_id = await _make([("a", 0), ("b", 0)])
    async with SessionLocal() as db:
        job = await db.get(FleetJob, job_id)
        items = await runner.items_of(db, job_id)
        before = runner.fingerprint_of(job, items)
        items[0].status = "done"
        assert runner.fingerprint_of(job, items) == before
        items[1].wave = 3
        assert runner.fingerprint_of(job, items) != before


@pytest.mark.asyncio
async def test_hosts_in_other_jobs_and_the_delete_guard_follow_the_item_states(client, respx_mock, stepper):
    from tests.plugin_job_support import make_host
    from app.models.host import OpnsenseHost
    import httpx
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host_id = uuid.UUID(await make_host(client, "fw-a", "https://198.51.100.71"))
    async with SessionLocal() as db:
        job = FleetJob(kind="probe_run", subject={}, status="running", options={}, acknowledged_risks=[], created_by="t")
        db.add(job)
        await db.flush()
        item = FleetJobItem(job_id=job.id, host_id=host_id, host_name="fw-a", wave=0, position=0, action="a", status="queued", result={}, before={}, after={})
        db.add(item)
        await db.commit()
        assert await runner.hosts_in_other_jobs(db, [host_id]) == ["fw-a"] and await runner.hosts_in_other_jobs(db, [host_id], job.id) == []
        assert await runner.host_in_any_job(db, host_id) is False
        item.status = "unclear"
        await db.commit()
        assert await runner.host_in_any_job(db, host_id) is True
        item.status, job.status = "done", "done"
        await db.commit()
        assert await runner.hosts_in_other_jobs(db, [host_id]) == [] and await runner.host_in_any_job(db, host_id) is False
        assert await db.get(OpnsenseHost, host_id) is not None


@pytest.mark.asyncio
async def test_a_cancel_that_comes_in_while_a_round_looks_at_the_job_starts_no_step(stepper, monkeypatch):
    """1.47 review L2: the round had read the job as running, the cancel was committed meanwhile: no step may start after it, the next round carries the cancel out."""
    job_id = await _make([("a", 0), ("b", 0)])
    original, done = runner.items_of, []

    async def items_then_cancel(db, jid):
        out = await original(db, jid)
        if not done:
            done.append(1)
            async with SessionLocal() as other:
                row = await other.get(FleetJob, jid)
                row.pause_reason = "cancel_requested"
                await other.commit()
        return out
    monkeypatch.setattr(runner, "items_of", items_then_cancel)
    await _round()
    assert stepper.calls == []
    monkeypatch.setattr(runner, "items_of", original)
    await _round()
    job, items = await _state(job_id)
    assert stepper.calls == [] and job.status == "cancelled" and {i.status for i in items.values()} == {"skipped"}


@pytest.mark.asyncio
async def test_a_cancel_is_not_overwritten_by_the_pause_of_the_same_round(stepper, monkeypatch):
    stepper.outcome["a"] = "failed"
    job_id = await _make([("a", 0), ("b", 0)])
    await _round()                                                                           # a fails
    original, done = runner.items_of, []

    async def items_then_cancel(db, jid):
        out = await original(db, jid)
        if not done:
            done.append(1)
            async with SessionLocal() as other:
                row = await other.get(FleetJob, jid)
                row.pause_reason = "cancel_requested"
                await other.commit()
        return out
    monkeypatch.setattr(runner, "items_of", items_then_cancel)
    await _round()                                                                           # would pause for the failed item and lose the cancel
    job, _ = await _state(job_id)
    assert job.pause_reason == "cancel_requested" and job.status == "running"
    monkeypatch.setattr(runner, "items_of", original)
    await _round()
    job, _ = await _state(job_id)
    assert job.status == "cancelled"


@pytest.mark.asyncio
async def test_a_slow_step_of_one_job_does_not_hold_up_the_other_jobs(stepper):
    """Live test D2: a plugin lock on an offline firewall took 529 s and held up an unrelated settings roll-out, whose confirm window kept running. The steps of different
    jobs run side by side, and a job whose step is still under way is skipped in the next round (never stepped twice)."""
    import asyncio
    gate = asyncio.Event()
    started = []

    async def slow(db, job, item):
        started.append(item.host_name)
        await gate.wait()                                   # a firewall that does not answer
        runner.finish_item(item, "done", "ok")

    saved = dict(runner._STEPPERS)
    runner.register("slow_", slow)
    try:
        async with SessionLocal() as db:
            slow_job = FleetJob(kind="slow_run", subject={}, status="running", options={}, acknowledged_risks=[], created_by="t")
            db.add(slow_job)
            await db.flush()
            slow_item = FleetJobItem(job_id=slow_job.id, host_id=None, host_name="offline", wave=0, position=0, action="probe", status="queued", result={}, before={}, after={})
            db.add(slow_item)
            await db.flush()
            slow_job.fingerprint = runner.fingerprint_of(slow_job, [slow_item])
            await db.commit()
            slow_id = slow_job.id
        fast_id = await _make([("fast", 0)])
        async with SessionLocal() as db:
            assert await runner.advance(db, wait=False) == 2          # returns at once although one step is stuck
        await asyncio.sleep(0.5)
        job, items = await _state(fast_id)
        assert items["fast"].status == "done" and stepper.calls == ["fast"]       # the other job went on
        assert started == ["offline"] and not runner._TASKS[slow_id].done()
        async with SessionLocal() as db:
            await runner.advance(db, wait=False)
        await asyncio.sleep(0.2)
        assert started == ["offline"]                                  # the stuck job is not stepped a second time
        gate.set()
        await asyncio.wait_for(runner._TASKS[slow_id], 5)
        job, items = await _state(slow_id)
        assert items["offline"].status == "done"
    finally:
        gate.set()
        runner._STEPPERS.clear()
        runner._STEPPERS.update(saved)
