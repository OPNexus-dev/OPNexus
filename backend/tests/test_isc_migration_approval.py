"""The move ISC -> Kea through the four-eyes approval (1.44 Phase 2, P2-20, delta review): a batch with ``source: "migration"`` is asked for, decided and
executed with the REAL gate lines, the approval service and the in-process executor, against the small stateful firewall of the batch tests.

What the delta review found and these tests pin: the stored call keeps ``planned_at`` (without it the request itself was refused ``plan_time_missing``), the
age of the plan (300 s) is checked when the approval is REQUESTED and on every call without an approval claim, and an approved replay (a call that carries the
claim) is not refused for the age of the plan: the person who decided had longer than five minutes. Everything is synthetic (documentation addresses,
MAC addresses 00:00:5e:00:53:xx).
"""
import time

import pytest

from app.services import network_batch_service as svc
from tests.approval_flow_support import ask, ask_ok, audit_of, code_of, demote_other_admins, login, make_user, row_of, tap  # noqa: F401 - `tap` is a fixture
from tests.approval_support import set_mode
from tests.test_isc_migration_batch import _call, _e2e, _kea_state, _no_throttle, _vip_status  # noqa: F401 - the fixtures are used implicitly
from tests.test_network_batch import _plan as _batch_plan, _preview as _batch_preview, _run as _batch_run
from tests.test_network_changes import opnexus_seen  # noqa: F401 - the fixture is used implicitly


def _later(monkeypatch, seconds: int) -> None:
    """The clock of the plan age runs ``seconds`` ahead (the approval is decided, or used, later)."""
    real = svc._epoch
    monkeypatch.setattr(svc, "_epoch", lambda: real() + seconds)


def _call_of(host_id, items, planned_at, token=None, **extra) -> dict:
    body = {"items": items, "source": "migration", "label": "ISC to Kea opt1", **({"planned_at": planned_at} if planned_at is not None else {}), **extra}
    if token:
        body["preview_token"] = token
    return {"method": "POST", "path": f"/api/hosts/{host_id}/network/batches", "body": body}


@pytest.fixture
async def world(client, respx_mock, monkeypatch):
    """A firewall behind the batch engine with Kea switched off, the plan of the ISC interface ``opt1``, an operator who asks and the duty on for everyone."""
    await demote_other_admins(client)
    await make_user(client, "mig-op", "operator")
    op = await login("mig-op")
    host_id, fw, stub = await _e2e(client, respx_mock, monkeypatch, "fw-migap")
    stub.services = _kea_state(False, False)
    answer = (await _call(client, host_id, "opt1")).json()
    items, planned_at = answer["plan"]["items"], answer["planned_at"]
    assert abs(planned_at - time.time()) < 60 and items
    await set_mode("all")
    yield {"op": op, "host_id": host_id, "fw": fw, "stub": stub, "items": items, "planned_at": planned_at}
    await set_mode("off")


async def _ask(w, **kw):
    token = (await _batch_plan(w["op"], w["host_id"], w["items"], source="migration", planned_at=w["planned_at"]))["token"]
    return await ask_ok(w["op"], _call_of(w["host_id"], w["items"], w["planned_at"], token), **kw)


def _written(fw) -> int:
    return len(fw.writes)


@pytest.mark.asyncio
async def test_a_migration_batch_is_asked_for_decided_and_executed_and_the_stored_call_keeps_the_time_of_the_plan(client, world):
    w = world
    direct = await _batch_run(w["op"], w["host_id"], w["items"], (await _batch_plan(w["op"], w["host_id"], w["items"], source="migration", planned_at=w["planned_at"]))["token"],
                              source="migration", planned_at=w["planned_at"])
    assert direct.status_code == 409 and code_of(direct) == "APPROVAL_REQUIRED" and _written(w["fw"]) == 0

    made = await _ask(w)
    stored = (await row_of(made["id"])).call_body
    assert stored["planned_at"] == w["planned_at"] and stored["source"] == "migration" and len(stored["items"]) == len(w["items"])
    assert made["status"] == "open"

    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"comment": "ok"})
    assert done.status_code == 200, done.text
    assert done.json()["request"]["status"] == "executed"
    assert _written(w["fw"]) == len(w["items"]) and w["fw"].backups == 1


@pytest.mark.asyncio
async def test_an_approved_replay_is_not_refused_for_the_age_of_the_plan_when_it_is_used_after_300_s(client, world, tap, monkeypatch):
    """Decided in time, used late: the claim is bound to the fingerprint of the batch, so the plan age is not asked again at the replay."""
    w = world
    made = await _ask(w)

    async def clock_runs_on(call, claim, cookie):
        _later(monkeypatch, 400)
    tap.before = clock_runs_on
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"comment": "ok"})
    assert done.status_code == 200, done.text
    assert done.json()["request"]["status"] == "executed" and _written(w["fw"]) == len(w["items"])
    assert tap.claim, "the replay carried the approval claim"
    assert ("approve", "executed") in [(e.action, e.status) for e in await audit_of("approve")]


@pytest.mark.asyncio
async def test_an_approval_decided_after_the_plan_got_old_runs_too(client, world, monkeypatch):
    """The approver takes longer than five minutes: the request was made in time (the age is checked then), the decision and the replay are not held to it."""
    w = world
    made = await _ask(w)
    _later(monkeypatch, 400)
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"comment": "later"})
    assert done.status_code == 200, done.text
    assert done.json()["request"]["status"] == "executed" and _written(w["fw"]) == len(w["items"])


@pytest.mark.asyncio
async def test_without_the_claim_the_same_old_body_is_refused_plan_stale_and_nothing_is_written(client, world, monkeypatch):
    w = world
    token = (await _batch_plan(w["op"], w["host_id"], w["items"], source="migration", planned_at=w["planned_at"]))["token"]
    _later(monkeypatch, 301)
    for resp in (await _batch_preview(client, w["host_id"], w["items"], source="migration", planned_at=w["planned_at"]),
                 await _batch_run(client, w["host_id"], w["items"], token, source="migration", planned_at=w["planned_at"])):
        assert resp.status_code == 422 and resp.json()["detail"]["params"]["reason"] == "plan_stale", resp.text
    assert _written(w["fw"]) == 0
    # a request for approval is a call without a claim as well: an old plan cannot be asked for
    old = await ask(w["op"], _call_of(w["host_id"], w["items"], w["planned_at"], token))
    assert old.status_code == 422 and old.json()["detail"]["params"]["reason"] == "plan_stale", old.text


@pytest.mark.asyncio
async def test_a_request_without_the_time_of_the_plan_is_refused_when_it_is_made(world):
    w = world
    token = (await _batch_plan(w["op"], w["host_id"], w["items"], source="migration", planned_at=w["planned_at"]))["token"]
    resp = await ask(w["op"], _call_of(w["host_id"], w["items"], None, token))
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["reason"] == "plan_time_missing", resp.text
    future = await ask(w["op"], _call_of(w["host_id"], w["items"], w["planned_at"] + 3600, token))
    assert future.status_code == 422 and future.json()["detail"]["params"]["reason"] == "plan_time_future", future.text
    assert _written(w["fw"]) == 0

