"""Guarded Change alpha r5: regression tests for the findings of the independent review of the alpha tag r4
(F1 lost update / F11 lease, F3 host deletion, F5 gateway path, F8 overdue without apply answer, F9 boot verification,
F15 admin-only release, audit of Guarded Change actions)."""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm.exc import StaleDataError

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.guarded_change import GuardedChangeOperation
from app.services.guarded_change import engine, service

from tests.test_guarded_change import ADD, FakePlugin, make_host, make_profile, run, start


async def _until(op_id, state, limit=14):
    for _ in range(limit):
        async with SessionLocal() as db:
            if (await db.get(GuardedChangeOperation, op_id)).state == state:
                return
        await engine.process(op_id)
    raise AssertionError(f"never reached {state}")


# ------------------------------------------------------------------ F1 / F11

async def test_a_cancel_during_a_running_step_is_not_overwritten_and_nothing_is_armed(respx_mock, monkeypatch):
    """F1: the engine committed its lease, a person cancels while the pre-test step runs, the step then wants to arm.
    Before r5 the step's commit overwrote the cancel (state arming, holds_lock false) and armed in the next tick."""
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    await _until(op.id, "pretest_wait")
    real_step = engine.step

    async def racing_step(db, o, h):
        async with SessionLocal() as other:                         # the user's request, its own transaction
            row = await other.get(GuardedChangeOperation, o.id, with_for_update=True)
            await service.request_abort(other, row, "person")
        await real_step(db, o, h)                                   # the stale step continues: pre-test passed
    monkeypatch.setattr(engine, "step", racing_step)
    await engine.process(op.id)
    monkeypatch.setattr(engine, "step", real_step)
    for _ in range(3):
        await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert (o.state, o.outcome, o.holds_lock) == ("done", "refused", False)
        assert any(e["event"] == "cancelled_before_change" for e in o.events)       # the cancel event survived
    assert "arm" not in fw.calls and "apply" not in fw.calls


async def test_no_remote_write_for_an_operation_that_lost_its_lock(respx_mock):
    """F1: right before arm/apply/confirm the committed row is checked; a lost lock means no call at all."""
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    await _until(op.id, "arming")
    async with SessionLocal() as db:
        await db.execute(update(GuardedChangeOperation.__table__).where(GuardedChangeOperation.__table__.c.id == op.id)
                         .values(holds_lock=False))
        await db.commit()
    await engine.process(op.id)
    assert "arm" not in fw.calls


async def test_a_user_action_that_raced_an_engine_commit_fails_instead_of_overwriting(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.post_overall, fw.abort_result = "failed", "conflict"
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    async with SessionLocal() as a, SessionLocal() as b:
        stale = await a.get(GuardedChangeOperation, op.id)
        fresh = await b.get(GuardedChangeOperation, op.id)
        fresh.message = "engine wrote meanwhile"
        await b.commit()
        with pytest.raises(StaleDataError):
            await service.acknowledge(a, stale, "admin", "Konflikt gesehen, kümmere mich darum")
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.acknowledged_by is None and o.message == "engine wrote meanwhile"


async def test_router_maps_a_stale_commit_to_409():
    from app.routers.guarded_change import _guarded

    async def boom():
        raise StaleDataError("x")
    with pytest.raises(Exception) as exc:
        await _guarded(boom())
    assert getattr(exc.value, "status_code", None) == 409


async def test_the_lease_is_renewed_while_a_long_step_runs(respx_mock, monkeypatch):
    """F11: a remote call longer than the lease must not let another process take the operation over."""
    FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    monkeypatch.setattr(engine, "HEARTBEAT", 0.1)
    monkeypatch.setattr(engine, "LEASE", timedelta(seconds=1))
    seen = []

    async def slow_step(db, o, h):
        await asyncio.sleep(1.5)
        async with SessionLocal() as other:
            seen.append((await other.get(GuardedChangeOperation, o.id)).lease_until)
    monkeypatch.setattr(engine, "step", slow_step)
    t0 = datetime.now(timezone.utc)
    await engine.process(op.id)
    assert seen and seen[0] > t0 + timedelta(seconds=1.2)          # renewed beyond the original 1 s lease


# ------------------------------------------------------------------ F3

async def test_a_host_with_an_open_or_locked_operation_cannot_be_deleted_and_history_survives(client, respx_mock):
    fw = FakePlugin(respx_mock)
    fw.post_overall, fw.abort_result = "failed", "conflict"
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.holds_lock
    r = await client.delete(f"/api/hosts/{host.id}", params={"confirm_name": host.name})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "GUARDED_CHANGE_LOCKED"
    fw.resolve_verified = True
    async with SessionLocal() as db:
        await service.resolve(db, await db.get(GuardedChangeOperation, op.id), "admin", "von Hand aufgelöst und geprüft")
    r = await client.delete(f"/api/hosts/{host.id}", params={"confirm_name": host.name})
    assert r.status_code in (200, 204), r.text
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o is not None and o.host_id is None and o.events and o.outcome == "conflict"   # audit trail kept


async def test_a_released_operation_ends_with_the_host_deletion(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    await _until(op.id, "posttest")
    fw.down = True
    for _ in range(3):
        await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        o.unreachable_since = datetime.now(timezone.utc) - timedelta(minutes=11)
        await db.commit()
        await service.release_unverified(db, o, "admin", "Firewall endgültig verloren, Hardware defekt")
    r = await client.delete(f"/api/hosts/{host.id}", params={"confirm_name": host.name})
    assert r.status_code in (200, 204), r.text
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert (o.state, o.holds_lock, o.host_id) == ("done", False, None)
        assert any(e["event"] == "host_removed_after_release_without_proof" for e in o.events)


async def test_the_engine_never_releases_on_its_own_when_the_host_is_missing(respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    async with SessionLocal() as db:            # simulate a row whose host vanished (e.g. legacy data)
        await db.execute(update(GuardedChangeOperation.__table__).where(GuardedChangeOperation.__table__.c.id == op.id)
                         .values(host_id=None))
        await db.commit()
    await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state == "done" and o.holds_lock is True


# ------------------------------------------------------------------ F5

@pytest.mark.parametrize("path, exempt", [
    ("/api/firewall/filter/searchRule", True),
    ("/api/firewall/filter/getRule/0d1b1b1e-1111-2222-3333-444444444444", True),
    ("/api/firewall/filter/get", True),
    ("/api/firewall/filter/get/../setRule/x", False),
    ("/api/firewall/filter/get/%2e%2e/setRule/x", False),
    ("/api/firewall/filter/get/./x", False),
    ("/api/firewall/filter//setRule/x", False),
    ("/api/firewall/filter/get;/setRule", False),
    ("/api/firewall/filter/setRule/x", False),
    ("/api/firewall/filter/get%2F..%2FsetRule", False),
])
def test_gateway_read_exemption_only_for_normalised_read_paths(path, exempt):
    from app.routers.gui_access import _read_endpoint
    assert _read_endpoint(path) is exempt


# ------------------------------------------------------------------ F8 / F9

async def test_overdue_even_when_opnexus_never_saw_the_apply_answer(respx_mock):
    """F8: apply answer lost (change_state still not_applied), firewall blocked by a foreign lock -> overdue alarm."""
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    await _until(op.id, "applying")
    fw.timeout_on = {"apply"}
    await engine.process(op.id)                                      # firewall applied, answer lost -> reconciling
    fw.ops[str(op.id)]["state"] = "rollback_blocked"
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state == "reconciling"
        o.deadline_at = datetime.now(timezone.utc) - timedelta(seconds=40)
        await db.commit()
    await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state == "overdue" and o.change_state == "unknown" and o.holds_lock


async def test_a_boot_rollback_is_not_done_before_pf_is_verified(respx_mock):
    """F9: the firewall journal says rolled_back (early boot hook) but pf_verification_pending -> keep lock, wait."""
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    await _until(op.id, "posttest")
    fw.down = True
    await engine.process(op.id)
    fw.down = False
    fw.ops[str(op.id)].update(state="rolled_back", rollback_reason="reboot", final=False, pf_verification_pending=True)
    for _ in range(3):
        await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state != "done" and o.holds_lock
        assert any(e["event"] == "waiting_pf_verification" for e in o.events)
    fw.ops[str(op.id)].update(final=True, pf_verification_pending=False)
    o = await run(op.id)
    assert (o.outcome, o.holds_lock) == ("rolled_back", False)


# ------------------------------------------------------------------ F15 / audit

async def test_release_without_proof_is_admin_only_even_for_an_operator_who_may_deploy(client):
    from httpx import ASGITransport, AsyncClient
    from app.main import app
    import uuid
    r = await client.post("/api/users", json={"username": "gc-op2", "password": "user-password-1234", "role": "operator"})
    assert r.status_code in (200, 201)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as op_client:
        assert (await op_client.post("/api/auth/login", json={"username": "gc-op2", "password": "user-password-1234"})).status_code == 200
        r = await op_client.post(f"/api/guarded-change/operations/{uuid.uuid4()}/release-unverified", json={"note": "x" * 20})
        assert r.status_code == 403
    r = await client.post(f"/api/guarded-change/operations/{uuid.uuid4()}/release-unverified", json={"note": "x" * 20})
    assert r.status_code == 404                                       # the admin passes the permission check


async def test_guarded_change_actions_are_audited_with_the_note(client, respx_mock):
    fw = FakePlugin(respx_mock)
    fw.post_overall, fw.abort_result = "failed", "conflict"
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    r = await client.post(f"/api/guarded-change/operations/{op.id}/acknowledge", json={"note": "Konflikt gesehen, prüfe die Regel"})
    assert r.status_code == 200, r.text
    r = await client.post(f"/api/guarded-change/operations/{op.id}/release-unverified", json={"note": "Versuch ohne Grund"})
    assert r.status_code == 409                                       # not unreachable: refused - and still audited
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "guarded_change"))).all()
    by = {(e.action, e.status) for e in rows}
    assert ("acknowledge", "saved") in by and ("release-unverified", "requested") in by
    assert ("release_unverified", "rejected") in by
    ack = next(e for e in rows if e.action == "acknowledge" and e.status == "saved")
    assert ack.entity_id == str(op.id) and "Konflikt gesehen" in (ack.message or "")
