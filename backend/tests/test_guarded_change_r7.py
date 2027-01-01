"""Guarded Change alpha r7: fixes of the independent r6 review (R6R-01, -02, -03, -04, -07, -09, -10, -11)."""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.guarded_change import GuardedChangeAlert, GuardedChangeAlertCursor
from app.services import opnsense_client as client
from app.services.guarded_change import alerts, gate

from tests.test_guarded_change import FakePlugin, make_host, make_profile, run, start


def ts(dt=None):
    return (dt or datetime.now(timezone.utc)).timestamp()


async def _confirmed_op(fw, host):
    return await run((await start(await make_profile(host))).id)


async def _rows(host_id):
    async with SessionLocal() as db:
        return (await db.scalars(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host_id)
                                 .order_by(GuardedChangeAlert.received_at))).all()


# ------------------------------------------------------------------ R6R-01

async def _all_alarms():
    async with SessionLocal() as db:
        return (await db.scalars(select(GuardedChangeAlert))).all()


async def test_a_firewall_with_an_open_blocking_alarm_cannot_be_deleted(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT", op_id=str(op.id), t=ts() + 5)
    await alerts.poll_host(host.id)
    r = await client.delete(f"/api/hosts/{host.id}", params={"confirm_name": host.name})
    assert r.status_code == 409, r.text
    d = r.json()["detail"]
    assert d["code"] == "GUARDED_CHANGE_LOCKED" and d["params"]["kind"] == "alarm" and d["params"]["alert_id"]
    async with SessionLocal() as db:
        a = await db.scalar(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id))
        assert (await alerts.verify_and_clear(db, a, "admin", "Firewall prüfen lassen, Regel korrigiert"))["verified"]
    r = await client.delete(f"/api/hosts/{host.id}", params={"confirm_name": host.name})
    assert r.status_code in (200, 204), r.text


async def test_alarm_ids_are_unique_per_firewall_so_a_re_added_firewall_blocks_again(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT", op_id=str(op.id), t=ts() + 5)
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:                      # the firewall row is deleted (as the old guard allowed);
        await db.delete(await db.get(type(host), host.id))   # its alarm stays with host_id NULL (ON DELETE SET NULL)
        await db.commit()
    assert all(a.host_id is None for a in (await _all_alarms()))
    again = await make_host("fw1")                         # the same firewall, added again (same stream on the box)
    await make_profile(again)                              # a profile is enough to be polled (R6R-01)
    assert again.id in await alerts.hosts_to_poll()
    await alerts.poll_host(again.id)
    async with SessionLocal() as db:
        assert (await gate.holder(db, again.id)) is not None   # re-delivered and blocking again


# ------------------------------------------------------------------ R6R-02 / R6R-03

async def test_a_hole_inside_the_stream_is_a_blocking_gap(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    await _confirmed_op(fw, host)
    for _ in range(3):
        fw.add_alert("apply_failed")
    del fw.alert_rows[1]                                   # number 2 lost (unreadable / partial line)
    await alerts.poll_host(host.id)
    names = [(a.alert, a.blocks, a.detail.get("missing_from")) for a in await _rows(host.id)]
    assert ("alerts_lost_gap", True, 2) in names
    await alerts.poll_host(host.id)                        # polled again: the gap is not reported twice
    assert sum(1 for a in await _rows(host.id) if a.alert == "alerts_lost_gap") == 1


async def test_numbering_that_goes_backwards_on_the_same_stream_blocks(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    await _confirmed_op(fw, host)
    for _ in range(4):
        fw.add_alert("apply_failed")
    await alerts.poll_host(host.id)
    fw.alert_rows = fw.alert_rows[:2]                       # the firewall's counter fell back to 2
    await alerts.poll_host(host.id)
    rows = [a for a in await _rows(host.id) if a.alert == "alerts_sequence_regressed"]
    assert len(rows) == 1 and rows[0].blocks
    async with SessionLocal() as db:
        cur = await db.get(GuardedChangeAlertCursor, host.id)
        assert cur.last_seq == 4                            # the cursor never moves backwards


async def test_an_alarm_without_id_is_stored_under_a_stable_key(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    async with SessionLocal() as db:
        h = await db.get(type(host), host.id)
        a = {"alert": "journal_unreadable", "op_id": None, "t": ts()}
        assert await alerts._store(db, h, dict(a), False) is True
        assert await alerts._store(db, h, dict(a), False) is False        # same content -> same key
        await db.commit()
    assert all(r.fw_alert_id.startswith("noid:") for r in await _rows(host.id))
    assert fw is not None


# ------------------------------------------------------------------ R6R-04

async def test_an_alarm_channel_that_stays_unreadable_raises_one_notify_alarm(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    await _confirmed_op(fw, host)
    await alerts.poll_host(host.id)
    fw.alerts_down = True
    await alerts.poll_host(host.id)
    assert not [a for a in await _rows(host.id) if a.alert == "alert_channel_unavailable"]   # within the grace time
    async with SessionLocal() as db:
        cur = await db.get(GuardedChangeAlertCursor, host.id)
        cur.last_ok_at = datetime.now(timezone.utc) - timedelta(minutes=20)
        await db.commit()
    await alerts.poll_host(host.id)
    await alerts.poll_host(host.id)
    rows = [a for a in await _rows(host.id) if a.alert == "alert_channel_unavailable"]
    assert len(rows) == 1 and not rows[0].blocks             # once per outage, notify (does not lock by itself)


# ------------------------------------------------------------------ R6R-07

async def test_one_hanging_firewall_does_not_delay_the_others(respx_mock, monkeypatch):
    slow = FakePlugin(respx_mock, host="fw2")
    fast = FakePlugin(respx_mock, host="fw3")
    h_slow, h_fast = await make_host("fw2"), await make_host("fw3")
    for fw, h in ((slow, h_slow), (fast, h_fast)):
        await _confirmed_op(fw, h)
    fast.add_alert("ROLLBACK_EXCEPTION", t=ts() + 5)

    real = alerts.fwapi.alerts

    async def maybe_hang(host, after_seq, stream, timeout=60.0):
        if host.name == "fw2":
            await asyncio.sleep(30)                          # a blackholed firewall
        return await real(host, after_seq, stream, timeout=timeout)
    monkeypatch.setattr(alerts.fwapi, "alerts", maybe_hang)
    monkeypatch.setattr(alerts, "POLL_TIMEOUT", 0.5)
    t0 = asyncio.get_running_loop().time()
    res = await alerts.poll_all()
    assert asyncio.get_running_loop().time() - t0 < 10
    assert "error" in res[str(h_slow.id)] and res[str(h_fast.id)].get("new") == 1


async def test_the_engine_step_does_not_poll_alarms(respx_mock, monkeypatch):
    from app.services.guarded_change import engine
    called = []
    monkeypatch.setattr(alerts, "poll_all", lambda: called.append(1))
    await engine.tick()
    assert not called


# ------------------------------------------------------------------ R6R-09

async def test_alarm_locks_are_listed_and_named_as_alarms(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT", op_id=str(op.id), t=ts() + 5)
    await alerts.poll_host(host.id)
    locks = (await client.get("/api/guarded-change/locks")).json()
    assert [(x["kind"], x["alert"]) for x in locks] == [("alarm", "ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT")]
    with pytest.raises(client_mod().GuardedChangeLockedError) as e:
        await client_mod().restart_service(host, "cron")
    assert "sperrender Guarded-Change-Alarm" in str(e.value)
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": str((await make_profile(host)).id),
                                                             "change": {"op": "add", "rule": fw.rule},
                                                             "request_key": "r7-lock-kind"})
    assert r.status_code == 409 and r.json()["detail"]["params"]["kind"] == "alarm"


def client_mod():
    return client


# ------------------------------------------------------------------ R6R-10 / R6R-11

async def test_verify_clears_by_the_firewalls_current_stream_and_its_check_time(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT", op_id=str(op.id), t=ts() + 5)
    await alerts.poll_host(host.id)                          # old stream: seq 1
    old_stream, new_stream = fw.stream, "b" * 32
    fw.alert_rows, fw.stream = [], new_stream               # firewall reinstalled: new stream
    for _ in range(2):
        fw.add_alert("ROLLBACK_EXCEPTION", op_id=str(op.id), t=ts() + 6)
    await alerts.poll_host(host.id)                          # new stream: seq 1, 2
    fw.add_alert("ROLLBACK_EXCEPTION", op_id=str(op.id), t=ts() + 7)   # seq 3: raised AFTER the check below
    fw.verify_result = {"verified": True, "problems": [], "alerts_last_seq": 2}
    async with SessionLocal() as db:
        a = await db.scalar(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id,
                                                          GuardedChangeAlert.stream == old_stream))
        r = await alerts.verify_and_clear(db, a, "admin", "Firewall prüfen lassen nach Neuinstallation")
        assert r["verified"]
    rows = {(x.stream, x.seq): x for x in await _rows(host.id) if x.seq is not None}
    assert rows[(old_stream, 1)].cleared_at is not None          # older stream: received before the verification
    assert rows[(new_stream, 1)].cleared_at is not None and rows[(new_stream, 2)].cleared_at is not None
    assert rows[(new_stream, 3)].cleared_at is None              # current stream, above the verified number: stays


async def test_an_unsequenced_alarm_after_the_check_is_not_cleared(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("journal_unreadable", op_id=str(op.id), t=ts() + 5)
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        h = await db.get(type(host), host.id)
        await alerts._store(db, h, {"id": "unsequenced:later:1", "seq": None, "alert": "journal_unreadable",
                                    "op_id": str(op.id), "t": ts() + 3600}, False)       # firewall time: after the check
        await db.commit()
        a = await db.scalar(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id,
                                                          GuardedChangeAlert.seq.is_not(None)))
        r = await alerts.verify_and_clear(db, a, "admin", "Journal wiederhergestellt, bitte prüfen")
        assert r["verified"]
    later = [x for x in await _rows(host.id) if x.fw_alert_id == "unsequenced:later:1"][0]
    assert later.cleared_at is None


async def test_the_alarm_poll_loop_really_runs(monkeypatch):
    """rc1 live finding: poll_loop imported the leader module from the wrong package and died with ImportError on every
    start (the leader gate restarted it every 5 s), so no alarm reached OPNexus. Run the real loop for one round."""
    from app import leader
    calls = []

    async def fake_poll_all():
        calls.append("poll")

    async def fake_checkpoint():
        calls.append("checkpoint")

    async def stop(_s):
        raise asyncio.CancelledError

    monkeypatch.setattr(alerts, "poll_all", fake_poll_all)
    monkeypatch.setattr(leader, "checkpoint", fake_checkpoint)
    monkeypatch.setattr(alerts.asyncio, "sleep", stop)
    with pytest.raises(asyncio.CancelledError):
        await alerts.poll_loop()
    assert calls == ["checkpoint", "poll"]
