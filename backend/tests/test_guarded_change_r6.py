"""Guarded Change alpha r6: mandatory effect proof (item 1), firewall alarms after the operation (item 2), GUI-gateway
writes in flight vs. the start of an operation (item 3)."""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app.database import SessionLocal
from app.models.guarded_change import GuardedChangeAlert, GuardedChangeAlertCursor, GuardedChangeGuiWrite, GuardedChangeOperation
from app.services import opnsense_client as client
from app.services.guarded_change import alerts, engine, gate, service

from tests.test_guarded_change import FakePlugin, make_host, make_profile, run, start


def ts(dt=None):
    return (dt or datetime.now(timezone.utc)).timestamp()


# ------------------------------------------------------------------ 1. effect proof

async def test_a_change_without_the_firewalls_effect_proof_is_never_confirmed(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.effect_in_answer = False                      # e.g. an older plugin, or a broken answer
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert (op.outcome, op.change_state) == ("failed", "rolled_back")
    assert "confirm" not in fw.calls and "Wirksamkeit" in op.message
    assert any(e["event"] == "effect_proof" and e["ok"] is None for e in op.events)


async def test_an_unproven_effect_is_rolled_back_by_the_firewall_and_shown(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.effect_ok = False                             # saved, but not (correctly) in the active ruleset
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert (op.outcome, op.change_state, op.holds_lock) == ("failed", "rolled_back", False)
    assert "confirm" not in fw.calls
    assert op.message.startswith("Änderung nicht angewendet: Die Regel steht nicht im geladenen Regelwerk der Firewall.")
    assert "effect_not_proven" not in op.message and "rule not in" not in op.message and "[" not in op.message
    assert any(e["event"] == "effect_not_proven" for e in op.events)


async def test_the_unproven_effect_names_the_field_and_values_in_plain_german(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.effect_ok = False
    fw.refusal_proof = {"ok": False, "reason": "saved configuration differs from the request: ['protocol']",
                        "saved": {"ok": False, "differences": {"protocol": {"requested": "tcp", "saved": "udp"}}}}
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert "(Feld „protocol“: angefordert „tcp“, gespeichert „udp“)" in op.message
    assert "effect_not_proven" not in op.message and "['protocol']" not in op.message and "not proven" not in op.message


async def test_mandatory_post_tests_alone_never_confirm_without_the_proof(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.effect_in_answer = False
    fw.post_overall = "passed"
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome != "confirmed" and "confirm" not in fw.calls


async def test_the_behaviour_test_is_derived_only_where_safe_and_unambiguous(respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    probes = [{"id": "ok", "kind": "tcp", "dst": "198.18.110.61", "port": 18081, "expect": "answered"}]
    op = await start(await make_profile(host, probes=probes))
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        base = {"enabled": "1", "interface": "lan", "protocol": "TCP", "source_net": "198.18.102.0/24",
                "destination_net": "198.18.110.61", "destination_port": "18085"}
        cases = {
            "block single host+port": (dict(base, action="block"), "drop"),
            "pass single host+port": (dict(base, action="pass"), "passed"),
            "network destination": (dict(base, action="block", destination_net="198.18.110.0/24"), None),
            "port range": (dict(base, action="block", destination_port="1000-2000"), None),
            "udp": (dict(base, action="block", protocol="UDP"), None),
            "test ip outside the source": (dict(base, action="block", source_net="10.0.0.0/8"), None),
            "disabled": (dict(base, action="block", enabled="0"), None),
        }
        for name, (rule, expect) in cases.items():
            o.fw_status = {"post": rule, "uuid": "11111111-2222-3333-4444-555555555555"}
            probe, why = engine.behaviour_probe(o)
            assert (probe or {}).get("expect") == expect, (name, why)
            if probe:
                assert probe["expect_rule"] == "11111111-2222-3333-4444-555555555555" and probe["port"] == 18085
            spec = engine.probe_spec(o, "post")
            assert any(p["id"] == "auto-behaviour" for p in spec["probes"]) == bool(expect), name
            assert not any(p["id"] == "auto-behaviour" for p in engine.probe_spec(o, "pre")["probes"])


async def test_an_old_plugin_without_proof_is_not_usable(respx_mock):
    from app.services.guarded_change import fwapi
    cap = {"status": "ok", "api_version": 1, "supported": True, "plugin_version": "0.1.6"}
    assert any("zu alt" in p for p in fwapi.capability_problems(cap))
    assert any("zu alt" in p for p in fwapi.capability_problems(dict(cap, plugin_version="0.1.7")))
    assert any("zu alt" in p for p in fwapi.capability_problems(dict(cap, plugin_version="0.1.9")))
    assert any("zu alt" in p for p in fwapi.capability_problems(dict(cap, plugin_version="0.1.49")))
    assert not fwapi.capability_problems(dict(cap, plugin_version="0.1.58"))


# ------------------------------------------------------------------ 2. alarms after the operation

async def _confirmed_op(fw, host):
    return await run((await start(await make_profile(host))).id)


async def test_alarms_are_stored_once_and_the_cursor_survives_restarts(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    for i in range(7):                                # more than one page (fake pages by 3)
        fw.add_alert("info_rule_deleted_by_someone_else_during_window", op_id=str(op.id))
    r1 = await alerts.poll_host(host.id)
    r2 = await alerts.poll_host(host.id)                # a repeated poll (or a second worker) adds nothing
    async with SessionLocal() as db:
        n = await db.scalar(select(func.count()).select_from(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id))
        cur = await db.get(GuardedChangeAlertCursor, host.id)
    assert (r1["new"], r2["new"], n, cur.last_seq) == (7, 0, 7, 7)
    fw.add_alert("ROLLBACK_EXCEPTION", op_id=str(op.id))  # "restart": a fresh poll reads from the stored cursor
    assert (await alerts.poll_host(host.id))["new"] == 1


async def test_a_lost_connection_loses_nothing_and_the_missed_alarms_are_delivered_later(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    await alerts.poll_host(host.id)
    fw.add_alert("ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT", op_id=str(op.id))
    fw.alerts_down = True
    r = await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        cur = await db.get(GuardedChangeAlertCursor, host.id)
        assert "error" in r and cur.last_seq == 0 and cur.last_error
    fw.alerts_down = False
    assert (await alerts.poll_host(host.id))["new"] == 1


async def test_a_late_blocking_alarm_locks_writes_and_new_operations_but_keeps_the_result(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    before = (op.outcome, op.change_state, op.message, op.holds_lock)
    fw.add_alert("ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT", op_id=str(op.id), t=ts() + 5)   # after the final state
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        a = await db.scalar(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id))
        assert (a.phase, a.blocks) == ("late", True)
        o = await db.get(GuardedChangeOperation, op.id)
        assert (o.outcome, o.change_state, o.message, o.holds_lock) == before      # no silent reinterpretation
        holder = await gate.holder(db, host.id)
        assert holder.state == "late_alarm" and holder.id == a.id
    with pytest.raises(client.GuardedChangeLockedError):
        await client.restart_service(host, "cron")      # refused before sending
    with pytest.raises(Exception):
        await start(await make_profile(host), key="after-late-alarm")


async def test_an_alarm_during_the_operation_is_history_not_a_second_lock(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fin = fw.ops[str(op.id)]["finished_at"]
    fw.add_alert("ROLLBACK_EXCEPTION", op_id=str(op.id), t=fin - 10)   # firewall clock: before the final state
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        a = await db.scalar(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id))
        assert (a.phase, a.blocks) == ("during_operation", False) and await gate.holder(db, host.id) is None


async def test_ordering_is_by_sequence_so_a_wrong_clock_loses_nothing(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("ROLLBACK_EXCEPTION", op_id=str(op.id), t=4_000_000_000.0)     # clock far ahead
    fw.add_alert("journal_unreadable", op_id=None, t=1_000.0)                    # clock far behind
    assert (await alerts.poll_host(host.id))["new"] == 2


async def test_unknown_alarm_types_block_and_notify_types_do_not(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("something_new_in_a_later_plugin", op_id=str(op.id), t=ts() + 5)
    fw.add_alert("apply_aborted_window_already_over", op_id=str(op.id), t=ts() + 6)
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        rows = {a.alert: a.blocks for a in (await db.scalars(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id))).all()}
    assert rows == {"something_new_in_a_later_plugin": True, "apply_aborted_window_already_over": False}


async def test_stream_reset_and_gap_are_alarms_themselves(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    await _confirmed_op(fw, host)
    fw.add_alert("apply_failed")
    await alerts.poll_host(host.id)
    fw.alert_rows, fw.stream = [], "b" * 32          # firewall reinstalled: new stream
    fw.add_alert("apply_failed")
    await alerts.poll_host(host.id)
    for _ in range(5):
        fw.add_alert("apply_failed")
    fw.oldest = 5                                     # 2..4 rotated away while OPNexus was not looking
    async with SessionLocal() as db:
        cur = await db.get(GuardedChangeAlertCursor, host.id)
        cur.last_seq = 1
        await db.commit()
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        names = {a.alert: a.blocks for a in (await db.scalars(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id))).all()}
    assert names.get("alert_stream_reset") is True and names.get("alerts_lost_gap") is True


async def test_only_a_firewall_verification_clears_a_blocking_alarm(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("ROLLBACK_VERIFICATION_FAILED_AFTER_BOOT", op_id=str(op.id), t=ts() + 5)
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        a = await db.scalar(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id))
        await alerts.acknowledge(db, a, "admin", "gesehen, kümmere mich darum")
        assert a.blocks and a.cleared_at is None and (await gate.holder(db, host.id)) is not None   # a note clears nothing
        fw.verify_result = {"verified": False, "problems": ["an unconfirmed Guarded Change value is active"]}
        r = await alerts.verify_and_clear(db, a, "admin", "bitte prüfen, Regel korrigiert")
        assert not r["verified"] and a.cleared_at is None
        fw.verify_result = {"verified": True, "problems": []}
        r = await alerts.verify_and_clear(db, a, "admin", "bitte prüfen, Regel jetzt korrigiert")
        assert r["verified"] and str(a.id) in r["cleared"]
    async with SessionLocal() as db:
        assert await gate.holder(db, host.id) is None


async def test_an_alarm_raised_before_the_verification_but_delivered_after_it_is_cleared_too(respx_mock):
    """R6-04 (soak r6 smoke on test-fw-3): the refused check while the journal was broken raised one more alarm; the
    repair and the successful check followed before the next poll. That alarm must not block afterwards - but an alarm
    raised AFTER the verification still must."""
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("journal_unreadable", op_id=str(op.id), t=ts() + 5)
    await alerts.poll_host(host.id)
    fw.add_alert("journal_unreadable", op_id=str(op.id), t=ts() + 6)      # raised on the firewall, not polled yet
    async with SessionLocal() as db:
        a = await db.scalar(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id))
        r = await alerts.verify_and_clear(db, a, "admin", "Journal wiederhergestellt, bitte prüfen")
        assert r["verified"] and len(r["cleared"]) == 2
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        assert await gate.holder(db, host.id) is None
    fw.add_alert("journal_unreadable", op_id=str(op.id), t=ts() + 7)      # after the verification: blocks again
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        assert (await gate.holder(db, host.id)) is not None


async def test_notifications_once_per_alarm(respx_mock):
    from app.services import notification_checks
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    fw.add_alert("ROLLBACK_EXCEPTION", op_id=str(op.id), t=ts() + 5)
    await alerts.poll_host(host.id)
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        probs = await notification_checks.check_guarded_change_attention(db)
    keys = [k for k in probs if k.startswith("alert:")]
    assert len(keys) == 1                            # notification_dedup keys on it: one notification


# ------------------------------------------------------------------ 3. GUI writes in flight vs. a start

async def _gui_session(host):
    from app.models.gui_access import GuiSession
    from app.models.user import AdminUser
    async with SessionLocal() as db:
        user = await db.scalar(select(AdminUser))
        gs = GuiSession(user_id=user.id, host_id=host.id, slot=1, session_hash="a" * 64,
                        started_at=datetime.now(timezone.utc), last_checked_at=datetime.now(timezone.utc))
        db.add(gs)
        await db.commit()
        return gs.id


async def test_a_start_waits_for_gui_writes_in_flight_and_refuses_if_they_do_not_finish(client, respx_mock, monkeypatch):
    from app.routers.gui_access import WriteCheckRequest, WriteDoneRequest, internal_write_check, internal_write_done
    FakePlugin(respx_mock)
    host = await make_host()
    gs_id = await _gui_session(host)
    async with SessionLocal() as db:
        v = await internal_write_check(WriteCheckRequest(gui_session_id=gs_id, session_hash="a" * 64, method="POST",
                                                         path="/api/firewall/filter/setRule/x"), db)
    assert v["allowed"] and v["write_id"]
    monkeypatch.setattr(service, "GUI_WRITE_WAIT", 1.0)
    prof = await make_profile(host)
    with pytest.raises(Exception) as exc:
        await start(prof)
    assert getattr(exc.value, "status_code", None) == 409
    async with SessionLocal() as db:
        await internal_write_done(WriteDoneRequest(gui_session_id=gs_id, session_hash="a" * 64, write_id=v["write_id"]), db)
    op = await start(prof)
    assert op.holds_lock


async def test_concurrent_gui_writes_never_pass_an_existing_lock(client, respx_mock):
    from app.routers.gui_access import WriteCheckRequest, internal_write_check
    FakePlugin(respx_mock)
    host = await make_host()
    gs_id = await _gui_session(host)
    await start(await make_profile(host))

    async def one(i):
        async with SessionLocal() as db:
            return await internal_write_check(WriteCheckRequest(gui_session_id=gs_id, session_hash="a" * 64, method="POST",
                                                                path=f"/api/firewall/filter/setRule/{i}"), db)
    res = await asyncio.gather(*(one(i) for i in range(25)))
    assert all(not r["allowed"] and r["reason"] == "guarded_change_locked" for r in res)
    async with SessionLocal() as db:
        assert not await db.scalar(select(func.count()).select_from(GuardedChangeGuiWrite))


async def test_a_late_blocking_alarm_also_blocks_the_gui_gateway(client, respx_mock):
    from app.routers.gui_access import WriteCheckRequest, internal_write_check
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await _confirmed_op(fw, host)
    gs_id = await _gui_session(host)
    fw.add_alert("journal_unreadable", op_id=None)
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        v = await internal_write_check(WriteCheckRequest(gui_session_id=gs_id, session_hash="a" * 64, method="POST",
                                                         path="/api/firewall/filter/setRule/x"), db)
    assert not v["allowed"] and v["state"] == "late_alarm"


# ------------------------------------------------------------------ R6-01 (r5 soak, cycle 11)

async def test_no_post_test_is_started_after_the_window_is_over(respx_mock):
    """After a backend outage the engine resumed in `posttest` with the deadline gone and started a test client that
    outlived the operation (soak residue). Now: no probe start, the firewall journal decides."""
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    for _ in range(14):
        async with SessionLocal() as db:
            o = await db.get(GuardedChangeOperation, op.id)
            if o.state == "posttest":
                o.deadline_at = datetime.now(timezone.utc) - timedelta(seconds=10)    # outage longer than the window
                await db.commit()
                break
        await engine.process(op.id)
    fw.ops[str(op.id)].update(state="rolled_back", rollback_reason="deadline", finished_at=ts())
    o = await run(op.id)
    assert fw.calls.count("probestart:post") == 0 and o.outcome == "rolled_back"
    assert any(e["event"] == "posttest_skipped" for e in o.events)


async def test_an_alarm_of_an_operation_the_firewall_no_longer_knows_is_cleared_by_the_firewall_wide_check(respx_mock):
    """R6-02 (live on fw-1): the operation's journal is gone; the per-operation check can never succeed. The firewall-wide
    check (incl. no active marker rule without a confirmed journal) decides instead."""
    import httpx
    fw = FakePlugin(respx_mock)
    host = await make_host()
    await _confirmed_op(fw, host)
    gone = "0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b"
    fw.add_alert("journal_unreadable", op_id=gone)
    await alerts.poll_host(host.id)
    calls = []

    def verify(req):
        op = req.url.params.get("op_id")
        calls.append(op)
        if op:   # what the plugin API really answers for an unknown operation (live on fw-1)
            return httpx.Response(200, json={"status": "refused", "code": "unknown_operation",
                                             "detail": "no such operation on this firewall"})
        return httpx.Response(200, json={"status": "ok", "verified": fw.verify_result["verified"], "alerts_last_seq": 1,
                                         "problems": fw.verify_result["problems"]})
    respx_mock.get(url__regex=r"https://fw1.test/api/guardedchange/service/verify.*").mock(side_effect=verify)
    async with SessionLocal() as db:
        a = await db.scalar(select(GuardedChangeAlert).where(GuardedChangeAlert.host_id == host.id))
        fw.verify_result = {"verified": False, "problems": ["active rule(s) with a Guarded Change marker but without a confirmed journal"]}
        r = await alerts.verify_and_clear(db, a, "admin", "Journal gelöscht, bitte Firewall prüfen")
        assert not r["verified"] and a.cleared_at is None
        fw.verify_result = {"verified": True, "problems": []}
        r = await alerts.verify_and_clear(db, a, "admin", "Markerregel entfernt, bitte Firewall prüfen")
        assert r["verified"] and a.cleared_at is not None and r["firewall"]["fallback"]
    assert calls == [gone, None, gone, None]
