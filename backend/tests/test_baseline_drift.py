"""1.47 A-4 (S3-S6): the nightly comparison of a firewall's configuration baseline with its newest backup, the state it leaves and the alarm.

Everything runs against synthetic backups on the disk of the test and mocked firewalls (nothing is ever asked of one). What matters most: the same deviation
is reported ONCE (not every night), a NEW one is reported again, the old state that it replaces does not say "resolved", a firewall that cannot be judged keeps
its open alarm, and no value, name, mark or secret ever reaches the state table, the alarm or the message."""
import asyncio
import json
import os
import stat
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select, update

from app import main, runtime_settings
from app.database import SessionLocal
from app.models.baseline_drift import BaselineDriftState
from app.models.config_baseline import ConfigBaseline
from app.models.host import OpnsenseHost
from app.models.notification import NotificationChannel, NotificationMute, NotificationProblem
from app.services import baseline_severity
from app.services import (backup_schedule_service, backup_store, baseline_compare, baseline_drift_service as bd, baseline_service, notification_delivery,
                          notification_mute_service, notification_secret_store, notification_service)
from app.services import baseline_severity as sev
from tests.test_baseline_compare import PW_A, PW_B, cfg
from tests.test_notifications import _create_host

NTFY = "https://ntfy.baseline.test/"


@pytest.fixture(autouse=True)
def _firewalls_answer(respx_mock):
    """Adding a firewall asks it for its CARP state."""
    respx_mock.get(url__regex=r"https://fw[^/]*\.test/api/diagnostics/interface/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


@pytest.fixture
def only_baseline(monkeypatch):
    monkeypatch.setattr(notification_service, "_CHECKS", [c for c in notification_service._CHECKS if c[0] == "baseline_drift"])


@pytest_asyncio.fixture
async def ntfy(respx_mock):
    async with SessionLocal() as db:
        db.add(NotificationChannel(id=uuid.uuid4(), name="ops", channel_type="ntfy", enabled=True,
                                   config={"server_url": "https://ntfy.baseline.test", "topic": "alerts", "priority": 4}, secret_set=False))
        await db.commit()
    return respx_mock.post(NTFY).mock(return_value=httpx.Response(200, json={"id": "x"}))


def _sent(route) -> list[dict]:
    return [httpx.Response(200, content=c.request.content).json() for c in route.calls]


async def _host(client, name, cluster=None) -> uuid.UUID:
    return uuid.UUID((await _create_host(client, name, f"https://{name}.test", cluster))["id"])


def _snap(host_id, xml) -> str:
    return backup_store.save_snapshot(host_id, xml)


async def _baseline(host_id, snap, by="alice") -> ConfigBaseline:
    async with SessionLocal() as db:
        return await baseline_service.set_baseline(db, await db.get(OpnsenseHost, host_id), snap, by)


async def _run(**kw):
    async with SessionLocal() as db:
        return await bd.run_due(db, **kw)


async def _state(host_id) -> BaselineDriftState:
    async with SessionLocal() as db:
        row = await db.get(BaselineDriftState, host_id)
        assert row is not None
        return row


async def _cycle():
    async with SessionLocal() as db:
        return await notification_service.run_notification_checks(db)


async def _problems(status=None) -> list[NotificationProblem]:
    async with SessionLocal() as db:
        query = select(NotificationProblem).where(NotificationProblem.problem_type == "baseline_drift").order_by(NotificationProblem.first_detected_at)
        if status:
            query = query.where(NotificationProblem.status == status)
        return list((await db.scalars(query)).all())


async def _setup(client, name="fw-b1", **kw):
    """A firewall with a baseline (the quiet configuration) and the host id."""
    host_id = await _host(client, name, kw.get("cluster"))
    snap = _snap(host_id, cfg(**kw.get("base", {})))
    await _baseline(host_id, snap)
    return host_id, snap


# ── the state ───────────────────────────────────────────────────────────────────────────────────────────────────

async def test_a_firewall_without_a_baseline_is_no_baseline_and_raises_nothing(client, only_baseline, ntfy):
    host_id = await _host(client, "fw-nb")
    _snap(host_id, cfg())
    await _run()
    state = await _state(host_id)
    assert state.state == bd.NO_BASELINE and state.generation == 0 and state.sections == [] and state.baseline_id is None
    await _cycle()
    assert await _problems() == [] and len(ntfy.calls) == 0


async def test_a_quiet_night_is_clean_and_nothing_is_recomputed_while_nothing_changed(client, monkeypatch):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(ts=1700009999.5))                 # only the stamps differ
    calls = []
    real = baseline_compare.compare
    monkeypatch.setattr(baseline_compare, "compare", lambda *a, **k: calls.append(1) or real(*a, **k))
    result = await _run()
    state = await _state(host_id)
    assert state.state == bd.CLEAN and state.sections == [] and state.severity is None and result["compared"] == 1 and len(calls) == 1
    assert state.compared_at is not None and state.ruleset_version == sev.RULESET_VERSION and state.sync_source is False
    await _run()
    await _run()
    assert len(calls) == 1                               # the same newest backup, the same baseline, the same rules: no new work
    _snap(host_id, cfg(ts=1700019999.5))
    await _run()
    assert len(calls) == 2                               # a newer backup is compared


async def test_other_rules_of_the_comparison_recompute_every_firewall_once(client, monkeypatch):
    host_id, _ = await _setup(client)
    await _run()
    async with SessionLocal() as db:
        await db.execute(update(BaselineDriftState).values(ruleset_version=0))
        await db.commit()
    calls = []
    real = baseline_compare.compare
    monkeypatch.setattr(baseline_compare, "compare", lambda *a, **k: calls.append(1) or real(*a, **k))
    await _run()
    assert len(calls) == 1 and (await _state(host_id)).ruleset_version == sev.RULESET_VERSION


async def test_a_hand_change_is_drift_with_the_right_area_and_level(client):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block", alias_ip="203.0.113.9"))
    await _run()
    state = await _state(host_id)
    assert state.state == bd.DRIFT and state.severity == "high" and state.generation == 1 and state.fingerprint
    by_area = {s["area"]: s for s in state.sections}
    assert set(by_area) == {"rules", "aliases"} and by_area["rules"]["severity"] == "high" and by_area["aliases"]["severity"] == "medium"
    assert by_area["rules"]["changed"] == 1 and by_area["rules"]["paths"] == ["OPNsense/Firewall/Filter/rules/rule/action"]
    assert state.section_fps == {"rules": by_area["rules"]["fp"], "aliases": by_area["aliases"]["fp"]}


# ── the alarm: one per firewall and state ───────────────────────────────────────────────────────────────────────

async def test_the_same_deviation_is_reported_once_not_every_night(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 1
    message = _sent(ntfy)[0]
    assert message["title"] == "OPNexus: Deviation from the configuration baseline" and "fw-b1 deviates from its baseline" in message["message"]
    assert "Firewall rules (high, 1 changed)" in message["message"] and "approved" in message["message"] and "alice" in message["message"]
    for night in range(3):                                # the next nights: the same hand change in every backup, only the stamps differ
        _snap(host_id, cfg(rule_action="block", ts=1700100000.0 + night * 1000))
        await _run()
        await _cycle()
    assert len(ntfy.calls) == 1 and (await _state(host_id)).generation == 1
    assert [p.dedup_key for p in await _problems("open")] == [f"{host_id}|g1"]


async def test_a_deviation_that_only_shrinks_is_silent_a_new_one_is_reported_again_and_the_old_state_says_no_resolved(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block", alias_ip="203.0.113.9"))
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 1
    _snap(host_id, cfg(rule_action="block"))              # the alias is back: smaller, nothing new
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 1 and (await _state(host_id)).generation == 1
    assert [s["area"] for s in (await _problems("open"))[0].context["sections"]] == ["rules"]      # the open alarm now names only what is left
    _snap(host_id, cfg(rule_action="block", users_extra="<user><uid>10</uid><name>anna</name><password>" + PW_B + "</password></user>"))
    await _run()
    await _cycle()
    assert (await _state(host_id)).generation == 2
    sent = _sent(ntfy)
    assert len(sent) == 2 and not sent[1]["title"].endswith("resolved")      # the new state replaced the old one: no "resolved" for the old
    assert "Users and groups (high, 1 added)" in sent[1]["message"]
    open_now, all_rows = await _problems("open"), await _problems()
    assert [p.dedup_key for p in open_now] == [f"{host_id}|g2"] and len(all_rows) == 2
    old = next(p for p in all_rows if p.dedup_key.endswith("|g1"))
    assert old.status == "resolved" and old.resolved_notified_at is not None


async def test_when_the_deviation_is_gone_the_alarm_says_fixed(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    _snap(host_id, cfg(ts=1700555555.5))                  # put back by hand
    await _run()
    await _cycle()
    sent = _sent(ntfy)
    assert len(sent) == 2 and sent[1]["title"] == "OPNexus: Deviation from the configuration baseline resolved"
    assert "no longer shows the deviation" in sent[1]["message"] and (await _state(host_id)).state == bd.CLEAN
    _snap(host_id, cfg(rule_action="block"))              # the same change once more later is a NEW alarm, not silence
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 3 and (await _state(host_id)).generation == 2


async def test_a_new_baseline_closes_the_alarm_with_the_reason_rebaselined(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    newest = _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    await _baseline(host_id, newest, by="bob")             # accepted as the new reference
    await _run()
    await _cycle()
    sent = _sent(ntfy)
    assert len(sent) == 2 and sent[1]["title"].endswith("resolved") and "A new baseline was approved" in sent[1]["message"]
    assert (await _state(host_id)).state == bd.CLEAN


async def test_ending_the_baseline_closes_the_alarm_with_the_reason_baseline_ended(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    async with SessionLocal() as db:
        await baseline_service.deactivate(db, await db.get(OpnsenseHost, host_id), "bob")
    await _run()
    await _cycle()
    assert "baseline was ended" in _sent(ntfy)[1]["message"] and (await _state(host_id)).state == bd.NO_BASELINE


async def test_a_removed_firewall_ends_the_alarm_with_host_removed(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    async with SessionLocal() as db:
        await db.delete(await db.get(OpnsenseHost, host_id))
        await db.commit()
    await _cycle()
    assert "removed from OPNexus" in _sent(ntfy)[1]["message"]


async def test_the_alarm_level_decides_what_raises_an_alarm_and_the_page_still_shows_the_rest(client, only_baseline, ntfy, monkeypatch):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(alias_ip="203.0.113.9"))            # medium
    monkeypatch.setitem(runtime_settings._cache, "baseline_alarm_min_level", 3)
    await _run()
    await _cycle()
    state = await _state(host_id)
    assert state.state == bd.DRIFT and state.severity == "medium" and state.generation == 0 and len(ntfy.calls) == 0     # below the level: shown, no alarm
    monkeypatch.setitem(runtime_settings._cache, "baseline_alarm_min_level", 2)
    _snap(host_id, cfg(alias_ip="203.0.113.9", ts=1700222222.5))
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 1 and (await _state(host_id)).generation == 1
    monkeypatch.setitem(runtime_settings._cache, "baseline_alarm_min_level", 1)
    _snap(host_id, cfg(alias_ip="203.0.113.9", rule_descr="allow the web"))   # a description: low, new area
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 2 and (await _state(host_id)).generation == 2


async def test_the_alarm_can_be_switched_off_and_leaves_an_open_one_alone(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    resp = await client.put("/api/notifications/settings", json={"baseline_drift_enabled": False})
    assert resp.status_code == 200 and resp.json()["baseline_drift_enabled"] is False
    _snap(host_id, cfg(rule_action="reject"))
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 1 and [p.dedup_key for p in await _problems("open")] == [f"{host_id}|g1"]      # nothing new, nothing resolved
    assert (await client.get("/api/notifications/settings")).json()["baseline_drift_enabled"] is False


async def test_the_switch_is_on_by_default(client):
    assert (await client.get("/api/notifications/settings")).json()["baseline_drift_enabled"] is True


# ── mute and acknowledge (1.46) work for this type ─────────────────────────────────────────────────────────────

async def test_a_muted_firewall_gets_no_message_and_a_new_state_after_an_acknowledgement_is_a_new_problem(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    assert notification_mute_service.may_be_muted("baseline_drift")
    assert (await client.post("/api/notifications/mutes", json={"host_id": str(host_id), "hours": 2, "problem_types": [], "reason": "maintenance"})).status_code == 201
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 0                                          # still listed, marked muted, no message
    listed = (await client.get("/api/notifications/problems")).json()
    assert len(listed) == 1 and listed[0]["muted_until"] is not None and listed[0]["problem_type"] == "baseline_drift"
    async with SessionLocal() as db:
        await db.execute(NotificationMute.__table__.delete())
        await db.commit()
    await _cycle()
    assert len(ntfy.calls) == 1                                          # the first message, once the mute is gone
    pid = (await client.get("/api/notifications/problems")).json()[0]["id"]
    assert (await client.post(f"/api/notifications/problems/{pid}/ack", json={"note": "on it"})).status_code == 200
    _snap(host_id, cfg(rule_action="block", alias_ip="203.0.113.9"))      # a new deviation: "I am on it" was for the old state
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 2 and (await _problems("open"))[0].acknowledged_at is None


# ── what cannot be judged ───────────────────────────────────────────────────────────────────────────────────────

async def test_a_missing_or_changed_baseline_file_is_a_deviation_of_its_own_level_high(client, only_baseline, ntfy):
    host_id, snap = await _setup(client)
    _snap(host_id, cfg())
    await _run()
    assert (await _state(host_id)).state == bd.CLEAN
    backup_store.delete_snapshot(host_id, snap)
    await _run()
    state = await _state(host_id)
    assert state.state == bd.INTEGRITY and state.code == "missing" and state.severity == "high" and state.generation == 1
    await _cycle()
    sent = _sent(ntfy)
    assert len(sent) == 1 and "baseline file of this firewall is missing" in sent[0]["message"]
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 1 and (await _state(host_id)).generation == 1      # not again every run
    # the file is back but not the same
    path = backup_store._host_dir(host_id) / snap
    path.write_bytes(cfg(rule_action="block"))
    await _run()
    state = await _state(host_id)
    assert state.state == bd.INTEGRITY and state.code == "hash_mismatch" and state.generation == 2
    await _cycle()
    assert len(ntfy.calls) == 2 and "checksum" in _sent(ntfy)[1]["message"]


async def test_a_baseline_that_cannot_be_parsed_is_an_integrity_problem_not_an_error(client):
    host_id, snap = await _setup(client)
    garbage = b"<html>not a configuration</html>"
    path = backup_store._host_dir(host_id) / snap
    path.write_bytes(garbage)
    async with SessionLocal() as db:
        await db.execute(update(ConfigBaseline).values(sha256=__import__("hashlib").sha256(garbage).hexdigest()))
        await db.commit()
    _snap(host_id, cfg())
    await _run()
    state = await _state(host_id)
    assert state.state == bd.INTEGRITY and state.code == "invalid"


async def test_an_unreadable_newest_backup_is_an_error_and_keeps_an_open_alarm_without_a_resolved_message(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    assert len(ntfy.calls) == 1
    _snap(host_id, b"<html>oops</html>")
    await _run()
    state = await _state(host_id)
    assert state.state == bd.ERROR and state.code == "newest_invalid"
    await _cycle()
    await _cycle()
    assert len(ntfy.calls) == 1 and [p.status for p in await _problems()] == ["open"]


async def test_a_backup_that_is_too_old_is_stale_and_leaves_the_alarm_to_the_backup_alarm(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    newest = _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    old = (datetime.now(timezone.utc) - timedelta(hours=100)).timestamp()
    for path in backup_store._host_dir(host_id).glob("*.xml"):                 # every file: the baseline's own file is a backup as well and would be the newest
        os.utime(path, (old, old))
    assert newest
    await _run()
    assert (await _state(host_id)).state == bd.STALE
    await _cycle()
    assert len(ntfy.calls) == 1 and [p.status for p in await _problems()] == ["open"]
    async with SessionLocal() as db:                       # scheduled backups switched off: age says nothing, the newest one is compared
        (await backup_schedule_service.get_settings(db)).scheduled_enabled = False
        await db.commit()
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT


async def test_a_firewall_that_is_off_in_opnexus_is_disabled_and_keeps_its_alarm(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, host_id)).enabled = False
        await db.commit()
    await _run()
    assert (await _state(host_id)).state == bd.DISABLED
    await _cycle()
    assert len(ntfy.calls) == 1 and [p.status for p in await _problems()] == ["open"]
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, host_id)).enabled = True
        await db.commit()
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT


async def test_one_failing_firewall_does_not_stop_the_others(client, monkeypatch):
    first, _ = await _setup(client, "fw-a1")
    second, _ = await _setup(client, "fw-a2")
    _snap(first, cfg(rule_action="block"))
    _snap(second, cfg(rule_action="block"))
    real = baseline_compare.compare
    seen = []

    def flaky(base, new, key, *a, **k):
        seen.append(1)
        if len(seen) == 1:
            raise RuntimeError("boom")
        return real(base, new, key, *a, **k)
    monkeypatch.setattr(baseline_compare, "compare", flaky)
    result = await _run()
    states = {s.state for s in [await _state(first), await _state(second)]}
    assert states == {bd.ERROR, bd.DRIFT} and result["errors"] == 1 and result["compared"] == 1
    errored = next(s for s in [await _state(first), await _state(second)] if s.state == bd.ERROR)
    assert errored.code == "internal"
    monkeypatch.setattr(baseline_compare, "compare", real)
    await _run()                                           # an internal error is tried again
    assert {(await _state(first)).state, (await _state(second)).state} == {bd.DRIFT}


async def test_the_run_budget_is_checked_before_each_firewall_and_the_rest_waits_for_the_next_run(client, monkeypatch):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    monkeypatch.setattr(bd, "BASELINE_RUN_BUDGET", -1.0)
    result = await _run()
    assert result["skipped"] == 1 and result["compared"] == 0
    async with SessionLocal() as db:
        assert await db.get(BaselineDriftState, host_id) is None or (await db.get(BaselineDriftState, host_id)).compared_snapshot_id is None
    monkeypatch.setattr(bd, "BASELINE_RUN_BUDGET", 120.0)
    assert (await _run())["compared"] == 1 and (await _state(host_id)).state == bd.DRIFT


# ── HA pairs ────────────────────────────────────────────────────────────────────────────────────────────────────

async def _pair(client, source_on_a=True, source_on_b=False):
    a, _ = await _setup(client, "fw-ha-a", cluster="ha1", base={"sync_to": "192.0.2.2" if source_on_a else ""})
    b, _ = await _setup(client, "fw-ha-b", cluster="ha1", base={"sync_to": "192.0.2.1" if source_on_b else ""})
    return a, b


async def test_the_same_deviation_on_both_nodes_counts_on_the_sync_source_only(client, only_baseline, ntfy):
    a, b = await _pair(client)
    for host_id, sync in ((a, "192.0.2.2"), (b, "")):
        _snap(host_id, cfg(rule_action="block", sync_to=sync))
    await _run()
    sa, sb = await _state(a), await _state(b)
    assert sa.sync_source is True and sb.sync_source is False
    assert not any(s["via_sync"] for s in sa.sections) and all(s["via_sync"] and s["partner_equal"] for s in sb.sections)
    assert sa.severity == "high" and sb.severity is None and sa.ha == {"partner": "fw-ha-b"}
    await _cycle()
    sent = _sent(ntfy)
    assert len(sent) == 1 and "fw-ha-a deviates" in sent[0]["message"] and "Also on fw-ha-b (via HA sync)" in sent[0]["message"]


async def test_without_a_recognisable_source_both_nodes_alarm_with_a_hint(client, only_baseline, ntfy):
    a, b = await _pair(client, source_on_a=False)
    for host_id in (a, b):
        _snap(host_id, cfg(rule_action="block"))
    await _run()
    await _cycle()
    messages = sorted(m["message"] for m in _sent(ntfy))
    assert len(messages) == 2 and all("The same on fw-ha-" in m for m in messages)


async def test_a_difference_between_the_nodes_is_no_sync_and_a_partner_without_a_comparison_gives_no_rule(client, only_baseline, ntfy):
    a, b = await _pair(client)
    _snap(a, cfg(rule_action="block", sync_to="192.0.2.2"))
    _snap(b, cfg(rule_action="reject"))                    # a different change: a different fingerprint
    await _run()
    assert not any(s["via_sync"] or s["partner_equal"] for s in (await _state(b)).sections)
    await _cycle()
    assert len(ntfy.calls) == 2
    async with SessionLocal() as db:                       # the partner was never compared (its state is gone): the sync rule does not apply
        await db.delete(await db.get(BaselineDriftState, a))
        await db.commit()
    _snap(b, cfg(rule_action="block", ts=1700333333.5))
    await _run(only={b})
    assert not any(s["via_sync"] for s in (await _state(b)).sections)


async def test_a_partner_compared_later_still_marks_the_receiver(client, only_baseline):
    a, b = await _pair(client)
    _snap(b, cfg(rule_action="block"))
    await _run(only={b})                                    # the receiver is compared first, the source is not known yet
    assert not any(s["via_sync"] for s in (await _state(b)).sections)
    _snap(a, cfg(rule_action="block", sync_to="192.0.2.2"))
    await _run()                                            # now the HA step sees both
    assert all(s["via_sync"] for s in (await _state(b)).sections)


# ── what is stored and sent ─────────────────────────────────────────────────────────────────────────────────────

async def test_no_value_name_mark_or_secret_reaches_the_state_the_alarm_the_message_or_the_log(client, only_baseline, ntfy, caplog):
    caplog.set_level("DEBUG")
    host_id, _ = await _setup(client)
    users = ('<user><uid>10</uid><name>anna</name><descr>geheimprojekt</descr><password>' + PW_B + '</password></user>')
    hosts = '<host uuid="h-1"><hostname>geheimhost</hostname><server>192.0.2.77</server></host>'
    _snap(host_id, cfg(pw=PW_B, users_extra=users, unbound_hosts=hosts, rule_descr="geheimprojekt", alias_ip="203.0.113.99"))
    await _run()
    await _cycle()
    state = await _state(host_id)
    problem = (await _problems("open"))[0]
    texts = [json.dumps(state.sections), json.dumps(state.section_fps), str(state.fingerprint), json.dumps(problem.context), json.dumps(_sent(ntfy)), caplog.text]
    async with SessionLocal() as db:
        row = (await db.execute(__import__("sqlalchemy").text("SELECT * FROM baseline_drift_state"))).mappings().one()
    texts.append(json.dumps({k: str(v) for k, v in row.items()}))
    subject, body = notification_delivery.render_message(problem, "opened", "de")
    texts += [subject, body]
    for text in texts:
        for word in ("anna", "geheimprojekt", "geheimhost", "192.0.2.77", "203.0.113.99", PW_A, PW_B, "‹", "h-1"):
            assert word not in text, (word, text[:200])
    assert "Benutzer und Gruppen" in body and "weicht von seiner Basislinie ab" in body        # the German text exists too


async def test_the_fixed_key_is_a_private_file_created_once_and_never_in_the_database(client):
    notification_secret_store.delete_secret(bd.KEY_NAME)
    key = bd.fingerprint_key()
    assert len(key) >= 32 and bd.fingerprint_key() == key
    path = notification_secret_store._path(bd.KEY_NAME)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(pw=PW_B))
    await _run()
    async with SessionLocal() as db:
        dump = json.dumps({k: str(v) for k, v in (await db.execute(__import__("sqlalchemy").text("SELECT * FROM baseline_drift_state"))).mappings().one().items()})
    assert key.decode() not in dump


# ── the loop ────────────────────────────────────────────────────────────────────────────────────────────────────

async def test_the_comparison_runs_right_after_the_backups_in_the_same_loop_and_a_failure_of_either_does_not_stop_the_other(monkeypatch):
    order = []

    async def backups(db, **kw):
        order.append("backups")
        raise RuntimeError("the backups failed")

    async def compare(db, **kw):
        order.append("compare")
        raise RuntimeError("the comparison failed")

    class Gate:
        def __init__(self):
            self.left = 1

        async def checkpoint(self):
            if self.left <= 0:
                from app import leader
                raise leader.LeadershipLost()
            self.left -= 1

    async def no_sleep(_seconds):
        return None
    from app import leader
    monkeypatch.setattr(backup_schedule_service, "run_due", backups)
    monkeypatch.setattr(bd, "run_due", compare)
    monkeypatch.setattr(main.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(leader, "gate", Gate())
    with pytest.raises(leader.LeadershipLost):
        await asyncio.wait_for(main._backup_poll_loop(), 10)
    assert order == ["backups", "compare"]                 # the comparison still ran after the backups failed, and its own failure ended nothing


async def test_the_step_logs_what_it_did_and_survives_an_exception(monkeypatch, caplog):
    async def boom(db, **kw):
        raise RuntimeError("x")
    monkeypatch.setattr(bd, "run_due", boom)
    await main._baseline_compare_step()
    assert "Baseline comparison failed" in caplog.text


def test_the_alarm_type_is_known_everywhere_the_others_are():
    from app.schemas.notification import NotificationSettingsRead, ProblemType
    assert "baseline_drift" in ProblemType.__args__
    assert "baseline_drift" in {t for t, _flag, _fn in notification_service._CHECKS}
    assert "baseline_drift_enabled" in NotificationSettingsRead.model_fields


# ── the alarm follows the state (1.47 live test B, finding 9) ───────────────────────────────────────────────────

async def test_compare_now_opens_the_alarm_right_away_without_waiting_for_the_notification_loop(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    assert (await client.post(f"/api/hosts/{host_id}/baseline/compare")).json()["state"]["state"] == "drift"
    assert [p.dedup_key for p in await _problems("open")] == [f"{host_id}|g1"]       # no _cycle(): the alarm followed the state itself
    assert len(ntfy.calls) == 1
    _snap(host_id, cfg())                                    # the hand change is undone: the alarm closes just as promptly
    assert (await client.post(f"/api/hosts/{host_id}/baseline/compare")).json()["state"]["state"] == "clean"
    assert await _problems("open") == [] and len(await _problems("resolved")) == 1


async def test_setting_and_ending_a_baseline_keeps_the_alarm_in_step_with_the_state(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await client.post(f"/api/hosts/{host_id}/baseline/compare")
    assert len(await _problems("open")) == 1
    assert (await client.delete(f"/api/hosts/{host_id}/baseline")).status_code == 200
    assert await _problems("open") == []                     # the baseline ended: the alarm closed with the state, not a minute later


async def test_the_nightly_step_opens_the_alarm_after_the_comparison_wrote_the_state(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await main._baseline_compare_step()
    assert (await _state(host_id)).state == bd.DRIFT
    assert len(await _problems("open")) == 1 and len(ntfy.calls) == 1


async def test_a_quiet_step_does_not_run_the_alarm_check(client, monkeypatch):
    host_id, _ = await _setup(client)
    calls = []

    async def alarm():
        calls.append(1)
    monkeypatch.setattr(bd, "check_alarm_now", alarm)
    await main._baseline_compare_step()                      # the first run compares the new baseline (state written): the alarm check follows
    first = len(calls)
    await main._baseline_compare_step()                      # nothing changed since: nothing compared, nothing to follow
    assert first == 1 and len(calls) == 1


async def test_two_runs_at_the_same_time_open_the_problem_once(client, only_baseline, ntfy):
    host_id, _ = await _setup(client)
    _snap(host_id, cfg(rule_action="block"))
    await _run()
    await asyncio.gather(_cycle(), _cycle(), bd.check_alarm_now())
    assert len(await _problems()) == 1 and len(ntfy.calls) == 1


async def test_a_failing_alarm_check_after_a_comparison_never_fails_the_answer(client, monkeypatch):
    host_id, _ = await _setup(client)

    async def boom(db, only=None):
        raise RuntimeError("x")
    monkeypatch.setattr(notification_service, "run_notification_checks", boom)
    _snap(host_id, cfg(rule_action="block"))
    assert (await client.post(f"/api/hosts/{host_id}/baseline/compare")).status_code == 200
