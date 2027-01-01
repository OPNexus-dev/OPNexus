"""Guarded Change, the independent review before 1.48 (REVIEW.md: H1, H2, M1, M3, M4, M5, M9, M13, L4, L6, L7 and the
"experimental" switch). Every test here failed before its fix."""
import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.guarded_change import GuardedChangeOperation, GuardedChangeRollout
from app.services.guarded_change import engine, service
from tests.test_r29c_gaps import _role_account
from tests.test_guarded_change import FakePlugin, make_host, make_profile, run, start

RULE = {"op": "add", "rule": {"action": "pass", "interface": "wan", "protocol": "any"}}
U = "11111111-2222-3333-4444-555555555555"


async def ops_of():
    async with SessionLocal() as db:
        return list((await db.scalars(select(GuardedChangeOperation).order_by(GuardedChangeOperation.created_at,
                                                                             GuardedChangeOperation.rollout_step))).all())


# ------------------------------------------------------------------ H1: an unknown change type is refused everywhere

UNKNOWN = [{**RULE, "type": "x"}, {**RULE, "type": ""}, {**RULE, "type": "Rule"}, {**RULE, "type": ["vip"]},
           {"type": "x", "op": "delete", "uuid": U},
           {"type": "changeset", "op": "apply", "parts": [{**RULE, "type": "x"}, {"op": "delete", "uuid": U}]}]


@pytest.mark.parametrize("change", UNKNOWN, ids=["x", "empty", "case", "list", "delete", "set-part"])
def test_an_unknown_change_type_is_refused(change):
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as e:
        service.validate_change(change)
    assert e.value.status_code == 400 or e.value.status_code == 422


def test_rule_type_may_be_missing_or_named():
    assert service.validate_change(RULE) == service.validate_change({**RULE, "type": "rule"})


async def test_an_unknown_type_cannot_skip_the_area_right_or_the_managed_rule_check(client, respx_mock, monkeypatch):
    import app.routers.guarded_change as router

    async def managed(db, host_id):
        return {U: "r"}
    monkeypatch.setattr(router, "_managed_rules", managed)
    FakePlugin(respx_mock)
    host = await make_host()
    prof = await make_profile(host)
    low = await _role_account(client, "gc-only", ["guarded_change.read", "guarded_change.write", "guarded_change.operate"])
    url = f"/api/guarded-change/hosts/{host.id}/operations"
    for change in UNKNOWN:
        for c in (low, client):
            r = await c.post(url, json={"profile_id": str(prof.id), "change": change})
            assert r.status_code in (400, 403, 422), (change, r.text)
            r = await c.post("/api/guarded-change/rollouts", json={"steps": [{"profile_id": str(prof.id), "change": change}]})
            assert r.status_code in (400, 403, 422), (change, r.text)
        r = await client.post(f"/api/guarded-change/hosts/{host.id}/preview", json={"profile_id": str(prof.id), "change": change})
        assert r.status_code in (400, 422), (change, r.text)
    # a delete of a rule OPNexus manages stays refused however the type is spelled
    for change in ({"op": "delete", "uuid": U}, {"type": "rule", "op": "delete", "uuid": U}):
        r = await client.post(url, json={"profile_id": str(prof.id), "change": change})
        assert r.status_code == 422 and "verwaltet OPNexus" in r.text, r.text
    assert await ops_of() == []


def test_every_type_the_validation_accepts_has_an_area_right():
    from app.routers.guarded_change import AREA_RIGHT
    assert set(AREA_RIGHT) == {"rule", *service.TYPE_VALIDATORS}


def test_a_type_without_an_area_right_is_refused():
    from fastapi import HTTPException
    from app.routers.guarded_change import _require_area_rights

    class Req:
        class state:
            permissions = frozenset({"policy.deploy", "hosts.operate", "vpn.deploy"})
    with pytest.raises(HTTPException) as e:
        _require_area_rights(Req, {"type": "something_new"})
    assert e.value.status_code == 403


# ------------------------------------------------------------------ H2: a linked rollout starts on all firewalls or on none

async def _pair(respx_mock):
    fw1, fw2 = FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    return fw1, fw2, await make_profile(h1), await make_profile(h2)


async def _rollout(steps, mode="linked", key=None, actor="tester"):
    async with SessionLocal() as db:
        return await service.create_rollout(db, name="r", steps=steps, actor=actor, request_key=key, mode=mode)


async def rollouts():
    async with SessionLocal() as db:
        return list((await db.scalars(select(GuardedChangeRollout))).all())


def _steps(p1, p2):
    return [{"profile_id": str(p1.id), "change": RULE}, {"profile_id": str(p2.id), "change": RULE}]


@pytest.mark.parametrize("busy", ["first", "second"])
@pytest.mark.usefixtures("gc_experimental")
async def test_a_busy_partner_refuses_the_whole_linked_rollout(respx_mock, busy):
    from fastapi import HTTPException
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    await start(p1 if busy == "first" else p2)
    with pytest.raises(HTTPException) as e:
        await _rollout(_steps(p1, p2))
    assert e.value.status_code == 409
    assert [o for o in await ops_of() if o.rollout_id] == [] and await rollouts() == []
    assert len(await ops_of()) == 1                      # only the operation that was already there


@pytest.mark.usefixtures("gc_experimental")
async def test_nothing_of_a_linked_rollout_is_visible_before_all_of_it_is(respx_mock, monkeypatch):
    """The engine of another moment (or process) never sees operation 1 without operation 2."""
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    seen = []
    original = service._claim_firewall

    async def spy(db, host):
        seen.append(len(await ops_of()))                 # another session: committed rows only
        await original(db, host)
    monkeypatch.setattr(service, "_claim_firewall", spy)
    await _rollout(_steps(p1, p2))
    assert seen == [0, 0]
    assert len(await ops_of()) == 2


@pytest.mark.usefixtures("gc_experimental")
async def test_a_linked_operation_without_its_partner_never_applies(respx_mock):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    ro = await _rollout(_steps(p1, p2))
    first, second = await ops_of()
    async with SessionLocal() as db:                     # the partner row is gone (or was never written)
        await db.delete(await db.get(GuardedChangeOperation, second.id))
        await db.commit()
    for _ in range(12):
        await engine.process(first.id)
    async with SessionLocal() as db:
        op = await db.get(GuardedChangeOperation, first.id)
    assert op.state == "linked_armed" and "apply" not in fw1.calls, (op.state, fw1.calls)
    async with SessionLocal() as db:                     # the window runs short: gives up, nothing applied
        o = await db.get(GuardedChangeOperation, first.id)
        o.deadline_at = datetime.now(timezone.utc) + timedelta(seconds=40)
        await db.commit()
    op = await run(first.id)
    assert op.state == "done" and op.change_state == "not_applied" and "apply" not in fw1.calls, (op.state, op.message)
    assert [r.status for r in await rollouts()] == ["stopped"]


@pytest.mark.usefixtures("gc_experimental")
async def test_a_repeated_linked_start_returns_the_same_rollout_to_the_same_person_only(respx_mock):
    from fastapi import HTTPException
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    a = await _rollout(_steps(p1, p2), key="k1")
    b = await _rollout(_steps(p1, p2), key="k1")
    assert a.id == b.id and len(await ops_of()) == 2
    with pytest.raises(HTTPException):
        await _rollout(_steps(p1, p2), key="k1", actor="someone else")


# ------------------------------------------------------------------ L6: the next step of a sequential rollout

async def test_a_crash_while_the_next_step_is_created_does_not_leave_the_rollout_hanging(respx_mock, monkeypatch):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    ro = await _rollout(_steps(p1, p2), mode="sequential", actor="admin")
    original = service._add_operation

    class Died(BaseException):                           # not an Exception: like a process that dies here
        pass

    def crash(*a, **kw):
        raise Died()
    monkeypatch.setattr(service, "_add_operation", crash)
    first = (await ops_of())[0]
    with pytest.raises(Died):
        await run(first.id)
    monkeypatch.setattr(service, "_add_operation", original)
    await engine.tick()                                  # the restarted engine
    ops = await ops_of()
    assert [o.rollout_step for o in ops] == [0, 1], [(o.rollout_step, o.state) for o in ops]


# ------------------------------------------------------------------ M4: one lost answer while waiting for the partner

from tests.test_guarded_change_b54 import CARP_CH  # noqa: E402


async def _until(state, limit=60):
    for _ in range(limit):
        for o in await ops_of():
            await engine.process(o.id)
        found = [o for o in await ops_of() if o.state == state]
        if found:
            return found[0]
    raise AssertionError([(o.host_name, o.state, o.message) for o in await ops_of()])


@pytest.mark.usefixtures("gc_experimental")
async def test_one_lost_status_answer_in_linked_wait_does_not_roll_back_the_pair(respx_mock):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    await _rollout([{"profile_id": str(p1.id), "change": CARP_CH}, {"profile_id": str(p2.id), "change": CARP_CH}])
    o = await _until("linked_wait")
    fw = fw1 if o.host_name == "fw1" else fw2
    fw.timeout_on.add("status")
    await engine.process(o.id)                           # the answer is lost
    await engine.process(o.id)                           # reconciled from the firewall's journal
    async with SessionLocal() as db:
        now_ = await db.get(GuardedChangeOperation, o.id)
    assert now_.state == "linked_wait", (now_.state, now_.intended_outcome, now_.message)
    assert now_.events[-1]["event"] != "linked_carp_ok"  # the CARP dwell starts again
    assert "abort" not in fw1.calls + fw2.calls


@pytest.mark.usefixtures("gc_experimental")
async def test_a_lost_arm_answer_in_a_linked_rollout_still_waits_for_the_partner(respx_mock):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    await _rollout(_steps(p1, p2))
    first, second = await ops_of()
    fw1.timeout_on.add("arm")
    for _ in range(12):                                  # only firewall 1 moves; its partner has not armed
        await engine.process(first.id)
    assert "apply" not in fw1.calls, fw1.calls
    async with SessionLocal() as db:
        assert (await db.get(GuardedChangeOperation, first.id)).state == "linked_armed"


# ------------------------------------------------------------------ M3: a slow firewall holds back nobody else

async def test_a_slow_firewall_does_not_hold_back_the_others(respx_mock, monkeypatch):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    a, b = await start(p1), await start(p2)
    release, started = asyncio.Event(), []
    original = engine.process

    async def slow(op_id):
        started.append(op_id)
        if op_id == a.id:
            await release.wait()
        await original(op_id)
    monkeypatch.setattr(engine, "process", slow)

    async def state(op):
        async with SessionLocal() as db:
            return (await db.get(GuardedChangeOperation, op.id)).state
    try:
        for _ in range(40):
            await asyncio.wait_for(engine.tick(wait=False), 10)
            await asyncio.sleep(0.1)
            if await state(b) == "done":
                break
        assert await state(b) == "done" and await state(a) == "queued"
        assert started.count(a.id) == 1                  # one step at a time for the slow one
    finally:
        release.set()
        await asyncio.wait_for(engine.tick(), 10)
    assert await state(a) != "queued"


async def test_the_loop_takes_its_running_steps_with_it_when_it_ends(respx_mock, monkeypatch):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    a = await start(p1)
    entered, cancelled = asyncio.Event(), []

    async def hangs(op_id):
        entered.set()
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.append(op_id)
            raise
    monkeypatch.setattr(engine, "process", hangs)
    loop = asyncio.create_task(engine.run_loop())
    await asyncio.wait_for(entered.wait(), 10)
    loop.cancel()
    with pytest.raises(asyncio.CancelledError):
        await loop
    assert cancelled == [a.id]


async def test_firewall_calls_have_a_short_connect_timeout(respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    from app.services.guarded_change import fwapi
    seen = []
    original = fw.info
    respx_mock.get("https://fw1.test/api/guardedchange/service/info").mock(
        side_effect=lambda req: (seen.append(req.extensions["timeout"]), original(req))[1])
    await fwapi.info(host)
    assert seen[0]["connect"] == 5.0 and seen[0]["read"] == 60.0, seen


# ------------------------------------------------------------------ L7: a later step asks again who may do it

@pytest.mark.parametrize("who, words", [("nobody at all", "gibt es nicht mehr"), ("user-gc-l7", "fehlt jetzt das Recht policy.deploy"),
                                        ("admin", None)])
async def test_a_later_rollout_step_needs_the_rights_of_its_starter_still(client, respx_mock, who, words):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    if who == "user-gc-l7":
        await _role_account(client, "gc-l7", ["guarded_change.read", "guarded_change.operate"])
    ro = await _rollout(_steps(p1, p2), mode="sequential", actor=who)
    await run((await ops_of())[0].id)
    await engine.tick()
    ro_now = (await rollouts())[0]
    if words:
        assert ro_now.status == "stopped" and words in ro_now.stop_reason and len(await ops_of()) == 1, ro_now.stop_reason
    else:
        assert ro_now.status == "running" and len(await ops_of()) == 2, ro_now.stop_reason


# ------------------------------------------------------------------ M5: the CARP password is not in the database

async def _password_rows(word="PLAINPW"):
    from sqlalchemy import text
    async with SessionLocal() as db:
        return {t: await db.scalar(text(f"select count(*) from {t} where cast({c} as text) like '%{word}%'"))
                for t, c in (("guarded_change_operations", "guarded_change_operations.*"), ("guarded_change_rollouts", "guarded_change_rollouts.*"),
                             ("audit_events", "audit_events.*"))}


def _secret_files():
    from pathlib import Path
    from app.config import settings
    return [p.name for p in Path(settings.opnsense_secret_dir).glob("guarded-change-vip-*")]


def _carp(word="PLAINPW"):
    return {**CARP_CH, "vip": {**CARP_CH["vip"], "password": word}}


async def _drive(limit=80):
    for _ in range(limit):
        for o in await ops_of():
            await engine.process(o.id)
        await engine.advance_finished_steps()
        if all(r.status != "running" for r in await rollouts()) and all(o.state == "done" for o in await ops_of()):
            return
    raise AssertionError([(o.host_name, o.state, o.message) for o in await ops_of()])


@pytest.mark.parametrize("mode", ["linked", "sequential"])
@pytest.mark.parametrize("end", ["refused", "confirmed"])
@pytest.mark.usefixtures("gc_experimental")
async def test_the_carp_password_is_never_stored_and_still_reaches_the_firewall(respx_mock, mode, end):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    fw1.supported = end == "confirmed"
    for f in (fw1, fw2):
        f.carp = None
    ch = _carp()
    await _rollout([{"profile_id": str(p1.id), "change": ch}, {"profile_id": str(p2.id), "change": ch}], mode=mode, actor="admin")
    assert await _password_rows() == {"guarded_change_operations": 0, "guarded_change_rollouts": 0, "audit_events": 0}
    if mode == "sequential":
        await _drive()
    else:
        for _ in range(30):
            for o in await ops_of():
                await engine.process(o.id)
    assert await _password_rows() == {"guarded_change_operations": 0, "guarded_change_rollouts": 0, "audit_events": 0}
    for fw in (fw1, fw2):
        if hasattr(fw, "last_arm_spec"):
            assert fw.last_arm_spec["change"]["vip"]["password"] == "PLAINPW"
    if end == "confirmed":
        assert hasattr(fw1, "last_arm_spec")
        if mode == "sequential":
            assert hasattr(fw2, "last_arm_spec"), [(o.host_name, o.outcome, o.message) for o in await ops_of()]
    if all(o.state == "done" for o in await ops_of()):
        assert _secret_files() == []


@pytest.mark.usefixtures("gc_experimental")
async def test_a_single_vip_change_cancelled_before_the_start_leaves_no_password(respx_mock):
    fw = FakePlugin(respx_mock)
    op = await start(await make_profile(await make_host()), change=_carp())
    assert await _password_rows() == {"guarded_change_operations": 0, "guarded_change_rollouts": 0, "audit_events": 0}
    assert _secret_files()
    async with SessionLocal() as db:
        await service.request_abort(db, await db.get(GuardedChangeOperation, op.id), "tester")
    assert _secret_files() == []


@pytest.mark.usefixtures("gc_experimental")
async def test_without_the_stored_password_nothing_is_armed(respx_mock):
    from app.services.guarded_change import vip_secrets
    fw = FakePlugin(respx_mock)
    op = await start(await make_profile(await make_host()), change=_carp())
    vip_secrets.delete(op.id)
    op = await run(op.id)
    assert op.state == "done" and op.change_state == "not_applied" and "arm" not in fw.calls, op.message


def test_the_placeholder_is_no_password():
    from fastapi import HTTPException
    with pytest.raises(HTTPException):
        service.validate_change(_carp("<set>"))


def test_the_migration_scrubs_old_passwords():
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0077_guarded_change_vip_passwords.py"
    spec = importlib.util.spec_from_file_location("m0077", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    ch = _carp()
    out = m.scrub({"type": "changeset", "op": "apply", "parts": [ch, RULE]})
    assert "PLAINPW" not in str(out) and out["parts"][0]["vip"]["password"] == "<set>" and out["parts"][1] == RULE
    assert ch["vip"]["password"] == "PLAINPW"                # the input is not changed


# ------------------------------------------------------------------ the "experimental" switch (default off)

EXPERIMENTAL = [
    {"type": "vip", "op": "delete", "uuid": U}, {"type": "gateway", "op": "delete", "uuid": U},
    {"type": "vlan_interface", "op": "delete", "interface": "opt3"}, {"type": "interface_ip", "op": "remove", "interface": "opt3"},
    {"type": "wireguard_peer", "op": "delete", "uuid": U},
    {"type": "changeset", "op": "apply", "parts": [{"op": "delete", "uuid": U}, {"type": "gateway", "op": "delete", "uuid": U}]}]
BETA = [RULE, {"type": "alias", "op": "set", "name": "lab_hosts", "content": ["10.0.0.1"]},
        {"type": "route", "op": "delete", "uuid": U},
        {"type": "changeset", "op": "apply", "parts": [RULE, {"type": "route", "op": "delete", "uuid": U}]}]


def _code(r):
    return r.json()["detail"]["code"]


@pytest.mark.parametrize("change", EXPERIMENTAL, ids=lambda c: c["type"])
async def test_experimental_types_are_off_by_default(client, respx_mock, change):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    r = await client.post(f"/api/guarded-change/hosts/{p1.host_id}/operations", json={"profile_id": str(p1.id), "change": change})
    assert r.status_code == 403 and _code(r) == "GUARDED_CHANGE_EXPERIMENTAL_OFF", r.text
    r = await client.post("/api/guarded-change/rollouts", json={"steps": [     # also as a LATER step: refused before the first
        {"profile_id": str(p1.id), "change": RULE}, {"profile_id": str(p2.id), "change": change}]})
    assert r.status_code == 403 and _code(r) == "GUARDED_CHANGE_EXPERIMENTAL_OFF", r.text
    from fastapi import HTTPException
    with pytest.raises(HTTPException):
        await start(p1, change=change)
    assert await ops_of() == [] and await rollouts() == []


async def test_a_linked_rollout_is_experimental_even_for_rules(client, respx_mock):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    r = await client.post("/api/guarded-change/rollouts", json={"mode": "linked", "steps": _steps(p1, p2)})
    assert r.status_code == 403 and _code(r) == "GUARDED_CHANGE_EXPERIMENTAL_OFF", r.text
    assert await ops_of() == [] and await rollouts() == []


@pytest.mark.parametrize("change", BETA, ids=["rule", "alias", "route", "set"])
async def test_the_beta_types_start_without_the_switch(client, respx_mock, change):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    r = await client.post(f"/api/guarded-change/hosts/{p1.host_id}/operations", json={"profile_id": str(p1.id), "change": change})
    assert r.status_code == 200, r.text


async def test_the_switch_is_set_in_the_settings_audited_and_never_stops_a_running_change(client, respx_mock):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    r = await client.get("/api/settings/governance")
    assert r.json()["guarded_change_experimental_enabled"] is False
    r = await client.put("/api/settings/governance", json={"guarded_change_experimental_enabled": True,
                                                            "expected_version": r.json()["version"]})
    assert r.status_code == 200 and r.json()["guarded_change_experimental_enabled"] is True, r.text
    url = f"/api/guarded-change/hosts/{p1.host_id}/operations"
    r = await client.post(url, json={"profile_id": str(p1.id), "change": {"type": "gateway", "op": "delete", "uuid": U}})
    assert r.status_code == 200, r.text
    r2 = await client.put("/api/settings/governance", json={"guarded_change_experimental_enabled": False})
    assert r2.status_code == 200
    op = await run(uuid.UUID(r.json()["id"]))
    assert op.outcome == "confirmed", op.message
    from app.models.audit import AuditEvent
    async with SessionLocal() as db:
        messages = [e.message for e in (await db.scalars(select(AuditEvent))).all()]
    assert any("Experimentelle Guarded-Change" in (m or "") for m in messages)


def test_a_selftest_admits_rules_only():
    from app.services.guarded_change import fwapi
    cap = {"support": "selftest", "scope": {}}
    assert fwapi.scope_problems(cap, RULE, {}) == []
    for change in (EXPERIMENTAL[0], BETA[1], BETA[3]):
        assert "Selbsttest" in " ".join(fwapi.scope_problems(cap, change, {}))
    assert fwapi.scope_problems({"support": "tested", "scope": {}}, EXPERIMENTAL[0], {}) == []


def test_the_refusal_of_a_selftest_firewall_names_the_version_not_the_plugin():
    """The plugin of such a firewall offers "rule" only: "update the plugin" would send people the wrong way."""
    from app.services.guarded_change import fwapi
    cap = {"support": "selftest", "opnsense_version": "26.7.99", "plugin_version": "9.9.9",
           "scope": {"change_types": {"rule": {"ops": ["add", "set", "delete"]}}}}
    package = {"type": "changeset", "op": "apply", "parts": [RULE, {"type": "route", "op": "add", "route": {}}]}
    problems = fwapi.scope_problems(cap, package, {})
    assert len(problems) == 1 and problems[0].startswith("OPNsense 26.7.99 ist auf dieser Firewall nur für Regeln freigegeben"), problems
    assert "aktualisieren" not in problems[0]


# ------------------------------------------------------------------ M1 / M2: a confirmed change with the HA sync still off

async def test_a_confirmed_change_with_the_ha_sync_still_off_is_not_shown_as_all_green(respx_mock):
    from app.services import notification_checks
    from app.services.guarded_change import alerts
    fw = FakePlugin(respx_mock)
    host = await make_host()
    original = fw.confirm

    def confirm(req):
        import json as _json
        op = fw.ops[_json.loads(req.content)["op_id"]]
        op.update(sync_hold_active=True, sync_hold={"held": True, "target": "192.0.2.2"})
        response = original(req)
        fw.add_alert("ha_sync_target_not_restored", op_id=op["op_id"], t=op["finished_at"] - 1)   # raised while it ran
        return response
    respx_mock.post("https://fw1.test/api/guardedchange/service/confirm").mock(side_effect=confirm)
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome == "confirmed" and "HA-Synchronisation" in op.message, op.message
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        holding = await alerts.blocking_alert(db, host.id)
        notified = await notification_checks.check_guarded_change_attention(db)
    assert holding is not None and holding.alert == "ha_sync_target_not_restored"
    assert any(k.startswith("alert:") for k in notified)


# ------------------------------------------------------------------ M13: what to say before the start

def test_the_start_notes():
    from app.services.guarded_change import start_notes
    profile = {"test_ip": "198.18.102.199", "probes": [{"id": "ok", "dst": "198.18.110.61", "port": 18081, "expect": "answered"}]}

    def notes(change):
        return [n["code"] for n in start_notes.notes_for(service.validate_change(change), profile, "https://198.18.110.60:8443")]

    def rule(**f):
        return {"op": "add", "rule": {"action": "block", "interface": "lan", "protocol": "TCP", **f}}
    assert notes(rule(destination_net="198.18.110.99", destination_port="80")) == []            # derived behaviour test
    assert notes(rule(destination_net="198.18.110.0/24", destination_port="18081")) == []      # a profile probe is inside
    assert notes(rule(destination_net="203.0.113.0/24", destination_port="25")) == ["no_probe_for_change"]
    assert notes({"op": "delete", "uuid": U}) == ["no_probe_for_change", "management_port"]      # an unknown rule (review R2)
    assert "management_port" in notes(rule(destination_net="(self)", destination_port="8443"))
    assert "management_port" in notes(rule(destination_net="any", destination_port="20-25"))
    assert "management_port" not in notes(rule(destination_net="any", destination_port="25"))
    assert "management_port" not in notes({"op": "add", "rule": {"action": "pass", "destination_port": "8443"}})
    assert notes({"type": "alias", "op": "set", "name": "lab", "content": ["198.18.110.0/24"]}) == []
    profile["probes"].append({"id": "c", "dst": "203.0.113.9", "port": 1, "expect": "drop", "expect_rule": "$CHANGED"})
    assert notes(rule(destination_net="198.51.100.0/24", destination_port="25")) == []          # an own probe of the change


async def test_the_start_notes_route(client, respx_mock):
    fw1, fw2, p1, p2 = await _pair(respx_mock)
    r = await client.post(f"/api/guarded-change/hosts/{p1.host_id}/start-notes",
                          json={"profile_id": str(p1.id), "change": {"op": "delete", "uuid": U}})
    assert r.status_code == 200 and r.json()["notes"] == [{"code": "no_probe_for_change"}, {"code": "management_port", "port": 443}], r.text
    assert fw1.calls == []                                                                       # the firewall is not asked
    from app.models.audit import AuditEvent
    async with SessionLocal() as db:                                                             # asked while typing: no audit noise
        assert not [e for e in (await db.scalars(select(AuditEvent))).all() if "start-notes" in str(e.details)]
    r = await client.post(f"/api/guarded-change/hosts/{p2.host_id}/start-notes",
                          json={"profile_id": str(p1.id), "change": {"op": "delete", "uuid": U}})
    assert r.status_code == 404


# ------------------------------------------------------------------ L4: the self-test owns the firewall while it writes

async def test_nothing_starts_while_a_selftest_runs(client, respx_mock):
    import httpx
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    running, release = asyncio.Event(), asyncio.Event()

    async def selftest(req):
        running.set()
        await release.wait()
        return httpx.Response(200, json={"status": "ok", "selftest": {"passed": True}})
    respx_mock.post("https://fw1.test/api/guardedchange/service/selftest").mock(side_effect=selftest)
    test = asyncio.create_task(client.post(f"/api/guarded-change/hosts/{host.id}/selftest", json={"source_iface": "vtnet1"}))
    await asyncio.wait_for(running.wait(), 10)
    begin = asyncio.create_task(start(profile))
    await asyncio.sleep(1)
    assert not begin.done()                              # waits for the self-test instead of writing beside it
    release.set()
    assert (await test).status_code == 200
    assert (await asyncio.wait_for(begin, 10)).state == "queued"


# ------------------------------------------------------------------ plugin 0.1.46 to 0.1.58 (backend side)

def test_an_older_plugin_is_refused():
    from app.services.guarded_change import fwapi
    cap = {"status": "ok", "api_version": 1, "supported": True}
    for old in ("0.1.54", "0.1.57"):
        assert fwapi.capability_problems(dict(cap, plugin_version=old)) == \
            [f"Plugin {old} ist zu alt: OPNexus braucht mindestens 0.1.58 (Plugin aktualisieren)"]
    assert not fwapi.capability_problems(dict(cap, plugin_version="0.1.58"))


@pytest.mark.parametrize("alarm, blocks_while_it_runs, blocks_late", [
    ("rollback_blocked_by_disk_full", False, True), ("rollback_deferred_boot_budget", False, True),
    ("carp_password_lost_vip_not_restored", True, True),
    ("restore_saved_with_validation_errors", False, False), ("states_unreadable_not_ended", False, False), ("disk_full_live", True, True)])
def test_how_the_new_alarms_block(alarm, blocks_while_it_runs, blocks_late):
    from app.services.guarded_change import alerts
    running = GuardedChangeOperation(state="posttest", fw_status={})
    ended = GuardedChangeOperation(state="done", fw_status={"finished_at": 100.0})
    assert alerts.classify(alarm, running, True, 50.0)[1] is blocks_while_it_runs
    assert alerts.classify(alarm, ended, True, 200.0)[1] is blocks_late


async def test_a_validation_warning_of_the_restore_is_sent_although_the_operation_ran(respx_mock):
    from app.services import notification_checks
    from app.services.guarded_change import alerts
    fw = FakePlugin(respx_mock)
    host = await make_host()
    op = await start(await make_profile(host))
    fw.add_alert("restore_saved_with_validation_errors", op_id=str(op.id))
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        assert await alerts.blocking_alert(db, host.id) is None
        sent = await notification_checks.check_guarded_change_attention(db)
    assert [p["zustand"] for p in sent.values()] == ["restore_saved_with_validation_errors"]


async def test_a_full_disk_the_firewall_can_only_report_when_asked_becomes_an_alarm(respx_mock):
    import httpx
    from app.services import notification_checks
    from app.services.guarded_change import alerts
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    await alerts.poll_host(host.id)
    assert "info" not in fw.calls                                        # nothing open: the firewall is not asked
    op = await start(profile)
    live = [{"alert": "disk_full", "op_id": str(op.id), "state": "applied", "reason": "no space on /conf"}]
    original = fw.info
    respx_mock.get("https://fw1.test/api/guardedchange/service/info").mock(
        side_effect=lambda req: httpx.Response(200, json={**original(req).json(), "live_alarms": live}))
    await alerts.poll_host(host.id)
    await alerts.poll_host(host.id)
    async with SessionLocal() as db:
        holding = await alerts.blocking_alert(db, host.id)
        sent = await notification_checks.check_guarded_change_attention(db)
    assert holding is not None and holding.alert == "disk_full_live" and holding.op_id == op.id
    assert len(sent) == 1


async def test_a_busy_firmware_refuses_at_arm_with_a_readable_reason(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.arm_refusal = {"status": "refused", "code": "firmware_busy", "detail": "OPNsense is installing"}
    op = await run((await start(await make_profile(await make_host()))).id)
    assert (op.outcome, op.change_state) == ("refused", "not_applied") and "aktualisiert gerade Pakete" in op.message, op.message


async def test_a_busy_firmware_at_apply_ends_without_a_change(respx_mock):
    import httpx
    fw = FakePlugin(respx_mock)
    respx_mock.post("https://fw1.test/api/guardedchange/service/apply").mock(
        return_value=httpx.Response(200, json={"status": "refused", "code": "firmware_busy", "detail": "busy"}))
    op = await run((await start(await make_profile(await make_host()))).id)
    assert (op.outcome, op.change_state) == ("refused", "not_applied") and "aktualisiert gerade Pakete" in op.message, op.message
    assert not op.holds_lock


async def test_a_failing_rollback_stays_open_and_a_person_can_resolve_it(respx_mock):
    from fastapi import HTTPException
    fw = FakePlugin(respx_mock)
    fw.post_overall, fw.abort_result = "failed", "rollback_failed"
    op = await start(await make_profile(await make_host()))
    for _ in range(20):
        await engine.process(op.id)
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert o.state != "done" and o.holds_lock and o.fw_state == "rollback_failed", (o.state, o.fw_state)
        refused = await service.resolve(db, o, "admin", "restored the rule by hand")
    assert refused["verified"] is False
    fw.resolve_verified = True
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
        assert (await service.resolve(db, o, "admin", "restored the rule by hand"))["verified"] is True
    async with SessionLocal() as db:
        o = await db.get(GuardedChangeOperation, op.id)
    assert (o.state, o.outcome, o.change_state, o.holds_lock, o.resolution) == ("done", "failed", "manually_resolved", False, "verified")
    async with SessionLocal() as db:
        with pytest.raises(HTTPException):
            await service.resolve(db, await db.get(GuardedChangeOperation, op.id), "admin", "restored the rule by hand")
