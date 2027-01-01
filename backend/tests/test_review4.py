"""Fourth review of 1.48 (REVIEW-4, 2026-12-28): R1 an expired block is not forgotten while it can come back, R2 the server
refuses auto-keep for what can affect management access, R3 a guarded start judges the rule again after its wait, R5 an open
settings roll-out is open work, R6 the expiry job writes back nothing that was removed on the firewall."""
import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.errors import ErrorCode
from app.models.alias_deployment import AliasDeployment
from app.models.fleet_job import FleetJob, FleetJobItem
from app.models.governance import GovernanceSettings
from app.models.guarded_change import GuardedChangeOperation, GuardedChangeRollout
from app.models.rule_deployment import RuleDeployment
from app.services import blocklist_service, setting_rollout_service
from app.services.guarded_change import service, start_notes
from tests import test_blocklist as bl
from tests.test_blocklist import _no_wait  # noqa: F401
from tests.test_deploy_parallel import RULE, rows, setup
from tests.test_guarded_change import FakePlugin, make_host
from tests.test_review3 import OTHER, SET_URL, _break, _gui_done, _gui_write, _one_firewall, _pause_over, _settings, _sweep


async def _row():
    async with SessionLocal() as db:
        return await db.scalar(select(AliasDeployment))


async def _rounds(n=3):
    out = []
    for _ in range(n):
        await _pause_over()
        out.append(await bl._run_job())
    return out


# ── R1: an expired block can neither stay for good nor come back ────────────────────────────────────────────────────────

@pytest.mark.parametrize("job_runs_in_window", [False, True])
async def test_an_unconfirmed_rollout_cannot_bring_an_expired_address_back_for_good(client, respx_mock, job_runs_in_window):
    fw, alias_id = await _one_firewall(client, respx_mock)
    _break(respx_mock, "http500")
    await bl._make_due(bl.BAD)
    assert await bl._run_job() == {"expired": [bl.BAD]}
    fw.set = respx_mock.post(SET_URL).mock(side_effect=fw._write(None))
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    d = await _row()
    assert d.status == "pending" and d.last_payload["content"] == OTHER and bl.BAD in d.previous_payload["content"]
    if job_runs_in_window:
        await _pause_over()
        await bl._run_job()
        assert (await _settings()).expired == [bl.BAD]          # not forgotten: the way back still holds it
    await _sweep()                                              # not confirmed: the sweeper writes the old content back
    assert bl.BAD in fw.writes[-1]
    await _rounds()
    assert fw.writes[-1] == OTHER and (await _settings()).expired == []


async def test_a_confirmed_rollout_lets_the_expired_address_go(client, respx_mock):
    fw, alias_id = await _one_firewall(client, respx_mock)
    _break(respx_mock, "http500")
    await bl._make_due(bl.BAD)
    await bl._run_job()
    fw.set = respx_mock.post(SET_URL).mock(side_effect=fw._write(None))
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    await _pause_over()
    await bl._run_job()
    assert (await client.post(f"/api/aliases/{alias_id}/confirm")).status_code == 200
    await _rounds(1)
    assert (await _settings()).expired == [] and (await _settings()).failures == {}


async def test_expiry_and_a_rollout_between_two_halves_of_a_round(client, respx_mock):
    """The backend restarts between the expiry and the push, and somebody rolls out before the next round."""
    fw, alias_id = await _one_firewall(client, respx_mock)
    await bl._make_due(bl.BAD)
    async with SessionLocal() as db:
        await blocklist_service._expire_entries(db)
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    await bl._run_job()
    await _sweep()
    await _rounds()
    assert bl.BAD not in fw.writes[-1]


async def test_an_interrupted_lift_survives_a_job_round_and_a_failed_way_back(client, respx_mock):
    fw, _alias_id = await _one_firewall(client, respx_mock)
    await bl._make_due(bl.BAD)

    def dies(request):
        raise asyncio.CancelledError()
    respx_mock.post(SET_URL).mock(side_effect=dies)             # ends between the record of the lift and its write
    with pytest.raises(asyncio.CancelledError):
        await bl._run_job()
    assert (await _row()).status == "pending" and bl.BAD in fw.writes[-1]
    await bl._run_job()                                         # inside the confirmation window
    assert (await _settings()).expired == [bl.BAD]
    respx_mock.post(SET_URL).mock(side_effect=httpx.ConnectTimeout("down"))
    await _sweep()
    assert (await _row()).status == "revert_failed" and (await _settings()).expired == [bl.BAD]
    fw.set = respx_mock.post(SET_URL).mock(side_effect=fw._write(None))
    await _rounds()
    assert fw.writes[-1] == OTHER and (await _settings()).expired == []


# ── R6: what was removed on the firewall itself stays removed ───────────────────────────────────────────────────────────

async def test_an_address_removed_by_hand_is_not_blocked_again(client, respx_mock):
    fw, _alias_id = await _one_firewall(client, respx_mock)
    fw.writes.append(bl.BAD)                                    # OTHER was removed in the firewall's own GUI
    await bl._make_due(bl.BAD)
    assert await bl._run_job() == {"expired": [bl.BAD], "hosts": ["fw1"]}
    assert fw.writes[-1] == "" and (await _row()).last_payload["content"] == ""
    assert (await _settings()).expired == []
    from app.models.audit import AuditEvent
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "blocklist"))).all()
    assert [e.details["removed_on_firewall"] for e in events if "removed_on_firewall" in (e.details or {})] == [[OTHER]]
    await _sweep()
    assert fw.writes[-1] == ""                                  # the way back does not bring it either


async def test_another_spelling_of_an_address_is_the_same_address(client, respx_mock):
    fw, _alias_id = await _one_firewall(client, respx_mock)
    fw.writes.append(f"{bl.BAD}/32\n{OTHER}/32")
    await bl._make_due(bl.BAD)

    def search(request):
        content = "\n".join(f"{a}/32" for a in fw.writes[-1].split("\n") if a and not a.endswith("/32")) or fw.writes[-1]
        return httpx.Response(200, json={"rows": [{"uuid": "u-1", "name": bl.NAME, "content": content}]})
    respx_mock.get(f"{bl.FW}/api/firewall/alias/searchItem").mock(side_effect=search)
    assert await bl._run_job() == {"expired": [bl.BAD], "hosts": ["fw1"]}
    assert fw.writes[-1] == OTHER


async def test_an_alias_answer_without_content_lifts_nothing(client, respx_mock):
    fw, _alias_id = await _one_firewall(client, respx_mock)
    respx_mock.get(f"{bl.FW}/api/firewall/alias/searchItem").mock(
        return_value=httpx.Response(200, json={"rows": [{"uuid": "u-1", "name": bl.NAME}]}))
    before = len(fw.writes)
    await bl._make_due(bl.BAD)
    assert await bl._run_job() == {"expired": [bl.BAD]}
    assert len(fw.writes) == before and (await _settings()).expired == [bl.BAD]


# ── R2: auto-keep and management access ─────────────────────────────────────────────────────────────────────────────────

BLOCK = {"action": "block", "direction": "in", "enabled": "1", "protocol": "TCP", "destination_net": "any", "destination_port": "443"}
URL = "https://192.0.2.6"


def _codes(change, **kw):
    return [n["code"] for n in start_notes.notes_for(service.validate_change(change), None, URL, **kw)]


@pytest.mark.parametrize("fields", [
    {}, {"destination_net": "lan"}, {"destination_net": "FW_ADDRS"}, {"destination_port": "MGMT_PORTS"},
    {"destination_net": "192.0.2.0/24", "destination_not": "1"}, {"destination_net": "192.168.2.1"},
    {"destination_port": "https"}, {"destination_port": "ssh"}, {"destination_port": "smtp"}, {"destination_port": "25,MGMT_PORTS"},
    {"destination_port": "400-500"},
    {"destination_port": ""}, {"protocol": "any", "destination_port": "25"}, {"protocol": "TCP/UDP"}, {"direction": "any"},
    {"action": "reject"},
])
def test_a_block_rule_that_can_affect_management_access(fields):
    assert _codes({"op": "add", "rule": {**BLOCK, **fields}}) == ["management_port"]


@pytest.mark.parametrize("fields", [
    {"destination_port": "25"}, {"destination_port": "8000-8100"}, {"protocol": "UDP"},
    {"protocol": "ICMP"}, {"direction": "out"}, {"enabled": "0"}, {"action": "pass"},
])
def test_a_rule_that_provably_leaves_it_alone(fields):
    assert _codes({"op": "add", "rule": {**BLOCK, **fields}}) == []


def test_a_moved_port_and_what_is_deployed():
    moved = {"op": "add", "rule": {**BLOCK, "destination_port": "2222"}}
    assert _codes(moved) == [] and _codes(moved, ports=[2222]) == ["management_port"]
    u = "11111111-2222-3333-4444-555555555555"
    delete, harmless = {"op": "delete", "uuid": u}, {"op": "set", "uuid": u, "rule": {**BLOCK, "destination_port": "25"}}
    block25 = {**BLOCK, "destination_port": "25"}
    admin = {**BLOCK, "action": "pass"}
    for change in (delete, harmless):
        assert _codes(change) == ["management_port"]                               # unknown rule
        assert _codes(change, deployed={u: admin}) == ["management_port"]          # it lets the administrator in
        assert _codes(change, deployed={u: block25}) == []
    assert _codes(delete, deployed={u: BLOCK}) == []                               # taking a block away only opens
    # "set" keeps what it does not send: a block on all ports stays one
    assert _codes({"op": "set", "uuid": u, "rule": {"description": "x"}}, deployed={u: {**BLOCK, "destination_port": ""}}) == ["management_port"]
    assert _codes({"op": "add", "rule": {**admin, "gateway": "WAN_GW"}}) == ["management_port"]


async def _pair(respx_mock):
    FakePlugin(respx_mock, host="fw1"); FakePlugin(respx_mock, host="fw2")
    return await make_host("fw1"), await make_host("fw2")


def _rule_change(**fields):
    return {"op": "add", "rule": {"interface": "lan", "action": "block", "protocol": "TCP", "destination_net": "any",
                                  "destination_port": "443", "description": "x", **fields}}


@pytest.mark.parametrize("change", [
    _rule_change(), _rule_change(destination_net="lan"), _rule_change(destination_port="2222"),
    {"op": "delete", "uuid": "11111111-2222-3333-4444-555555555555"},
    {"type": "alias", "op": "set", "name": "lab", "content": ["198.18.110.0/24"]},
])
async def test_the_server_refuses_auto_keep_and_the_dialog_says_the_same(client, respx_mock, change):
    h1, h2 = await _pair(respx_mock)
    async with SessionLocal() as db:
        db.add(GovernanceSettings(id=1, operators_may_deploy=True, cleanup_management_ports=[2222]))
        await db.commit()
    steps = [{"level": "basic", "host_id": str(h.id), "window_seconds": 120, "change": change} for h in (h1, h2)]
    r = await client.post("/api/guarded-change/rollouts", json={"steps": steps, "auto_keep": True})
    assert r.status_code == 422 and r.json()["detail"]["code"] == ErrorCode.GUARDED_CHANGE_AUTO_KEEP_MANAGEMENT, r.text
    async with SessionLocal() as db:                       # nothing is left behind
        assert not (await db.scalars(select(GuardedChangeRollout))).all()
        assert not (await db.scalars(select(GuardedChangeOperation))).all()
    if change.get("type") != "alias":                      # the dialog offers auto-keep for rules only
        notes = (await client.post(f"/api/guarded-change/hosts/{h1.id}/start-notes", json={"change": change})).json()["notes"]
        assert [n["code"] for n in notes] == ["management_port"]
    r = await client.post("/api/guarded-change/rollouts", json={"steps": steps})            # with "Keep" it stays possible
    assert r.status_code == 200, r.text


async def test_auto_keep_stays_for_a_rule_off_the_management_ports(client, respx_mock):
    h1, h2 = await _pair(respx_mock)
    change = _rule_change(destination_port="25")
    steps = [{"level": "basic", "host_id": str(h.id), "window_seconds": 120, "change": change} for h in (h1, h2)]
    r = await client.post("/api/guarded-change/rollouts", json={"steps": steps, "auto_keep": True})
    assert r.status_code == 200, r.text
    assert (await client.post(f"/api/guarded-change/hosts/{h1.id}/start-notes", json={"change": change})).json()["notes"] == []


async def test_what_opnexus_deployed_tells_whether_a_removal_is_harmless(client, respx_mock):
    fleet, ids, rule_id = await setup(client, respx_mock, RULE, count=1)
    assert (await client.post(f"/api/rules/{rule_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/rules/{rule_id}/confirm")).status_code == 200
    uuid_ = str(uuid.UUID(int=7))                           # the fake's uuid is not one a change accepts
    for payload, expected in (({**BLOCK}, []), ({**BLOCK, "action": "pass"}, ["management_port"])):
        async with SessionLocal() as db:
            dep = await db.scalar(select(RuleDeployment))
            dep.opnsense_rule_uuid, dep.last_payload = uuid_, payload
            await db.commit()
        r = await client.post(f"/api/guarded-change/hosts/{ids[0]}/start-notes", json={"change": {"op": "delete", "uuid": uuid_}})
        assert [n["code"] for n in r.json()["notes"]] == expected, r.text


# ── R3: the rule is judged again after the wait ─────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("how", ["single", "rollout"])
async def test_a_rule_deployed_while_the_guarded_start_waits_is_not_deployed_twice(client, respx_mock, how):
    count = 1 if how == "single" else 2
    fleet, ids, rule_id = await setup(client, respx_mock, RULE, count=count)
    built = [(await client.get(f"/api/guarded-change/hosts/{h}/rules/{rule_id}/change")).json()["change"] for h in ids]
    assert built[0]["op"] == "add", built
    await _gui_write(uuid.UUID(ids[0]))
    if how == "single":
        url = f"/api/guarded-change/hosts/{ids[0]}/operations"
        body = {"level": "basic", "window_seconds": 120, "change": built[0], "source_rule_id": str(rule_id)}
    else:
        url = "/api/guarded-change/rollouts"
        body = {"steps": [{"level": "basic", "host_id": h, "window_seconds": 120, "change": c, "source_rule_id": str(rule_id)}
                          for h, c in zip(ids, built)]}
    starting = asyncio.create_task(client.post(url, json=body))
    await asyncio.sleep(1)
    assert not starting.done(), (await starting).text
    assert (await asyncio.wait_for(client.post(f"/api/rules/{rule_id}/deploy"), 10)).status_code == 200
    assert (await client.post(f"/api/rules/{rule_id}/confirm")).status_code == 200
    assert (await rows(RULE, rule_id))["fw1"].status == "success"
    await _gui_done()
    r = await asyncio.wait_for(starting, 10)
    assert r.status_code == 409, r.text
    async with SessionLocal() as db:
        assert not (await db.scalars(select(GuardedChangeOperation))).all()
        assert not (await db.scalars(select(GuardedChangeRollout))).all()


async def test_an_unchanged_rule_still_starts_after_the_wait(client, respx_mock):
    _fleet, ids, rule_id = await setup(client, respx_mock, RULE, count=1)
    FakePlugin(respx_mock, host="fw1")
    change = (await client.get(f"/api/guarded-change/hosts/{ids[0]}/rules/{rule_id}/change", params={"sequence": "5"})).json()["change"]
    await _gui_write(uuid.UUID(ids[0]))
    starting = asyncio.create_task(client.post(f"/api/guarded-change/hosts/{ids[0]}/operations",
                                               json={"level": "basic", "change": change, "source_rule_id": str(rule_id)}))
    await asyncio.sleep(0.5)
    await _gui_done()
    r = await asyncio.wait_for(starting, 10)
    assert r.status_code == 200, r.text


# ── R5: an open settings roll-out is open work ──────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("status, phase, busy", [("pending_confirm", None, True), ("running", "revert", True),
                                                 ("running", "consume", True), ("confirmed", None, False)])
async def test_an_open_settings_rollout_counts_as_open_work(client, respx_mock, status, phase, busy):
    FakePlugin(respx_mock)
    host = await make_host("fw1")
    async with SessionLocal() as db:
        job = FleetJob(kind=setting_rollout_service.KIND, status="awaiting_confirm", created_by="admin")
        db.add(job)
        await db.flush()
        db.add(FleetJobItem(job_id=job.id, host_id=host.id, host_name="fw1", position=0, action="set", status=status, phase=phase,
                            revert_deadline=datetime.now(timezone.utc) + timedelta(minutes=2)))
        await db.commit()
        assert bool(await service.busy_reasons(db, host)) is busy
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"level": "basic", "change": _rule_change()})
    assert r.status_code == (409 if busy else 200), r.text
