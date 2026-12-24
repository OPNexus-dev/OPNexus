"""Taking a tunable or a log target change back from the history (1.47, B-5; docs/PLAN-1.47-DESIGN-B5.md 3.5)."""
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import network_undo_service as svc
from app.services import tunable_health
from tests.system_support import FakeSystem
from tests.test_network_changes import _setup

BASE = "https://198.51.100.64"
ICMP = {"tunable": "net.inet.icmp.icmplim", "value": "250", "descr": "mine"}
TARGET = {"transport": "udp4", "hostname": "192.0.2.10", "port": "514", "description": "central"}


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(svc, "CHECK_INTERVAL", 0)
    monkeypatch.setattr(tunable_health, "RETRY_PAUSE_SECONDS", 0)


async def fw(client, respx_mock, name="fw-un", base=BASE, **kw):
    system = FakeSystem(respx_mock, base, **kw)
    return await _setup(client, respx_mock, name, base=base), system


async def single(client, host_id, body, undo_of=None, expect=200):
    plan = await client.post(f"/api/hosts/{host_id}/network/changes/preview", json=body)
    assert plan.status_code == 200, plan.text
    extra = {"undo_of": str(undo_of)} if undo_of else {}
    response = await client.post(f"/api/hosts/{host_id}/network/changes", json={**body, **extra, "preview_token": plan.json()["token"], "acknowledge": True})
    assert response.status_code == expect, response.text
    return response.json()


async def entries(host_id):
    async with SessionLocal() as db:
        return [e for e in (await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.kind == "network").order_by(AuditEvent.created_at))).all()
                if e.status in ("applied", "unverified")]


async def plan_of(client, host_id, event, expect=200):
    response = await client.get(f"/api/hosts/{host_id}/network/undo/{event.id}")
    assert response.status_code == expect, response.text
    return response.json()


def reason(response_json):
    assert response_json["detail"]["code"] == "NETWORK_UNDO_REFUSED"
    return response_json["detail"]["params"]


# ── tunables ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_added_tunable_is_taken_back_by_deleting_its_own_row_and_the_default_applies_again(client, respx_mock):
    host_id, system = await fw(client, respx_mock)
    made = await single(client, host_id, {"kind": "tunable", "action": "add", "fields": ICMP})
    plan = await plan_of(client, host_id, (await entries(host_id))[-1])
    assert plan["items"] == [{"kind": "tunable", "action": "del", "uuid": made["uuid"], "fields": {}}]
    await single(client, host_id, plan["items"][0], undo_of=(await entries(host_id))[-1].id)
    assert system.own_rows() == [] and system.value_of("net.inet.icmp.icmplim") == "200"
    assert len(await entries(host_id)) == 2


@pytest.mark.asyncio
async def test_a_changed_tunable_is_set_back_and_refused_when_somebody_changed_it_since(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[("net.inet.icmp.icmplim", "250", "mine")])
    row = system.own_uuid("net.inet.icmp.icmplim")
    await single(client, host_id, {"kind": "tunable", "action": "set", "uuid": row, "fields": {"value": "300"}})
    event = (await entries(host_id))[-1]
    plan = await plan_of(client, host_id, event)
    assert plan["items"] == [{"kind": "tunable", "action": "set", "uuid": row, "fields": {"value": "250"}}]
    system.rows[row]["value"] = "400"                                   # somebody else on the firewall
    assert reason(await plan_of(client, host_id, event, expect=409))["reason"] == "changed_since"


@pytest.mark.asyncio
async def test_a_deleted_tunable_comes_back_even_though_a_built_in_row_has_the_same_name(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[("net.inet.icmp.icmplim", "250", "mine")])
    row = system.own_uuid("net.inet.icmp.icmplim")
    await single(client, host_id, {"kind": "tunable", "action": "del", "uuid": row, "fields": {}})
    event = (await entries(host_id))[-1]
    plan = await plan_of(client, host_id, event)
    assert plan["items"] == [{"kind": "tunable", "action": "add", "uuid": None, "fields": {"tunable": "net.inet.icmp.icmplim", "value": "250", "descr": "mine"}}]
    await single(client, host_id, plan["items"][0], undo_of=event.id)
    assert system.value_of("net.inet.icmp.icmplim") == "250" and len(system.own_rows()) == 1


@pytest.mark.asyncio
async def test_a_tunable_that_somebody_added_again_makes_the_undo_of_its_delete_refuse(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[("net.inet.icmp.icmplim", "250", "mine")])
    await single(client, host_id, {"kind": "tunable", "action": "del", "uuid": system.own_uuid("net.inet.icmp.icmplim"), "fields": {}})
    event = (await entries(host_id))[-1]
    system.rows["11111111-2222-4333-8444-555555555555"] = {"tunable": "net.inet.icmp.icmplim", "value": "10", "descr": "", "default_value": "200", "type": "w", "builtin": False}
    assert reason(await plan_of(client, host_id, event, expect=409))["reason"] == "exists"


@pytest.mark.asyncio
async def test_the_protection_rules_apply_to_the_counter_change(client, respx_mock):
    """The only way to take back `kern.ipc.tls.enable=0` would delete the row that keeps the API intact: the preview blocks it."""
    host_id, system = await fw(client, respx_mock)
    await single(client, host_id, {"kind": "tunable", "action": "add", "fields": {"tunable": "kern.ipc.tls.enable", "value": "0"}})
    event = (await entries(host_id))[-1]
    item = (await plan_of(client, host_id, event))["items"][0]
    assert item["action"] == "del"
    blocked = (await client.post(f"/api/hosts/{host_id}/network/changes/preview", json=item)).json()
    assert [b["code"] for b in blocked["blocks"]] == ["tunable_ktls_protects_api"] and blocked["can_execute"] is False


@pytest.mark.asyncio
async def test_a_change_that_was_taken_back_because_of_damage_is_not_an_undoable_entry(client, respx_mock):
    host_id, system = await fw(client, respx_mock, poison={("net.inet.tcp.syncookies", "0")})
    body = {"kind": "tunable", "action": "add", "fields": {"tunable": "net.inet.tcp.syncookies", "value": "0"}}
    plan = (await client.post(f"/api/hosts/{host_id}/network/changes/preview", json=body)).json()
    sent = await client.post(f"/api/hosts/{host_id}/network/changes", json={**body, "preview_token": plan["token"], "acknowledge": True})
    assert sent.status_code == 502
    async with SessionLocal() as db:
        event = (await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.status == "reverted_unhealthy"))).one()
    assert reason(await plan_of(client, host_id, event, expect=409))["reason"] == "not_applied"


# ── log targets ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_added_log_target_is_taken_back_by_deleting_it(client, respx_mock):
    host_id, system = await fw(client, respx_mock)
    made = await single(client, host_id, {"kind": "syslog_destination", "action": "add", "fields": TARGET})
    event = (await entries(host_id))[-1]
    plan = await plan_of(client, host_id, event)
    assert plan["items"] == [{"kind": "syslog_destination", "action": "del", "uuid": made["uuid"], "fields": {}}]
    await single(client, host_id, plan["items"][0], undo_of=event.id)
    assert system.dests == {}


@pytest.mark.asyncio
async def test_a_changed_log_target_is_set_back(client, respx_mock):
    host_id, system = await fw(client, respx_mock, destinations=[TARGET])
    row = system.dest_uuid("192.0.2.10")
    await single(client, host_id, {"kind": "syslog_destination", "action": "set", "uuid": row, "fields": {"port": "6514", "description": "tls port"}})
    event = (await entries(host_id))[-1]
    plan = await plan_of(client, host_id, event)
    assert plan["items"][0]["action"] == "set" and plan["items"][0]["fields"] == {"description": "central", "port": "514"}
    await single(client, host_id, plan["items"][0], undo_of=event.id)
    assert system.dests[row]["port"] == "514" and system.dests[row]["description"] == "central"


@pytest.mark.asyncio
async def test_a_deleted_log_target_comes_back_and_not_when_the_same_one_exists_again(client, respx_mock):
    host_id, system = await fw(client, respx_mock, destinations=[TARGET])
    await single(client, host_id, {"kind": "syslog_destination", "action": "del", "uuid": system.dest_uuid("192.0.2.10"), "fields": {}})
    event = (await entries(host_id))[-1]
    plan = await plan_of(client, host_id, event)
    assert plan["items"][0]["action"] == "add" and plan["items"][0]["fields"]["hostname"] == "192.0.2.10" and plan["items"][0]["fields"]["transport"] == "udp4"
    system.dests["11111111-2222-4333-8444-555555555555"] = {"enabled": "1", "transport": "udp4", "hostname": "192.0.2.10", "port": "514", "description": "again", "program": "", "level": "",
                                                            "facility": "", "rfc5424": "0"}
    assert reason(await plan_of(client, host_id, event, expect=409))["reason"] == "exists"
