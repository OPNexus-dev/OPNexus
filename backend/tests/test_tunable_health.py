"""The health check after a runtime tunable and the one automatic way back of the network flow (1.47, B-5; app/services/tunable_health.py)."""
import uuid as uuid_mod

import httpx
import pytest

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import backup_store, notification_checks, tunable_health
from tests.system_support import FakeSystem
from tests.test_network_changes import VLAN_ADD, _audit, _execute, _preview, _setup

BASE = "https://198.51.100.63"
ICMP = {"tunable": "net.inet.icmp.icmplim", "value": "250"}
SYNCOOKIES_OFF = {"tunable": "net.inet.tcp.syncookies", "value": "0"}


@pytest.fixture(autouse=True)
def no_pause(monkeypatch):
    monkeypatch.setattr(tunable_health, "RETRY_PAUSE_SECONDS", 0)


async def fw(client, respx_mock, name="fw-th", base=BASE, **kw):
    system = FakeSystem(respx_mock, base, **kw)
    return await _setup(client, respx_mock, name, base=base), system


async def change(client, host_id, kind="tunable", action="add", fields=ICMP, uuid=None):
    plan = (await _preview(client, host_id, kind=kind, action=action, uuid=uuid, fields=fields)).json()
    assert plan["blocks"] == [], plan["blocks"]
    return await _execute(client, host_id, plan["token"], True, risks=[r["code"] for r in plan["risks"]], kind=kind, action=action, uuid=uuid, fields=fields)


@pytest.mark.asyncio
async def test_a_healthy_firewall_ends_applied_and_the_check_backup_is_kept(client, respx_mock):
    host_id, system = await fw(client, respx_mock)
    response = await change(client, host_id)
    body = response.json()
    assert response.status_code == 200 and body["status"] == "applied" and body["health"] == "ok" and body["reboot_needed"] is False and body["verified"] is True
    assert system.value_of("net.inet.icmp.icmplim") == "250"
    assert system.backup_downloads == 2                                   # the one before the change and the large read of the health check
    assert len(backup_store.list_snapshots(uuid_mod.UUID(host_id))) == 2    # ... and the one that proved health is the backup AFTER the change
    last = (await _audit(host_id))[-1]
    assert last.status == "applied" and last.details["health"] == "ok"


@pytest.mark.asyncio
async def test_damage_after_an_add_takes_the_row_back_at_once(client, respx_mock):
    host_id, system = await fw(client, respx_mock, poison={("net.inet.tcp.syncookies", "0")})
    response = await change(client, host_id, fields=SYNCOOKIES_OFF)
    detail = response.json()["detail"]
    assert response.status_code == 502 and detail["code"] == "TUNABLE_REVERTED_UNHEALTHY"
    assert detail["params"]["host"] == "fw-th" and detail["params"]["name"] == "net.inet.tcp.syncookies" and detail["params"]["backup_id"].endswith(".xml")
    assert system.own_rows() == [] and system.poisoned is False and system.applies == 2      # the change and its way back were applied
    assert (await _audit(host_id))[-1].status == "reverted_unhealthy"


@pytest.mark.asyncio
async def test_damage_after_a_set_writes_the_old_value_back(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[("net.inet.tcp.syncookies", "1", "mine")], poison={("net.inet.tcp.syncookies", "0")})
    row = system.own_uuid("net.inet.tcp.syncookies")
    response = await change(client, host_id, action="set", fields={"value": "0", "descr": "changed"}, uuid=row)
    assert response.status_code == 502 and response.json()["detail"]["code"] == "TUNABLE_REVERTED_UNHEALTHY"
    assert system.rows[row]["value"] == "1" and system.rows[row]["descr"] == "mine" and system.poisoned is False


@pytest.mark.asyncio
async def test_damage_after_a_delete_adds_the_row_again(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[("net.inet.icmp.icmplim", "250", "mine")],
                               damaged_when=lambda s: s.own_uuid("net.inet.icmp.icmplim") is None)
    row = system.own_uuid("net.inet.icmp.icmplim")
    response = await change(client, host_id, action="del", fields={}, uuid=row)
    assert response.status_code == 502 and response.json()["detail"]["code"] == "TUNABLE_REVERTED_UNHEALTHY"
    back = system.own_uuid("net.inet.icmp.icmplim")
    assert back is not None and system.rows[back]["value"] == "250" and system.rows[back]["descr"] == "mine" and system.poisoned is False


@pytest.mark.asyncio
async def test_a_dead_api_cannot_take_it_back_and_says_how_at_the_console(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[("net.inet.tcp.syncookies", "1")], poison={("net.inet.tcp.syncookies", "0")}, dead_when_poisoned=True)
    row = system.own_uuid("net.inet.tcp.syncookies")
    response = await change(client, host_id, action="set", fields={"value": "0"}, uuid=row)
    detail = response.json()["detail"]
    assert response.status_code == 502 and detail["code"] == "TUNABLE_REVERT_FAILED"
    assert detail["params"]["old"] == "1" and detail["params"]["name"] == "net.inet.tcp.syncookies" and detail["params"]["backup_id"].endswith(".xml")
    last = (await _audit(host_id))[-1]
    assert last.status == "revert_failed" and last.details["backup_id"] == detail["params"]["backup_id"]


@pytest.mark.asyncio
async def test_the_alarm_stays_open_until_a_later_change_went_through(client, respx_mock):
    host_id, system = await fw(client, respx_mock, own=[("net.inet.tcp.syncookies", "1")], poison={("net.inet.tcp.syncookies", "0")}, dead_when_poisoned=True)
    await change(client, host_id, action="set", fields={"value": "0"}, uuid=system.own_uuid("net.inet.tcp.syncookies"))
    async with SessionLocal() as db:
        problems = await notification_checks.check_setting_api_damaged(db)
    assert len(problems) == 1
    problem = next(iter(problems.values()))
    assert problem["host_name"] == "fw-th" and problem["tunable"] == "net.inet.tcp.syncookies" and problem["backup_id"].endswith(".xml") and "Konsole" in problem["hinweis"]
    # the person fixed it at the console; the next change of the firewall went through
    system.poisoned = False
    system.rows[system.own_uuid("net.inet.tcp.syncookies")]["value"] = "1"
    assert (await change(client, host_id)).status_code == 200
    async with SessionLocal() as db:
        assert await notification_checks.check_setting_api_damaged(db) == {}


@pytest.mark.asyncio
async def test_one_dropped_connection_is_no_proof_of_damage(client, respx_mock):
    host_id, system = await fw(client, respx_mock, fail_downloads={2})      # the first look of the check fails once, the second works
    response = await change(client, host_id)
    assert response.status_code == 200 and response.json()["health"] == "ok" and system.value_of("net.inet.icmp.icmplim") == "250"
    assert system.applies == 1


@pytest.mark.asyncio
async def test_a_boot_tunable_is_not_checked_and_says_a_reboot_is_needed(client, respx_mock):
    host_id, system = await fw(client, respx_mock)
    response = await change(client, host_id, fields={"tunable": "vm.pmap.pti", "value": "0"})
    body = response.json()
    assert response.status_code == 200 and body["status"] == "applied" and body["health"] is None and body["reboot_needed"] is True
    assert system.backup_downloads == 1 and system.applies == 1


@pytest.mark.asyncio
async def test_other_kinds_are_never_checked_and_never_taken_back_by_themselves(client, respx_mock):
    """Golden test: a log target on a firewall whose API is damaged after the apply stays applied (no check, no automatic way back), like before 1.47."""
    host_id, system = await fw(client, respx_mock, damaged_when=lambda s: True)
    target = {"transport": "udp4", "hostname": "192.0.2.10", "port": "514"}
    response = await change(client, host_id, kind="syslog_destination", fields=target)
    body = response.json()
    assert response.status_code == 200 and body["status"] == "applied" and body["health"] is None
    assert system.backup_downloads == 1 and system.applies == 1 and system.dest_uuid("192.0.2.10")
    assert (await _audit(host_id))[-1].status == "applied"


@pytest.mark.asyncio
async def test_a_vlan_change_keeps_its_single_backup_and_has_no_health_key(client, respx_mock):
    host_id, system = await fw(client, respx_mock, damaged_when=lambda s: True)
    respx_mock.post(f"{BASE}/api/interfaces/vlan_settings/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "v9"}))
    respx_mock.post(f"{BASE}/api/interfaces/vlan_settings/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    respx_mock.get(f"{BASE}/api/interfaces/vlan_settings/getItem/v9").mock(return_value=httpx.Response(200, json={"vlan": {"if": "vtnet1", "tag": "20", "descr": "guests"}}))
    plan = (await _preview(client, host_id, **VLAN_ADD)).json()
    response = await _execute(client, host_id, plan["token"], True, **VLAN_ADD)
    assert response.status_code == 200 and response.json()["health"] is None and system.backup_downloads == 1


def test_the_counter_change_takes_back_exactly_what_was_written():
    before = {"tunable": "a.b", "value": "1", "descr": "d"}
    assert tunable_health.counter_of("add", None, "new", {}, {"tunable": "a.b", "value": "2"}) == ("del", "new", {})
    assert tunable_health.counter_of("set", "u1", None, before, {"value": "2"}) == ("set", "u1", {"value": "1"})
    assert tunable_health.counter_of("del", "u1", None, before, {}) == ("add", None, before)
