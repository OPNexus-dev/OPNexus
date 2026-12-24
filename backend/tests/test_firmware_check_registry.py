"""RV19 F-U1/F-U2: the update check is idempotent, a hung check does not hold the CARP switch back for good, and the refusal names the node and the kind of job."""
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.database import SessionLocal
from app.models.host_operation import HostOperation
from app.services import firmware_check_registry as registry
from tests.test_maintenance import mock_reads
from tests.test_rules import _create_host

BASE = "https://fw1.test"


def _check_route(respx_mock, base=BASE):
    return respx_mock.post(f"{base}/api/core/firmware/check").respond(200, json={"status": "ok", "msg_uuid": "c1"})


@pytest.mark.asyncio
async def test_a_second_check_while_the_first_runs_starts_nothing(client, respx_mock):
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    route = _check_route(respx_mock)
    assert (await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")).status_code == 202
    # the firewall now says busy (the check is under way): the same request answers with the running state
    respx_mock.get(f"{BASE}/api/core/firmware/running").respond(200, json={"status": "busy"})
    again = await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")
    assert again.status_code == 202 and again.json()["status"] == "running" and again.json()["already_running"] is True
    for _ in range(3):
        assert (await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates?automatic=true")).status_code == 202
    assert route.call_count == 1


@pytest.mark.asyncio
async def test_a_double_click_does_not_send_two_checks_even_when_the_firewall_still_says_ready(client, respx_mock):
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    route = _check_route(respx_mock)
    first = await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")
    second = await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")
    assert first.status_code == second.status_code == 202 and second.json()["already_running"] is True
    assert route.call_count == 1


@pytest.mark.asyncio
async def test_the_automatic_check_is_not_repeated_within_30_minutes_but_the_manual_one_always_works(client, respx_mock, monkeypatch):
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    route = _check_route(respx_mock)
    assert (await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates?automatic=true")).json().get("msg_uuid") == "c1"
    registry._started[uuid.UUID(host["id"])] -= 15 * 60                         # 15 minutes ago, the firewall is ready again
    skipped = await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates?automatic=true")
    assert skipped.status_code == 202 and skipped.json()["status"] == "recent" and route.call_count == 1
    manual = await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")        # the click on "Check for updates"
    assert manual.status_code == 202 and manual.json().get("msg_uuid") == "c1" and route.call_count == 2
    registry._started[uuid.UUID(host["id"])] -= 31 * 60
    assert (await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates?automatic=true")).json().get("msg_uuid") == "c1" and route.call_count == 3


@pytest.mark.asyncio
async def test_a_firewall_busy_with_something_else_is_still_refused(client, respx_mock):
    mock_reads(respx_mock, running="busy")
    host = await _create_host(client, "fw1", BASE)
    route = _check_route(respx_mock)
    assert (await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")).status_code == 409      # not our check: no claim, nothing sent
    assert route.call_count == 0


@pytest.mark.asyncio
async def test_a_failed_check_request_leaves_no_mark(client, respx_mock):
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    respx_mock.post(f"{BASE}/api/core/firmware/check").mock(side_effect=httpx.ConnectError("down"))
    assert (await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")).status_code == 502
    assert registry.age(uuid.UUID(host["id"])) is None


@pytest.mark.asyncio
async def test_the_status_read_tells_when_the_check_was_asked_for_and_what_the_firewall_is_busy_with(client, respx_mock):
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    assert (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()["check"] == {"requested_at": None, "busy": None}
    _check_route(respx_mock)
    await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")
    respx_mock.get(f"{BASE}/api/core/firmware/running").respond(200, json={"status": "busy"})
    check = (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()["check"]
    assert check["busy"] == "check" and check["requested_at"]
    registry._started[uuid.UUID(host["id"])] -= 11 * 60
    registry._queried[uuid.UUID(host["id"])] -= 11 * 60        # the first status read of this test asked the ready firewall too (RV23: that counts as work of ours)
    assert (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()["check"]["busy"] == "stale_check"


def _pair_mocks(respx_mock, running_b="ready"):
    for base, role, running in (("https://fw-a.test", "MASTER", "ready"), ("https://fw-b.test", "BACKUP", running_b)):
        respx_mock.get(f"{base}/api/diagnostics/interface/get_vip_status").respond(
            200, json={"rows": [{"vhid": "1", "status": role}], "carp": {"allow": "1", "maintenancemode": False, "demotion": "0", "status_msg": ""}})
        respx_mock.get(f"{base}/api/core/firmware/running").respond(200, json={"status": running})


async def _pair(client):
    a = await _create_host(client, "fw-a", "https://fw-a.test")
    b = await _create_host(client, "fw-b", "https://fw-b.test")
    for h in (a, b):
        await client.patch(f"/api/hosts/{h['id']}", json={"cluster_name": "ha"})
    return a, b


@pytest.mark.asyncio
async def test_carp_switch_refusal_names_the_node_and_says_it_is_a_check(client, respx_mock):
    _pair_mocks(respx_mock, running_b="busy")
    a, b = await _pair(client)
    registry.mark_started(uuid.UUID(b["id"]))                                    # OPNexus' own check, just started
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert refused.status_code == 409
    assert "Auf fw-b läuft gerade eine Update-Suche; kurz warten und dann erneut versuchen." in refused.text


@pytest.mark.asyncio
async def test_carp_switch_is_not_held_back_by_a_hung_check_of_ours_but_by_an_update(client, respx_mock):
    _pair_mocks(respx_mock, running_b="busy")
    a, b = await _pair(client)
    bid = uuid.UUID(b["id"])
    registry.mark_started(bid)
    registry._started[bid] -= 11 * 60                                            # hung for 11 minutes, only a check
    assert (await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")).status_code == 200
    # the same busy firewall with an open update of OPNexus on it is a real job: refused, named as such
    async with SessionLocal() as db:
        db.add(HostOperation(host_id=bid, host_name="fw-b", actor="t", action="update", status="submitted",
                             expires_at=datetime.now(timezone.utc) + timedelta(minutes=5), fingerprint="x", snapshot={}))
        await db.commit()
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert refused.status_code == 409 and "Auf fw-b läuft ein Firmware-Auftrag; warten, bis er beendet ist, und dann erneut versuchen." in refused.text


@pytest.mark.asyncio
async def test_a_busy_firewall_of_which_opnexus_knows_nothing_stays_a_job(client, respx_mock):
    _pair_mocks(respx_mock, running_b="busy")
    a, _b = await _pair(client)
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert refused.status_code == 409 and "Auf fw-b läuft ein Firmware-Auftrag" in refused.text


@pytest.mark.asyncio
async def test_an_unreadable_firmware_state_is_named_too(client, respx_mock):
    _pair_mocks(respx_mock, running_b="weird")
    a, _b = await _pair(client)
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert refused.status_code == 409 and "Der Firmware-Zustand von fw-b ist unbekannt; gleich noch einmal versuchen." in refused.text


# ── RV23: a hung check or status query does not hold the CARP switch back for long ───────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_carp_switch_is_not_held_back_by_a_check_that_has_been_busy_for_more_than_three_minutes(client, respx_mock):
    _pair_mocks(respx_mock, running_b="busy")
    a, b = await _pair(client)
    bid = uuid.UUID(b["id"])
    registry.mark_started(bid)
    registry._started[bid] -= 2 * 60                                             # 2 minutes: still counts, the person is told to wait
    assert (await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")).status_code == 409
    registry._started[bid] -= 2 * 60                                             # 4 minutes: hung
    assert (await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")).status_code == 200


@pytest.mark.asyncio
async def test_the_busy_state_caused_by_our_own_status_read_is_a_check_not_a_job_and_ends_after_three_minutes(client, respx_mock):
    _pair_mocks(respx_mock, running_b="busy")
    a, b = await _pair(client)
    bid = uuid.UUID(b["id"])
    registry.mark_query(bid)
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert refused.status_code == 409 and "Auf fw-b läuft gerade eine Update-Suche" in refused.text
    registry._queried[bid] -= 4 * 60
    assert (await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")).status_code == 200
    registry.forget(bid)
