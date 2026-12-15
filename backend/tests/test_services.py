import httpx
import pytest
from tests.test_rules import _create_host
from tests.test_users import _login_as


def _mock_vip(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


def _mock_service_list(respx_mock):
    respx_mock.get("https://fw1.test/api/core/service/search").respond(
        200,
        json={"rows": [
            {"id": "unbound", "name": "unbound", "locked": 0, "running": 1},
            {"id": "ntpd", "name": "ntpd", "locked": 0, "running": 1},
            {"id": "pf", "name": "pf", "locked": 1, "running": 1},
        ]},
    )


@pytest.mark.asyncio
async def test_list_services(client, respx_mock):
    _mock_vip(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get("https://fw1.test/api/core/service/search").respond(
        200, json={"rows": [{"id": "unbound", "name": "unbound", "description": "Unbound DNS", "locked": 0, "running": 1}]}
    )
    r = await client.get(f"/api/hosts/{h['id']}/services")
    assert r.status_code == 200, r.text
    assert r.json()["rows"][0]["id"] == "unbound"


@pytest.mark.asyncio
async def test_restart_service_success(client, respx_mock):
    _mock_vip(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    _mock_service_list(respx_mock)
    restart = respx_mock.post("https://fw1.test/api/core/service/restart/unbound").respond(200, json={"result": "ok"})
    r = await client.post(f"/api/hosts/{h['id']}/services/unbound/restart")
    assert r.status_code == 200, r.text
    assert r.json()["result"] == "ok"
    assert restart.call_count == 1


@pytest.mark.asyncio
async def test_start_and_stop_service(client, respx_mock):
    _mock_vip(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    _mock_service_list(respx_mock)
    start = respx_mock.post("https://fw1.test/api/core/service/start/ntpd").respond(200, json={"result": "ok"})
    stop = respx_mock.post("https://fw1.test/api/core/service/stop/ntpd").respond(200, json={"result": "ok"})
    r1 = await client.post(f"/api/hosts/{h['id']}/services/ntpd/start")
    r2 = await client.post(f"/api/hosts/{h['id']}/services/ntpd/stop")
    assert r1.status_code == 200 and r2.status_code == 200
    assert start.call_count == 1 and stop.call_count == 1


@pytest.mark.asyncio
async def test_restart_service_failure_result_is_rejected(client, respx_mock):
    _mock_vip(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    _mock_service_list(respx_mock)
    respx_mock.post("https://fw1.test/api/core/service/restart/unbound").respond(200, json={"result": "failed"})
    r = await client.post(f"/api/hosts/{h['id']}/services/unbound/restart")
    assert r.status_code == 502, r.text


@pytest.mark.asyncio
async def test_read_only_user_can_list_but_not_restart(client, respx_mock):
    _mock_vip(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get("https://fw1.test/api/core/service/search").respond(200, json={"rows": []})
    await client.post("/api/users", json={"username": "viewer-svc", "password": "password-123456", "role": "read_only"})
    viewer = await _login_as("viewer-svc", "password-123456")
    try:
        listed = await viewer.get(f"/api/hosts/{h['id']}/services")
        assert listed.status_code == 200, listed.text
        blocked = await viewer.post(f"/api/hosts/{h['id']}/services/unbound/restart")
        assert blocked.status_code == 403
    finally:
        await viewer.aclose()


@pytest.mark.asyncio
async def test_unknown_service_is_rejected_without_calling_the_firewall(client, respx_mock):
    _mock_vip(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    _mock_service_list(respx_mock)
    start = respx_mock.post(url__regex=r".*/api/core/service/start/.*").respond(200, json={"result": "ok"})
    r = await client.post(f"/api/hosts/{h['id']}/services/doesnotexist/start")
    assert r.status_code == 404, r.text
    assert r.json()["detail"]["code"] == "SERVICE_NOT_FOUND"
    assert start.call_count == 0


@pytest.mark.asyncio
async def test_locked_service_cannot_be_controlled_via_api(client, respx_mock):
    _mock_vip(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    _mock_service_list(respx_mock)
    stop = respx_mock.post(url__regex=r".*/api/core/service/stop/.*").respond(200, json={"result": "ok"})
    r = await client.post(f"/api/hosts/{h['id']}/services/pf/stop")
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == "SERVICE_LOCKED"
    assert stop.call_count == 0


@pytest.mark.asyncio
async def test_controlling_a_dhcp_service_drops_the_cached_dhcp_detection(client, respx_mock):
    """Live 1.45 (L-K1): the maintenance advice reads the cached DHCP detection (5 minutes); a Kea stopped on the services page must not stay "running" there."""
    import uuid as _uuid
    from app.services import dhcp_service
    _mock_vip(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get("https://fw1.test/api/core/service/search").respond(
        200, json={"rows": [{"id": "kea-dhcp/v4", "name": "kea-dhcp", "locked": 0, "running": 1}, {"id": "ntpd", "name": "ntpd", "locked": 0, "running": 1}]})
    respx_mock.post("https://fw1.test/api/core/service/stop/kea-dhcp").respond(200, json={"result": "ok"})
    respx_mock.post("https://fw1.test/api/core/service/stop/ntpd").respond(200, json={"result": "ok"})
    key = str(_uuid.UUID(h["id"]))
    dhcp_service._cache[key] = (10**12, object())
    assert (await client.post(f"/api/hosts/{h['id']}/services/ntpd/stop")).status_code == 200
    assert key in dhcp_service._cache, "an unrelated service leaves the detection alone"
    assert (await client.post(f"/api/hosts/{h['id']}/services/kea-dhcp/stop")).status_code == 200
    assert key not in dhcp_service._cache
