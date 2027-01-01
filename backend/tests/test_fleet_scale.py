"""Load test 1.48 (tools/loadtest): what must stay true about the fleet-wide reads that are now done side by side."""
import asyncio
import ssl
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.log_cursor import HostLogCursor
from app.models.log_entry import FirewallLogEntry
from app.models.resource_sample import HostResourceSample
from app.services import host_status_service, log_ingest_service, resource_monitor_service, tls_pin_service, variables_service
from app.services.bounded import map_bounded, results_of
from tests.test_rules import _create_host


async def test_map_bounded_keeps_order_limit_and_hands_back_exceptions():
    running = peak = 0

    async def work(n):
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.01 * (3 - n % 3))
        running -= 1
        if n == 4:
            raise ValueError("four")
        return n * 10

    results = await map_bounded(work, range(9), limit=3)
    assert peak == 3
    assert [r for r in results if not isinstance(r, ValueError)] == [0, 10, 20, 30, 50, 60, 70, 80]
    assert isinstance(results[4], ValueError)
    with pytest.raises(ValueError):
        results_of(results)


def _both_at_once(respx_mock, urls, answer):
    """Each of ``urls`` answers only once all of them are being asked: a poll that asks one after the other never gets there."""
    arrived, everybody = set(), asyncio.Event()

    def route(url):
        async def side(request):
            arrived.add(url)
            if len(arrived) == len(urls):
                everybody.set()
            await asyncio.wait_for(everybody.wait(), 5)
            return answer(url)

        respx_mock.get(url__startswith=url).mock(side_effect=side)

    for url in urls:
        route(url)


async def test_the_log_poll_asks_the_firewalls_at_once_and_one_failure_costs_only_its_own_lines(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").respond(200, json={"rows": [], "carp": {}})
    hosts = [await _create_host(client, f"fw{n}", f"https://fw{n}.test") for n in (1, 2)]
    now = datetime.now(timezone.utc).isoformat()

    def answer(url):
        if "fw2" in url:
            return httpx.Response(500)
        return httpx.Response(200, json=[{"__digest__": "d1", "__timestamp__": now, "action": "pass"}])

    _both_at_once(respx_mock, [f"https://fw{n}.test/api/diagnostics/firewall/log" for n in (1, 2)], answer)
    async with SessionLocal() as db:
        result = await log_ingest_service.poll_all_hosts(db)
    assert result == {"hosts_polled": 2, "hosts_failed": 1, "inserted": 1}
    async with SessionLocal() as db:
        assert [str(h) for h in (await db.scalars(select(FirewallLogEntry.host_id))).all()] == [hosts[0]["id"]]
        assert [str(c.host_id) for c in (await db.scalars(select(HostLogCursor))).all()] == [hosts[0]["id"]]


async def test_the_resource_poll_asks_the_firewalls_at_once(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").respond(200, json={"rows": [], "carp": {}})
    for n in (1, 2):
        await _create_host(client, f"fw{n}", f"https://fw{n}.test")
    _both_at_once(respx_mock, [f"https://fw{n}.test/api/diagnostics/system/system_resources" for n in (1, 2)],
                  lambda url: httpx.Response(200, json={"memory": {"total": "100", "used": 50}}))
    respx_mock.get(url__regex=r".*").respond(200, json={})
    async with SessionLocal() as db:
        result = await resource_monitor_service.poll_all_hosts(db)
    assert result == {"hosts_polled": 2, "hosts_failed": 0, "sampled": 2}


async def test_resource_samples_without_the_raw_readings(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").respond(200, json={"rows": [], "carp": {}})
    host = await _create_host(client, "fw1", "https://fw1.test")
    async with SessionLocal() as db:
        db.add(HostResourceSample(host_id=(await db.scalar(select(OpnsenseHost.id))), sampled_at=datetime.now(timezone.utc),
                                  mem_used_pct=1.5, load_avg_1m=0.2, disk_used_pct=3.0, raw={"interfaces": {"x": 1}}))
        await db.commit()
    url = f"/api/hosts/{host['id']}/resource-samples"
    full = (await client.get(url)).json()[0]
    slim = (await client.get(url, params={"raw": "false"})).json()[0]
    assert full["raw"] == {"interfaces": {"x": 1}} and slim["raw"] == {}
    assert {k: v for k, v in slim.items() if k != "raw"} == {k: v for k, v in full.items() if k != "raw"}


async def test_the_dashboard_does_not_wait_for_a_dead_firewall_and_shows_the_newest_sample(client, monkeypatch):
    release = asyncio.Event()
    armed = False

    async def fake(host):
        if armed and host.name == "fw-dead":
            await release.wait()
            return {"status": "offline", "carp_status": None, "status_detail": "no answer"}
        return {"status": "online", "carp_status": None, "status_detail": None}

    monkeypatch.setattr(host_status_service, "_status_for", fake)
    monkeypatch.setattr(host_status_service, "LIST_PROBE_BUDGET", 0.2)
    ok = await _create_host(client, "fw-ok", "https://ok.test")
    await _create_host(client, "fw-dead", "https://dead.test")
    now = datetime.now(timezone.utc)
    async with SessionLocal() as db:
        ok_id = await db.scalar(select(OpnsenseHost.id).where(OpnsenseHost.name == "fw-ok"))
        for age, denied in ((60, ["base"]), (10, ["cpu"])):
            db.add(HostResourceSample(host_id=ok_id, sampled_at=now - timedelta(seconds=age), raw={"gateways": [], "denied": denied}))
        await db.commit()
    armed = True
    host_status_service._last.clear()
    try:
        rows = {h["name"]: h for h in (await asyncio.wait_for(client.get("/api/dashboard"), 3)).json()["hosts"]}
    finally:
        armed = False
        release.set()
    assert rows["fw-ok"]["id"] == ok["id"] and rows["fw-ok"]["status"] == "online"
    assert rows["fw-ok"]["api_rights_missing"] == ["cpu"]
    assert rows["fw-dead"]["status"] == "unknown" and rows["fw-dead"]["api_rights_missing"] is None


def test_the_cached_tls_contexts_still_verify():
    system = tls_pin_service.verify_argument(True, None)
    assert system is tls_pin_service.verify_argument(True, None)
    assert system.verify_mode == ssl.CERT_REQUIRED and system.check_hostname is True
    assert tls_pin_service.verify_argument(False, None) is False


def test_a_payload_without_placeholders_is_copied_without_reading_the_variables():
    class NoVariables:
        name = "fw"

        @property
        def variables(self):
            raise AssertionError("not needed without a placeholder")

    payload = {"source_net": "10.0.0.0/8", "log": "0", "n": 1}
    out = variables_service.resolve(payload, NoVariables())
    assert out == payload and out is not payload
