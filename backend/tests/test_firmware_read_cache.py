"""RV21a B1/U6: the Update Center status read never piles up package queries on a firewall without internet, and keeps showing the last known values."""
import asyncio
import uuid

import httpx
import pytest

from app.services import firmware_read_cache as cache
from app.services.opnsense_client import OpnsenseAPIError
from tests.test_maintenance import mock_reads
from tests.test_rules import _create_host

BASE = "https://fw1.test"


def _calls(respx_mock, path):
    return sum(1 for call in respx_mock.calls if call.request.url.path.endswith(path))


class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(cache, "_now", c)
    cache.clear()
    yield c
    cache.clear()


def fetchers(counter, firmware=None, info=None, fail=False, slow=0.0, clock=None):
    async def get_info():
        counter["info"] += 1
        return {"product_version": "26.7.3"} if info is None else info
    async def get_status():
        counter["status"] += 1
        if clock is not None: clock.t += slow
        if fail: raise OpnsenseAPIError("down")
        return {"status": "none", "last_check": "Mon Dec 22 06:00:00 UTC 2026", "product_version": "26.7.3"} if firmware is None else firmware
    return get_info, get_status


@pytest.mark.asyncio
async def test_a_good_read_is_reused_for_a_short_time_then_read_again(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    a = await cache.read(host, *fetchers(n), "ready")
    b = await cache.read(host, *fetchers(n), "ready")
    assert n == {"info": 1, "status": 1} and a["stale"] is False and b["firmware"]["last_check"]
    clock.t += cache.FRESH + 1
    await cache.read(host, *fetchers(n), "ready")
    assert n == {"info": 2, "status": 2}


@pytest.mark.asyncio
async def test_after_a_slow_read_nothing_new_is_started_for_five_minutes_and_the_last_values_are_shown(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host, *fetchers(n, clock=clock, slow=cache.SLOW + 1), "ready")        # slow: the firewall waits for a package server
    clock.t += cache.FRESH + 5
    again = [await cache.read(host, *fetchers(n), "ready") for _ in range(3)]
    assert n == {"info": 1, "status": 1}                                                    # three page loads, no new query
    assert all(r["stale"] and r["firmware"]["last_check"] for r in again)
    clock.t += cache.BACKOFF
    await cache.read(host, *fetchers(n), "ready")
    assert n["status"] == 2


@pytest.mark.asyncio
async def test_a_failed_read_is_held_back_and_shows_the_last_values_but_a_first_failure_is_raised(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    with pytest.raises(OpnsenseAPIError):
        await cache.read(host, *fetchers(n, fail=True), "ready")                            # nothing known yet: the error is the answer
    assert n["status"] == 1
    host2, m = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host2, *fetchers(m), "ready")
    clock.t += cache.FRESH + 1
    held = await cache.read(host2, *fetchers(m, fail=True), "ready")                        # the firewall stops answering: the last values stay
    assert held["firmware"]["last_check"] and m["status"] == 2
    again = await cache.read(host2, *fetchers(m, fail=True), "ready")                      # held for five minutes: not asked again
    assert again["stale"] is True and again["firmware"]["last_check"] and m["status"] == 2


@pytest.mark.asyncio
async def test_only_one_read_runs_at_a_time(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    release = asyncio.Event()
    async def get_info(): n["info"] += 1; return {"product_version": "26.7.3"}
    async def get_status():
        n["status"] += 1
        await release.wait()
        return {"status": "none", "last_check": "x", "product_version": "26.7.3"}
    first = asyncio.ensure_future(cache.read(host, get_info, get_status, "ready"))
    await asyncio.sleep(0.01)
    second = asyncio.ensure_future(cache.read(host, get_info, get_status, "ready"))        # nothing known yet: it waits for the running read
    await asyncio.sleep(0.01)
    assert n == {"info": 1, "status": 1}
    release.set()
    a, b = await first, await second
    assert a["firmware"]["last_check"] == b["firmware"]["last_check"] == "x" and n == {"info": 1, "status": 1}


@pytest.mark.asyncio
async def test_what_a_running_check_leaves_out_is_put_back_from_the_last_good_read(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host, *fetchers(n), "ready")
    clock.t += cache.FRESH + 1
    got = await cache.read(host, *fetchers(n, firmware={"status": "none"}, info={}), "busy")      # no version, no time of the last check
    assert got["firmware"]["last_check"] == "Mon Dec 22 06:00:00 UTC 2026" and got["firmware"]["product_version"] == "26.7.3" and got["stale"] is True


@pytest.mark.asyncio
async def test_a_started_check_and_a_finished_job_make_the_next_read_ask_again(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host, *fetchers(n, clock=clock, slow=cache.SLOW + 1), "busy")
    await cache.read(host, *fetchers(n), "busy")
    assert n["status"] == 1
    await cache.read(host, *fetchers(n), "ready")                                           # busy before, ready now: something finished
    assert n["status"] == 2
    await cache.read(host, *fetchers(n, clock=clock, slow=cache.SLOW + 1), "ready")
    cache.invalidate(host)                                                                  # OPNexus started a check
    await cache.read(host, *fetchers(n), "ready")
    assert n["status"] >= 3


@pytest.mark.asyncio
async def test_page_loads_of_the_update_center_ask_the_firewall_once(client, respx_mock):
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    for _ in range(4):
        body = (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()
        assert body["state"]["version"] == "26.7.3"
    assert _calls(respx_mock, "/core/firmware/status") == 1 and _calls(respx_mock, "/core/firmware/info") == 1
    assert body["state"]["firmware_read_at"] is None


@pytest.mark.asyncio
async def test_the_card_keeps_the_last_version_and_check_time_while_the_firewall_answers_without_them(client, respx_mock):
    mock_reads(respx_mock)
    respx_mock.get(f"{BASE}/api/core/firmware/status").respond(200, json={"status": "none", "last_check": "Mon Dec 22 06:00:00 UTC 2026", "product_version": "26.7.3"})
    host = await _create_host(client, "fw1", BASE)
    first = (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()["state"]
    assert first["last_check"] and first["version"] == "26.7.3"
    cache.invalidate(uuid.UUID(host["id"]))
    respx_mock.get(f"{BASE}/api/core/firmware/info").mock(side_effect=httpx.ReadTimeout("slow"))
    respx_mock.get(f"{BASE}/api/core/firmware/status").respond(200, json={"status": "none"})
    respx_mock.get(f"{BASE}/api/core/firmware/running").respond(200, json={"status": "busy"})
    second = (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()["state"]
    assert second["version"] == "26.7.3" and second["last_check"] == first["last_check"] and second["firmware_read_at"]


@pytest.mark.asyncio
async def test_a_preview_still_reads_the_firewall_itself(client, respx_mock):
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    await client.get(f"/api/hosts/{host['id']}/maintenance")
    before = _calls(respx_mock, "/core/firmware/status")
    assert (await client.post(f"/api/hosts/{host['id']}/maintenance/preview", json={"action": "reboot"})).status_code == 200
    assert _calls(respx_mock, "/core/firmware/status") == before + 1


# ── RV23 (RV22 item 2): one query state per firewall for the status read and the check; kept package values; a hung check does not block ──────

GOOD = {"status": "update", "status_msg": "1 update", "last_check": "Mon Dec 22 06:00:00 UTC 2026", "product_version": "26.7.3", "product_latest": "26.7.4",
        "all_packages": {"curl": {"name": "curl"}}, "all_sets": {"base": {"name": "base"}}}


@pytest.mark.asyncio
async def test_a_degraded_read_keeps_the_available_update_and_the_package_changes_of_the_last_complete_read(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host, *fetchers(n, firmware=GOOD), "ready")
    clock.t += cache.FRESH + 1
    got = await cache.read(host, *fetchers(n, firmware={"status": "none"}, info={}), "busy")     # the firewall answered, but without the list (a check is under way)
    assert got["stale"] is True and got["firmware"]["status"] == "update" and got["firmware"]["product_latest"] == "26.7.4"
    assert got["firmware"]["all_packages"] == GOOD["all_packages"] and got["firmware"]["all_sets"] == GOOD["all_sets"]
    clock.t += cache.BACKOFF + 1                                                                   # the degraded read is what is stored now: the next answer still shows the good values
    again = await cache.read(host, *fetchers(n, firmware={"status": "none"}, info={}), "busy")
    assert again["firmware"]["all_packages"] == GOOD["all_packages"] and again["firmware"]["status"] == "update"


@pytest.mark.asyncio
async def test_a_complete_read_is_taken_as_it_is(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host, *fetchers(n, firmware=GOOD), "ready")
    clock.t += cache.FRESH + 1
    newer = {**GOOD, "status": "none", "all_packages": {}, "all_sets": {}, "product_latest": ""}
    got = await cache.read(host, *fetchers(n, firmware=newer), "ready")
    assert got["firmware"]["status"] == "none" and got["firmware"]["all_packages"] == {}


@pytest.mark.asyncio
async def test_a_read_that_is_under_way_counts_as_the_query_of_the_firewall_until_five_minutes_have_passed(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    release = asyncio.Event()
    async def get_info(): return {"product_version": "26.7.3"}
    async def get_status():
        await release.wait()
        return GOOD
    task = asyncio.ensure_future(cache.read(host, get_info, get_status, "ready"))
    await asyncio.sleep(0.01)
    assert cache.reading(host) is True
    clock.t += cache.CHECK_HOLD + 1
    assert cache.reading(host) is False                                  # a read that has been under way for 5 minutes is hung, it no longer holds anything back
    release.set()
    await task
    assert cache.reading(host) is False


@pytest.mark.asyncio
async def test_backoff_is_visible_to_the_check(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host, *fetchers(n, clock=clock, slow=cache.SLOW + 1), "ready")
    assert cache.backing_off(host) is True
    clock.t += cache.BACKOFF + 1
    assert cache.backing_off(host) is False


@pytest.mark.asyncio
async def test_while_our_own_check_keeps_the_firewall_busy_no_second_package_query_is_started(clock):
    from app.services import firmware_check_registry as registry
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host, *fetchers(n, firmware=GOOD), "ready")
    clock.t += cache.FRESH + 1
    registry.mark_started(host)                                          # a check was started (it also invalidates the read)
    for _ in range(3):
        got = await cache.read(host, *fetchers(n, firmware=GOOD), "busy")
        assert got["stale"] is True
    assert n["status"] == 1
    got = await cache.read(host, *fetchers(n, firmware=GOOD), "ready")   # the check is over: read again
    assert n["status"] == 2 and got["stale"] is False
    registry.forget(host)


@pytest.mark.asyncio
async def test_the_automatic_check_is_not_started_while_a_status_read_is_under_way_or_backing_off(client, respx_mock):
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    hid = uuid.UUID(host["id"])
    route = respx_mock.post(f"{BASE}/api/core/firmware/check").respond(200, json={"status": "ok", "msg_uuid": "c1"})
    entry = cache._entries.setdefault(hid, cache._Entry())
    entry.hold_until = cache._now() + 120                                # after a slow read
    skipped = await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates?automatic=true")
    assert skipped.status_code == 202 and skipped.json()["status"] == "recent" and route.call_count == 0
    manual = await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")                # the click always works
    assert manual.json().get("msg_uuid") == "c1" and route.call_count == 1
    cache.clear()
    from app.services import firmware_check_registry as registry
    registry.forget(hid)
    entry = cache._entries.setdefault(hid, cache._Entry())
    entry.inflight = asyncio.ensure_future(asyncio.sleep(30))
    entry.inflight_at = cache._now()
    try:
        running = await client.post(f"/api/hosts/{host['id']}/maintenance/check-updates")
        assert running.json()["status"] == "running" and route.call_count == 1
    finally:
        entry.inflight.cancel()
        cache.clear()


UPDATES = {"status": "update", "status_msg": "There are 102 updates available.", "status_reboot": "1", "all_packages": {"x": {}},
           "last_check": "Mon Dec 22 06:00:00 UTC 2026", "product_version": "26.7.3"}
ASK_AGAIN = {"status": "none", "status_msg": "Firewall requires to check for update first."}      # after an update and its restart


@pytest.mark.asyncio
async def test_the_package_changes_of_the_old_version_are_not_filled_in_after_an_update(clock):
    """The firewall was updated (here or by hand): "updates available" and "restart needed" of the old version are over."""
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host, *fetchers(n, firmware=UPDATES), "ready")
    clock.t += cache.FRESH + 1
    got = await cache.read(host, *fetchers(n, firmware=ASK_AGAIN, info={"product_version": "26.7.4"}), "ready")
    assert got["firmware"]["status"] == "none" and got["firmware"].get("status_reboot") is None
    assert got["firmware"].get("last_check") is None and got["firmware"]["status_msg"].startswith("Firewall requires")


@pytest.mark.asyncio
async def test_after_an_installation_started_by_opnexus_nothing_old_is_filled_in(clock):
    host, n = uuid.uuid4(), {"info": 0, "status": 0}
    await cache.read(host, *fetchers(n, firmware=UPDATES), "ready")
    cache.invalidate(host, installs=True)
    got = await cache.read(host, *fetchers(n, firmware=ASK_AGAIN, info={}), "ready")
    assert got["firmware"]["status"] == "none" and got["firmware"].get("status_reboot") is None and got["firmware"].get("all_packages") is None


@pytest.mark.asyncio
async def test_a_restarting_firewall_answers_with_a_web_page_that_is_not_passed_on(client, respx_mock):
    from app.services import opnsense_client
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    respx_mock.get(f"{BASE}/api/core/firmware/running").mock(return_value=httpx.Response(404, text="<!DOCTYPE html>\n<html><body>nope</body></html>"))
    answer = (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()
    assert opnsense_client.WEB_PAGE_ANSWER in answer["error"] and "<" not in answer["error"], answer
