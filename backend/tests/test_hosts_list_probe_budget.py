"""RV19 F-A3: GET /api/hosts must not wait for one dead firewall (a probe of an unreachable address takes its whole 10 s timeout)."""
import asyncio
import time

import pytest

from app.services import host_status_service as svc
from tests.test_rules import _create_host


@pytest.fixture
def slow_probe(monkeypatch):
    """A fake probe: fw-dead never answers within the test, every other firewall answers at once."""
    release = asyncio.Event()
    calls = {"dead": 0, "armed": False}      # creating a host reads its status too: the dead one only stops answering once the test arms it

    async def fake(host):
        if host.name == "fw-dead" and calls["armed"]:
            calls["dead"] += 1
            await release.wait()
            return {"status": "offline", "carp_status": None, "status_detail": "no answer"}
        return {"status": "online", "carp_status": "MASTER", "status_detail": None}

    monkeypatch.setattr(svc, "_status_for", fake)
    monkeypatch.setattr(svc, "LIST_PROBE_BUDGET", 0.3)
    yield release, calls
    calls["armed"] = False
    release.set()


@pytest.mark.asyncio
async def test_the_list_does_not_wait_for_a_dead_firewall_and_reads_it_as_unknown(client, slow_probe):
    release, calls = slow_probe
    await _create_host(client, "fw-ok", "https://ok.test")
    await _create_host(client, "fw-dead", "https://dead.test")
    calls["armed"] = True; svc._last.clear()      # nothing known about it yet
    started = time.monotonic()
    rows = (await client.get("/api/hosts")).json()
    assert time.monotonic() - started < 2.0
    by_name = {r["name"]: r for r in rows}
    assert by_name["fw-ok"]["status"] == "online" and by_name["fw-ok"]["carp_status"] == "MASTER"
    assert by_name["fw-dead"]["status"] == "unknown"               # never guessed as online
    # a second read while the probe still runs does not start another one
    await client.get("/api/hosts")
    assert calls["dead"] == 1


@pytest.mark.asyncio
async def test_the_probe_goes_on_in_the_background_and_the_next_read_has_its_answer(client, slow_probe):
    release, calls = slow_probe
    await _create_host(client, "fw-dead", "https://dead.test")
    calls["armed"] = True; svc._last.clear()      # nothing known about it yet
    assert (await client.get("/api/hosts")).json()[0]["status"] == "unknown"
    release.set()
    await asyncio.sleep(0.1)
    assert (await client.get("/api/hosts")).json()[0]["status"] == "offline"


@pytest.mark.asyncio
async def test_a_slow_firewall_keeps_its_last_known_state(client, slow_probe):
    release, calls = slow_probe
    host = await _create_host(client, "fw-dead", "https://dead.test")
    calls["armed"] = True; svc._last.clear()      # nothing known about it yet
    import uuid
    svc._last[uuid.UUID(host["id"])] = {"status": "online", "carp_status": "BACKUP", "status_detail": None}     # the last probe that finished
    row = (await client.get("/api/hosts")).json()[0]
    assert row["status"] == "online" and row["carp_status"] == "BACKUP"


@pytest.mark.asyncio
async def test_a_disabled_firewall_is_disabled_not_unknown(client, slow_probe):
    _release, calls = slow_probe
    host = await _create_host(client, "fw-dead", "https://dead.test")
    await client.patch(f"/api/hosts/{host['id']}", json={"enabled": False})
    calls["armed"] = True; svc._last.clear()      # nothing known about it yet
    assert (await client.get("/api/hosts")).json()[0]["status"] == "disabled"
