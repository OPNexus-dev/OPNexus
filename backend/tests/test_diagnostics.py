"""Ping / traceroute / port probe / DNS lookup run from a firewall."""
import asyncio
import copy
import json
import uuid as _uuid

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import dns_diagnostics as dd
from app.services import dns_inventory
from tests.opnsense_fixtures import load
from tests.test_api_tokens import _bearer, _login, _make
from tests.test_dns_inventory import _mock as _dns_mock
from tests.test_dns_inventory import _sel, _settings

BASE = "https://10.20.30.85"


async def _host(client, respx_mock, name="fw-diag"):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    return (await client.post("/api/hosts", json={"name": name, "base_url": BASE, "api_key": "k", "api_secret": "s"})).json()["id"]


def _url(path):
    return f"{BASE}/api{path}"


async def _events(host_id):
    async with SessionLocal() as db:
        rows = await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.kind == "diagnostic").order_by(AuditEvent.created_at))
        return list(rows.all())


@pytest.fixture
def fast_sleep(monkeypatch):
    async def instant(_seconds):
        return None
    monkeypatch.setattr(asyncio, "sleep", instant)


@pytest.mark.asyncio
async def test_traceroute_is_parsed_and_audited(client, respx_mock):
    host_id = await _host(client, respx_mock)
    sent = respx_mock.post(_url("/diagnostics/traceroute/set")).mock(return_value=httpx.Response(200, json={
        "result": "ok", "response": {"notice": "traceroute to x", "rows": [
            {"address": "10.0.0.1", "ttl": "1", "AS": "AS0", "host": "gw.lan", "probes": "0.4 ms"}]}}))
    resp = await client.post(f"/api/hosts/{host_id}/diagnostics/traceroute", json={"target": "example.com", "protocol": "icmp"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["hops"] == [{"ttl": "1", "address": "10.0.0.1", "host": "gw.lan", "as": "AS0", "probes": "0.4 ms", "silent": False}]
    assert json.loads(sent.calls.last.request.content)["traceroute"]["settings"]["hostname"] == "example.com"
    events = await _events(host_id)
    assert [(e.action, e.status, e.entity_name) for e in events] == [("diag.traceroute", "ok", "example.com")]


@pytest.mark.asyncio
async def test_bad_targets_never_reach_the_firewall(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-diag2")
    route = respx_mock.post(_url("/diagnostics/traceroute/set")).mock(return_value=httpx.Response(200, json={"result": "ok", "response": {}}))
    for bad in ("a;b", "x y", "$(reboot)", "-h", "a" * 300, "host/../x"):
        resp = await client.post(f"/api/hosts/{host_id}/diagnostics/traceroute", json={"target": bad})
        assert resp.status_code == 422, bad
    assert not route.called
    assert (await client.post(f"/api/hosts/{host_id}/diagnostics/portprobe", json={"target": "x.test", "port": 70000})).status_code == 422
    assert (await client.post(f"/api/hosts/{host_id}/diagnostics/ping", json={"target": "x.test", "count": 500})).status_code == 422
    assert (await client.post(f"/api/hosts/{host_id}/diagnostics/ping", json={"target": "x.test", "source": "not-an-ip"})).status_code == 422


@pytest.mark.asyncio
async def test_the_firewalls_own_validation_is_reported_as_422_and_audited(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-diag3")
    respx_mock.post(_url("/diagnostics/dns_diagnostics/set")).mock(return_value=httpx.Response(200, json={
        "result": "failed", "validations": {"dns.settings.server": "Provide a valid server."}}))
    resp = await client.post(f"/api/hosts/{host_id}/diagnostics/dns", json={"name": "example.com", "server": "1.2.3.4"})
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == "server"
    assert [(e.status) for e in await _events(host_id)] == ["failed"]


@pytest.mark.asyncio
async def test_portprobe_reports_open_or_closed_and_never_the_banner(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-diag4")
    answers = iter([
        {"result": "ok", "response": {"message": "Connection to 10.0.0.1 443 port [tcp/https] succeeded!", "payload": "SSH-2.0-SECRET-BANNER"}},
        {"result": "ok", "response": {"message": "nc: connect to 10.0.0.1 port 1 (tcp) failed: Operation timed out", "payload": ""}},
    ])
    respx_mock.post(_url("/diagnostics/portprobe/set")).mock(side_effect=lambda r: httpx.Response(200, json=next(answers)))
    opened = await client.post(f"/api/hosts/{host_id}/diagnostics/portprobe", json={"target": "10.0.0.1", "port": 443})
    closed = await client.post(f"/api/hosts/{host_id}/diagnostics/portprobe", json={"target": "10.0.0.1", "port": 1})
    assert opened.json()["open"] is True and closed.json()["open"] is False
    assert "SECRET-BANNER" not in opened.text


@pytest.mark.asyncio
async def test_dns_lookup(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-diag5")
    respx_mock.post(_url("/diagnostics/dns_diagnostics/set")).mock(return_value=httpx.Response(200, json={"result": "ok", "response": {
        "A": {"answers": ["example.com.\t300\tIN\tA\t192.0.2.1"], "query_time": "42 msec", "server": "10.0.0.1"}}}))
    body = (await client.post(f"/api/hosts/{host_id}/diagnostics/dns", json={"name": "example.com"})).json()
    assert body["records"]["A"]["answers"][0].endswith("192.0.2.1") and body["records"]["A"]["query_time"] == "42 msec"


@pytest.mark.asyncio
async def test_dns_lookup_without_a_server_asks_the_firewalls_own_dns_service(client, respx_mock):
    """1.46 (LE-7): with no server `drill` took one of the resolver list per record type; the page now asks 127.0.0.1 like the DNS page, a server that is named stays."""
    host_id = await _host(client, respx_mock, "fw-diag5b")
    route = respx_mock.post(_url("/diagnostics/dns_diagnostics/set")).mock(return_value=httpx.Response(200, json={"result": "ok", "response": {}}))
    assert (await client.post(f"/api/hosts/{host_id}/diagnostics/dns", json={"name": "example.com"})).status_code == 200
    assert json.loads(route.calls.last.request.content)["dns"]["settings"]["server"] == "127.0.0.1"
    assert (await client.post(f"/api/hosts/{host_id}/diagnostics/dns", json={"name": "example.com", "server": "192.0.2.53"})).status_code == 200
    assert json.loads(route.calls.last.request.content)["dns"]["settings"]["server"] == "192.0.2.53"


@pytest.mark.asyncio
async def test_ping_runs_a_job_and_always_cleans_it_up(client, respx_mock, fast_sleep):
    host_id = await _host(client, respx_mock, "fw-diag6")
    respx_mock.post(_url("/diagnostics/ping/set")).mock(return_value=httpx.Response(200, json={"result": "ok", "uuid": "job-1"}))
    start = respx_mock.post(_url("/diagnostics/ping/start/job-1")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    row = {"id": "job-1", "status": "running", "send": 4, "received": 4, "loss": "0.0%", "min": 0.3, "avg": 0.4, "max": 0.5, "std-dev": 0.05, "last_error": None}
    respx_mock.get(_url("/diagnostics/ping/searchJobs")).mock(return_value=httpx.Response(200, json={"rows": [row]}))
    stop = respx_mock.post(_url("/diagnostics/ping/stop/job-1")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    remove = respx_mock.post(_url("/diagnostics/ping/remove/job-1")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    resp = await client.post(f"/api/hosts/{host_id}/diagnostics/ping", json={"target": "10.0.0.1", "count": 4})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["sent"], body["received"], body["loss"], body["avg"]) == (4, 4, "0.0%", 0.4)
    assert start.called and stop.called and remove.called


@pytest.mark.asyncio
async def test_ping_job_is_removed_even_when_polling_fails(client, respx_mock, fast_sleep):
    host_id = await _host(client, respx_mock, "fw-diag7")
    respx_mock.post(_url("/diagnostics/ping/set")).mock(return_value=httpx.Response(200, json={"result": "ok", "uuid": "job-2"}))
    respx_mock.post(_url("/diagnostics/ping/start/job-2")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    respx_mock.get(_url("/diagnostics/ping/searchJobs")).mock(side_effect=httpx.ConnectError("gone"))
    stop = respx_mock.post(_url("/diagnostics/ping/stop/job-2")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    remove = respx_mock.post(_url("/diagnostics/ping/remove/job-2")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    resp = await client.post(f"/api/hosts/{host_id}/diagnostics/ping", json={"target": "10.0.0.1"})
    assert resp.status_code == 502
    assert stop.called and remove.called       # no orphaned job on the firewall
    assert [e.status for e in await _events(host_id)] == ["failed"]


@pytest.mark.asyncio
async def test_only_admins_can_run_probes(anon_client, client, respx_mock):
    from httpx import ASGITransport, AsyncClient
    from app.main import app
    host_id = await _host(client, respx_mock, "fw-diag8")
    assert (await anon_client.post(f"/api/hosts/{host_id}/diagnostics/dns", json={"name": "example.com"})).status_code == 401
    created = await client.post("/api/users", json={"username": "diag_ro", "password": "Diag-Read-Only-2026", "role": "read_only"})
    assert created.status_code == 201, created.text
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ro:
            assert (await ro.post("/api/auth/login", json={"username": "diag_ro", "password": "Diag-Read-Only-2026"})).status_code == 200
            probe = respx_mock.post(_url("/diagnostics/dns_diagnostics/set")).mock(return_value=httpx.Response(200, json={"result": "ok", "response": {}}))
            for tool, body in (("dns", {"name": "example.com"}), ("ping", {"target": "10.0.0.1"}), ("traceroute", {"target": "10.0.0.1"}), ("portprobe", {"target": "10.0.0.1", "port": 22})):
                assert (await ro.post(f"/api/hosts/{host_id}/diagnostics/{tool}", json=body)).status_code == 403, tool
            assert not probe.called
    finally:
        await client.delete(f"/api/users/{created.json()['id']}")


@pytest.mark.asyncio
async def test_hops_that_never_answered_come_back_as_explicit_silent_rows(client, respx_mock):
    """T5: the firewall skips them (TTL 1 -> 3); an all-silent route is an empty list the UI explains."""
    host_id = await _host(client, respx_mock, "fw-diag-silent")
    route = respx_mock.post(_url("/diagnostics/traceroute/set"))
    route.mock(return_value=httpx.Response(200, json={"result": "ok", "response": {"notice": "n", "rows": [
        {"address": "10.0.0.1", "ttl": "1", "AS": "", "host": "", "probes": "0.4 ms"},
        {"address": "192.0.2.9", "ttl": "3", "AS": "", "host": "", "probes": "9 ms"}]}}))
    hops = (await client.post(f"/api/hosts/{host_id}/diagnostics/traceroute", json={"target": "example.com"})).json()["hops"]
    assert [(h["ttl"], h["address"], h["silent"]) for h in hops] == [("1", "10.0.0.1", False), ("2", "", True), ("3", "192.0.2.9", False)]
    route.mock(return_value=httpx.Response(200, json={"result": "ok", "response": {"notice": "n", "rows": []}}))
    assert (await client.post(f"/api/hosts/{host_id}/diagnostics/traceroute", json={"target": "example.com"})).json()["hops"] == []


# ── DNS diagnostics of the 1.44 strand (WP-17): resolve on several firewalls, statistics, blocklist test ─────────────────────────────────────
PW17 = "wp17-role-password-1"


def _base(n: int) -> str:
    return f"https://fw-diag-{n}.test"


@pytest.fixture(autouse=True)
def _fresh_limits():
    dd.reset()
    dns_inventory._attempts.clear()
    yield
    dd.reset()
    dns_inventory._attempts.clear()


async def _fw(client, respx_mock, n: int, *, forwards=(), blocklists=(), enabled=True) -> tuple[str, dict]:
    """A firewall with its own base URL; `forwards` = (server, port, kind, enabled) rows, `blocklists` = (description, enabled) rows."""
    base = _base(n)
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host_id = (await client.post("/api/hosts", json={"name": f"fw-d{n}", "base_url": base, "api_key": "k", "api_secret": "s"})).json()["id"]
    raw = copy.deepcopy(_settings())
    raw["unbound"]["dots"]["dot"] = {f"f{i}": {"enabled": "1" if on else "0", "type": _sel({"dot": "DNS over TLS", "forward": "Forward"}, kind), "domain": "",
                                                "server": server, "port": str(port), "verify": "", "forward_tcp_upstream": "0", "forward_first": "0",
                                                "description": ""} for i, (server, port, kind, on) in enumerate(forwards)}
    raw["unbound"]["dnsbl"] = {"blocklist": {f"b{i}": {"enabled": "1" if on else "0", "description": text, "type": {}} for i, (text, on) in enumerate(blocklists)}
                               if blocklists else []}
    calls = _dns_mock(respx_mock, base=base, settings=raw)
    calls["lookup"] = respx_mock.post(f"{base}/api/diagnostics/dns_diagnostics/set").mock(return_value=httpx.Response(200, json={
        "result": "ok", "response": {"A": {"answers": ["host-a.example.test.\t300\tIN\tA\t192.0.2.10"], "query_time": "12 msec", "server": "192.0.2.1"}}}))
    calls["stats"] = respx_mock.get(f"{base}/api/unbound/diagnostics/stats").mock(return_value=httpx.Response(200, json=load("unbound_diagnostics_stats")))
    calls["blocklist"] = respx_mock.post(f"{base}/api/unbound/diagnostics/test_blocklist").mock(
        return_value=httpx.Response(200, json={"status": "OK", "action": "Pass"}))
    if not enabled:
        assert (await client.patch(f"/api/hosts/{host_id}", json={"enabled": False})).status_code == 200
    return host_id, calls


def _lookups(calls_by_host) -> int:
    return sum(c["lookup"].call_count for c in calls_by_host)


@pytest.mark.asyncio
async def test_resolve_rejects_more_than_20_hosts(client, respx_mock):
    host_id, calls = await _fw(client, respx_mock, 1)
    ids = [host_id] + [str(_uuid.uuid4()) for _ in range(20)]
    resp = await client.post("/api/dns/resolve", json={"name": "host-a.example.test", "host_ids": ids})
    assert resp.status_code == 422
    assert (await client.post("/api/dns/resolve", json={"name": "host-a.example.test", "host_ids": []})).status_code == 422
    assert calls["lookup"].call_count == 0
    # exactly 20 is fine (here: the same firewall twice is one firewall; 20 unknown ones are 404, not 422)
    twenty = await client.post("/api/dns/resolve", json={"name": "host-a.example.test", "host_ids": [host_id] * 20})
    assert twenty.status_code == 200 and len(twenty.json()["results"]) == 1


@pytest.mark.asyncio
async def test_resolve_audits_once_per_host_and_answers_in_the_order_asked(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 2)
    b, cb = await _fw(client, respx_mock, 3)
    c, cc = await _fw(client, respx_mock, 4)
    resp = await client.post("/api/dns/resolve", json={"name": "host-a.example.test", "host_ids": [c, a, b, a]})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert [r["host_name"] for r in body["results"]] == ["fw-d4", "fw-d2", "fw-d3"]       # the order asked, the duplicate once
    assert all(r["ok"] and r["error"] is None and r["records"]["A"]["query_time"] == "12 msec" for r in body["results"])
    assert body["name"] == "host-a.example.test" and body["server"] == ""
    assert _lookups([ca, cb, cc]) == 3
    for host_id in (a, b, c):
        assert [(e.action, e.status, e.entity_name) for e in await _events(host_id)] == [("diag.dns", "ok", "host-a.example.test")]


@pytest.mark.asyncio
async def test_resolve_checks_the_name_before_anything_leaves(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 5)
    for bad in ("a;b", "x y", "$(reboot)", "-h", "a" * 300, "host/../x", "a\nb"):
        resp = await client.post("/api/dns/resolve", json={"name": bad, "host_ids": [a]})
        assert resp.status_code == 422, bad
    assert (await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a], "server": "not-an-ip"})).status_code == 422
    assert ca["lookup"].call_count == 0
    assert await _events(a) == []
    # refused input never used up the rate budget
    for _ in range(dd.RESOLVE_PER_ACCOUNT):
        assert (await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a]})).status_code == 200


@pytest.mark.asyncio
async def test_resolve_without_a_server_asks_the_firewalls_own_dns_service(client, respx_mock):
    """Live 1.44: without a server OPNsense's lookup script lets drill pick from resolv.conf (127.0.0.1 AND the upstreams) at random, so the same
    name came back as an answer or as "no record" from one call to the next. The fan-out asks 127.0.0.1, the firewall's own DNS service."""
    a, ca = await _fw(client, respx_mock, 29)
    b, cb = await _fw(client, respx_mock, 30)
    resp = await client.post("/api/dns/resolve", json={"name": "host-a.example.test", "host_ids": [a, b]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["server"] == ""                      # the answer still says "no server asked for"
    for calls in (ca, cb):
        assert json.loads(calls["lookup"].calls.last.request.content)["dns"]["settings"] == {"hostname": "host-a.example.test", "server": "127.0.0.1"}


@pytest.mark.asyncio
async def test_resolve_unknown_firewall_is_404_and_nothing_is_asked(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 6)
    resp = await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a, str(_uuid.uuid4())]})
    assert resp.status_code == 404 and resp.json()["detail"]["code"] == "HOST_NICHT_GEFUNDEN"
    assert ca["lookup"].call_count == 0


@pytest.mark.asyncio
async def test_resolve_with_a_server_tests_only_a_plain_forward_the_firewall_lists(client, respx_mock):
    """Not a way to make a firewall query any address: `server` has to be an enabled plain forward on port 53 of that very firewall."""
    a, ca = await _fw(client, respx_mock, 7, forwards=[("192.0.2.53", 53, "forward", True)])
    b, cb = await _fw(client, respx_mock, 8, forwards=[("198.51.100.1", 53, "forward", True), ("192.0.2.53", 53, "dot", True)])
    c, cc = await _fw(client, respx_mock, 9, forwards=[("192.0.2.53", 53, "forward", False)])
    d, cd = await _fw(client, respx_mock, 10, forwards=[("192.0.2.53", 53053, "forward", True)])
    resp = await client.post("/api/dns/resolve", json={"name": "host-a.example.test", "host_ids": [a, b, c, d], "server": "192.0.2.53"})
    assert resp.status_code == 200, resp.text
    rows = {r["host_name"]: r for r in resp.json()["results"]}
    assert rows["fw-d7"]["ok"] and rows["fw-d7"]["error"] is None
    for name in ("fw-d8", "fw-d9", "fw-d10"):    # a DoT entry, a disabled forward and a forward on another port do not count
        assert rows[name]["error"] == "server_not_forward" and not rows[name]["ok"] and rows[name]["records"] == {}, name
    assert json.loads(ca["lookup"].calls.last.request.content)["dns"]["settings"] == {"hostname": "host-a.example.test", "server": "192.0.2.53"}
    assert _lookups([cb, cc, cd]) == 0 and await _events(b) == []     # refused rows: no call, no audit entry
    # a free address that no firewall lists: nothing is sent anywhere
    free = await client.post("/api/dns/resolve", json={"name": "host-a.example.test", "host_ids": [a, b], "server": "10.0.0.1"})
    assert [r["error"] for r in free.json()["results"]] == ["server_not_forward"] * 2
    assert ca["lookup"].call_count == 1


@pytest.mark.asyncio
async def test_resolve_one_failing_firewall_does_not_fail_the_rest(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 11)
    b, cb = await _fw(client, respx_mock, 12)
    c, cc = await _fw(client, respx_mock, 13)
    cb["lookup"].mock(side_effect=httpx.ConnectError("down"))
    cc["lookup"].mock(return_value=httpx.Response(200, json={"result": "failed", "validations": {"dns.settings.hostname": "Provide a valid hostname."}}))
    rows = {r["host_name"]: r for r in (await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a, b, c]})).json()["results"]}
    assert (rows["fw-d11"]["ok"], rows["fw-d12"]["error"], rows["fw-d13"]["error"]) == (True, "unreachable", "rejected")
    assert [e.status for e in await _events(b)] == ["failed"] and [e.status for e in await _events(c)] == ["failed"]


@pytest.mark.asyncio
async def test_resolve_reports_a_query_that_failed_instead_of_no_record(client, respx_mock):
    """query_dns.py puts the stderr of drill in `error_message` and answers nothing else: that is a failed query, not an empty answer."""
    a, ca = await _fw(client, respx_mock, 27)
    b, cb = await _fw(client, respx_mock, 28)
    cb["lookup"].mock(return_value=httpx.Response(200, json={"result": "ok", "response": {"error_message": "Error: error sending query: Could not send or receive"}}))
    rows = {r["host_name"]: r for r in (await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a, b]})).json()["results"]}
    assert rows["fw-d27"]["ok"] and rows["fw-d27"]["message"] == ""
    assert (rows["fw-d28"]["ok"], rows["fw-d28"]["error"], rows["fw-d28"]["records"]) == (False, "query_failed", {})
    assert rows["fw-d28"]["message"].startswith("Error: error sending query")


@pytest.mark.asyncio
async def test_the_single_firewall_lookup_reports_the_error_message_and_no_none_text(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-diag-err")
    respx_mock.post(_url("/diagnostics/dns_diagnostics/set")).mock(return_value=httpx.Response(200, json={"result": "ok", "response": {
        "PTR": {"answers": ["1.2.0.192.in-addr.arpa. 300 IN PTR host-a.example.test."], "query_time": None, "server": None}}}))
    body = (await client.post(f"/api/hosts/{host_id}/diagnostics/dns", json={"name": "192.0.2.1"})).json()
    assert body["records"]["PTR"]["query_time"] == "" and body["records"]["PTR"]["server"] == "" and "error" not in body
    respx_mock.post(_url("/diagnostics/dns_diagnostics/set")).mock(return_value=httpx.Response(200, json={"result": "ok", "response": {"error_message": "x" * 500}}))
    failed = (await client.post(f"/api/hosts/{host_id}/diagnostics/dns", json={"name": "ok.example.test"})).json()
    assert failed["records"] == {} and failed["error"] == "x" * 300


@pytest.mark.asyncio
async def test_resolve_skips_a_firewall_that_is_switched_off(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 14)
    b, cb = await _fw(client, respx_mock, 15, enabled=False)
    rows = (await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a, b]})).json()["results"]
    assert [(r["host_name"], r["ok"], r["error"]) for r in rows] == [("fw-d14", True, None), ("fw-d15", False, "disabled")]      # the order asked
    assert cb["lookup"].call_count == 0


@pytest.mark.asyncio
async def test_resolve_is_rate_limited_with_the_seconds_to_wait(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 16)
    for _ in range(dd.RESOLVE_PER_ACCOUNT):
        assert (await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a]})).status_code == 200
    resp = await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a]})
    assert resp.status_code == 429 and resp.json()["detail"]["code"] == "DNS_DIAGNOSTICS_THROTTLED" and 1 <= resp.json()["detail"]["params"]["wait"] <= 60
    assert ca["lookup"].call_count == dd.RESOLVE_PER_ACCOUNT
    for key in list(dd._calls):                                                              # a minute later
        dd._calls[key] = [t - dd.WINDOW_SECONDS - 1 for t in dd._calls[key]]
    assert (await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a]})).status_code == 200


@pytest.mark.asyncio
async def test_stats_return_sums_only(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 17)
    resp = await client.get(f"/api/hosts/{a}/dns/stats")
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"host_id": a, "available": True, "reason": None, "queries": 95490, "cache_hits": 84800, "cache_misses": 10690, "hit_ratio": 0.8881}
    assert "thread0" not in resp.text and "recursion" not in resp.text and "requestlist" not in resp.text      # nothing of the rest of the answer
    assert ca["stats"].call_count == 1
    await client.get(f"/api/hosts/{a}/dns/stats")
    assert ca["stats"].call_count == 1          # the second click inside five seconds reads nothing


@pytest.mark.asyncio
async def test_stats_say_why_there_are_none(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 18)

    async def reason(**mock):
        dd.reset()
        ca["stats"].mock(**mock)
        body = (await client.get(f"/api/hosts/{a}/dns/stats")).json()
        assert not body["available"] and body["queries"] is None and body["cache_hits"] is None and body["hit_ratio"] is None
        return body["reason"]
    assert await reason(return_value=httpx.Response(200, json={"status": "failed"})) == "not_running"
    assert await reason(return_value=httpx.Response(403, json={"status": 403, "message": "Forbidden"})) == "forbidden"
    assert await reason(side_effect=httpx.ConnectError("down")) == "unreachable"
    assert await reason(return_value=httpx.Response(200, json={"status": "ok", "data": {"total": {"num": {"queries": "x"}}}})) == "invalid_answer"
    assert await reason(return_value=httpx.Response(200, json={"status": "ok", "data": {"total": {"num": {"queries": "-1", "cachehits": "0", "cachemiss": "0"}}}})) == "invalid_answer"
    assert await reason(return_value=httpx.Response(200, json={"status": "ok", "data": {"thread0": {}}})) == "invalid_answer"


def test_parse_stats_ratio_and_zero_queries():
    class H:
        id = _uuid.uuid4()
    zero = dd.parse_stats(H, {"status": "ok", "data": {"total": {"num": {"queries": "0", "cachehits": "0", "cachemiss": "0"}}}})
    assert zero.available and zero.queries == 0 and zero.hit_ratio is None
    third = dd.parse_stats(H, {"status": "ok", "data": {"total": {"num": {"queries": "3", "cachehits": "1", "cachemiss": "2"}}}})
    assert third.hit_ratio == 0.3333
    over = dd.parse_stats(H, {"status": "ok", "data": {"total": {"num": {"queries": "1", "cachehits": "5", "cachemiss": "0"}}}})
    assert over.hit_ratio == 1.0
    assert not dd.parse_stats(H, None).available


@pytest.mark.asyncio
async def test_blocklist_test_without_active_policy_is_409(client, respx_mock):
    none_at_all, c1 = await _fw(client, respx_mock, 19)
    switched_off, c2 = await _fw(client, respx_mock, 20, blocklists=[("ads", False)])
    for host_id in (none_at_all, switched_off):
        resp = await client.post(f"/api/hosts/{host_id}/dns/blocklist-test", json={"domain": "ads.example.test"})
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "DNS_NO_ACTIVE_BLOCKLIST"
    assert c1["blocklist"].call_count == 0 and c2["blocklist"].call_count == 0
    assert await _events(none_at_all) == []


@pytest.mark.asyncio
async def test_blocklist_test_reports_block_and_pass_audits_and_leaks_nothing_else(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 21, blocklists=[("kids", True)])
    ca["blocklist"].mock(return_value=httpx.Response(200, json={"status": "OK", "action": "Block", "policy": {
        "uuid": "u1", "bl": "ag", "source_nets": ["192.0.2.0/24"], "policy": "kids", "category": "Ads"}}))
    resp = await client.post(f"/api/hosts/{a}/dns/blocklist-test", json={"domain": "Ads.Example.Test."})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"domain": "ads.example.test", "blocked": True}      # LBC-9: no policy field: the firewall names none (live: always empty)
    assert "192.0.2.0" not in resp.text and "u1" not in resp.text
    assert json.loads(ca["blocklist"].calls.last.request.content) == {"domain": "ads.example.test"}       # `src` stays at the firewall's default
    ca["blocklist"].mock(return_value=httpx.Response(200, json={"status": "OK", "action": "Pass"}))
    assert (await client.post(f"/api/hosts/{a}/dns/blocklist-test", json={"domain": "fine.example.test"})).json() == {"domain": "fine.example.test", "blocked": False}
    assert [(e.action, e.status, e.entity_name) for e in await _events(a)] == [("diag.dns_blocklist", "ok", "ads.example.test"), ("diag.dns_blocklist", "ok", "fine.example.test")]


@pytest.mark.asyncio
async def test_blocklist_test_bad_domains_never_reach_the_firewall(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 22, blocklists=[("kids", True)])
    for bad in ("a b", "-x.example.test", "x.example.test-", "x;y.test", "$(reboot).test", "a" * 300, "a" * 64 + ".test", "ü.example.test", "a\nb.test",
                "a..b.test", ".", "192.0.2.1:53", "-h", ".".join(["a" * 60] * 5)):
        resp = await client.post(f"/api/hosts/{a}/dns/blocklist-test", json={"domain": bad})
        assert resp.status_code == 422, bad
    assert ca["blocklist"].call_count == 0 and await _events(a) == []


@pytest.mark.asyncio
async def test_blocklist_test_answers_that_are_not_an_answer_are_a_502(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 23, blocklists=[("kids", True)])
    for answer in ({"status": "error"}, {"status": "error", "action": "Pass"}, {"status": "OK", "action": "Maybe"}, ["x"], {}):
        dd.reset()
        ca["blocklist"].mock(return_value=httpx.Response(200, json=answer))
        resp = await client.post(f"/api/hosts/{a}/dns/blocklist-test", json={"domain": "x.example.test"})
        assert resp.status_code == 502, answer
    assert {e.status for e in await _events(a)} == {"failed"}


@pytest.mark.asyncio
async def test_blocklist_test_is_rate_limited_per_firewall(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 24, blocklists=[("kids", True)])
    b, cb = await _fw(client, respx_mock, 25, blocklists=[("kids", True)])
    for _ in range(dd.BLOCKLIST_PER_ACCOUNT):
        assert (await client.post(f"/api/hosts/{a}/dns/blocklist-test", json={"domain": "x.example.test"})).status_code == 200
    resp = await client.post(f"/api/hosts/{a}/dns/blocklist-test", json={"domain": "x.example.test"})
    assert resp.status_code == 429 and resp.json()["detail"]["code"] == "DNS_DIAGNOSTICS_THROTTLED"
    assert (await client.post(f"/api/hosts/{b}/dns/blocklist-test", json={"domain": "x.example.test"})).status_code == 200      # the other firewall is not affected


async def _role_client(client, name, role_permissions=None, role="read_only"):
    if role_permissions is not None:
        assert (await client.post("/api/roles", json={"name": name, "permissions": role_permissions})).status_code == 201
        role = name
    resp = await client.post("/api/users", json={"username": f"user-{name}", "password": PW17, "role": role})
    assert resp.status_code == 201, resp.text
    return await _login(f"user-{name}", PW17)


@pytest.mark.asyncio
async def test_who_may_ask(client, anon_client, respx_mock):
    a, ca = await _fw(client, respx_mock, 26, blocklists=[("kids", True)])
    resolve, blocklist, stats = ("POST", "/api/dns/resolve", {"name": "ok.example.test", "host_ids": [a]}), \
        ("POST", f"/api/hosts/{a}/dns/blocklist-test", {"domain": "x.example.test"}), ("GET", f"/api/hosts/{a}/dns/stats", None)

    async def codes(who):
        return [(await who.request(m, p, json=b)).status_code for m, p, b in (resolve, blocklist, stats)]
    viewer = await _role_client(client, "viewer17")
    assert await codes(viewer) == [403, 403, 200]                        # a read-only role may read the statistics, not make a firewall query anything
    token = (await _make(client, scope="read", name="read17"))["token"]
    async with _bearer(token) as bearer:
        assert await codes(bearer) == [403, 403, 200]
    nohost = await _role_client(client, "nohost17", ["audit.read"])
    assert await codes(nohost) == [403, 403, 403]
    only_read = await _role_client(client, "onlyread17", ["hosts.read"])
    assert await codes(only_read) == [403, 403, 200]
    preparer = await _role_client(client, "prep17", ["hosts.read", "hosts.prepare"])
    assert await codes(preparer) == [200, 200, 200]
    assert (await client.post("/api/dns/resolve", json={"name": "ok.example.test", "host_ids": [a]})).status_code == 200
    assert await codes(anon_client) == [401, 401, 401]
    for c in (viewer, nohost, only_read, preparer):
        await c.aclose()


def test_the_domain_check_does_not_rely_on_the_request_schema():
    from fastapi import HTTPException
    for bad in (".".join(["a" * 60] * 5), "a" * 64 + ".test", "-x.test", "a b", "ü.test", "x..test", ""):
        with pytest.raises(HTTPException) as caught:
            dd.clean_domain(bad)
        assert caught.value.status_code == 422, bad
    assert dd.clean_domain(" Ads.Example.Test. ") == "ads.example.test" and dd.clean_domain("_dmarc.example.test") == "_dmarc.example.test"


def test_addresses_are_compared_as_addresses():
    assert dd._same_address("2001:db8::53", "2001:0db8:0:0:0:0:0:53") and dd._same_address(" 192.0.2.53 ", "192.0.2.53")
    assert not dd._same_address("192.0.2.53", "192.0.2.54") and not dd._same_address("dns.example.test", "192.0.2.53") and not dd._same_address("", "")


def test_the_routes_are_in_the_table_and_the_probes_are_not_gated():
    from app.route_permissions import ROUTES
    from app.services import approval_registry as registry
    rows = {(m, p): (perm, flags) for m, p, perm, flags in ROUTES if "/dns/" in p or p.endswith("/dns")}
    assert rows[("POST", "/api/dns/resolve")] == ("hosts.prepare", "")
    assert rows[("POST", "/api/hosts/{host_id}/dns/blocklist-test")] == ("hosts.prepare", "")
    assert rows[("GET", "/api/hosts/{host_id}/dns/stats")] == ("hosts.read", "")
    for key in (("POST", "/api/dns/resolve"), ("POST", "/api/hosts/{host_id}/dns/blocklist-test"), ("GET", "/api/hosts/{host_id}/dns/stats")):
        assert key not in registry.CLASSIFIED and key not in registry.BY_ROUTE        # no new route under the approval duty (B3)
    assert len(registry.ROUTES) >= 48        # 1.46 K6 added dhcp_lease.delete (42), 1.47 B-6 the three NPTv6 routes, B-1a the three category routes; the DNS routes above are not among them


def test_nothing_of_the_diagnostics_writes_to_a_firewall():
    import inspect
    from app.services import opnsense_client as c
    source = inspect.getsource(dd)
    assert "client.add_" not in source and "client.set_" not in source and "reconfigure" not in source and "network_change_service" not in source
    assert 'GET", "/unbound/diagnostics/stats"' in inspect.getsource(c.unbound_stats)
    blocklist = inspect.getsource(c.unbound_test_blocklist)
    assert '"POST", "/unbound/diagnostics/test_blocklist"' in blocklist and "domain" in blocklist and "src" not in blocklist.split('json=')[1]


# ── 1.44 Phase 2, P2-01 (S-4, S-5/Q7-07, S-11, Q7-15) ──────────────────────────────────────────────────────────────

async def _operator(client, name):
    """A second (third, ...) account that may run the probes; the name must be new for every test (accounts outlive a test)."""
    return await _role_client(client, f"{name}-{_uuid.uuid4().hex[:6]}", role="operator")


@pytest.mark.asyncio
async def test_one_account_cannot_use_up_the_name_test_allowance_of_the_others(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 60)
    body = {"name": "ok.example.test", "host_ids": [a]}
    second, third = await _operator(client, "res2"), await _operator(client, "res3")
    try:
        for _ in range(dd.RESOLVE_PER_ACCOUNT):
            assert (await client.post("/api/dns/resolve", json=body)).status_code == 200
        assert (await client.post("/api/dns/resolve", json=body)).status_code == 429          # its own allowance is used up ...
        for _ in range(dd.RESOLVE_PER_MINUTE - dd.RESOLVE_PER_ACCOUNT):
            assert (await second.post("/api/dns/resolve", json=body)).status_code == 200     # ... the others are not locked out
        refused = await third.post("/api/dns/resolve", json=body)                            # ... and the total for everybody still holds
        assert refused.status_code == 429 and refused.json()["detail"]["code"] == "DNS_DIAGNOSTICS_THROTTLED"
        assert ca["lookup"].call_count == dd.RESOLVE_PER_MINUTE
    finally:
        await second.aclose()
        await third.aclose()


@pytest.mark.asyncio
async def test_one_account_cannot_use_up_the_blocklist_test_allowance_of_the_others(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 61, blocklists=[("kids", True)])
    b, cb = await _fw(client, respx_mock, 62, blocklists=[("kids", True)])
    url = f"/api/hosts/{a}/dns/blocklist-test"
    second, third = await _operator(client, "bl2"), await _operator(client, "bl3")
    try:
        for _ in range(dd.BLOCKLIST_PER_ACCOUNT):
            assert (await client.post(url, json={"domain": "x.example.test"})).status_code == 200
        assert (await client.post(url, json={"domain": "x.example.test"})).status_code == 429
        for _ in range(dd.BLOCKLIST_PER_MINUTE - dd.BLOCKLIST_PER_ACCOUNT):
            assert (await second.post(url, json={"domain": "x.example.test"})).status_code == 200
        assert (await third.post(url, json={"domain": "x.example.test"})).status_code == 429         # the total per firewall holds
        # the total belongs to firewall A alone: with it full, every account is still served on firewall B (own account keys, own total)
        assert (await third.post(f"/api/hosts/{b}/dns/blocklist-test", json={"domain": "x.example.test"})).status_code == 200
        assert (await client.post(f"/api/hosts/{b}/dns/blocklist-test", json={"domain": "x.example.test"})).status_code == 200
        assert cb["blocklist"].call_count == 2
    finally:
        await second.aclose()
        await third.aclose()


def test_the_allowances_are_claimed_together_or_not_at_all():
    assert dd._claim_all(("t:total", 2), ("t:mine", 1)) == 0
    assert dd._claim_all(("t:total", 2), ("t:mine", 1)) >= 1          # my own allowance is used up: nothing is counted for the total
    assert dd._claim_all(("t:total", 2), ("t:other", 1)) == 0         # so somebody else still gets the second place
    assert dd._claim_all(("t:total", 2), ("t:third", 1)) >= 1         # and now the total is full


@pytest.mark.asyncio
async def test_a_failed_statistics_read_is_remembered_for_30_seconds(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 62)
    ca["stats"].mock(return_value=httpx.Response(403, json={"status": 403}))
    assert (await client.get(f"/api/hosts/{a}/dns/stats")).json()["reason"] == "forbidden"
    again = await client.get(f"/api/hosts/{a}/dns/stats")
    assert again.json()["reason"] == "forbidden" and ca["stats"].call_count == 1        # the firewall is not asked again at once
    key = next(iter(dd._stats_failed))
    at, out = dd._stats_failed[key]
    dd._stats_failed[key] = (at - dd.STATS_ERROR_TTL_SECONDS - 1, out)                  # 30 seconds later
    ca["stats"].mock(return_value=httpx.Response(200, json=load("unbound_diagnostics_stats")))
    assert (await client.get(f"/api/hosts/{a}/dns/stats")).json()["available"] is True and ca["stats"].call_count == 2
    assert dd._stats_failed == {}                                                       # a good read forgets the failure


@pytest.mark.asyncio
async def test_a_blocklist_test_is_no_write_to_the_firewall(client, respx_mock):
    from types import SimpleNamespace
    from app.services import opnsense_client as oc
    a, ca = await _fw(client, respx_mock, 63, blocklists=[("kids", True)])
    before = oc.last_write(SimpleNamespace(id=a))
    assert (await client.post(f"/api/hosts/{a}/dns/blocklist-test", json={"domain": "x.example.test"})).status_code == 200
    assert ca["blocklist"].call_count == 1 and oc.last_write(SimpleNamespace(id=a)) == before      # the cache of the rule analysis stays
    host = SimpleNamespace(id=a)
    oc._note_write(host, "POST", "/unbound/settings/add_host_override")                            # a real write still counts
    assert oc.last_write(host) > before


@pytest.mark.asyncio
async def test_the_blocklist_test_says_when_the_policies_are_not_known(client, respx_mock):
    base = _base(64)
    host_id = await _host_at(client, respx_mock, base, "fw-d64")
    calls = _dns_mock(respx_mock, base=base, status=403)             # no right for settings/get: only the host overrides are read (search fallback)
    blocklist = respx_mock.post(f"{base}/api/unbound/diagnostics/test_blocklist").mock(return_value=httpx.Response(200, json={"status": "OK", "action": "Pass"}))
    resp = await client.post(f"/api/hosts/{host_id}/dns/blocklist-test", json={"domain": "x.example.test"})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "DNS_BLOCKLIST_STATE_UNKNOWN"      # not "no active policy": it is unknown
    assert not blocklist.called and calls["settings"].call_count == 1
    other = _base(65)
    never_read = await _host_at(client, respx_mock, other, "fw-d65")
    _dns_mock(respx_mock, base=other)["settings"].mock(side_effect=httpx.ConnectError("down"))
    respx_mock.get(f"{other}/api/unbound/settings/search_host_override/").mock(side_effect=httpx.ConnectError("down"))
    resp = await client.post(f"/api/hosts/{never_read}/dns/blocklist-test", json={"domain": "x.example.test"})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "DNS_BLOCKLIST_STATE_UNKNOWN"      # never read at all


async def _host_at(client, respx_mock, base, name):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    return (await client.post("/api/hosts", json={"name": name, "base_url": base, "api_key": "k", "api_secret": "s"})).json()["id"]


@pytest.mark.asyncio
async def test_routes_that_ask_the_firewall_refuse_a_switched_off_one_before_any_call(client, respx_mock):
    a, ca = await _fw(client, respx_mock, 66, blocklists=[("kids", True)])
    assert (await client.get(f"/api/hosts/{a}/dns")).status_code == 200               # read while it was on: there is a stored copy
    assert (await client.patch(f"/api/hosts/{a}", json={"enabled": False})).status_code == 200
    before = len(respx_mock.calls)
    for method, path, body in (("POST", f"/api/hosts/{a}/dns/refresh", None), ("GET", f"/api/hosts/{a}/dns/stats", None),
                               ("POST", f"/api/hosts/{a}/dns/blocklist-test", {"domain": "x.example.test"})):
        resp = await client.request(method, path, json=body)
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "HOST_IST_DEAKTIVIERT", path
    shown = await client.get(f"/api/hosts/{a}/dns")                                    # the stored copy is still shown
    assert shown.status_code == 200 and shown.json()["fetched_at"]
    assert len(respx_mock.calls) == before                                               # none of this asked the firewall
    never, cn = await _fw(client, respx_mock, 67, enabled=False)
    refused = await client.get(f"/api/hosts/{never}/dns")                              # no copy and switched off: not asked
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "HOST_IST_DEAKTIVIERT" and cn["settings"].call_count == 0
