"""DNS inventory (1.44, WP-12a): parsing of the Unbound model, the cache, the throttle, the job and the four read routes.

The answers of the firewall come from tests/fixtures/opnsense_26_7/ (live on the lab firewalls, rows the lab does not have rebuilt from the OPNsense
source and marked so in their header); the pieces the lab lacks (an alias, a blocklist, an ACL list like the productive pairs) are added in the tests.
"""
import asyncio
import copy
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app import leader
from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.network_inventory import NetworkInventory
from app.services import dns_inventory as inv
from tests.opnsense_fixtures import load
from tests.test_api_tokens import PASSWORD, _bearer, _login, _make
from tests.test_network import _host

BASE = "https://fw-dns.test"
PW = "wp12a-role-password-1"


def _sel(options: dict, chosen: str) -> dict:
    return {key: {"value": text, "selected": 1 if key == chosen else 0} for key, text in options.items()}


def _networks(*nets) -> dict:
    return {net: {"value": net, "selected": 1} for net in nets}


def _settings() -> dict:
    return load("unbound_settings_get")


def _mock(respx_mock, *, base=BASE, settings=None, status=200, dnsmasq=True, search=True):
    """The routes of one firewall; `settings` is the `settings/get` answer (None = the lab fixture), `status` its HTTP status."""
    calls = {}
    calls["settings"] = respx_mock.get(f"{base}/api/unbound/settings/get").mock(
        return_value=httpx.Response(status, json=settings if settings is not None else _settings()))
    calls["dnsmasq"] = respx_mock.get(f"{base}/api/dnsmasq/settings/get").mock(
        return_value=httpx.Response(200, json=load("dnsmasq_settings_get")) if dnsmasq else httpx.Response(403, json={"status": 403}))
    if search:
        calls["hosts"] = respx_mock.get(f"{base}/api/unbound/settings/search_host_override/").mock(return_value=httpx.Response(200, json=load("unbound_search_host_override")))
        calls["forward"] = respx_mock.get(f"{base}/api/unbound/settings/search_forward").mock(return_value=httpx.Response(200, json=load("unbound_search_forward")))
        calls["dot"] = respx_mock.get(f"{base}/api/unbound/settings/search_dot").mock(return_value=httpx.Response(200, json=load("unbound_search_dot")))
    return calls


def _firewall_calls(calls) -> int:
    return sum(route.call_count for route in calls.values())


async def _row(host_id):
    async with SessionLocal() as db:
        return await db.get(NetworkInventory, (uuid.UUID(str(host_id)), "dns"))


@pytest.fixture(autouse=True)
def _fresh_throttle():
    inv._attempts.clear()
    yield
    inv._attempts.clear()


# ── Parsing ───────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_lab_settings_parse_to_the_values_the_lab_has():
    data = inv.parse_settings(_settings())
    assert data.source == "settings" and data.overrides == [] and data.acls == [] and data.blocklists == []
    s = data.settings
    assert (s.enabled, s.port, s.active_interfaces, s.dnssec, s.regdhcp, s.hideidentity, s.query_logging) == (True, 53, [], False, False, False, False)
    assert s.acl_default_action == "allow" and s.rebind_protection is True and s.privateaddress_count == 16
    assert [(f.kind, f.domain, f.server, f.port, f.verify) for f in data.forwards] == [("forward", "internal", "127.0.0.1", 53053, "")]


def test_parse_keeps_only_whitelisted_fields():
    raw = _settings()
    raw["unbound"]["general"]["password"] = "TOP-SECRET-1"           # a field nobody asked for, whatever it is called
    raw["unbound"]["advanced"]["msgcachesize"] = "SECRET-CACHE"
    raw["unbound"]["dots"]["dot"]["00000000-0000-4000-8000-000000000001"]["token"] = "SECRET-TOKEN"
    raw["unbound"]["hosts"] = {"host": {"h1": {"enabled": "1", "hostname": "host-a", "domain": "example.test", "rr": _sel({"A": "A", "AAAA": "AAAA"}, "A"),
                                               "server": "192.0.2.10", "secret_note": "SECRET-NOTE"}}}
    text = inv.parse_settings(raw).model_dump_json()
    for leak in ("TOP-SECRET-1", "SECRET-CACHE", "SECRET-TOKEN", "SECRET-NOTE"):
        assert leak not in text
    assert "host-a" in text


def test_overrides_from_the_model_with_aliases_by_their_relation():
    raw = _settings()
    rr = lambda value: _sel({"A": "A (IPv4 address)", "AAAA": "AAAA (IPv6 address)", "MX": "MX (mail server)", "TXT": "TXT (text)"}, value)  # noqa: E731
    raw["unbound"]["hosts"] = {"host": {
        "u1": {"enabled": "1", "hostname": "host-a", "domain": "example.test", "rr": rr("A"), "server": "192.0.2.10", "mx": "", "mxprio": "", "ttl": "300",
               "txtdata": "", "addptr": "1", "description": "web"},
        "u2": {"enabled": "0", "hostname": "host-c", "domain": "example.test", "rr": rr("MX"), "server": "", "mx": "mail.example.test", "mxprio": "10",
               "ttl": "", "txtdata": "", "addptr": "0", "description": ""}}}
    raw["unbound"]["aliases"] = {"alias": {
        "a1": {"enabled": "1", "host": {"u1": {"value": "host-a.example.test", "selected": 1}, "u2": {"value": "host-c.example.test", "selected": 0}},
               "hostname": "host-b", "domain": "example.test", "description": "second name"},
        "a2": {"enabled": "1", "host": {"u1": {"value": "host-a.example.test", "selected": 1}}, "hostname": "host-d", "domain": "example.test", "description": ""}}}
    a, c = inv.parse_settings(raw).overrides
    assert (a.rr, a.server, a.ttl, a.addptr, a.enabled) == ("A", "192.0.2.10", 300, True, True)
    assert [(x.hostname, x.description) for x in a.aliases] == [("host-b", "second name"), ("host-d", "")]
    assert (c.rr, c.mx, c.mxprio, c.enabled, c.aliases) == ("MX", "mail.example.test", 10, False, [])


def test_aliases_come_from_children():
    data = inv.parse_overrides_search(load("unbound_search_host_override"))
    assert [(o.hostname, o.rr) for o in data] == [("host-a", "A"), ("host-c", "TXT")]       # the alias row is not an override of its own
    assert [(a.hostname, a.domain) for a in data[0].aliases] == [("host-b", "example.test")]
    assert data[1].txtdata == "v=spf1 -all" and data[1].ttl == 300 and data[1].aliases == []


def test_blocklists_carry_counts_never_urls():
    raw = _settings()
    url = "https://lists.example.test/secret-token-123/list.txt"
    raw["unbound"]["dnsbl"] = {"blocklist": {"b1": {
        "enabled": "1", "description": "kids", "type": {"ag": {"value": "AdGuard List", "selected": 1}, "el": {"value": "EasyList", "selected": 0},
                                                       "sb": {"value": "Steven Black List", "selected": 1}},
        "lists": {url: {"value": url, "selected": 1}, "https://x.example.test/b": {"value": "https://x.example.test/b", "selected": 1}},
        "allowlists": "ok.example.test,fine.example.test,good.example.test", "blocklists": {"bad.example.test": {"value": "bad.example.test", "selected": 1}},
        "wildcards": "", "source_nets": _networks("192.0.2.0/24")}}}
    (b,) = inv.parse_settings(raw).blocklists
    assert (b.description, b.types, b.custom_lists, b.allowlist_count, b.blocklist_count, b.wildcard_count, b.source_nets) == (
        "kids", ["ag", "sb"], 2, 3, 1, 0, ["192.0.2.0/24"])
    dumped = inv.parse_settings(raw).model_dump_json()
    assert "secret-token-123" not in dumped and "bad.example.test" not in dumped and "lists.example.test" not in dumped


def test_an_empty_list_of_private_addresses_means_no_rebind_protection():
    raw = _settings()
    raw["unbound"]["advanced"]["privateaddress"] = {net: {"value": net, "selected": 0} for net in ("10.0.0.0/8", "192.0.2.0/24")}
    s = inv.parse_settings(raw).settings
    assert (s.rebind_protection, s.privateaddress_count) == (False, 0)


def test_parse_rejects_an_answer_that_is_not_the_unbound_model():
    for bad in ({}, {"unbound": []}, {"status": "failed"}, None):
        with pytest.raises(ValueError):
            inv.parse_settings(bad)


def test_prod_like_inventory():
    """The shape of a productive pair: seven A records with a PTR, six ACL entries, default action deny."""
    raw = _settings()
    a_record = lambda i: {"enabled": "1", "hostname": f"host-{i}", "domain": "example.test", "rr": _sel({"A": "A", "AAAA": "AAAA"}, "A"),  # noqa: E731
                          "server": f"192.0.2.{10 + i}", "addptr": "1", "description": ""}
    raw["unbound"]["hosts"] = {"host": {f"h{i}": a_record(i) for i in range(7)}}
    nets = ("192.0.2.0/25", "192.0.2.128/26", "198.51.100.0/24", "203.0.113.0/26", "2001:db8:1::/48", "fd00::/48")
    raw["unbound"]["acls"] = {"default_action": _sel({"allow": "Allow", "deny": "Deny", "refuse": "Refuse"}, "deny"),
                              "acl": {f"c{i}": {"enabled": "1", "name": f"net-{i}", "action": _sel({"allow": "Allow", "deny": "Deny"}, "allow"),
                                                "networks": _networks(net), "description": ""} for i, net in enumerate(nets)}}
    data = inv.parse_settings(raw)
    assert len(data.overrides) == 7 and all(o.addptr and o.rr == "A" for o in data.overrides)
    assert data.settings.acl_default_action == "deny" and len(data.acls) == 6
    assert [a.networks for a in data.acls] == [[net] for net in nets] and {a.action for a in data.acls} == {"allow"}


def test_forwards_keep_their_kind_and_the_dot_name():
    raw = _settings()
    raw["unbound"]["dots"]["dot"]["d2"] = {"enabled": "1", "type": _sel({"dot": "DNS over TLS", "forward": "Forward"}, "dot"), "domain": "",
                                           "server": "198.51.100.53", "port": "853", "verify": "dns.example.test", "forward_tcp_upstream": "0",
                                           "forward_first": "1", "description": "upstream"}
    plain, dot = inv.parse_settings(raw).forwards
    assert (plain.kind, dot.kind, dot.verify, dot.port, dot.forward_first) == ("forward", "dot", "dns.example.test", 853, True)


# ── Reading a firewall ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_refresh_reads_settings_and_dnsmasq_once_and_stores_the_whitelisted_result(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock)
    body = (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()
    assert body["source"] == "settings" and body["error"] is None and body["fetched_at"] and body["unavailable"] == []
    assert body["settings"]["port"] == 53 and body["dnsmasq"] == {"enabled": True, "port": 53053, "regdhcp": False, "regdhcpstatic": False, "interfaces": ["lan"], "no_dhcp_interfaces": []}
    assert (calls["settings"].call_count, calls["dnsmasq"].call_count, calls["hosts"].call_count) == (1, 1, 0)
    row = await _row(host_id)
    assert row.area == "dns" and row.error is None and row.data["settings"]["enabled"] is True


@pytest.mark.asyncio
async def test_fallback_to_override_search_on_403_marks_the_rest_unavailable(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock, status=403)
    body = (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()
    assert body["source"] == "search_fallback" and body["error"] is None
    assert [o["hostname"] for o in body["overrides"]] == ["host-a", "host-c"] and body["overrides"][0]["aliases"][0]["hostname"] == "host-b"
    assert [f["kind"] for f in body["forwards"]] == ["forward", "dot"]
    assert body["unavailable"] == ["acls", "blocklists", "settings"] and body["settings"] is None
    assert calls["settings"].call_count == 1 and calls["hosts"].call_count == 1


@pytest.mark.asyncio
async def test_a_narrow_right_that_also_lacks_the_forward_search_marks_the_forwards_unavailable(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock, status=403)
    respx_mock.get(f"{BASE}/api/unbound/settings/search_forward").mock(return_value=httpx.Response(403, json={}))
    respx_mock.get(f"{BASE}/api/unbound/settings/search_dot").mock(return_value=httpx.Response(403, json={}))
    body = (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()
    assert body["error"] is None and body["forwards"] == [] and body["unavailable"] == ["forwards", "acls", "blocklists", "settings"]
    assert calls["hosts"].call_count == 1


@pytest.mark.asyncio
async def test_a_broken_answer_falls_back_to_the_single_searches(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock)
    calls["settings"].mock(side_effect=httpx.RemoteProtocolError("peer closed connection without sending complete message body"))
    body = (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()
    assert body["source"] == "search_fallback" and body["error"] is None and len(body["overrides"]) == 2


@pytest.mark.asyncio
async def test_a_timeout_is_an_error_not_a_fallback(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock)
    calls["settings"].mock(side_effect=httpx.ReadTimeout("slow"))
    body = (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()
    assert body["error"] == "unreachable" and body["fetched_at"] is None and body["overrides"] == []
    assert calls["hosts"].call_count == 0


@pytest.mark.asyncio
async def test_no_right_at_all_is_reported_as_forbidden(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock, status=403)
    respx_mock.get(f"{BASE}/api/unbound/settings/search_host_override/").mock(return_value=httpx.Response(403, json={}))
    respx_mock.get(f"{BASE}/api/unbound/settings/searchHostOverride").mock(return_value=httpx.Response(403, json={}))
    assert (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()["error"] == "forbidden"


@pytest.mark.asyncio
async def test_a_dnsmasq_that_cannot_be_read_is_unavailable_but_no_error(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    _mock(respx_mock, dnsmasq=False)
    body = (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()
    assert body["error"] is None and body["dnsmasq"] is None and body["unavailable"] == ["dnsmasq"] and body["settings"]["enabled"] is True


@pytest.mark.asyncio
async def test_an_answer_that_is_not_the_model_is_an_invalid_answer(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    _mock(respx_mock, settings={"status": "failed"})
    assert (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()["error"] == "invalid_answer"


# ── Cache and throttle ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_page_reads_live_once_when_there_is_no_cache_and_then_answers_from_it(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock)
    first = (await client.get(f"/api/hosts/{host_id}/dns")).json()
    second = (await client.get(f"/api/hosts/{host_id}/dns")).json()
    assert first == second and first["fetched_at"] and calls["settings"].call_count == 1


@pytest.mark.asyncio
async def test_refresh_within_60_seconds_returns_the_cache_without_a_firewall_call(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock)
    first = await client.post(f"/api/hosts/{host_id}/dns/refresh")
    used = _firewall_calls(calls)
    again = await client.post(f"/api/hosts/{host_id}/dns/refresh")
    assert again.status_code == 200 and again.json() == first.json() and _firewall_calls(calls) == used
    # after a minute (the process forgot its attempt, the stored read is old) the button reads again
    inv._attempts.clear()
    async with SessionLocal() as db:
        row = await db.get(NetworkInventory, (uuid.UUID(host_id), "dns"))
        row.fetched_at = datetime.now(timezone.utc) - timedelta(seconds=inv.THROTTLE_SECONDS + 1)
        await db.commit()
    await client.post(f"/api/hosts/{host_id}/dns/refresh")
    assert _firewall_calls(calls) > used


@pytest.mark.asyncio
async def test_an_attempt_that_failed_is_throttled_too_and_keeps_the_old_data(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock)
    good = (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()
    # a later read fails: the old data stays, the error is set, and the next click within a minute does not hammer the firewall
    inv._attempts.clear()
    async with SessionLocal() as db:
        db_row = await db.get(NetworkInventory, (uuid.UUID(host_id), "dns"))
        db_row.fetched_at = datetime.now(timezone.utc) - timedelta(hours=1)
        await db.commit()
    good["fetched_at"] = None
    calls["settings"].mock(side_effect=httpx.ConnectError("down"))
    failed = (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()
    assert failed["error"] == "unreachable" and failed["settings"]["port"] == 53 and failed["fetched_at"]
    used = _firewall_calls(calls)
    assert (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json() == failed and _firewall_calls(calls) == used


@pytest.mark.asyncio
async def test_a_first_read_that_loses_the_race_takes_the_row_the_other_backend_stored(client, respx_mock, monkeypatch):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    _mock(respx_mock)
    await client.post(f"/api/hosts/{host_id}/dns/refresh")        # "the other backend" has stored its read
    real, seen = inv._row, []

    async def blind(db, host):                                      # this backend looked a moment too early: no row, twice
        seen.append(1)
        return None if len(seen) <= 2 else await real(db, host)
    monkeypatch.setattr(inv, "_row", blind)
    inv._attempts.clear()
    async with SessionLocal() as db:
        result = await inv.refresh_host(db, await db.get(OpnsenseHost, uuid.UUID(host_id)), force=True)
    assert result.fetched_at is not None and result.error is None and result.settings.enabled is True


@pytest.mark.asyncio
async def test_job_stores_an_error_per_host_and_continues(client, respx_mock):
    a = await _host(client, respx_mock, base=BASE, name="fw-a")
    b = await _host(client, respx_mock, base="https://fw-dns-b.test", name="fw-b")
    c = await _host(client, respx_mock, base="https://fw-dns-c.test", name="fw-c")
    _mock(respx_mock)
    _mock(respx_mock, base="https://fw-dns-b.test")["settings"].mock(side_effect=httpx.ConnectError("down"))
    calls_c = _mock(respx_mock, base="https://fw-dns-c.test")
    async with SessionLocal() as db:
        assert await inv.refresh_all(db) == 3
    rows = {name: await _row(host_id) for name, host_id in (("a", a), ("b", b), ("c", c))}
    assert (rows["a"].error, rows["b"].error, rows["c"].error) == (None, "unreachable", None)
    assert rows["b"].fetched_at is None and rows["c"].data["settings"]["enabled"] is True and calls_c["settings"].call_count == 1


@pytest.mark.asyncio
async def test_job_reads_enabled_hosts_only_and_ignores_the_throttle(client, respx_mock):
    on = await _host(client, respx_mock, base=BASE, name="fw-on")
    off = await _host(client, respx_mock, base="https://fw-dns-off.test", name="fw-off")
    calls = _mock(respx_mock)
    calls_off = _mock(respx_mock, base="https://fw-dns-off.test")
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(off))).enabled = False
        await db.commit()
        await inv.refresh_all(db)
        await inv.refresh_all(db)       # the job is not "the button": a second run reads again
    assert calls["settings"].call_count == 2 and calls_off["settings"].call_count == 0
    assert await _row(off) is None and (await _row(on)) is not None


@pytest.mark.asyncio
async def test_cache_row_is_removed_with_the_host(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    _mock(respx_mock)
    await client.post(f"/api/hosts/{host_id}/dns/refresh")
    assert await _row(host_id) is not None
    assert (await client.delete(f"/api/hosts/{host_id}", params={"confirm_name": "fw-dns"})).status_code == 204
    async with SessionLocal() as db:
        assert (await db.scalars(select(NetworkInventory))).all() == []


@pytest.mark.asyncio
async def test_the_loop_asks_the_leader_gate_first_and_is_registered_in_it(monkeypatch):
    import inspect

    from app import main

    class Standby:
        async def checkpoint(self):
            raise leader.LeadershipLost()

    called = []

    async def refresh_all(db):
        called.append(1)
        return 0

    async def no_sleep(_seconds):
        return None
    monkeypatch.setattr(inv, "refresh_all", refresh_all)
    monkeypatch.setattr(leader, "gate", Standby())
    monkeypatch.setattr(main.asyncio, "sleep", no_sleep)
    with pytest.raises(leader.LeadershipLost):
        await asyncio.wait_for(main._network_inventory_loop(), 10)
    assert called == []
    assert '"network-inventory": _network_inventory_loop' in inspect.getsource(main.lifespan)
    assert main._NETWORK_INVENTORY_INTERVAL_SECONDS == 900


@pytest.mark.asyncio
async def test_the_loop_does_not_stop_when_a_round_fails(monkeypatch):
    from app import main

    class Gate:
        n = 0

        async def checkpoint(self):
            self.n += 1
            if self.n > 2:
                raise leader.LeadershipLost()

    async def broken(db):
        raise RuntimeError("boom")

    async def no_sleep(_seconds):
        return None
    gate = Gate()
    monkeypatch.setattr(inv, "refresh_all", broken)
    monkeypatch.setattr(leader, "gate", gate)
    monkeypatch.setattr(main.asyncio, "sleep", no_sleep)
    with pytest.raises(leader.LeadershipLost):
        await main._network_inventory_loop()
    assert gate.n == 3     # it went round again after the failure


# ── Fleet views ───────────────────────────────────────────────────────────────────────────────────────────────────

async def _fleet_world(client, respx_mock):
    a = await _host(client, respx_mock, base=BASE, name="fw-a")
    b = await _host(client, respx_mock, base="https://fw-dns-b.test", name="fw-b")
    raw = _settings()
    raw["unbound"]["hosts"] = {"host": {"u1": {"enabled": "1", "hostname": "host-a", "domain": "example.test", "rr": _sel({"A": "A"}, "A"),
                                               "server": "192.0.2.10", "addptr": "1", "description": "Web Server"}}}
    raw["unbound"]["aliases"] = {"alias": {"a1": {"enabled": "1", "host": {"u1": {"value": "x", "selected": 1}}, "hostname": "www", "domain": "example.test"}}}
    _mock(respx_mock, settings=raw)
    _mock(respx_mock, base="https://fw-dns-b.test")["settings"].mock(side_effect=httpx.ConnectError("down"))
    async with SessionLocal() as db:
        await inv.refresh_all(db)
    return a, b


@pytest.mark.asyncio
async def test_fleet_lists_every_enabled_host_from_the_cache_without_calling_a_firewall(client, respx_mock):
    a, b = await _fleet_world(client, respx_mock)
    before = len(respx_mock.calls)
    rows = {r["host_name"]: r for r in (await client.get("/api/dns/fleet")).json()}
    assert len(respx_mock.calls) == before
    assert rows["fw-a"]["counts"] == {"overrides": 1, "aliases": 1, "forwards": 1, "dot": 0, "acls": 0, "blocklists": 0}
    assert rows["fw-a"]["unbound_enabled"] is True and rows["fw-a"]["acl_default_action"] == "allow" and rows["fw-a"]["error"] is None
    assert rows["fw-b"]["error"] == "unreachable" and rows["fw-b"]["fetched_at"] is None and rows["fw-b"]["unbound_enabled"] is None


@pytest.mark.asyncio
async def test_a_disabled_host_is_in_neither_fleet_view(client, respx_mock):
    a, b = await _fleet_world(client, respx_mock)
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(a))).enabled = False
        await db.commit()
    assert [r["host_name"] for r in (await client.get("/api/dns/fleet")).json()] == ["fw-b"]
    assert (await client.get("/api/dns/records")).json() == []


@pytest.mark.asyncio
async def test_records_search_names_aliases_addresses_and_descriptions_and_sort_by_name(client, respx_mock):
    await _fleet_world(client, respx_mock)
    allrows = (await client.get("/api/dns/records")).json()
    assert [(r["host_name"], r["override"]["hostname"]) for r in allrows] == [("fw-a", "host-a")]
    for needle in ("host-a", "WWW.example", "192.0.2.10", "web server", "  HOST-A  "):
        assert len((await client.get("/api/dns/records", params={"q": needle})).json()) == 1, needle
    assert (await client.get("/api/dns/records", params={"q": "nothing-like-it"})).json() == []


def test_records_are_sorted_by_name_and_cut_at_500(monkeypatch):
    class _Host:
        def __init__(self, name):
            self.id, self.name = uuid.uuid4(), name

    def row(host, names):
        return NetworkInventory(host_id=host.id, area="dns", fetched_at=datetime.now(timezone.utc), error=None, data={
            "overrides": [{"uuid": f"{host.name}-{n}", "hostname": n, "domain": "example.test", "rr": "A", "server": "192.0.2.1"} for n in names]})
    one, two = _Host("fw-1"), _Host("fw-2")
    out = inv.records([(one, row(one, ["zeta", "alpha"])), (two, row(two, ["alpha", "mid"]))])
    assert [(r.override.hostname, r.host_name) for r in out] == [("alpha", "fw-1"), ("alpha", "fw-2"), ("mid", "fw-2"), ("zeta", "fw-1")]
    big = _Host("big")
    assert len(inv.records([(big, row(big, [f"h{i:04d}" for i in range(inv.MAX_RECORDS + 40)]))])) == inv.MAX_RECORDS


@pytest.mark.asyncio
async def test_unknown_host_is_404_on_both_host_routes(client):
    for method, path in (("GET", "dns"), ("POST", "dns/refresh")):
        resp = await client.request(method, f"/api/hosts/{uuid.uuid4()}/{path}")
        assert resp.status_code == 404 and resp.json()["detail"]["code"] == "HOST_NICHT_GEFUNDEN"


# ── Rights ────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _account(client, username, role):
    resp = await client.post("/api/users", json={"username": username, "password": PW, "role": role})
    assert resp.status_code == 201, resp.text
    return await _login(username, PW)


@pytest.mark.asyncio
async def test_role_without_hosts_read_gets_403_on_every_dns_route(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock)
    resp = await client.post("/api/roles", json={"name": "nodns", "permissions": ["audit.read"]})
    assert resp.status_code == 201, resp.text
    other = await _account(client, "user-nodns", "nodns")
    for method, path in (("GET", f"/api/hosts/{host_id}/dns"), ("POST", f"/api/hosts/{host_id}/dns/refresh"), ("GET", "/api/dns/fleet"), ("GET", "/api/dns/records")):
        assert (await other.request(method, path)).status_code == 403, (method, path)
    assert _firewall_calls(calls) == 0
    await other.aclose()


@pytest.mark.asyncio
async def test_a_read_only_session_and_a_read_token_may_read_and_refresh(client, respx_mock):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    calls = _mock(respx_mock)
    viewer = await _account(client, "viewer-dns", "read_only")
    refreshed = await viewer.post(f"/api/hosts/{host_id}/dns/refresh")
    assert refreshed.status_code == 200 and refreshed.json()["source"] == "settings"
    assert (await viewer.get(f"/api/hosts/{host_id}/dns")).status_code == 200
    assert (await viewer.get("/api/dns/fleet")).status_code == 200 and (await viewer.get("/api/dns/records")).status_code == 200
    token = (await _make(client, scope="read", name="dns-read"))["token"]
    async with _bearer(token) as bearer:
        assert (await bearer.post(f"/api/hosts/{host_id}/dns/refresh")).status_code == 200      # a POST that only reads
        assert (await bearer.get(f"/api/hosts/{host_id}/dns")).status_code == 200
        # nothing else of the same shape is open to a read token: the write route of the strand still is not
        assert (await bearer.post(f"/api/hosts/{host_id}/network/changes", json={})).status_code in (401, 403)
    assert calls["settings"].call_count == 1       # the second refresh was a cache hit
    await viewer.aclose()


def test_the_dns_routes_are_all_in_the_table_and_only_refresh_is_a_post_that_reads_with_the_read_right():
    """The inventory routes (WP-12a) need `hosts.read`; `refresh` is the one POST with that right (flag r). WP-17 adds the diagnostics: two POSTs with
    `hosts.prepare` (name test, blocklist test) and the statistics (`hosts.read`). WP-19 adds the consistency report (`hosts.read`, a GET)."""
    from app.route_permissions import ROUTES
    rows = {(m, p): (perm, flags) for m, p, perm, flags in ROUTES if "/dns" in p and "diagnostics" not in p and "/csv/" not in p}
    assert rows == {
        ("GET", "/api/dns/fleet"): ("hosts.read", ""), ("GET", "/api/dns/records"): ("hosts.read", ""), ("GET", "/api/hosts/{host_id}/dns"): ("hosts.read", ""),
        ("POST", "/api/hosts/{host_id}/dns/refresh"): ("hosts.read", "r"),
        ("POST", "/api/dns/resolve"): ("hosts.prepare", ""), ("POST", "/api/hosts/{host_id}/dns/blocklist-test"): ("hosts.prepare", ""),
        ("GET", "/api/hosts/{host_id}/dns/stats"): ("hosts.read", ""), ("GET", "/api/dns/consistency"): ("hosts.read", ""),
        # 1.47 B-7: the fixed catalog of known blocklist addresses (code only, no firewall)
        ("GET", "/api/dns/blocklist-catalog"): ("hosts.read", ""),
        # P2-12: the upstream state (infra cache) and the effective local data (can hold DHCP client names: hosts.leases)
        ("GET", "/api/hosts/{host_id}/dns/upstreams"): ("hosts.read", ""), ("GET", "/api/hosts/{host_id}/dns/localdata"): ("hosts.leases", ""),
        # P2-08: the numbers of the sampler (queries, cache hits), no personal data
        ("GET", "/api/hosts/{host_id}/dns/usage"): ("hosts.read", ""),
        # 1.46 S3-1/S3-2: who uses this firewall as DNS (a read) and the counter-test (a POST that only asks, like the other two tests)
        ("GET", "/api/hosts/{host_id}/dns/core-usage"): ("hosts.read", ""), ("POST", "/api/hosts/{host_id}/dns/core-probe"): ("hosts.prepare", "")}


def test_nothing_in_the_inventory_writes_to_a_firewall():
    import inspect
    source = inspect.getsource(inv)
    assert "client.add_" not in source and "client.set_" not in source and "reconfigure" not in source
    assert '"POST"' not in source and "_mutation_result" not in source
    import app.services.opnsense_client as c
    for name in ("unbound_settings", "unbound_search_forward", "unbound_search_dot", "dnsmasq_settings"):
        assert '"GET"' in inspect.getsource(getattr(c, name)) or "_search_all" in inspect.getsource(getattr(c, name)), name
        assert '"POST"' not in inspect.getsource(getattr(c, name)), name


def test_the_cached_json_never_holds_a_secret_field_of_the_model():
    raw = _settings()
    raw["unbound"]["general"]["password"] = "HUNTER2"
    text = json.dumps(inv.parse_settings(copy.deepcopy(raw)).model_dump(mode="json"))
    assert "HUNTER2" not in text


@pytest.mark.parametrize("value,expected", [("300", 300), (" 300 ", 300), ("²", None), ("٣", None), ("３００", None), ("3 0", None), ("-1", None),
                                            ("", None), ("9" * 5000, None), ("9" * 13, None), ("9" * 12, int("9" * 12))])
def test_numbers_from_the_firewall_are_plain_ascii_digits_or_nothing(value, expected):
    assert inv._int(value) == expected
    raw = _settings()
    raw["unbound"]["hosts"] = {"host": {"u1": {"enabled": "1", "hostname": "host-a", "domain": "example.test", "rr": {"A": {"value": "A", "selected": 1}},
                                               "server": "192.0.2.10", "mx": "", "mxprio": value, "ttl": value, "txtdata": "", "addptr": "1", "description": ""}}}
    (row,) = inv.parse_settings(raw).overrides      # no crash: the whole inventory used to be an invalid answer
    assert (row.ttl, row.mxprio) == (expected, expected)


# ── 1.44 Phase 2, P2-01: S-3, S-7, Q7-06, Q7-13 ────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_job_goes_on_after_an_unexpected_error_in_one_firewall(client, respx_mock, monkeypatch):
    """S-3: an AttributeError in the second of three firewalls (a bug, not an API error) used to end the run for the third (the rollback expired the
    hosts of the session and the next access raised again)."""
    a = await _host(client, respx_mock, base=BASE, name="fw-a")
    b = await _host(client, respx_mock, base="https://fw-dns-b.test", name="fw-b")
    c = await _host(client, respx_mock, base="https://fw-dns-c.test", name="fw-c")
    calls_a = _mock(respx_mock)
    _mock(respx_mock, base="https://fw-dns-b.test")
    calls_c = _mock(respx_mock, base="https://fw-dns-c.test")
    real = inv.fetch

    async def fetch(host):
        if host.name == "fw-b":
            raise AttributeError("a bug in the answer of fw-b")
        return await real(host)
    monkeypatch.setattr(inv, "fetch", fetch)
    async with SessionLocal() as db:
        assert await inv.refresh_all(db) == 3
    assert calls_a["settings"].call_count == 1 and calls_c["settings"].call_count == 1
    assert (await _row(a)).fetched_at is not None and (await _row(c)).fetched_at is not None and await _row(b) is None


def test_texts_from_the_firewall_are_cleaned_and_cut():
    raw = _settings()
    raw["unbound"]["hosts"] = {"host": {"u1": {
        "enabled": "1", "hostname": "ho‮st-a​" + "x" * 300, "domain": "exa\x00mple.te\nst", "rr": _sel({"A": "A", "TXT": "TXT"}, "TXT"),
        "server": "192.0.2.10" + "9" * 300, "txtdata": "v=spf1⁦ -all" + "t" * 300, "description": "web­ server " + "d" * 300}}}
    (o,) = inv.parse_settings(raw).overrides
    assert o.hostname == "host-a" + "x" * (253 - len("host-a")) and o.domain == "example.test"             # invisible and control characters out, 253 at most
    assert len(o.server) == 253 and len(o.txtdata) == 255 and len(o.description) == 255                    # descriptions and TXT data: 255
    assert o.txtdata.startswith("v=spf1 -all") and o.description.startswith("web server ")
    for text in (o.hostname, o.domain, o.server, o.txtdata, o.description):
        assert not any(ch in text for ch in "‮​⁦­\x00\n")


def _many(n: int) -> dict:
    return {"host": {f"u{i}": {"enabled": "1", "hostname": f"h{i}", "domain": "example.test", "rr": _sel({"A": "A"}, "A"), "server": "192.0.2.1"} for i in range(n)}}


def test_a_section_keeps_at_most_5000_rows_and_the_inventory_says_which_was_cut():
    raw = _settings()
    raw["unbound"]["hosts"] = _many(inv.MAX_SECTION_ROWS)
    exact = inv.parse_settings(raw)
    assert len(exact.overrides) == inv.MAX_SECTION_ROWS and exact.truncated == []                          # exactly the limit is not cut
    raw["unbound"]["hosts"] = _many(inv.MAX_SECTION_ROWS + 1)
    cut = inv.parse_settings(raw)
    assert len(cut.overrides) == inv.MAX_SECTION_ROWS and cut.truncated == ["overrides"]
    assert [o.hostname for o in cut.overrides][-1] == f"h{inv.MAX_SECTION_ROWS - 1}"                      # the rest is dropped, not a random part


@pytest.mark.asyncio
async def test_an_inventory_that_is_too_big_is_not_stored_and_the_old_copy_stays(client, respx_mock, monkeypatch):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    _mock(respx_mock)
    good = (await client.post(f"/api/hosts/{host_id}/dns/refresh")).json()
    before = await _row(host_id)
    monkeypatch.setattr(inv, "MAX_JSON_BYTES", 100)
    async with SessionLocal() as db:
        body = await inv.refresh_host(db, await db.get(OpnsenseHost, uuid.UUID(host_id)), force=True)
    after = await _row(host_id)
    assert body.error == "too_large" and after.error == "too_large" and after.data == before.data and after.fetched_at == before.fetched_at
    assert body.settings is not None and body.settings.port == 53 and good["error"] is None            # the page still shows the copy from before
    other = await _host(client, respx_mock, base="https://fw-dns-big.test", name="fw-big")
    _mock(respx_mock, base="https://fw-dns-big.test")
    first = (await client.get(f"/api/hosts/{other}/dns")).json()                                        # the very first read is too big
    assert first["error"] == "too_large" and first["fetched_at"] is None and first["overrides"] == []
    assert (await _row(other)).data == {}


@pytest.mark.asyncio
async def test_the_search_parses_each_stored_copy_once_and_sees_a_new_read_at_once(client, respx_mock, monkeypatch):
    host_id = await _host(client, respx_mock, base=BASE, name="fw-dns")
    raw = _settings()
    raw["unbound"]["hosts"] = {"host": {"u1": {"enabled": "1", "hostname": "host-a", "domain": "example.test", "rr": _sel({"A": "A"}, "A"),
                                               "server": "192.0.2.10", "description": "web"},
                                        "u2": {"enabled": "1", "hostname": "host-t", "domain": "example.test", "rr": _sel({"TXT": "TXT"}, "TXT"),
                                               "txtdata": "v=spf1 -all"}}}
    calls = _mock(respx_mock, settings=raw)
    await client.post(f"/api/hosts/{host_id}/dns/refresh")
    inv._slim.clear()
    parsed = []
    real = inv._from_row
    monkeypatch.setattr(inv, "_from_row", lambda host, row: (parsed.append(host.name), real(host, row))[1])
    for q in ("host-a", "192.0.2", "web", "host-a", "spf1"):             # the table searches the text of a TXT record too (S-10: the handbook says so)
        assert len((await client.get("/api/dns/records", params={"q": q})).json()) == 1
    assert (await client.get("/api/search", params={"q": "host-a"})).status_code == 200
    assert parsed == ["fw-dns"]                                         # six searches, one parse
    changed = _settings()
    changed["unbound"]["hosts"] = {"host": {"u9": {"enabled": "1", "hostname": "host-z", "domain": "example.test", "rr": _sel({"A": "A"}, "A"), "server": "192.0.2.99"}}}
    calls["settings"].mock(return_value=httpx.Response(200, json=changed))
    async with SessionLocal() as db:
        await inv.refresh_host(db, await db.get(OpnsenseHost, uuid.UUID(host_id)), force=True)
    after_read = len(parsed)                                            # the read itself parses what it returns to its caller
    for _ in range(2):
        assert [r["override"]["hostname"] for r in (await client.get("/api/dns/records", params={"q": "host-"})).json()] == ["host-z"]
    assert len(parsed) == after_read + 1                                # a new stored copy is parsed again for the search, once
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(host_id))).enabled = False
        await db.commit()
    assert (await client.get("/api/dns/records")).json() == [] and uuid.UUID(host_id) not in inv._slim      # a switched-off firewall's copy is dropped


@pytest.mark.asyncio
async def test_a_dns_change_makes_opnexus_read_the_firewall_again_even_within_the_minute(client, respx_mock):
    from tests.test_network_changes import _backup, _execute, _item, _preview, _setup, _url
    host_id = await _setup(client, respx_mock, "fw-s7")
    _backup(respx_mock)
    settings = respx_mock.get(_url("/unbound/settings/get")).mock(return_value=httpx.Response(200, json=_settings()))
    respx_mock.get(_url("/dnsmasq/settings/get")).mock(return_value=httpx.Response(200, json=load("dnsmasq_settings_get")))
    respx_mock.post(_url("/unbound/settings/add_host_override")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "n1"}))
    respx_mock.post(_url("/unbound/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fields = {"hostname": "host-a", "domain": "example.test", "rr": "A", "server": "192.0.2.10"}
    _item(respx_mock, "/unbound/settings/get_host_override/n1", "host", {**fields, "enabled": "1", "rr": {"A": {"value": "A", "selected": 1}}})
    await client.post(f"/api/hosts/{host_id}/dns/refresh")                  # the page was opened a moment ago: the button would answer from the copy now
    assert settings.call_count == 1
    change = {"kind": "dns_host", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    assert (await _execute(client, host_id, plan["token"], **change)).status_code == 200
    assert settings.call_count == 2                                         # read again after the change, not 15 minutes later
    assert (await _row(host_id)).error is None


@pytest.mark.asyncio
async def test_a_firewall_switched_off_while_the_job_runs_is_not_read(client, respx_mock, monkeypatch):
    a = await _host(client, respx_mock, base=BASE, name="fw-a")
    b = await _host(client, respx_mock, base="https://fw-dns-b.test", name="fw-b")
    _mock(respx_mock)
    calls_b = _mock(respx_mock, base="https://fw-dns-b.test")
    real = inv.refresh_host

    async def refresh_host(db, host, **kw):
        result = await real(db, host, **kw)
        if host.name == "fw-a":                              # somebody switches fw-b off while the job is on its first firewall
            async with SessionLocal() as other:
                (await other.get(OpnsenseHost, uuid.UUID(b))).enabled = False
                await other.commit()
        return result
    monkeypatch.setattr(inv, "refresh_host", refresh_host)
    async with SessionLocal() as db:
        assert await inv.refresh_all(db) == 2
    assert (await _row(a)).fetched_at is not None and calls_b["settings"].call_count == 0 and await _row(b) is None
