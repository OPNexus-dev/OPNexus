"""DNS diagnosis E8 (1.44 Phase 2, P2-12): the live check after a host override, the upstream state from the infra cache, the effective local data.

Mock answers: unbound_diagnostics_dumpinfra and unbound_diagnostics_listlocaldata (keys live on the test firewalls, values made up), the search and
settings fixtures of the DNS inventory, and the lookup answer of the diagnostics tool (as in test_diagnostics.py)."""
import copy
import json
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import dns_e8_service as e8
from tests import opnsense_fixtures as fx
from tests.test_dhcp_leases import _account
from tests.test_dhcp_service import _host
from tests.test_dns_inventory import _mock as _dns_mock
from tests.test_dns_inventory import _sel
from tests.test_network_changes import DOT_ADD, _backup, _execute, _forward_node, _item, _preview, _setup

HOST_A = {"hostname": "host-a", "domain": "example.test", "rr": "A", "server": "192.0.2.10"}
LOOKUP = "/api/diagnostics/dns_diagnostics/set"


def _settings_with(*forwards):
    """The Unbound settings of the lab with exactly these forwards: (server, port, kind, enabled)."""
    raw = copy.deepcopy(fx.load("unbound_settings_get"))
    raw["unbound"]["dots"]["dot"] = {f"f{i}": {"enabled": "1" if on else "0", "type": _sel({"dot": "DNS over TLS", "forward": "Forward"}, kind), "domain": "",
                                                "server": server, "port": str(port), "verify": "", "forward_tcp_upstream": "0", "forward_first": "0", "description": ""}
                                     for i, (server, port, kind, on) in enumerate(forwards)}
    return raw


def _url_of(path):
    from tests.test_network_changes import MGMT
    return f"{MGMT}/api{path}"


def _answer(*addresses):
    return {"result": "ok", "response": {"A": {"answers": [f"host-a.example.test.\t300\tIN\tA\t{a}" for a in addresses], "query_time": "1 msec", "server": "127.0.0.1"}}}


# ── what is looked up ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("kind,action,expected,target", [
    ("dns_host", "add", HOST_A, ("host-a.example.test", "A", "192.0.2.10")),
    ("dns_host", "set", {**HOST_A, "rr": "AAAA", "server": "2001:db8::10"}, ("host-a.example.test", "AAAA", "2001:db8::10")),
    ("dns_host", "add", {**HOST_A, "domain": ""}, ("host-a", "A", "192.0.2.10")),
    ("dns_host", "del", HOST_A, None),                                           # nothing to look up for a delete
    ("dns_host", "add", {**HOST_A, "enabled": "0"}, None),                       # a switched-off entry does not answer
    ("dns_host", "add", {**HOST_A, "hostname": "*"}, None),                      # no wildcard
    ("dns_host", "add", {**HOST_A, "rr": "MX", "mx": "mail.example.test"}, None),
    ("dns_host", "add", {**HOST_A, "rr": "TXT", "txtdata": "x"}, None),
    ("dns_host", "add", {**HOST_A, "rr": "AAAA"}, None),                         # an IPv4 address in an AAAA record: nothing sensible to compare
    ("dns_host", "add", {**HOST_A, "server": "not-an-address"}, None),
    ("dns_host", "add", {**HOST_A, "hostname": ""}, None),
    ("dns_forward", "add", {"domain": "internal", "server": "198.51.100.53"}, None),
    ("vlan", "add", {"if": "vtnet1", "tag": "20"}, None),
])
def test_what_a_change_should_make_unbound_answer(kind, action, expected, target):
    assert e8.live_check_target(kind, action, expected) == target


def test_a_kind_gets_a_live_check_by_registering_in_the_table():
    """The hook of P2-12: a kind registers in LIVE_CHECK_KINDS and nowhere else. The host alias did that in P2-16; it needs its parent (the override it
    belongs to) to know the address, so without one there is nothing to look up."""
    assert set(e8.LIVE_CHECK_KINDS) == {"dns_host", "dns_host_alias", "dns_dnsbl"} and set(e8.PARENT_KINDS) == {"dns_host_alias"}
    assert e8.live_check_target("dns_host_alias", "add", HOST_A) is None
    assert e8.live_check_target("dns_acl", "add", HOST_A) is None


def test_a_registered_kind_is_looked_up_for_add_and_set_only(monkeypatch):
    monkeypatch.setitem(e8.LIVE_CHECK_KINDS, "dns_host_alias", lambda expected, parent: ("alias.example.test", "A", "192.0.2.10"))
    assert e8.live_check_target("dns_host_alias", "add", {}) == ("alias.example.test", "A", "192.0.2.10")
    assert e8.live_check_target("dns_host_alias", "set", {}) == ("alias.example.test", "A", "192.0.2.10")
    assert e8.live_check_target("dns_host_alias", "del", {}) is None


# ── the live check never decides whether the change worked ───────────────────────────────────────────────────────

async def _apply(client, respx_mock, tag, lookup):
    """Add HOST_A on a fresh firewall with every call of the change mocked; `lookup` is the reply of the diagnostics lookup."""
    host_id = await _setup(client, respx_mock, f"fw-e8-{tag}")
    _backup(respx_mock)
    respx_mock.post(url__regex=r".*/unbound/settings/(add_host_override|addHostOverride)").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "e8"}))
    respx_mock.post(url__regex=r".*/unbound/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/unbound/settings/get_host_override/e8", "host", {**HOST_A, "enabled": "1", "rr": {"A": {"value": "A", "selected": 1}}})
    route = respx_mock.post(url__regex=r".*/diagnostics/dns_diagnostics/set").mock(**lookup)
    change = {"kind": "dns_host", "action": "add", "fields": HOST_A}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    return done.json(), route


@pytest.mark.asyncio
@pytest.mark.parametrize("tag,lookup,match,answered", [
    ("same", {"return_value": httpx.Response(200, json=_answer("192.0.2.10"))}, True, ["192.0.2.10"]),
    ("other", {"return_value": httpx.Response(200, json=_answer("192.0.2.99"))}, False, ["192.0.2.99"]),
    ("none", {"return_value": httpx.Response(200, json={"result": "ok", "response": {"A": {"answers": [], "query_time": "", "server": ""}}})}, False, []),
    ("error", {"return_value": httpx.Response(200, json={"result": "ok", "response": {"error_message": "no servers could be reached"}})}, None, None),
    ("http500", {"return_value": httpx.Response(500, json={})}, None, None),
    ("timeout", {"side_effect": httpx.ReadTimeout("slow")}, None, None),
])
async def test_live_check_never_changes_verified(client, respx_mock, tag, lookup, match, answered):
    body, route = await _apply(client, respx_mock, tag, lookup)
    assert body["verified"] is True and body["mismatches"] == [] and body["status"] == "applied"      # whatever the lookup says
    check = body["live_check"]
    assert route.called and json.loads(route.calls.last.request.content)["dns"]["settings"] == {"hostname": "host-a.example.test", "server": "127.0.0.1"}
    assert (check["match"], check["expected"], check["name"], check["record_type"]) == (match, "192.0.2.10", "host-a.example.test", "A")
    if answered is not None:
        assert check["answered"] == answered


@pytest.mark.asyncio
async def test_a_change_without_a_live_check_does_not_ask_the_firewall(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-e8-fwd")
    _backup(respx_mock)
    respx_mock.post(_url_of("/unbound/settings/add_dot")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dot1"}))
    respx_mock.post(_url_of("/unbound/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/unbound/settings/get_dot/dot1", "dot", _forward_node("dot", **DOT_ADD["fields"]))
    lookup = respx_mock.post(url__regex=r".*/diagnostics/dns_diagnostics/set").mock(return_value=httpx.Response(200, json=_answer("192.0.2.10")))
    plan = (await _preview(client, host_id, **DOT_ADD)).json()
    done = await _execute(client, host_id, plan["token"], **DOT_ADD)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json().get("live_check") is None and not lookup.called


# ── the live check runs while the change lock is held: short, and it never queues ───────────────────────────────

def test_the_live_check_is_short():
    assert e8.LIVE_CHECK_SECONDS <= 4


@pytest.mark.asyncio
async def test_a_slow_lookup_is_cut_and_is_not_checked(monkeypatch):
    import asyncio
    import time
    from app.services import diagnostics_service

    async def slow(host, name, server):
        await asyncio.sleep(30)
    monkeypatch.setattr(diagnostics_service, "dns_lookup", slow)
    monkeypatch.setattr(e8, "LIVE_CHECK_SECONDS", 0.05)
    started = time.monotonic()
    check = await e8.live_check(object(), "dns_host", "add", HOST_A)
    assert time.monotonic() - started < 2
    assert check is not None and check.match is None and check.expected == "192.0.2.10" and check.answered == []


@pytest.mark.asyncio
async def test_a_busy_probe_slot_means_not_checked_without_waiting(monkeypatch):
    import asyncio
    from app.services import diagnostics_service
    asked = []

    async def lookup(host, name, server):
        asked.append(name)
        return {}
    monkeypatch.setattr(diagnostics_service, "dns_lookup", lookup)
    monkeypatch.setattr(diagnostics_service, "_SLOTS", asyncio.Semaphore(0))          # every slot taken
    assert diagnostics_service.slot_free() is False
    check = await e8.live_check(object(), "dns_host", "add", HOST_A)
    assert check is not None and check.match is None and asked == []                   # not even tried
    monkeypatch.setattr(diagnostics_service, "_SLOTS", asyncio.Semaphore(1))
    assert diagnostics_service.slot_free() is True


@pytest.mark.asyncio
async def test_a_cut_live_check_leaves_the_change_verified(client, respx_mock, monkeypatch):
    import asyncio
    from app.services import diagnostics_service

    async def slow(host, name, server):
        await asyncio.sleep(30)
    monkeypatch.setattr(diagnostics_service, "dns_lookup", slow)
    monkeypatch.setattr(e8, "LIVE_CHECK_SECONDS", 0.05)
    body, _ = await _apply(client, respx_mock, "cut", {"return_value": httpx.Response(200, json=_answer("192.0.2.10"))})
    assert body["verified"] is True and body["mismatches"] == [] and body["live_check"]["match"] is None


# ── upstream state from the infra cache ──────────────────────────────────────────────────────────────────────────

def test_dumpinfra_keeps_only_configured_upstreams():
    answer = fx.load("unbound_diagnostics_dumpinfra")
    rows = e8.parse_dumpinfra(answer, [("198.51.100.53", "dot", ""), ("2001:db8:0:0:0:0:0:53", "forward", "internal"), ("192.0.2.77", "forward", "")])
    assert [(r.address, r.kind, r.known, r.state, r.rtt_ms, r.ttl_s) for r in rows] == [
        ("198.51.100.53", "dot", True, "ok", 40, 300), ("2001:db8:0:0:0:0:0:53", "forward", True, "ok", 40, 200), ("192.0.2.77", "forward", False, "unknown", None, None)]
    assert "203.0.113.53" not in json.dumps([r.model_dump() for r in rows])          # a cache entry that is no configured upstream is not carried
    assert [r.state for r in e8.parse_dumpinfra(answer, [("203.0.113.53", "forward", "")])] == ["lame"]
    twice = {"data": [{"ip": "198.51.100.53", "rtt": "90", "ttl": "100", "lame": False}, {"ip": "198.51.100.53", "rtt": "40", "ttl": "300", "lame": False}]}
    [row] = e8.parse_dumpinfra(twice, [("198.51.100.53", "dot", "")])                  # one address, several zones: the best time, the longest TTL
    assert (row.rtt_ms, row.ttl_s) == (40, 300)


def test_an_upstream_that_never_answers_is_not_ok(monkeypatch):
    """Live 1.44 LE-1: `rtt 376 rto 24064 tA 3` and no lame flag was shown as "ok"."""
    def row(ip, **over):
        return {"ip": ip, "ttl": "120", "rtt": "376", "rto": "24064", "tA": "3", "tAAAA": "0", "tother": "0", "dnssec": "0", "rec": "0", "A": "0", "other": "0", **over}
    answer = {"data": [row("192.0.2.53"), row("192.0.2.54", tA="0", tAAAA="2"), row("192.0.2.55", rto="1200"), row("192.0.2.56", rto="12000", tA="0"),
                       row("192.0.2.57", tA="0", tAAAA="0", tother="1", rto="11999"), row("192.0.2.58", rec="1", tA="0", rto="300")]}
    rows = e8.parse_dumpinfra(answer, [(f"192.0.2.{n}", "forward", "") for n in (53, 54, 55, 56, 57, 58)])
    assert [(r.state, r.timeouts) for r in rows] == [("timeout", 3), ("timeout", 2), ("ok", 0), ("ok", 0), ("ok", 0), ("lame", 0)]
    # an address with two zone entries: one that answers is enough
    both = {"data": [row("192.0.2.53@853", host="a."), row("192.0.2.53@853", tA="0", rto="300")]}
    assert [r.state for r in e8.parse_dumpinfra(both, [("192.0.2.53", "dot", "", 853)])] == ["ok"]
    assert [r.state for r in e8.parse_dumpinfra({"data": [row("192.0.2.53@853"), row("192.0.2.53@853", tA="5")]}, [("192.0.2.53", "dot", "", 853)])] == ["timeout"]


def test_entries_written_as_address_at_port_are_found():
    """Live (1.44 L-A6): Unbound writes `address@port` for every port other than 53 - a forward with its own port, every DoT server."""
    answer = fx.load("unbound_diagnostics_dumpinfra")
    rows = e8.parse_dumpinfra(answer, [("127.0.0.1", "forward", "internal", 53053), ("198.51.100.53", "dot", "", 853), ("2001:db8::54", "dot", "", 853)])
    assert [(r.address, r.known, r.state, r.rtt_ms, r.ttl_s) for r in rows] == [
        ("127.0.0.1", True, "ok", 284, 900), ("198.51.100.53", True, "ok", 40, 300), ("2001:db8::54", True, "ok", 70, 600)]
    # the port must match when it is given: the same address on another port is another server (and a bare entry is port 53)
    assert [r.known for r in e8.parse_dumpinfra(answer, [("127.0.0.1", "forward", "", 53), ("198.51.100.53", "dot", "", 8853)])] == [False, False]
    bare = {"data": [{"ip": "192.0.2.9", "rtt": "5", "ttl": "9"}]}
    assert [r.known for r in e8.parse_dumpinfra(bare, [("192.0.2.9", "forward", "", 53), ("192.0.2.9", "forward", "", None), ("192.0.2.9", "forward", "", 5353)])] == [True, True, False]
    assert [r.known for r in e8.parse_dumpinfra({"data": [{"ip": "192.0.2.9@x"}, {"ip": "192.0.2.9@0"}, {"ip": "@853"}]}, [("192.0.2.9", "forward", "")])] == [False]


def test_lame_comes_from_the_counters_not_from_the_lame_field():
    """OPNsense answers lame=true for every row (live, 42 of 42): only dnssec/rec/A/other different from 0 make a server lame."""
    real = {"ip": "127.0.0.1@53053", "ttl": "900", "rtt": "284", "lame": True, "dnssec": "0", "rec": "0", "A": "0", "other": "0"}
    for counter in ("dnssec", "rec", "A", "other"):
        flagged = {**real, "lame": False, counter: "2"}                     # the field says "fine", the counter says otherwise: the counter wins
        assert [r.state for r in e8.parse_dumpinfra({"data": [flagged]}, [("127.0.0.1", "forward", "", 53053)])] == ["lame"], counter
    assert [r.state for r in e8.parse_dumpinfra({"data": [real]}, [("127.0.0.1", "forward", "", 53053)])] == ["ok"]
    no_counters = {k: v for k, v in real.items() if k not in ("dnssec", "rec", "A", "other")}
    assert [r.state for r in e8.parse_dumpinfra({"data": [no_counters]}, [("127.0.0.1", "forward", "", 53053)])] == ["ok"]
    assert [r.state for r in e8.parse_dumpinfra(fx.load("unbound_diagnostics_dumpinfra"), [("127.0.0.1", "forward", "", 53053), ("203.0.113.53", "forward", "")])] == ["ok", "lame"]


def test_a_broken_infra_answer_leaves_every_upstream_unknown():
    for answer in (None, [], {"data": "x"}, {"data": [1, "a", {"ip": 5}]}):
        assert [r.state for r in e8.parse_dumpinfra(answer, [("198.51.100.53", "dot", "")])] == ["unknown"]


@pytest.fixture(autouse=True)
def _vip(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


@pytest.mark.asyncio
async def test_the_upstreams_route_lists_configured_servers_with_their_state(client, respx_mock):
    base = "https://198.51.100.201"
    host_id = await _host(client, "fw-e8-up", base)
    _dns_mock(respx_mock, base=base, settings=_settings_with(("127.0.0.1", 53053, "forward", True), ("198.51.100.53", 853, "dot", True)))
    infra = respx_mock.get(f"{base}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_dumpinfra")))
    body = (await client.get(f"/api/hosts/{host_id}/dns/upstreams")).json()
    assert infra.call_count == 1 and body["status"] == "ok"
    assert [(r["address"], r["kind"], r["state"], r["rtt_ms"]) for r in body["rows"]] == [("127.0.0.1", "forward", "ok", 284), ("198.51.100.53", "dot", "ok", 40)]
    assert "203.0.113.53" not in json.dumps(body) and "2001:db8" not in json.dumps(body)


@pytest.mark.asyncio
async def test_the_port_of_the_forward_is_part_of_the_match(client, respx_mock):
    """The cache knows 127.0.0.1@53053 (live, L-A6): a forward to 127.0.0.1 on another port is another server and has not answered so far."""
    base = "https://198.51.100.214"
    host_id = await _host(client, "fw-e8-port", base)
    _dns_mock(respx_mock, base=base, settings=_settings_with(("127.0.0.1", 53, "forward", True), ("198.51.100.53", 8853, "dot", True)))
    respx_mock.get(f"{base}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_dumpinfra")))
    body = (await client.get(f"/api/hosts/{host_id}/dns/upstreams")).json()
    assert [(r["address"], r["known"], r["state"]) for r in body["rows"]] == [("127.0.0.1", False, "unknown"), ("198.51.100.53", False, "unknown")]


@pytest.mark.asyncio
async def test_an_unreadable_inventory_is_unavailable_not_none(client, respx_mock):
    base = "https://198.51.100.209"
    host_id = await _host(client, "fw-e8-unread", base)
    calls = _dns_mock(respx_mock, base=base)
    calls["settings"].mock(side_effect=httpx.ReadTimeout("slow"))               # the first read of the inventory fails: no forward is known at all
    infra = respx_mock.get(f"{base}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_dumpinfra")))
    body = (await client.get(f"/api/hosts/{host_id}/dns/upstreams")).json()
    assert body["status"] == "unavailable" and body["rows"] == [] and not infra.called


@pytest.mark.asyncio
async def test_a_disabled_forward_is_no_upstream(client, respx_mock):
    base = "https://198.51.100.208"
    host_id = await _host(client, "fw-e8-dis", base)
    _dns_mock(respx_mock, base=base, settings=_settings_with(("127.0.0.1", 53053, "forward", True), ("203.0.113.53", 53, "forward", False)))    # off, but in the infra cache
    respx_mock.get(f"{base}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_dumpinfra")))
    body = (await client.get(f"/api/hosts/{host_id}/dns/upstreams")).json()
    assert [r["address"] for r in body["rows"]] == ["127.0.0.1"] and "203.0.113.53" not in json.dumps(body)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [403, 404])
async def test_a_refused_infra_read_is_unavailable_not_an_error(client, respx_mock, status):
    base = f"https://198.51.100.{202 if status == 403 else 203}"
    host_id = await _host(client, f"fw-e8-up{status}", base)
    _dns_mock(respx_mock, base=base)
    respx_mock.get(f"{base}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(status, json={"status": status}))
    r = await client.get(f"/api/hosts/{host_id}/dns/upstreams")
    assert r.status_code == 200 and r.json() == {"host_id": host_id, "status": "unavailable", "rows": []}


@pytest.mark.asyncio
async def test_no_forwards_means_the_infra_cache_is_not_read(client, respx_mock):
    base = "https://198.51.100.204"
    host_id = await _host(client, "fw-e8-none", base)
    calls = _dns_mock(respx_mock, base=base, settings=_settings_with())
    infra = respx_mock.get(f"{base}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_dumpinfra")))
    body = (await client.get(f"/api/hosts/{host_id}/dns/upstreams")).json()
    assert body["status"] == "none" and body["rows"] == [] and not infra.called
    assert calls["settings"].called


@pytest.mark.asyncio
async def test_a_switched_off_firewall_is_not_asked_for_its_upstreams(client, respx_mock):
    base = "https://198.51.100.205"
    host_id = await _host(client, "fw-e8-off", base)
    assert (await client.patch(f"/api/hosts/{host_id}", json={"enabled": False})).status_code == 200
    before = len(respx_mock.calls)
    r = await client.get(f"/api/hosts/{host_id}/dns/upstreams")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "HOST_IST_DEAKTIVIERT" and len(respx_mock.calls) == before
    assert (await client.get(f"/api/hosts/{uuid.uuid4()}/dns/upstreams")).status_code == 404


# ── effective local data ─────────────────────────────────────────────────────────────────────────────────────────

def test_localdata_is_filtered_and_cut():
    answer = fx.load("unbound_diagnostics_listlocaldata")
    everything = e8.parse_localdata(answer, "")
    assert everything.total == len(answer["data"]) and not everything.truncated
    only = e8.parse_localdata(answer, "HOST-A")                                    # case does not matter; name or value matches
    assert only.rows and all("host-a" in (r.name + r.value).lower() for r in only.rows)
    assert "host-b.example.test." in [r.name for r in only.rows]                     # a match in the value alone counts
    big = {"data": [{"name": f"h{i}.example.test.", "ttl": "1", "rrtype": "A", "value": "192.0.2.1"} for i in range(e8.LOCALDATA_MAX_ROWS + 30)]}
    cut = e8.parse_localdata(big, "")
    assert (len(cut.rows), cut.total, cut.truncated) == (e8.LOCALDATA_MAX_ROWS, e8.LOCALDATA_MAX_ROWS + 30, True)
    for broken in (None, [], {"data": "x"}, {"data": [1, "a"]}):
        assert e8.parse_localdata(broken, "x").rows == []


async def _audit_rows(host_id):
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.action == "localdata.view"))).all())


@pytest.mark.asyncio
async def test_localdata_needs_hosts_leases_and_is_audited(client, respx_mock):
    base = "https://198.51.100.206"
    host_id = await _host(client, "fw-e8-ld", base)
    route = respx_mock.get(f"{base}/api/unbound/diagnostics/listlocaldata").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_listlocaldata")))
    assert (await client.post("/api/roles", json={"name": "E8 Viewer", "permissions": ["hosts.read"]})).status_code == 201
    viewer = await _account(client, "e8-viewer", "e8-viewer")
    try:
        denied = await viewer.get(f"/api/hosts/{host_id}/dns/localdata")
        assert denied.status_code == 403 and "example.test" not in denied.text and not route.called
        assert (await _audit_rows(host_id)) == []
    finally:
        await viewer.aclose()
    assert (await client.post("/api/roles", json={"name": "E8 Leaser", "permissions": ["hosts.read", "hosts.leases"]})).status_code == 201
    leaser = await _account(client, "e8-leaser", "e8-leaser")
    try:
        r = await leaser.get(f"/api/hosts/{host_id}/dns/localdata", params={"q": "secret-looking-needle"})
        assert r.status_code == 200 and r.json()["rows"] == [] and r.json()["total"] == 0
        again = await leaser.get(f"/api/hosts/{host_id}/dns/localdata")               # the second read of the same account is throttled
        assert again.status_code == 429 and again.json()["detail"]["code"] == "DNS_LOCALDATA_THROTTLED"
    finally:
        await leaser.aclose()
    [event] = await _audit_rows(host_id)
    assert (event.kind, event.status, event.details) == ("dns", "ok", {"rows": 0, "total": 0, "filtered": True})
    assert "secret-looking-needle" not in json.dumps(event.details) and route.call_count == 1


@pytest.mark.asyncio
async def test_localdata_filters_and_never_stores(client, respx_mock):
    base = "https://198.51.100.207"
    host_id = await _host(client, "fw-e8-ld2", base)
    respx_mock.get(f"{base}/api/unbound/diagnostics/listlocaldata").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_listlocaldata")))
    r = await client.get(f"/api/hosts/{host_id}/dns/localdata", params={"q": "host-a"})
    assert r.status_code == 200 and r.json()["rows"] and all("host-a" in (x["name"] + x["value"]) for x in r.json()["rows"])
    [event] = await _audit_rows(host_id)
    assert "host-a" not in json.dumps(event.details)
    assert (await client.get(f"/api/hosts/{host_id}/dns/localdata", params={"q": "x" * 201})).status_code == 422


# ── the upstreams are read at most every 30 s per firewall, and cut ───────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_upstreams_are_cached_per_firewall(client, respx_mock):
    base = "https://198.51.100.210"
    host_id = await _host(client, "fw-e8-cache", base)
    _dns_mock(respx_mock, base=base, settings=_settings_with(("198.51.100.53", 853, "dot", True)))
    infra = respx_mock.get(f"{base}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_dumpinfra")))
    first = (await client.get(f"/api/hosts/{host_id}/dns/upstreams")).json()
    again = (await client.get(f"/api/hosts/{host_id}/dns/upstreams")).json()
    assert infra.call_count == 1 and again == first
    stamp, value = e8._upstreams_cache[host_id]
    e8._upstreams_cache[host_id] = (stamp - e8.UPSTREAMS_CACHE_SECONDS - 1, value)       # the entry has aged out
    await client.get(f"/api/hosts/{host_id}/dns/upstreams")
    assert infra.call_count == 2                                                       # expired: read again
    other = "https://198.51.100.211"
    other_id = await _host(client, "fw-e8-cache2", other)
    _dns_mock(respx_mock, base=other, settings=_settings_with(("198.51.100.53", 853, "dot", True)))
    infra2 = respx_mock.get(f"{other}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_dumpinfra")))
    await client.get(f"/api/hosts/{other_id}/dns/upstreams")
    assert infra2.call_count == 1                                                      # another firewall has its own entry


@pytest.mark.asyncio
async def test_a_refused_infra_read_is_remembered_too(client, respx_mock):
    base = "https://198.51.100.212"
    host_id = await _host(client, "fw-e8-cache3", base)
    _dns_mock(respx_mock, base=base)
    infra = respx_mock.get(f"{base}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(403, json={}))
    for _ in range(3):
        assert (await client.get(f"/api/hosts/{host_id}/dns/upstreams")).json()["status"] == "unavailable"
    assert infra.call_count == 1


def test_the_infra_rows_looked_at_are_capped():
    filler = [{"ip": f"203.0.113.{i % 250}", "rtt": "1", "ttl": "1", "lame": False} for i in range(e8.MAX_INFRA_ROWS)]
    inside = {"data": [{"ip": "198.51.100.53", "rtt": "40", "ttl": "300", "lame": False}] + filler[: e8.MAX_INFRA_ROWS - 1]}
    beyond = {"data": filler + [{"ip": "198.51.100.53", "rtt": "40", "ttl": "300", "lame": False}]}
    assert [r.state for r in e8.parse_dumpinfra(inside, [("198.51.100.53", "dot", "")])] == ["ok"]
    assert [r.state for r in e8.parse_dumpinfra(beyond, [("198.51.100.53", "dot", "")])] == ["unknown"]


@pytest.mark.asyncio
async def test_the_number_of_upstreams_is_capped(client, respx_mock):
    base = "https://198.51.100.213"
    host_id = await _host(client, "fw-e8-many", base)
    _dns_mock(respx_mock, base=base, settings=_settings_with(*[(f"198.51.100.{i + 1}", 53, "forward", True) for i in range(e8.MAX_UPSTREAMS + 20)]))
    respx_mock.get(f"{base}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(200, json=fx.load("unbound_diagnostics_dumpinfra")))
    rows = (await client.get(f"/api/hosts/{host_id}/dns/upstreams")).json()["rows"]
    assert 0 < len(rows) <= e8.MAX_UPSTREAMS


# ── the live check of an alias: parent read and budget (P2-16) ──────────────────────────────────────────────────

ALIAS_CHANGE = {"enabled": "1", "hostname": "al", "domain": "example.test", "host": "p1"}
PARENT_NODE = {"enabled": "1", "hostname": "nas", "domain": "example.test", "server": "192.0.2.5", "rr": {"A": {"value": "A", "selected": 1}}}


@pytest.mark.asyncio
async def test_the_parent_of_an_alias_is_not_read_for_a_delete(monkeypatch):
    reads: list = []

    async def node(host, kind, uuid):
        reads.append((kind, uuid))
        return PARENT_NODE
    monkeypatch.setattr(e8.opnsense_client, "get_network_item", node)
    assert await e8.live_check(object(), "dns_host_alias", "del", ALIAS_CHANGE) is None
    assert reads == [], "nothing is looked up after a delete, so nothing is read for it"
    await e8.live_check(object(), "dns_host_alias", "add", ALIAS_CHANGE)
    assert reads == [("dns_host", "p1")]


@pytest.mark.asyncio
async def test_the_alias_lookup_gets_what_is_left_of_the_budget_after_the_read_of_the_parent(monkeypatch):
    waits: list = []

    async def node(host, kind, uuid):
        return PARENT_NODE

    async def lookup(host, name, server):
        return {"records": {"A": {"answers": ["192.0.2.5"], "query_time": "", "server": server}}}

    async def wait_for(awaitable, timeout):
        waits.append(timeout)
        return await awaitable
    import itertools
    from types import SimpleNamespace
    clock = itertools.chain([100.0], itertools.repeat(103.0))
    monkeypatch.setattr(e8.opnsense_client, "get_network_item", node)
    monkeypatch.setattr(e8.diagnostics_service, "dns_lookup", lookup)
    monkeypatch.setattr(e8.diagnostics_service, "slot_free", lambda: True)
    monkeypatch.setattr(e8, "asyncio", SimpleNamespace(wait_for=wait_for))        # the module's own names only: the event loop keeps its clock
    monkeypatch.setattr(e8, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    check = await e8.live_check(object(), "dns_host_alias", "add", ALIAS_CHANGE)
    assert check is not None and check.match is True
    assert waits == [e8.LIVE_CHECK_SECONDS, pytest.approx(e8.LIVE_CHECK_SECONDS - 3.0)], "the parent read and the lookup share the seconds of the check"


@pytest.mark.asyncio
async def test_the_alias_check_never_runs_longer_than_the_budget_in_total(monkeypatch):
    """The read of the parent used the whole budget: no lookup is started (it used to get at least half a second more, 4.5 s in all)."""
    import itertools
    from types import SimpleNamespace
    looked: list = []

    async def node(host, kind, uuid):
        return PARENT_NODE

    async def lookup(host, name, server):
        looked.append(name)
        return {"records": {"A": {"answers": ["192.0.2.5"], "query_time": "", "server": server}}}

    async def wait_for(awaitable, timeout):
        return await awaitable
    clock = itertools.chain([100.0], itertools.repeat(104.0))
    monkeypatch.setattr(e8.opnsense_client, "get_network_item", node)
    monkeypatch.setattr(e8.diagnostics_service, "dns_lookup", lookup)
    monkeypatch.setattr(e8.diagnostics_service, "slot_free", lambda: True)
    monkeypatch.setattr(e8, "asyncio", SimpleNamespace(wait_for=wait_for))
    monkeypatch.setattr(e8, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    check = await e8.live_check(object(), "dns_host_alias", "add", ALIAS_CHANGE)
    assert check is not None and check.match is None and check.answered == [] and looked == []
