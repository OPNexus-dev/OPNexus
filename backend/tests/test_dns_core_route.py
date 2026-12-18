"""The routes of the DNS core calculation (1.46 S3-1, S3-2): `GET /hosts/{id}/dns/core-usage` and `POST /hosts/{id}/dns/core-probe`, the firewall reads behind them
and the test of "the firewall answers" with its answers mocked (respx). Nothing is ever written to a firewall: the only POST that leaves OPNexus is the lookup.

The lab of the fixtures is the firewall: LAN 192.168.1.2/24 (and the CARP address .1), WAN 10.20.30.57; Unbound on 53, dnsmasq DHCP on LAN with its DNS on 53053 and
Unbound forwarding its default domain to 127.0.0.1:53053 (tests/fixtures/opnsense_26_7)."""
import copy
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.network_inventory import NetworkInventory
from app.schemas.dns_core import CoreAddress, CoreInterface, CoreSelf, DnsCoreUsage
from app.services import backup_store, dhcp_leases, dhcp_service, dns_core_guard, dns_core_probe, dns_inventory
from tests import opnsense_fixtures as fx
from tests.test_dhcp_leases import _account
from tests.test_dhcp_service import INVENTORY, _answers, _host, _kea, _serve, _services
from tests.test_dns_e8 import _settings_with
from tests.test_dns_inventory import _mock as _dns_mock

BASE = "https://198.51.100.231"
DIAG = "/api/diagnostics/dns_diagnostics/set"
BACKUP = (b"<opnsense><system><hostname>fw-core</hostname><domain>example.test</domain><dnsserver>9.9.9.9</dnsserver></system></opnsense>")


@pytest.fixture(autouse=True)
def _fresh(respx_mock):
    dns_core_guard._cache.clear()
    dns_core_guard._other_system.clear()
    dhcp_service._cache.clear()
    dns_inventory._attempts.clear()
    # creating a host asks the firewall for its CARP state once; the configuration download is not available in these tests
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(url__regex=r".*/core/backup/download/this$").mock(return_value=httpx.Response(403, json={"errorMessage": "Forbidden"}))
    yield
    dns_core_guard._cache.clear()


def serve(respx_mock, base=BASE, *, options=None, unbound=None, dnsmasq=None):
    """All the reads of the calculation for one firewall. Anything not listed (radvd, Kea DHCPv6, the connection table) answers 404: not available."""
    for path, body in INVENTORY.items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=httpx.Response(200, json=body))
    respx_mock.get(f"{base}/api/kea/dhcpv4/get").mock(return_value=_kea("0"))
    respx_mock.get(f"{base}/api/core/service/search").mock(return_value=_services())
    respx_mock.get(f"{base}/api/unbound/settings/get").mock(return_value=httpx.Response(200, json=unbound or fx.load("unbound_settings_get")))
    respx_mock.get(f"{base}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json=dnsmasq or fx.load("dnsmasq_settings_get")))
    respx_mock.get(f"{base}/api/dnsmasq/settings/search_option").mock(return_value=httpx.Response(200, json=options if options is not None else {"rows": []}))
    respx_mock.get(f"{base}/api/dnsmasq/settings/searchDomain").mock(return_value=httpx.Response(200, json=fx.load("dnsmasq_search_domain")))
    respx_mock.get(url__regex=r".*").mock(return_value=httpx.Response(404, json={"errorMessage": "Endpoint not found"}))     # last: the first match wins


async def new_host(client, respx_mock, name, base=BASE, cluster=None, **kw):
    host_id = await _host(client, name, base, cluster)
    serve(respx_mock, base, **kw)
    return host_id


def non_get(respx_mock):
    return [(c.request.method, c.request.url.path) for c in respx_mock.calls if c.request.method != "GET"]


async def audit(host_id, action="diag.dns_core_probe"):
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.action == action))).all())


def lookup(answers):
    """The lookup of the firewall: `answers` maps the server asked to a reply body (a dict) or an exception."""
    def handler(request):
        server = json.loads(request.content)["dns"]["settings"]["server"]
        reply = answers[server]
        if isinstance(reply, Exception):
            raise reply
        return httpx.Response(200, json=reply)
    return handler


GOOD = {"result": "ok", "response": {"A": {"answers": ["fw-core.example.test.\t300\tIN\tA\t192.168.1.2"], "query_time": "1 msec", "server": "x"}}}
EMPTY = {"result": "ok", "response": {"A": {"answers": [], "query_time": "1 msec", "server": "x"}}}
DEAD = {"result": "ok", "response": {"error_message": ";; connection timed out; no servers could be reached"}}


# ── the inventory carries the new fields ─────────────────────────────────────────────────────────────────────────────

def test_the_inventory_reads_the_interfaces_of_dnsmasq_and_the_outgoing_interfaces_of_unbound():
    lab = dns_inventory.parse_dnsmasq(fx.load("dnsmasq_settings_get"))
    assert (lab.port, lab.interfaces, lab.no_dhcp_interfaces) == (53053, ["lan"], [])
    raw = fx.load("dnsmasq_settings_get")
    raw["dnsmasq"]["dhcp"]["no_interface"]["wan"]["selected"] = 1
    raw["dnsmasq"]["interface"]["wan"]["selected"] = 1
    both = dns_inventory.parse_dnsmasq(raw)
    assert both.interfaces == ["lan", "wan"] and both.no_dhcp_interfaces == ["wan"]
    unbound = fx.load("unbound_settings_get")
    unbound["unbound"]["general"]["outgoing_interface"]["wan"]["selected"] = 1
    assert dns_inventory.parse_settings(unbound).settings.outgoing_interfaces == ["wan"]
    assert dns_inventory.parse_settings(fx.load("unbound_settings_get")).settings.outgoing_interfaces == []
    no_dhcp_block = fx.load("dnsmasq_settings_get")
    no_dhcp_block["dnsmasq"].pop("dhcp")
    assert dns_inventory.parse_dnsmasq(no_dhcp_block).no_dhcp_interfaces == []


# ── the route ────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_core_usage_of_the_lab_firewall_and_it_writes_nothing(client, respx_mock):
    host_id = await new_host(client, respx_mock, "fw-core-1")
    r = await client.get(f"/api/hosts/{host_id}/dns/core-usage")
    assert r.status_code == 200, r.text
    usage = r.json()
    lan = next(i for i in usage["interfaces"] if i["identifier"] == "lan")
    assert [(g["source"], g["family"], g["target"], g["automatic"]) for g in lan["gives"]] == [("dnsmasq", "v4", "firewall", True), ("dnsmasq6", "v6", "firewall", True)]
    assert [a["service"] for a in lan["answers"]] == ["unbound"] and [(a["service"], a["port"]) for a in lan["other_ports"]] == [("dnsmasq", 53053)]
    assert lan["told_but_unserved"] is False
    assert [a["address"] for a in lan["addresses"]] == ["192.168.1.2/24", "192.168.1.1/24"] and lan["addresses"][1]["kind"] == "vip"
    assert next(i for i in usage["interfaces"] if i["identifier"] == "wan")["gives"] == []
    assert usage["unbound"] == {"enabled": True, "port": 53, "interfaces": [], "outgoing_interfaces": []}
    assert usage["dnsmasq"]["dns_port"] == 53053 and usage["dnsmasq"]["interfaces"] == ["lan"]
    assert [(f["origin"], f["server"], f["port"], f["served_by"]) for f in usage["loopback_forwards"]] == [("unbound", "127.0.0.1", 53053, "dnsmasq")]
    assert "own_address" in usage["unread"] and "ra" in usage["unread"] and set(dns_core_guard.NOT_SEEN) <= set(usage["not_seen"])
    assert usage["counts"]["told_firewall"] == 1 and usage["counts"]["told_but_unserved"] == 0
    assert non_get(respx_mock) == []                                    # not one write, not even a POST
    assert "02:00:00:aa:bb:cc" not in r.text and "printer" not in r.text.lower()          # the DHCP host of the lab: neither its MAC address nor its name


@pytest.mark.asyncio
async def test_core_usage_reads_the_own_options_and_the_backup(client, respx_mock):
    options = fx.load("dnsmasq_search_option")                                         # option 6 for LAN: 192.0.2.53
    host_id = await new_host(client, respx_mock, "fw-core-2", base="https://198.51.100.232", options=options)
    backup_store.save_snapshot(uuid.UUID(host_id), BACKUP)
    usage = (await client.get(f"/api/hosts/{host_id}/dns/core-usage")).json()
    lan = next(i for i in usage["interfaces"] if i["identifier"] == "lan")
    assert [(g["source"], g["target"], g["servers"]) for g in lan["gives"]] == [("dnsmasq", "other", ["192.0.2.53"]), ("dnsmasq6", "firewall", [])]
    assert (usage["firewall_self"]["source"], usage["firewall_self"]["hostname"], usage["firewall_self"]["system_servers"]) == ("backup", "fw-core", ["9.9.9.9"])
    assert usage["firewall_self"]["local_resolver_first"] is True
    assert "dnsmasq_options" not in usage["unread"]


@pytest.mark.asyncio
async def test_unbound_off_shows_lan_told_to_use_a_firewall_that_does_not_answer(client, respx_mock):
    unbound = fx.load("unbound_settings_get")
    unbound["unbound"]["general"]["enabled"] = "0"
    host_id = await new_host(client, respx_mock, "fw-core-3", base="https://198.51.100.233", unbound=unbound)
    usage = (await client.get(f"/api/hosts/{host_id}/dns/core-usage")).json()
    lan = next(i for i in usage["interfaces"] if i["identifier"] == "lan")
    assert lan["answers"] == [] and lan["told_but_unserved"] is True and usage["counts"]["told_but_unserved"] == 1


@pytest.mark.asyncio
async def test_a_part_that_cannot_be_read_is_named_not_hidden(client, respx_mock):
    host_id = await _host(client, "fw-core-4", "https://198.51.100.234")
    base = "https://198.51.100.234"
    for path, body in INVENTORY.items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=httpx.Response(200, json=body))
    respx_mock.get(f"{base}/api/dnsmasq/settings/search_option").mock(return_value=httpx.Response(403, json={"errorMessage": "Forbidden"}))
    _serve(respx_mock, base, _answers())
    respx_mock.get(f"{base}/api/unbound/settings/get").mock(return_value=httpx.Response(200, json=fx.load("unbound_settings_get")))
    respx_mock.get(url__regex=r".*").mock(return_value=httpx.Response(404, json={}))
    usage = (await client.get(f"/api/hosts/{host_id}/dns/core-usage")).json()
    assert "dnsmasq_options" in usage["unread"]
    lan = next(i for i in usage["interfaces"] if i["identifier"] == "lan")
    assert {g["target"] for g in lan["gives"]} == {"unknown"} and lan["told_but_unserved"] is False


@pytest.mark.asyncio
async def test_an_old_cached_copy_without_the_new_fields_is_read_once_more(client, respx_mock):
    host_id = await new_host(client, respx_mock, "fw-core-5", base="https://198.51.100.235")
    assert (await client.get(f"/api/hosts/{host_id}/dns")).status_code == 200
    async with SessionLocal() as db:
        row = await db.get(NetworkInventory, (uuid.UUID(host_id), "dns"))
        data = copy.deepcopy(row.data)
        data["dnsmasq"].pop("interfaces"), data["dnsmasq"].pop("no_dhcp_interfaces"), data["settings"].pop("outgoing_interfaces")
        row.data, row.fetched_at = data, datetime.now(timezone.utc) - timedelta(hours=2)        # written by an older version, long ago
        await db.commit()
    dns_inventory._attempts.clear()
    usage = (await client.get(f"/api/hosts/{host_id}/dns/core-usage")).json()
    assert usage["dnsmasq"]["interfaces"] == ["lan"] and usage["unbound"]["outgoing_interfaces"] == []


@pytest.mark.asyncio
async def test_other_managed_firewalls_that_forward_to_this_one_are_listed(client, respx_mock):
    b_base = "https://198.51.100.237"
    b = await _host(client, "fw-core-6b", b_base, "pair-6")
    _dns_mock(respx_mock, base=b_base, settings=_settings_with(("192.168.1.2", 53, "forward", True), ("203.0.113.7", 53, "forward", True)))
    assert (await client.get(f"/api/hosts/{b}/dns")).status_code == 200            # its copy is read (and stored) once
    a = await new_host(client, respx_mock, "fw-core-6a", base="https://198.51.100.236", cluster="pair-6")     # after b: the 404 catch-all of `serve` must come last
    c = await _host(client, "fw-core-6c", "https://198.51.100.238")                # never read: OPNexus cannot say what it uses
    usage = (await client.get(f"/api/hosts/{a}/dns/core-usage")).json()
    assert [(o["host_name"], o["partner"], o["via"], o["address"], o["port"], o["answered"]) for o in usage["others"]] == \
        [("fw-core-6b", True, "forward", "192.168.1.2", 53, True)]
    assert usage["others_unread"] == 1 and "others" in usage["unread"] and c
    assert usage["counts"]["other_firewalls"] == 1


# ── rights ────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_reading_needs_hosts_read_and_the_test_needs_hosts_prepare(client, respx_mock):
    host_id = await new_host(client, respx_mock, "fw-core-7", base="https://198.51.100.239")
    backup_store.save_snapshot(uuid.UUID(host_id), BACKUP)
    assert (await client.post("/api/roles", json={"name": "Core Viewer", "permissions": ["hosts.read"]})).status_code == 201
    viewer = await _account(client, "core-viewer", "core-viewer")
    try:
        assert (await viewer.get(f"/api/hosts/{host_id}/dns/core-usage")).status_code == 200
        denied = await viewer.post(f"/api/hosts/{host_id}/dns/core-probe")
        assert denied.status_code == 403
    finally:
        await viewer.aclose()
    assert non_get(respx_mock) == [] and await audit(host_id) == []
    assert (await client.post("/api/roles", json={"name": "Core Preparer", "permissions": ["hosts.read", "hosts.prepare"]})).status_code == 201
    preparer = await _account(client, "core-prep", "core-preparer")
    try:
        respx_mock.post(f"https://198.51.100.239{DIAG}").mock(side_effect=lookup({"127.0.0.1": GOOD, "192.168.1.2": GOOD, "10.20.30.57": GOOD}))
        assert (await preparer.post(f"/api/hosts/{host_id}/dns/core-probe")).status_code == 200
    finally:
        await preparer.aclose()


@pytest.mark.asyncio
async def test_a_firewall_that_is_not_reachable_is_reported_like_every_other_read(client, respx_mock):
    host_id = await _host(client, "fw-core-8", "https://198.51.100.240")
    respx_mock.get(url__regex=r".*").mock(side_effect=httpx.ConnectError("down"))
    r = await client.get(f"/api/hosts/{host_id}/dns/core-usage")
    assert r.status_code == 502


# ── the test that the firewall answers ───────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_probe_asks_the_firewall_about_its_own_name_on_the_loopback_and_its_addresses(client, respx_mock):
    base = "https://198.51.100.241"
    host_id = await new_host(client, respx_mock, "fw-core-9", base=base)
    backup_store.save_snapshot(uuid.UUID(host_id), BACKUP)
    asked = []
    answers = {"127.0.0.1": GOOD, "192.168.1.2": DEAD, "10.20.30.57": EMPTY}
    inner = lookup(answers)

    def handler(request):
        asked.append(json.loads(request.content)["dns"]["settings"])
        return inner(request)
    respx_mock.post(f"{base}{DIAG}").mock(side_effect=handler)
    r = await client.post(f"/api/hosts/{host_id}/dns/core-probe")
    assert r.status_code == 200, r.text
    probe = r.json()
    assert (probe["name"], probe["name_source"], probe["reason"]) == ("fw-core.example.test", "own", None)
    assert [(t["address"], t["label"], t["result"], t["has_record"]) for t in probe["targets"]] == [
        ("127.0.0.1", "", "answered", True), ("192.168.1.2", "LAN", "no_answer", None), ("10.20.30.57", "WAN", "answered", False)]
    assert "no servers could be reached" in probe["targets"][1]["message"] and probe["targets"][0]["milliseconds"] is not None
    assert asked == [{"hostname": "fw-core.example.test", "server": s} for s in ("127.0.0.1", "192.168.1.2", "10.20.30.57")]     # only its own name, one server each
    assert non_get(respx_mock) == [("POST", "/api/diagnostics/dns_diagnostics/set")] * 3                                     # nothing else leaves OPNexus
    [event] = await audit(host_id)                                                                                            # one entry per press, not one per address
    assert (event.kind, event.status) == ("diagnostic", "ok") and [t["result"] for t in event.details["targets"]] == ["answered", "no_answer", "answered"]
    again = await client.post(f"/api/hosts/{host_id}/dns/core-probe")                                                         # asked again at once
    assert again.status_code == 429 and again.json()["detail"]["code"] == "DNS_DIAGNOSTICS_THROTTLED"
    assert len(await audit(host_id)) == 1


@pytest.mark.asyncio
async def test_without_a_name_of_the_firewall_nothing_is_asked(client, respx_mock):
    base = "https://198.51.100.242"
    host_id = await new_host(client, respx_mock, "fw-core-10", base=base)               # no backup, no local entry: no name that belongs to the firewall is known
    lookup_route = respx_mock.post(f"{base}{DIAG}").mock(return_value=httpx.Response(200, json=GOOD))
    probe = (await client.post(f"/api/hosts/{host_id}/dns/core-probe")).json()
    assert (probe["reason"], probe["name"], probe["targets"]) == ("no_name", "", []) and not lookup_route.called
    [event] = await audit(host_id)
    assert event.status == "failed"


@pytest.mark.asyncio
async def test_a_local_entry_of_unbound_is_the_name_when_there_is_no_backup(client, respx_mock):
    base = "https://198.51.100.243"
    unbound = fx.load("unbound_settings_get")
    unbound["unbound"]["hosts"] = {"host": {"o1": {"enabled": "1", "hostname": "nas", "domain": "lan.example", "rr": {"A": {"value": "A", "selected": 1}}, "server": "192.168.1.5"}}}
    host_id = await new_host(client, respx_mock, "fw-core-11", base=base, unbound=unbound)
    respx_mock.post(f"{base}{DIAG}").mock(return_value=httpx.Response(200, json=GOOD))
    probe = (await client.post(f"/api/hosts/{host_id}/dns/core-probe")).json()
    assert (probe["name"], probe["name_source"]) == ("nas.lan.example", "override") and probe["reason"] is None and len(probe["targets"]) == 3


@pytest.mark.asyncio
async def test_a_refused_lookup_stops_the_test_and_says_so(client, respx_mock):
    base = "https://198.51.100.244"
    host_id = await new_host(client, respx_mock, "fw-core-12", base=base)
    backup_store.save_snapshot(uuid.UUID(host_id), BACKUP)
    route = respx_mock.post(f"{base}{DIAG}").mock(return_value=httpx.Response(403, json={"errorMessage": "Forbidden"}))
    probe = (await client.post(f"/api/hosts/{host_id}/dns/core-probe")).json()
    assert probe["reason"] == "forbidden" and [t["result"] for t in probe["targets"]] == ["not_checked"] and route.call_count == 1
    [event] = await audit(host_id)
    assert event.status == "failed" and event.message == "forbidden"


@pytest.mark.asyncio
async def test_an_unreachable_firewall_makes_a_target_not_checked_not_unanswered(client, respx_mock):
    base = "https://198.51.100.245"
    host_id = await new_host(client, respx_mock, "fw-core-13", base=base)
    backup_store.save_snapshot(uuid.UUID(host_id), BACKUP)
    refused = {"result": "failed", "validations": {"dns.settings.hostname": "not a valid name"}}
    respx_mock.post(f"{base}{DIAG}").mock(side_effect=lookup({"127.0.0.1": GOOD, "192.168.1.2": httpx.ConnectError("gone"), "10.20.30.57": refused}))
    probe = (await client.post(f"/api/hosts/{host_id}/dns/core-probe")).json()
    assert [t["result"] for t in probe["targets"]] == ["answered", "not_checked", "not_checked"]
    assert probe["targets"][1]["message"] == "unreachable" and probe["targets"][2]["message"].startswith("rejected")


@pytest.mark.asyncio
async def test_the_whole_test_has_a_deadline(client, respx_mock, monkeypatch):
    base = "https://198.51.100.246"
    host_id = await new_host(client, respx_mock, "fw-core-14", base=base)
    backup_store.save_snapshot(uuid.UUID(host_id), BACKUP)
    monkeypatch.setattr(dns_core_probe, "DEADLINE_SECONDS", 0.05)

    async def slow(request):
        import asyncio
        await asyncio.sleep(0.5)
        return httpx.Response(200, json=GOOD)
    respx_mock.post(f"{base}{DIAG}").mock(side_effect=slow)
    probe = (await client.post(f"/api/hosts/{host_id}/dns/core-probe")).json()
    assert [t["result"] for t in probe["targets"]] == ["not_checked"] * 3 and {t["message"] for t in probe["targets"]} == {"deadline"}


# ── the pieces of the test, without a firewall ────────────────────────────────────────────────────────────────────────

def test_the_answer_of_the_lookup_is_read_for_an_error_text_and_for_records():
    assert dns_core_probe.parse_answer(GOOD) == (True, True, "")
    assert dns_core_probe.parse_answer(EMPTY) == (True, False, "")
    answered, has_record, message = dns_core_probe.parse_answer(DEAD)
    assert (answered, has_record) == (False, False) and "no servers" in message
    assert dns_core_probe.parse_answer({"result": "ok"}) == (True, False, "")
    assert dns_core_probe.parse_answer({"result": "ok", "response": {"error_message": "x" * 900}})[2] == "x" * 300


def usage_with(*rows, own=CoreSelf()) -> DnsCoreUsage:
    return DnsCoreUsage(host_id=uuid.uuid4(), host_name="fw", generated_at=datetime.now(timezone.utc), interfaces=list(rows), firewall_self=own)


def irow(ident, *addresses, told=False, answers=False) -> CoreInterface:
    from app.schemas.dns_core import CoreAnswer, CoreGives
    return CoreInterface(identifier=ident, label=ident.upper(), addresses=[CoreAddress(address=a, kind=k) for a, k in addresses],
                         gives=[CoreGives(source="dnsmasq", family="v4", target="firewall")] if told else [],
                         answers=[CoreAnswer(service="unbound", port=53)] if answers else [])


def test_the_targets_are_the_loopback_and_at_most_three_addresses_those_that_are_told_first():
    usage = usage_with(
        irow("wan", ("10.0.0.2/24", "static")), irow("opt1", ("10.0.1.1/24", "static"), answers=True), irow("lan", ("192.168.1.1/24", "static"), told=True),
        irow("opt2", ("10.0.2.1/24", "static")), irow("opt3", ("10.0.3.1/24", "static")))
    assert [a for a, _ in dns_core_probe.pick_targets(usage)] == ["127.0.0.1", "192.168.1.1", "10.0.1.1", "10.0.2.1"]      # told, then answering, then by name
    assert len(dns_core_probe.pick_targets(usage)) == dns_core_probe.MAX_TARGETS


def test_a_fixed_address_is_asked_before_a_dynamic_one_and_ipv4_before_ipv6_and_a_dynamic_only_interface_still_counts():
    usage = usage_with(irow("lan", ("2001:db8::1/64", "static"), ("192.168.1.9/24", "dynamic"), ("192.168.1.1/24", "vip"), ("192.168.1.2/24", "static")),
                       irow("wan", ("10.0.0.7/24", "dynamic")))
    assert dns_core_probe.pick_targets(usage) == [("127.0.0.1", ""), ("192.168.1.2", "LAN"), ("10.0.0.7", "WAN")]


def test_the_name_is_the_firewalls_own_or_a_local_entry_never_a_public_one():
    own = CoreSelf(source="backup", hostname="fw-core", domain="example.test")
    assert dns_core_probe.pick_name(usage_with(own=own), [("nas.lan.example", "A")]) == ("fw-core.example.test", "own")
    assert dns_core_probe.pick_name(usage_with(), [("nas.lan.example", "A")]) == ("nas.lan.example", "override")
    assert dns_core_probe.pick_name(usage_with(), [("bad name", "A"), ("-x.example", "A"), ("ok.example", "A")]) == ("ok.example", "override")
    assert dns_core_probe.pick_name(usage_with(), []) == ("", "none")
    assert dns_core_probe.pick_name(usage_with(own=CoreSelf(source="backup", hostname="fw", domain="")), []) == ("", "none")
