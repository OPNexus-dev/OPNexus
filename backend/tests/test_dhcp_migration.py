"""The route of the ISC move report (1.44 Phase 2, P2-13): who gets the assignments, that nothing is written or kept, that a failing read degrades."""
import re

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.routers import mcp
from app.schemas.network import HostNetwork
from app.services import network_service
from app.services.opnsense_client import OpnsenseAPIError
from tests.opnsense_fixtures import load_text
from tests.test_api_tokens import _bearer, _make
from tests.test_dhcp_leases import BACKUP, _account, _clean_state, _everything_stored, _vip_status  # noqa: F401  (the autouse fixtures of the lease tests)
from tests.test_dhcp_service import DNSMASQ, ISC, SERVICES, _answers, _dnsmasq, _host, _isc, _serve, _services

BASE = "https://fw-migrate.test"
MAC = re.compile(r"00:00:5e:00:53:[0-9a-f]{2}", re.I)


def _answers_isc(**over) -> dict:
    answers = _answers(**{DNSMASQ: _dnsmasq(enable="0"), ISC: _isc(), SERVICES: _services(dhcpd=True),
                          BACKUP: httpx.Response(200, content=load_text("config_isc_dhcp_synthetic.xml").encode())})
    answers.update(over)
    return answers


@pytest.fixture(autouse=True)
def _no_firewall_inventory(monkeypatch):
    async def inventory(host):
        return HostNetwork(host_id=str(host.id), host_name=host.name, interfaces=[], vlans=[], vips=[], gateways=[], routes=[], management_device=None,
                           can_configure_interfaces=True, unavailable=[])
    monkeypatch.setattr(network_service, "get_host_network", inventory)


async def _setup(client, respx_mock, answers):
    host_id = await _host(client, "fw-migrate", BASE)
    return host_id, _serve(respx_mock, BASE, answers)


async def _events(action="migration.view"):
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.kind == "dhcp", AuditEvent.action == action))).all())


@pytest.mark.asyncio
async def test_a_firewall_without_the_isc_plugin_has_nothing_to_report_and_downloads_nothing(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _answers() | {BACKUP: httpx.Response(200, content=b"<opnsense/>")})
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/migration")).json()
    assert (body["isc_status"], body["report"], body["target"]) == ("none", None, "kea")
    assert routes[BACKUP].call_count == 0


@pytest.mark.asyncio
async def test_the_report_is_computed_from_the_isc_configuration(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _answers_isc())
    r = await client.get(f"/api/hosts/{host_id}/dhcp/migration")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["isc_status"] == "ok" and body["report"]["target"] == "kea" and body["report"]["details_hidden"] is False
    stats = body["report"]["stats"]
    assert (stats["interfaces"], stats["staticmaps"], stats["macs_on_several_interfaces"]) == (5, 26, 3)
    assert routes[BACKUP].call_count == 1
    assert (await client.get(f"/api/hosts/{host_id}/dhcp/migration?target=dnsmasq")).json()["report"]["target"] == "dnsmasq"     # the same parsed copy: no second download
    assert routes[BACKUP].call_count == 1


@pytest.mark.asyncio
async def test_an_unknown_target_is_refused(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _answers_isc())
    assert (await client.get(f"/api/hosts/{host_id}/dhcp/migration?target=isc")).status_code == 422


@pytest.mark.asyncio
async def test_the_assignments_need_hosts_leases_and_looking_at_them_is_audited_without_content(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _answers_isc())
    shown = await client.get(f"/api/hosts/{host_id}/dhcp/migration")
    assert MAC.search(shown.text) and shown.json()["report"]["details_hidden"] is False
    (event,) = await _events()
    assert event.details == {"rows": 26, "services": ["isc"]} and event.host_id == host_id and event.status == "ok"
    assert not MAC.search(str([getattr(event, c.name) for c in AuditEvent.__table__.columns]))
    # a caller who holds only hosts.read gets the numbers and nothing personal
    assert (await client.post("/api/roles", json={"name": "Viewer", "permissions": ["hosts.read"]})).status_code == 201
    viewer = await _account(client, "vera-viewer", "viewer")
    try:
        r = await viewer.get(f"/api/hosts/{host_id}/dhcp/migration")
        body = r.json()
        assert r.status_code == 200 and body["isc_status"] == "ok" and body["report"]["details_hidden"] is True
        # the list "to do by hand" stays, but its host names do not (P-1): source and number instead; neither names nor MAC addresses anywhere in the report
        todo = body["report"]["todo"]
        assert todo and all(t["named"] is False and re.fullmatch(r"(staticmap|numberoptions) #\d+", t["name"]) for t in todo)
        assert not MAC.search(r.text) and "host-192" not in r.text and body["report"]["stats"]["staticmaps"] == 26
        assert all(i["category"] not in ("staticmap", "staticmap_option") for iface in body["report"]["interfaces"] for i in iface["items"])
        assert sum(iface["staticmaps"]["total"] for iface in body["report"]["interfaces"]) == 26
        assert body["report"]["values_hidden"] is True and not any(i["targets"] for iface in body["report"]["interfaces"] for i in iface["items"])
    finally:
        await viewer.aclose()
    assert len(await _events()) == 1                                         # the numbers-only view shows nothing personal: nothing to audit
    token = await _make(client, scope="read", name="t-read")
    async with _bearer(token["token"]) as api:
        r = await api.get(f"/api/hosts/{host_id}/dhcp/migration")
        assert r.json()["report"]["details_hidden"] is True and r.json()["report"]["values_hidden"] is True and not MAC.search(r.text)


@pytest.mark.asyncio
async def test_the_report_writes_nothing_to_the_firewall_and_keeps_nothing(client, respx_mock, caplog):
    import logging
    caplog.set_level(logging.DEBUG)
    host_id, _ = await _setup(client, respx_mock, _answers_isc())
    shown = await client.get(f"/api/hosts/{host_id}/dhcp/migration")
    assert MAC.search(shown.text)
    assert {c.request.method for c in respx_mock.calls if str(c.request.url).startswith(BASE)} == {"GET"}
    for place in (await _everything_stored(), caplog.text):
        assert not MAC.search(place) and "host-192-0-2" not in place


@pytest.mark.asyncio
async def test_without_the_firewall_inventory_the_report_still_comes_and_says_conflicts_were_not_checked(client, respx_mock, monkeypatch):
    async def down(host):
        raise OpnsenseAPIError(502, "x")
    host_id, _ = await _setup(client, respx_mock, _answers_isc())
    ok = (await client.get(f"/api/hosts/{host_id}/dhcp/migration")).json()["report"]
    assert "conflicts_not_checked" not in ok["notes"]
    monkeypatch.setattr(network_service, "get_host_network", down)
    degraded = await client.get(f"/api/hosts/{host_id}/dhcp/migration")
    assert degraded.status_code == 200 and "conflicts_not_checked" in degraded.json()["report"]["notes"]


@pytest.mark.asyncio
@pytest.mark.parametrize("backup", [httpx.Response(403, json={"errorMessage": "Forbidden"}), httpx.Response(200, content=b"<html/>")])
async def test_an_unreadable_configuration_is_unavailable_not_an_error(client, respx_mock, backup):
    host_id, _ = await _setup(client, respx_mock, _answers_isc(**{BACKUP: backup}))
    r = await client.get(f"/api/hosts/{host_id}/dhcp/migration")
    assert r.status_code == 200 and r.json()["isc_status"] == "unavailable" and r.json()["report"] is None


@pytest.mark.asyncio
async def test_a_switched_off_firewall_is_refused_before_any_call(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _answers_isc())
    assert (await client.patch(f"/api/hosts/{host_id}", json={"enabled": False})).status_code == 200
    before = len(respx_mock.calls)
    resp = await client.get(f"/api/hosts/{host_id}/dhcp/migration")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "HOST_IST_DEAKTIVIERT" and len(respx_mock.calls) == before
    assert await _events() == []


def test_the_report_is_not_reachable_through_the_ai_assistant():
    path = "/api/hosts/00000000-0000-4000-8000-000000000001/dhcp/migration"
    assert any(p.match(path) for p in mcp._PERSONAL_PATTERNS)
    assert any(p.match(path + "/batch") for p in mcp._PERSONAL_PATTERNS)
    assert not any(p.match(path.replace("migration", "checks")) for p in mcp._PERSONAL_PATTERNS)


def test_the_route_needs_hosts_read():
    from app.route_permissions import ROUTES
    assert [r[:3] for r in ROUTES if r[1] == "/api/hosts/{host_id}/dhcp/migration"] == [("GET", "/api/hosts/{host_id}/dhcp/migration", "hosts.read")]


def _targets(body) -> list:
    return [t for iface in body["report"]["interfaces"] for i in iface["items"] for t in i["targets"]]


@pytest.mark.asyncio
async def test_option_values_in_the_proposed_objects_need_hosts_prepare(client, respx_mock):
    """S1: the targets hold boot file names, TFTP servers, option text (a URL can carry credentials). hosts.read alone never showed those values."""
    host_id, _ = await _setup(client, respx_mock, _answers_isc())
    full = (await client.get(f"/api/hosts/{host_id}/dhcp/migration")).json()
    assert full["report"]["values_hidden"] is False and "pxelinux.0" in str(_targets(full))
    assert (await client.post("/api/roles", json={"name": "Preparer", "permissions": ["hosts.read", "hosts.prepare"]})).status_code == 201
    assert (await client.post("/api/roles", json={"name": "Auditor", "permissions": ["hosts.read", "hosts.leases"]})).status_code == 201
    for role, sees_values, sees_macs in (("preparer", True, False), ("auditor", False, True)):
        account = await _account(client, f"{role}-user", role)
        try:
            r = await account.get(f"/api/hosts/{host_id}/dhcp/migration")
            body = r.json()
            assert r.status_code == 200 and body["isc_status"] == "ok"
            assert bool(_targets(body)) is sees_values and body["report"]["values_hidden"] is not sees_values, role
            assert ("pxelinux.0" in r.text) is sees_values and bool(MAC.search(r.text)) is sees_macs, role
        finally:
            await account.aclose()


@pytest.mark.asyncio
async def test_the_overview_of_the_dhcp_page_shows_no_pool_and_no_option_value(client, respx_mock):
    """The migration reads more of the configuration than the overview shows; the extra fields must not leak into the overview (S1)."""
    host_id, _ = await _setup(client, respx_mock, _answers_isc())
    r = await client.get(f"/api/hosts/{host_id}/dhcp")
    assert r.status_code == 200 and r.json()["isc_status"] == "ok"
    keys: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            keys.update(node)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(r.json())
    assert not keys & {"pools", "tftp", "bootfilename", "nextserver", "numberoptions", "netboot", "access_control", "opts", "cid", "ddns_domain", "net_ip", "omapi", "failover"}, keys
    assert "pxelinux" not in r.text


@pytest.mark.asyncio
async def test_a_report_that_cannot_be_built_is_unavailable_not_a_server_error(client, respx_mock, monkeypatch, caplog):
    from app.services import isc_migration
    def boom(*args, **kwargs):
        raise OverflowError("CANARY-VALUE-FROM-THE-FILE")
    host_id, _ = await _setup(client, respx_mock, _answers_isc())
    monkeypatch.setattr(isc_migration, "plan", boom)
    r = await client.get(f"/api/hosts/{host_id}/dhcp/migration")
    assert r.status_code == 200 and r.json()["isc_status"] == "unavailable" and r.json()["report"] is None
    assert "CANARY-VALUE-FROM-THE-FILE" not in caplog.text and "OverflowError" in caplog.text
    assert await _events() == []


@pytest.mark.asyncio
async def test_the_audit_counts_the_assignments_shown_not_those_of_switched_off_interfaces(client, respx_mock):
    xml = load_text("config_isc_dhcp_synthetic.xml").replace("<dhcpd>", "<dhcpd><optoff><staticmap><mac>00:00:5e:00:53:f1</mac><ipaddr>192.0.2.241</ipaddr></staticmap></optoff>", 1)
    host_id, _ = await _setup(client, respx_mock, _answers_isc(**{BACKUP: httpx.Response(200, content=xml.encode())}))
    shown = await client.get(f"/api/hosts/{host_id}/dhcp/migration")
    assert shown.status_code == 200 and shown.json()["report"]["interfaces"][0]["key"] == "optoff"
    (event,) = await _events()
    assert event.details == {"rows": 26, "services": ["isc"]}


@pytest.mark.asyncio
async def test_the_audit_counts_only_the_assignments_the_report_looked_at(client, respx_mock, monkeypatch):
    """The plan cap leaves the rest of the assignments out of the items: what was not shown is not counted as seen."""
    from app.services import isc_migration
    monkeypatch.setattr(isc_migration, "MAX_PLAN_STATICMAPS", 10)
    host_id, _ = await _setup(client, respx_mock, _answers_isc())
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/migration")).json()
    assert body["report"]["stats"]["staticmaps_skipped"] == 16 and "assignments_truncated" in body["report"]["notes"]
    (event,) = await _events()
    assert event.details == {"rows": 10, "services": ["isc"]}


# ── H5 (e): "ISC is off, go on" ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_isc_state_reads_fresh_and_says_what_still_runs_or_is_still_set_up(client, respx_mock):
    from app.services import dhcp_leases
    host_id, routes = await _setup(client, respx_mock, _answers_isc(**{SERVICES: _services(dhcpd=True)}))
    running = (await client.get(f"/api/hosts/{host_id}/dhcp/migration/isc-state")).json()
    assert running["state"] == "running" and running["running"] is True and running["interfaces"] and running["interfaces_known"] is True
    asked = routes[SERVICES].call_count
    dhcp_leases._last_read.clear()
    routes[SERVICES].mock(return_value=_services(dhcpd=False))          # switched off a moment ago: the 5-minute cache must not answer
    configured = (await client.get(f"/api/hosts/{host_id}/dhcp/migration/isc-state")).json()
    assert routes[SERVICES].call_count > asked, "fresh, not from the cache"
    assert configured["state"] == "configured" and configured["running"] is False and configured["interfaces"] == running["interfaces"]
    again = await client.get(f"/api/hosts/{host_id}/dhcp/migration/isc-state")        # a second check right away is throttled
    assert again.status_code == 429 and again.json()["detail"]["code"] == "MIGRATION_THROTTLED"


@pytest.mark.asyncio
async def test_the_isc_state_is_clear_when_isc_is_stopped_and_set_up_on_no_switched_on_interface_and_it_writes_nothing(client, respx_mock):
    xml = load_text("config_isc_dhcp_synthetic.xml").replace("<enable>1</enable>", "")
    host_id, _ = await _setup(client, respx_mock, _answers_isc(**{SERVICES: _services(dhcpd=False), BACKUP: httpx.Response(200, content=xml.encode())}))
    before = len(respx_mock.calls)
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/migration/isc-state")).json()
    assert (body["state"], body["interfaces"]) == ("clear", []) and body["interfaces_known"] is True
    assert {c.request.method for c in respx_mock.calls[before:]} <= {"GET"}
