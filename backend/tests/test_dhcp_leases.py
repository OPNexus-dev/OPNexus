"""Leases, ISC read only and the permission hosts.leases (1.44, WP-14).

Leases are personal data (MAC addresses, device names): the tests pin who gets them (route table, tokens, custom roles), that the answer carries
only the whitelisted fields, that the firewall is not asked more often than every few seconds, and that nothing of a lease ends up in the
database, the audit trail, a log line or an error text. Mock answers: tests/fixtures/opnsense_26_7/ (lease rows from the OPNsense source, not live)."""
import logging
import uuid
from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy import select, text

from app import permissions
from app.database import Base, SessionLocal
from app.models.audit import AuditEvent
from app.services import dhcp_leases, dhcp_service
from app.services.dhcp_leases import normalise, normalise_counted
from tests.opnsense_fixtures import load, load_text
from tests.test_api_tokens import PASSWORD, _bearer, _login, _make
from tests.test_dhcp_service import DNSMASQ, ISC, KEA, SERVICES, _answers, _dnsmasq, _host, _isc, _kea, _serve, _services

DNSMASQ_LEASES = "/dnsmasq/leases/search"
KEA_LEASES = "/kea/leases4/search"
ISC_LEASES = ISC                      # the same endpoint as the detection reads
BACKUP = "/core/backup/download/this"
PW = "wp14-role-password-1"
MARK_MAC = "00:00:5e:00:53:01"        # markers: they must turn up nowhere but in the response
MARK_NAME = "laptop-vorname-zz"
BASE = "https://fw-lease.test"


@pytest.fixture(autouse=True)
def _clean_state():
    from app.services import isc_source
    dhcp_service._cache.clear()
    dhcp_leases._last_read.clear()
    isc_source._isc_shared.clear()
    yield
    dhcp_service._cache.clear()
    dhcp_leases._last_read.clear()
    isc_source._isc_shared.clear()


@pytest.fixture(autouse=True)
def _vip_status(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


def _leases_answers(**over) -> dict:
    """dnsmasq on with its two lease rows; Kea off; no ISC plugin."""
    answers = _answers(**{DNSMASQ_LEASES: httpx.Response(200, json=load("dnsmasq_leases_search"))})
    answers.update(over)
    return answers


def _all_three() -> dict:
    return _leases_answers(**{KEA: _kea("1"), ISC: _isc(), SERVICES: _services(dhcpd=True),
                              KEA_LEASES: httpx.Response(200, json=load("kea_leases4_search"))})


async def _get(client, host_id, *, wait=False, **kw):
    if not wait:
        dhcp_leases._last_read.clear()
    return await client.get(f"/api/hosts/{host_id}/dhcp/leases", **kw)


async def _setup(client, respx_mock, answers, base=BASE, name="fw-lease"):
    host_id = await _host(client, name, base)
    return host_id, _serve(respx_mock, base, answers)


async def _account(client, username, role):
    username = f"{username}-{uuid.uuid4().hex[:6]}"          # accounts outlive a test (admin_users is not cleaned between tests)
    resp = await client.post("/api/users", json={"username": username, "password": PW, "role": role})
    assert resp.status_code == 201, resp.text
    return await _login(username, PW)


# ── normalisation (pure) ─────────────────────────────────────────────────────────────────────────────────────

def test_dnsmasq_rows_are_normalised():
    rows = normalise("dnsmasq", load("dnsmasq_leases_search")["rows"])
    assert [(r.address, r.mac, r.hostname, r.kind) for r in rows] == [
        ("192.0.2.101", "00:00:5e:00:53:41", "host-a", "dynamic"), ("192.0.2.150", "00:00:5e:00:53:42", "host-b", "static")]
    first = rows[0]
    assert (first.backend, first.interface, first.vendor, first.online, first.reservation_ref) == ("dnsmasq", "LAN", "ICANN, IANA Department", None, None)
    assert first.expires_at == datetime.fromtimestamp(1797000000, tz=timezone.utc)


def test_kea_counts_only_state_0():
    rows, inactive, skipped = normalise_counted("kea", load("kea_leases4_search")["rows"])
    assert [r.address for r in rows] == ["192.0.2.101", "192.0.2.150"] and (inactive, skipped) == (1, 0)
    assert [r.kind for r in rows] == ["dynamic", "static"]
    assert normalise("kea", [{"address": "192.0.2.9", "hwaddr": "00:00:5e:00:53:09"}]) == []        # no state: not an active lease


def test_isc_rows_are_normalised():
    rows = normalise("isc", load("isc_leases_search")["rows"])
    assert [(r.address, r.online, r.kind, r.hostname) for r in rows] == [
        ("192.0.2.50", False, "static", "host-d"), ("192.0.2.110", True, "dynamic", "host-a"), ("192.0.2.111", False, "dynamic", "")]
    by_address = {r.address: r for r in rows}
    assert by_address["192.0.2.110"].expires_at == datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
    assert by_address["192.0.2.50"].expires_at is None and by_address["192.0.2.110"].vendor == "ICANN, IANA Department"


def test_rows_are_sorted_by_interface_and_numeric_address():
    rows = [{"address": a, "hwaddr": "00:00:5e:00:53:10", "if_descr": i, "lease_type": "dynamic"}
            for a, i in (("192.0.2.100", "LAN"), ("192.0.2.9", "LAN"), ("198.51.100.1", "DMZ"))]
    assert [(r.interface, r.address) for r in normalise("dnsmasq", rows)] == [("DMZ", "198.51.100.1"), ("LAN", "192.0.2.9"), ("LAN", "192.0.2.100")]


def test_a_row_that_cannot_be_read_is_counted_not_shown():
    rows = [{"address": "not-an-address", "hwaddr": MARK_MAC, "hostname": MARK_NAME}, "text", None, 7,
            {"address": "192.0.2.77", "hwaddr": MARK_MAC, "hostname": MARK_NAME, "lease_type": "dynamic"}]
    got, inactive, skipped = normalise_counted("dnsmasq", rows)
    assert [r.address for r in got] == ["192.0.2.77"] and skipped == 4 and inactive == 0


def test_text_fields_are_cleaned_and_cut():
    row = {"address": "192.0.2.5", "hwaddr": "00:00:5E:00:53:0A", "hostname": "a\x00b\nc\x7f" + "x" * 400, "mac_info": "V" * 300, "if_descr": "L\tAN"}
    lease = normalise("dnsmasq", [row])[0]
    assert lease.mac == "00:00:5e:00:53:0a" and lease.hostname.startswith("abc") and len(lease.hostname) == 253
    assert len(lease.vendor) == 128 and lease.interface == "LAN"


@pytest.mark.parametrize("mac", ["", "garbage", "00:00:5e:00:53", "00-00-5e-00-53-01", "00:00:5e:00:53:0g", None, 12])
def test_an_unusual_mac_becomes_empty(mac):
    assert normalise("dnsmasq", [{"address": "192.0.2.5", "hwaddr": mac}])[0].mac == ""


def test_the_star_of_a_client_without_a_name_is_no_name():
    assert normalise("dnsmasq", [{"address": "192.0.2.5", "hostname": "*"}])[0].hostname == ""


def test_only_whitelisted_fields_survive():
    lease = normalise("kea", load("kea_leases4_search")["rows"])[0]
    assert set(lease.model_dump()) == {"backend", "interface", "address", "mac", "vendor", "hostname", "expires_at", "kind", "online", "reservation_ref"}
    dumped = lease.model_dump_json()
    for leaked in ("01:00:00:5e:00:53:51", "000.000.094", "subnet_uuid", "duid", "client_id"):
        assert leaked not in dumped


def test_ipv6_addresses_are_accepted():
    assert normalise("dnsmasq", [{"address": "2001:db8::10", "hwaddr": "00:00:5e:00:53:0b"}])[0].address == "2001:db8::10"


# ── the throttle ─────────────────────────────────────────────────────────────────────────────────────────────

def test_one_read_per_interval_and_firewall(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(dhcp_leases, "_now", lambda: clock[0])
    assert dhcp_leases.claim("h1", "leases", 10) == 0
    clock[0] += 3
    assert dhcp_leases.claim("h1", "leases", 10) == 7                 # the seconds still to wait
    assert dhcp_leases.claim("h2", "leases", 10) == 0                 # another firewall
    assert dhcp_leases.claim("h1", "isc_config", 15) == 0             # another kind of read
    clock[0] += 7
    assert dhcp_leases.claim("h1", "leases", 10) == 0                 # the interval is over
    assert dhcp_leases.claim("h1", "leases", 10) == 10


@pytest.mark.asyncio
async def test_a_second_read_within_the_interval_is_refused_and_asks_the_firewall_nothing(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _leases_answers())
    assert (await _get(client, host_id)).status_code == 200
    calls = routes[DNSMASQ_LEASES].call_count
    again = await _get(client, host_id, wait=True)
    assert again.status_code == 429
    assert again.json()["detail"]["code"] == "DHCP_LEASES_THROTTLED" and 1 <= again.json()["detail"]["params"]["wait"] <= dhcp_leases.THROTTLE_SECONDS
    assert routes[DNSMASQ_LEASES].call_count == calls and MARK_MAC not in again.text


@pytest.mark.asyncio
async def test_the_throttle_does_not_reach_other_firewalls(client, respx_mock):
    first, _ = await _setup(client, respx_mock, _leases_answers())
    second, _ = await _setup(client, respx_mock, _leases_answers(), base="https://fw-lease-2.test", name="fw-lease-2")
    assert (await _get(client, first)).status_code == 200
    assert (await _get(client, second, wait=True)).status_code == 200


@pytest.mark.asyncio
async def test_the_row_limit(client, respx_mock):
    many = load("dnsmasq_leases_search")
    many["rows"] = [{**many["rows"][0], "address": f"2001:db8::{i + 1:x}", "hwaddr": "00:00:5e:00:53:%02x" % (i % 256)} for i in range(2025)]
    host_id, routes = await _setup(client, respx_mock, _leases_answers(**{DNSMASQ_LEASES: httpx.Response(200, json=many)}))
    body = (await _get(client, host_id)).json()
    assert dhcp_leases.MAX_ROWS == 2000                              # the limit itself is part of the contract (handbook)
    assert len(body["rows"]) == 2000 == body["stats"]["shown"]
    assert body["stats"]["truncated"] == 1 and body["stats"]["total"] == 2025
    assert routes[DNSMASQ_LEASES].calls.last.request.url.params["rowCount"] == "2001"    # the firewall is asked for no more


@pytest.mark.asyncio
async def test_the_row_limit_holds_for_all_services_together(client, respx_mock):
    dnsmasq, kea = load("dnsmasq_leases_search"), load("kea_leases4_search")
    dnsmasq["rows"] = [{**dnsmasq["rows"][0], "address": f"2001:db8:1::{i + 1:x}"} for i in range(1200)]
    kea["rows"] = [{**kea["rows"][0], "address": f"2001:db8:2::{i + 1:x}"} for i in range(1200)]
    host_id, _ = await _setup(client, respx_mock, _all_three() | {DNSMASQ_LEASES: httpx.Response(200, json=dnsmasq), KEA_LEASES: httpx.Response(200, json=kea)})
    body = (await _get(client, host_id)).json()
    assert len(body["rows"]) == 2000 and body["stats"]["truncated"] == 1


# ── who may read them ────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_leases_come_with_the_fields_of_the_whitelist_only(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _leases_answers())
    r = await _get(client, host_id)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["unavailable"] == [] and body["stats"] == {"total": 2, "shown": 2, "truncated": 0, "skipped": 0, "inactive": 0}
    assert set(body["rows"][0]) == {"backend", "interface", "address", "mac", "vendor", "hostname", "expires_at", "kind", "online", "reservation_ref"}
    assert [row["address"] for row in body["rows"]] == ["192.0.2.101", "192.0.2.150"]
    for leaked in ("client_id", "sort_hwaddr", "01:00:00:5e:00:53:41", "is_reserved", "iaid"):
        assert leaked not in r.text


@pytest.mark.asyncio
async def test_all_three_services_in_one_table(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _all_three())
    body = (await _get(client, host_id)).json()
    assert sorted({r["backend"] for r in body["rows"]}) == ["dnsmasq", "isc", "kea"]
    assert len(body["rows"]) == 2 + 2 + 3 and body["stats"]["inactive"] == 1 and body["stats"]["total"] == 2 + 3 + 3


@pytest.mark.asyncio
async def test_leases_need_hosts_leases(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _leases_answers())
    # a custom role that may read the firewalls but holds no hosts.leases: refused, and nothing of the table is in the answer
    assert (await client.post("/api/roles", json={"name": "Viewer", "permissions": ["hosts.read"]})).status_code == 201
    viewer = await _account(client, "vera-viewer", "viewer")
    try:
        denied = await _get(viewer, host_id)
        assert denied.status_code == 403 and denied.json()["detail"]["code"] == "PERMISSION_MISSING"
        assert "192.0.2" not in denied.text and "00:00:5e" not in denied.text
        assert (await viewer.get(f"/api/hosts/{host_id}/dhcp")).status_code == 200            # the overview stays open to hosts.read
    finally:
        await viewer.aclose()
    assert (await client.post("/api/roles", json={"name": "Leaser", "permissions": ["hosts.read", "hosts.leases"]})).status_code == 201
    lease_viewer = await _account(client, "lena-leases", "leaser")
    try:
        assert (await _get(lease_viewer, host_id)).status_code == 200
    finally:
        await lease_viewer.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["operator", "read_only"])
async def test_the_built_in_roles_read_leases_in_a_session(client, respx_mock, role):
    host_id, _ = await _setup(client, respx_mock, _leases_answers())
    account = await _account(client, f"user-{role}", role)
    try:
        r = await _get(account, host_id)
        assert r.status_code == 200 and len(r.json()["rows"]) == 2
        assert "hosts.leases" in (await account.get("/api/auth/me")).json()["permissions"]
    finally:
        await account.aclose()


@pytest.mark.asyncio
async def test_read_token_gets_no_leases(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _leases_answers())
    for scope in ("read", "deploy"):
        token = await _make(client, scope=scope, name=f"t-{scope}")
        async with _bearer(token["token"]) as api:
            denied = await _get(api, host_id)
            assert denied.status_code == 403 and "192.0.2" not in denied.text, scope
            assert (await api.get(f"/api/hosts/{host_id}/dhcp")).status_code == 200            # the rest of the firewall's data it still reads
            assert "hosts.leases" not in (await api.get("/api/auth/me")).json()["permissions"]
    admin = await _make(client, scope="admin", name="t-admin")
    async with _bearer(admin["token"]) as api:
        assert (await _get(api, host_id)).status_code == 200


def test_the_permission_is_secret_read_tier_and_in_every_built_in_role():
    perm = permissions.BY_NAME["hosts.leases"]
    assert (perm.tier, perm.secret, perm.admin_only) == ("read", True, False)
    assert list(permissions.BY_NAME)[:2] == ["hosts.read", "hosts.leases"]
    for may_deploy in (True, False):
        for role in permissions.BUILTIN_ROLES:
            assert "hosts.leases" in permissions.builtin_permissions(role, operators_may_deploy=may_deploy), role
    admin = permissions.builtin_permissions("admin", operators_may_deploy=True)
    assert "hosts.leases" not in permissions.effective(admin, "read") and "hosts.leases" not in permissions.effective(admin, "deploy")
    assert "hosts.leases" in permissions.effective(admin, "admin")
    assert permissions.decide(frozenset({"hosts.read"}), None, "GET", "hosts.leases").allowed is False


@pytest.mark.asyncio
async def test_a_new_custom_role_does_not_get_the_permission_by_itself(client):
    assert (await client.post("/api/roles", json={"name": "Everything read", "permissions": ["hosts.read", "policy.read"]})).status_code == 201
    roles = (await client.get("/api/roles")).json()
    mine = next(r for r in roles if r["name"] == "Everything read")
    assert "hosts.leases" not in mine["permissions"]


@pytest.mark.asyncio
async def test_unknown_host_is_404(client):
    assert (await _get(client, uuid.uuid4())).status_code == 404


# ── what happens when a service does not answer ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_failing_service_is_listed_the_others_still_answer_and_no_text_of_the_error_is_passed_on(client, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    boom = httpx.Response(500, text=f"Internal error near {MARK_MAC} ({MARK_NAME})")
    host_id, _ = await _setup(client, respx_mock, _all_three() | {KEA_LEASES: boom})
    r = await _get(client, host_id)
    assert r.status_code == 200
    body = r.json()
    assert body["unavailable"] == ["kea"] and {row["backend"] for row in body["rows"]} == {"dnsmasq", "isc"}
    for place in (r.text, caplog.text):
        assert MARK_MAC not in place and MARK_NAME not in place


@pytest.mark.asyncio
async def test_an_unreadable_service_state_is_not_asked_and_is_unavailable(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _leases_answers(**{KEA: httpx.Response(403, json={"errorMessage": "Forbidden"}),
                                                                         KEA_LEASES: httpx.Response(200, json=load("kea_leases4_search"))}))
    body = (await _get(client, host_id)).json()
    assert body["unavailable"] == ["kea"] and {r["backend"] for r in body["rows"]} == {"dnsmasq"}
    assert routes[KEA_LEASES].call_count == 0


@pytest.mark.asyncio
async def test_services_that_are_off_or_not_installed_are_not_asked(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _leases_answers(**{KEA_LEASES: httpx.Response(200, json=load("kea_leases4_search"))}))
    body = (await _get(client, host_id)).json()
    assert {r["backend"] for r in body["rows"]} == {"dnsmasq"} and body["unavailable"] == []
    assert routes[KEA_LEASES].call_count == 0                       # Kea is installed but off
    assert routes[ISC].call_count == 1                              # only the one-row probe of the detection, not the lease read


@pytest.mark.asyncio
async def test_kea_is_read_from_leases4_not_from_the_abstract_path(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _all_three())
    abstract = respx_mock.get(f"{BASE}/api/kea/leases/search").mock(return_value=httpx.Response(404, json={}))
    assert {r["backend"] for r in (await _get(client, host_id)).json()["rows"]} >= {"kea"}
    assert abstract.call_count == 0 and routes[KEA_LEASES].call_count == 1


@pytest.mark.asyncio
async def test_a_firewall_without_any_dhcp_service_gives_an_empty_table(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _answers(**{DNSMASQ: _dnsmasq(enable="0")}))
    body = (await _get(client, host_id)).json()
    assert body["rows"] == [] and body["unavailable"] == [] and body["stats"]["shown"] == 0


@pytest.mark.asyncio
async def test_empty_table_with_a_stale_service_detection_asks_again(client, respx_mock):
    """F-D3: Kea was off when the detection was cached (300 s) and has been switched on since: the empty table must not stay empty for minutes.
    An empty answer reads the service detection fresh (at most every 30 s per firewall) and asks the leases again when the services changed."""
    off = _leases_answers(**{DNSMASQ: _dnsmasq(enable="0"), KEA_LEASES: httpx.Response(200, json=load("kea_leases4_search"))})
    host_id, routes = await _setup(client, respx_mock, off)
    first = (await _get(client, host_id)).json()
    assert first["rows"] == [] and first["unavailable"] == []                       # Kea off, dnsmasq off: nothing to list (and this caches "Kea off")
    routes[KEA].mock(return_value=_kea("1"))                                        # Kea switched on outside OPNexus; the cached detection still says off
    body = (await _get(client, host_id)).json()
    assert {r["backend"] for r in body["rows"]} == {"kea"}
    assert routes[KEA_LEASES].call_count == 1


# ── nothing of a lease is kept ───────────────────────────────────────────────────────────────────────────────

def _marked() -> dict:
    data = load("dnsmasq_leases_search")
    data["rows"][0]["hwaddr"], data["rows"][0]["hostname"] = MARK_MAC, MARK_NAME
    return data


async def _everything_stored() -> str:
    """Every row of every table, as text."""
    out = []
    async with SessionLocal() as db:
        for table in Base.metadata.sorted_tables:
            for row in (await db.execute(select(table))).all():
                out.append(f"{table.name}: {row}")
        out.append(str((await db.execute(select(AuditEvent))).all()))
    return "\n".join(out)


@pytest.mark.asyncio
async def test_no_lease_data_in_db_audit_or_log(client, respx_mock, caplog, tmp_path):
    caplog.set_level(logging.DEBUG)
    host_id, _ = await _setup(client, respx_mock, _all_three() | {DNSMASQ_LEASES: httpx.Response(200, json=_marked())})
    r = await _get(client, host_id)
    assert r.status_code == 200 and MARK_MAC in r.text and MARK_NAME in r.text          # it is handed through ...
    again = await _get(client, host_id, wait=True)
    assert again.status_code == 429                                                   # ... also the refusal carries none
    stored = await _everything_stored()
    for marker in (MARK_MAC, MARK_NAME, "00:00:5e:00:53:42", "host-b", "00:00:5e:00:53:51", "00:00:5e:00:53:61"):
        assert marker not in stored, f"{marker} reached the database"
        assert marker not in caplog.text, f"{marker} reached a log line"
        assert marker not in again.text
    # the audit trail knows THAT somebody looked (P2-04), never what was on the screen
    audit = (await client.get("/api/audit")).json()
    assert MARK_MAC not in str(audit) and MARK_NAME not in str(audit)


@pytest.mark.asyncio
async def test_no_lease_data_from_a_row_that_cannot_be_read(client, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    broken = load("dnsmasq_leases_search")
    broken["rows"].append({"address": "not-an-address", "hwaddr": MARK_MAC, "hostname": MARK_NAME})
    host_id, _ = await _setup(client, respx_mock, _leases_answers(**{DNSMASQ_LEASES: httpx.Response(200, json=broken)}))
    r = await _get(client, host_id)
    assert r.status_code == 200 and r.json()["stats"]["skipped"] == 1 and len(r.json()["rows"]) == 2
    for place in (r.text, caplog.text, await _everything_stored()):
        assert MARK_MAC not in place and MARK_NAME not in place


@pytest.mark.asyncio
async def test_no_lease_data_when_a_read_fails_halfway(client, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    host_id, _ = await _setup(client, respx_mock, _leases_answers(**{DNSMASQ_LEASES: httpx.Response(200, text=f"not json {MARK_MAC} {MARK_NAME}")}))
    r = await _get(client, host_id)
    assert r.status_code == 200 and r.json()["unavailable"] == ["dnsmasq"]
    for place in (r.text, caplog.text, await _everything_stored()):
        assert MARK_MAC not in place and MARK_NAME not in place


# ── ISC configuration on the overview ────────────────────────────────────────────────────────────────────────

ISC_MAC, ISC_NAME = "00:00:5e:00:53:63", "host-d"          # the static assignment of the fixture config


def _isc_answers(**over) -> dict:
    answers = _answers(**{DNSMASQ: _dnsmasq(enable="0"), ISC: _isc(), SERVICES: _services(dhcpd=True),
                          BACKUP: httpx.Response(200, content=load_text("config_isc_dhcp.xml").encode())})
    answers.update(over)
    return answers


async def _overview(client, host_id):
    dhcp_leases._last_read.clear()
    return await client.get(f"/api/hosts/{host_id}/dhcp")


@pytest.mark.asyncio
async def test_firewall_without_isc_plugin_has_no_isc_section(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _answers() | {BACKUP: httpx.Response(200, content=b"<opnsense/>")})
    body = (await _overview(client, host_id)).json()
    assert body["isc"] is None and body["isc_status"] == "none"
    assert routes[BACKUP].call_count == 0                           # no config.xml is downloaded for a firewall that has no ISC


@pytest.mark.asyncio
async def test_an_unknown_isc_state_downloads_nothing(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _isc_answers(**{ISC: httpx.Response(403, json={"errorMessage": "Forbidden"})}))
    body = (await _overview(client, host_id)).json()
    assert body["services"]["isc"]["installed"] is None and body["isc"] is None and body["isc_status"] == "none"
    assert routes[BACKUP].call_count == 0


@pytest.mark.asyncio
async def test_the_isc_section_is_read_from_the_config(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _isc_answers())
    r = await _overview(client, host_id)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["isc_status"] == "ok" and body["services"]["backend"] == "isc"
    lan = body["isc"]["interfaces"][0]
    assert (lan["if_"], lan["range_from"], lan["range_to"]) == ("lan", "192.0.2.100", "192.0.2.199")
    assert lan["staticmaps"][0]["mac"] == ISC_MAC and body["isc"]["staticmaps_hidden"] is False
    assert routes[BACKUP].call_count == 1


@pytest.mark.asyncio
async def test_the_assignments_of_the_isc_section_need_hosts_leases(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _isc_answers())
    assert (await client.post("/api/roles", json={"name": "Viewer", "permissions": ["hosts.read"]})).status_code == 201
    viewer = await _account(client, "vera-viewer", "viewer")
    try:
        body = (await _overview(viewer, host_id)).json()
        assert body["isc_status"] == "ok" and body["isc"]["staticmaps_hidden"] is True
        assert body["isc"]["interfaces"][0]["staticmaps"] == [] and body["isc"]["interfaces"][0]["range_from"] == "192.0.2.100"   # the ranges stay visible
        assert ISC_MAC not in str(body) and ISC_NAME not in str(body)
    finally:
        await viewer.aclose()
    token = await _make(client, scope="read", name="t-read")
    async with _bearer(token["token"]) as api:
        body = (await _overview(api, host_id)).json()
        assert body["isc"]["staticmaps_hidden"] is True and ISC_MAC not in str(body)
    reader = await _account(client, "rita-reader", "read_only")
    try:
        assert (await _overview(reader, host_id)).json()["isc"]["interfaces"][0]["staticmaps"][0]["mac"] == ISC_MAC
    finally:
        await reader.aclose()


@pytest.mark.asyncio
async def test_the_config_is_not_downloaded_more_often_than_every_15_seconds(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _isc_answers())
    assert (await _overview(client, host_id)).json()["isc_status"] == "ok"
    again = (await client.get(f"/api/hosts/{host_id}/dhcp")).json()           # within 15 s: the parsed copy of the first read (P2-01, Q7-14)
    assert again["isc_status"] == "ok" and again["isc"]["interfaces"][0]["range_from"] == "192.0.2.100" and again["services"]["backend"] == "isc"
    assert routes[BACKUP].call_count == 1


@pytest.mark.asyncio
async def test_a_download_that_failed_is_not_repeated_within_15_seconds(client, respx_mock):
    host_id, routes = await _setup(client, respx_mock, _isc_answers(**{BACKUP: httpx.Response(403, json={"errorMessage": "Forbidden"})}))
    assert (await _overview(client, host_id)).json()["isc_status"] == "unavailable"
    again = (await client.get(f"/api/hosts/{host_id}/dhcp")).json()
    assert again["isc_status"] == "throttled" and again["isc"] is None and again["services"]["backend"] == "isc"
    assert routes[BACKUP].call_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("backup", [httpx.Response(403, json={"errorMessage": "Forbidden"}), httpx.Response(200, content=b"<html/>"),
                                    httpx.Response(200, content=b"<opnsense><dhcpd><lan>")])
async def test_an_unreadable_config_is_unavailable_not_an_error(client, respx_mock, backup):
    host_id, _ = await _setup(client, respx_mock, _isc_answers(**{BACKUP: backup}))
    r = await _overview(client, host_id)
    assert r.status_code == 200 and r.json()["isc_status"] == "unavailable" and r.json()["isc"] is None


@pytest.mark.asyncio
async def test_no_isc_assignment_in_db_audit_or_log(client, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    host_id, _ = await _setup(client, respx_mock, _isc_answers())
    assert ISC_MAC in (await _overview(client, host_id)).text
    stored = await _everything_stored()
    for place in (stored, caplog.text):
        assert ISC_MAC not in place and ISC_NAME not in place and "Printer" not in place


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["²", "٣", "3 600", "9" * 5000])
async def test_a_lease_time_in_the_config_that_is_no_number_does_not_break_the_page(client, respx_mock, value):
    xml = load_text("config_isc_dhcp.xml").replace("<defaultleasetime>7200</defaultleasetime>", f"<defaultleasetime>{value}</defaultleasetime>")
    assert value in xml
    host_id, _ = await _setup(client, respx_mock, _isc_answers(**{BACKUP: httpx.Response(200, content=xml.encode())}))
    r = await _overview(client, host_id)
    assert r.status_code == 200 and r.json()["isc_status"] == "ok"
    assert r.json()["isc"]["interfaces"][0]["default_lease"] in (None, int("9" * 12))


# ── 1.44 Phase 2, P2-01: Q7-07/S-5, Q7-13, Q7-15 ───────────────────────────────────────────────────────────────

def test_a_name_with_an_invisible_or_direction_character_is_cleaned():
    """Q7-13: a lease name that looks like another one (right-to-left override, zero-width characters) loses those characters."""
    row = {"address": "192.0.2.5", "hwaddr": "00:00:5e:00:53:0a", "hostname": "pr‮inter​-a⁦", "mac_info": "Ven­dor"}
    lease = normalise("dnsmasq", [row])[0]
    assert lease.hostname == "printer-a" and lease.vendor == "Vendor"


def test_a_per_account_read_has_its_own_interval_and_the_total_for_the_firewall_is_looser(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(dhcp_leases, "_now", lambda: clock[0])
    assert dhcp_leases.claim("h1", "leases", 10, account="a") == 0
    clock[0] += 1
    assert dhcp_leases.claim("h1", "leases", 10, account="a") == 9      # the same account: its own interval
    assert dhcp_leases.claim("h1", "leases", 10, account="b") == 3      # another one: only the firewall-wide ceiling (interval / 3 = 4 s)
    clock[0] += 3
    assert dhcp_leases.claim("h1", "leases", 10, account="b") == 0      # not locked out for the whole interval
    assert dhcp_leases.claim("h1", "leases", 10, account="a") == 6      # a: its own 10 s since 1000, the ceiling is over
    assert dhcp_leases.claim("h2", "leases", 10, account="a") == 0      # another firewall
    assert dhcp_leases.claim("h1", "leases", 10, account="a", force=True) == 0
    assert dhcp_leases.claim("h1", "isc_config", 15) == 0 and dhcp_leases.claim("h1", "isc_config", 15) == 15     # without an account: as before


@pytest.mark.asyncio
async def test_one_account_reading_the_leases_does_not_lock_the_others_out_for_the_whole_interval(client, respx_mock, monkeypatch):
    clock = [5000.0]
    monkeypatch.setattr(dhcp_leases, "_now", lambda: clock[0])
    host_id, routes = await _setup(client, respx_mock, _leases_answers())
    other = await _account(client, "olga-operator", "operator")
    try:
        assert (await client.get(f"/api/hosts/{host_id}/dhcp/leases")).status_code == 200
        clock[0] += 1
        assert (await client.get(f"/api/hosts/{host_id}/dhcp/leases")).status_code == 429        # the same account: ten seconds
        assert (await other.get(f"/api/hosts/{host_id}/dhcp/leases")).status_code == 429         # the firewall was read a second ago: its ceiling
        clock[0] += 4
        assert (await other.get(f"/api/hosts/{host_id}/dhcp/leases")).status_code == 200         # five seconds later the other account reads
        assert (await client.get(f"/api/hosts/{host_id}/dhcp/leases")).status_code == 429        # the first one still waits for its ten seconds
        assert routes[DNSMASQ_LEASES].call_count == 2
    finally:
        await other.aclose()


@pytest.mark.asyncio
async def test_fresh_reads_the_services_at_most_every_30_seconds_and_answers_from_the_cache_in_between(client, respx_mock, monkeypatch):
    clock = [9000.0]
    monkeypatch.setattr(dhcp_leases, "_now", lambda: clock[0])
    host_id, routes = await _setup(client, respx_mock, _leases_answers())
    assert (await client.get(f"/api/hosts/{host_id}/dhcp")).status_code == 200
    assert routes[DNSMASQ].call_count == 1
    assert (await client.get(f"/api/hosts/{host_id}/dhcp?fresh=1")).status_code == 200
    assert routes[DNSMASQ].call_count == 2                                  # the first ?fresh=1 reads again
    for _ in range(3):
        again = await client.get(f"/api/hosts/{host_id}/dhcp?fresh=1")
        assert again.status_code == 200 and again.json()["services"]["backend"] == "dnsmasq"       # no error: the cached answer
    assert routes[DNSMASQ].call_count == 2
    clock[0] += dhcp_leases.FRESH_THROTTLE_SECONDS + 1
    assert (await client.get(f"/api/hosts/{host_id}/dhcp?fresh=1")).status_code == 200
    assert routes[DNSMASQ].call_count == 3


@pytest.mark.asyncio
async def test_the_dhcp_routes_refuse_a_switched_off_firewall_before_any_call(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _leases_answers())
    assert (await client.patch(f"/api/hosts/{host_id}", json={"enabled": False})).status_code == 200
    before = len(respx_mock.calls)
    for path in ("", "/leases", "/checks"):
        resp = await client.get(f"/api/hosts/{host_id}/dhcp{path}")
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "HOST_IST_DEAKTIVIERT", path
    assert len(respx_mock.calls) == before                                  # nothing was asked of the firewall
    assert (await _dhcp_events()) == []                                     # and nothing was shown, so nothing is audited


@pytest.mark.asyncio
async def test_the_shared_copy_of_the_isc_section_lives_for_the_read_interval_only(client, respx_mock, monkeypatch):
    clock = [20000.0]
    monkeypatch.setattr(dhcp_leases, "_now", lambda: clock[0])
    host_id, routes = await _setup(client, respx_mock, _isc_answers())
    assert (await client.get(f"/api/hosts/{host_id}/dhcp")).json()["isc_status"] == "ok"
    clock[0] += dhcp_leases.CONFIG_THROTTLE_SECONDS - 1
    assert (await client.get(f"/api/hosts/{host_id}/dhcp")).json()["isc_status"] == "ok" and routes[BACKUP].call_count == 1
    clock[0] += 2
    assert (await client.get(f"/api/hosts/{host_id}/dhcp")).json()["isc_status"] == "ok" and routes[BACKUP].call_count == 2     # a new download after 15 s


# ── 1.44 Phase 2, P2-04: viewing personal data is audited, without content (Q7-10) ──────────────────────────────

async def _dhcp_events():
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.kind == "dhcp").order_by(AuditEvent.created_at))).all())


def _columns(event) -> str:
    return " | ".join(f"{c.name}={getattr(event, c.name)!r}" for c in AuditEvent.__table__.columns)


@pytest.mark.asyncio
async def test_viewing_leases_is_audited_without_content(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _all_three() | {DNSMASQ_LEASES: httpx.Response(200, json=_marked())})
    shown = await _get(client, host_id)
    assert shown.status_code == 200 and MARK_MAC in shown.text
    (event,) = await _dhcp_events()
    assert (event.action, event.status, event.host_id, event.host_name, event.actor) == ("leases.view", "ok", host_id, "fw-lease", "admin")
    assert event.details == {"rows": len(shown.json()["rows"]), "services": ["dnsmasq", "kea", "isc"]}
    text = _columns(event)
    for row in shown.json()["rows"]:                                        # not one value of what was on the screen
        for value in (row["mac"], row["hostname"], row["address"], row["vendor"]):
            assert not value or value not in text, value
    assert MARK_MAC not in text and MARK_NAME not in text
    assert (await _get(client, host_id, wait=True)).status_code == 429       # a refused read shows nothing: nothing to audit
    assert len(await _dhcp_events()) == 1
    assert (await _get(client, host_id)).status_code == 200                   # every view is one entry
    assert len(await _dhcp_events()) == 2


@pytest.mark.asyncio
async def test_the_audit_entry_names_the_account_that_looked(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _leases_answers())
    viewer = await _account(client, "vik-viewer", "read_only")
    try:
        assert (await _get(viewer, host_id)).status_code == 200
    finally:
        await viewer.aclose()
    (event,) = await _dhcp_events()
    assert event.actor.startswith("vik-viewer-")


@pytest.mark.asyncio
async def test_a_view_of_a_role_without_hosts_leases_is_refused_and_not_audited(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _leases_answers())
    assert (await client.post("/api/roles", json={"name": "Nolease", "permissions": ["hosts.read"]})).status_code == 201
    nolease = await _account(client, "nina-nolease", "nolease")
    try:
        assert (await _get(nolease, host_id)).status_code == 403
    finally:
        await nolease.aclose()
    assert await _dhcp_events() == []


@pytest.mark.asyncio
async def test_a_service_that_did_not_answer_is_not_listed_as_read(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _all_three() | {KEA_LEASES: httpx.Response(500, json={})})
    shown = await _get(client, host_id)
    assert shown.json()["unavailable"] == ["kea"]
    (event,) = await _dhcp_events()
    assert event.details["services"] == ["dnsmasq", "isc"]


@pytest.mark.asyncio
async def test_audit_personal_view_records_numbers_and_service_names_only(client, respx_mock):
    from app.models.host import OpnsenseHost
    host_id, _ = await _setup(client, respx_mock, _leases_answers())
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
    await dhcp_leases.audit_personal_view("csv.export", host, rows=3, services=["kea", f"{MARK_NAME}", "dnsmasq"])
    (event,) = await _dhcp_events()
    assert (event.kind, event.action, event.status) == ("dhcp", "csv.export", "ok") and event.details == {"rows": 3, "services": ["dnsmasq", "kea"]}
    assert MARK_NAME not in _columns(event) and event.message is None and event.entity_name is None


def test_only_a_service_that_is_installed_switched_on_and_answered_counts_as_read():
    from app.schemas.dhcp import LeaseList
    from tests.test_dhcp_service import _services_of
    services = _services_of(dnsmasq=(True, True), kea=(True, False), isc=(False, False))        # (installed, enabled)
    assert dhcp_leases.read_services(services, LeaseList(rows=[], stats={})) == ["dnsmasq"]     # Kea is off, ISC is not there
    assert dhcp_leases.read_services(services, LeaseList(rows=[], stats={}, unavailable=["dnsmasq"])) == []


# ── real-shaped ISC rows (live step L-A1, test-fw-3, os-isc-dhcp 1.0_7) ────────────────────────────────────────────────────────────────────────

def test_a_real_isc_lease_row_with_its_extra_keys_is_read_and_the_extra_keys_are_dropped():
    """The live dynamic row carries binding, client-hostname, cltt and tstp on top of the code-derived shape: only the whitelisted fields get through."""
    rows = load("isc_leases_search_live")["rows"]
    lease = next(r for r in normalise("isc", rows) if r.address == "198.18.30.100")
    assert (lease.mac, lease.hostname, lease.kind, lease.online, lease.interface, lease.held) == ("00:00:5e:00:53:41", "opnexus-test-fw2", "dynamic", True, "opnexus_test_v3999", True)
    assert lease.expires_at == datetime(2026, 12, 10, 21, 24, 38, tzinfo=timezone.utc)
    dumped = lease.model_dump_json()
    assert not any(word in dumped for word in ("client-hostname", "cltt", "tstp", "binding", "1796937878")) and "held" not in lease.model_dump()


def test_isc_static_assignments_are_rows_of_the_configuration_not_leases():
    """Live (B-2): a static row has no `binding` (nothing is leased), `state` says "active" all the same; only a row with `binding: active` is a lease."""
    leases = {r.address: r for r in normalise("isc", load("isc_leases_search_live")["rows"])}
    assert (leases["198.18.30.20"].kind, leases["198.18.30.20"].held, leases["198.18.30.21"].held, leases["198.18.30.100"].held) == ("static", False, False, True)
    code_made = {r.address: r.held for r in normalise("isc", load("isc_leases_search")["rows"])}
    assert code_made == {"192.0.2.50": False, "192.0.2.110": True, "192.0.2.111": False}          # the free (expired) binding is no lease either
    row = {**load("isc_leases_search_live")["rows"][3]}
    for binding, held in (("active", True), ("ACTIVE", True), ("free", False), ("expired", False), ("abandoned", False), ("", False)):
        assert normalise("isc", [{**row, "binding": binding}])[0].held is held, binding
    assert normalise("dnsmasq", [{"address": "192.0.2.9", "hwaddr": "00:00:5e:00:53:09", "lease_type": "static"}])[0].held is True       # only ISC mixes both kinds


def test_an_isc_assignment_without_an_address_is_no_damaged_row():
    """Live (B-3): a mapping without IP comes with `address: ""`; it is not "a row that could not be read" (that wording scared the page) and it is no lease."""
    got, inactive, skipped = normalise_counted("isc", load("isc_leases_search_live")["rows"])
    assert [r.address for r in got] == ["198.18.30.20", "198.18.30.21", "198.18.30.100"] and (inactive, skipped) == (1, 0)
    # an empty address on anything else, and a static row with a broken address, still count as damaged
    broken = [{"address": "", "type": "dynamic", "mac": "00:00:5e:00:53:41"}, {"address": "not-an-address", "type": "static", "mac": "00:00:5e:00:53:42"}]
    assert normalise_counted("isc", broken) == ([], 0, 2)
    assert normalise_counted("dnsmasq", [{"address": "", "lease_type": "static", "hwaddr": "00:00:5e:00:53:41"}]) == ([], 0, 1)


# ── G4 fix: the overview with the ISC static assignments is audited like the migration report ─────────────────────────────────

@pytest.mark.asyncio
async def test_the_overview_with_isc_assignments_is_audited_without_content(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _isc_answers())
    body = (await _overview(client, host_id)).json()
    assert body["isc"]["staticmaps_hidden"] is False and body["isc"]["interfaces"][0]["staticmaps"][0]["mac"] == ISC_MAC
    (event,) = await _dhcp_events()
    assert (event.action, event.status, event.host_id, event.actor) == ("isc.view", "ok", host_id, "admin")
    assert event.details == {"rows": sum(len(i["staticmaps"]) for i in body["isc"]["interfaces"]), "services": ["isc"]}
    assert ISC_MAC not in _columns(event) and ISC_NAME not in _columns(event)


@pytest.mark.asyncio
async def test_the_overview_without_assignments_shown_is_not_audited(client, respx_mock):
    host_id, _ = await _setup(client, respx_mock, _isc_answers())
    token = await _make(client, scope="read", name="t-read-audit")
    async with _bearer(token["token"]) as api:                 # no hosts.leases: the assignments are left out, nothing personal was shown
        assert (await _overview(api, host_id)).json()["isc"]["staticmaps_hidden"] is True
    assert await _dhcp_events() == []
