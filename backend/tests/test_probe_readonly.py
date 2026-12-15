"""WP-22: the read-only production probe (scripts/rel/probe_dns_dhcp_readonly.py) end to end against mock firewalls and a
read-only database connection. The guards themselves are tested without a database in scripts/rel/test_probe_dns_dhcp_readonly.py.

The script is a maintainer tool outside the backend; these tests are skipped where it is not part of the checkout (a `git archive` of
backend/ only)."""
import importlib.util
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.config import settings
from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import opnsense_client, opnsense_secret_store
from tests.opnsense_fixtures import FIXTURE_DIR, load

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "rel" / "probe_dns_dhcp_readonly.py"
if not SCRIPT.exists():
    pytest.skip("scripts/rel is not part of this checkout", allow_module_level=True)
_spec = importlib.util.spec_from_file_location("probe_dns_dhcp_readonly", SCRIPT)
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)

A, B = "https://192.0.2.11", "https://192.0.2.12"
SYNC_PASSWORD = "SYNC-PASSWORD-x9"
HASH = "HASH-OF-THE-ROOT-PASSWORD"
NAMES = {A: "fw-wp22-alpha", B: "fw-wp22-bravo"}
KEY = {A: "keyalpha-1111", B: "keybravo-2222"}
SECRET = {A: "secretalpha-3333", B: "secretbravo-4444"}


def rows(*items):
    return {"total": len(items), "rowCount": len(items), "current": 1, "rows": list(items)}


def config_xml():
    """The ISC excerpt (interfaces, dhcpd) plus the Unbound section of the lab config, plus a user with a password hash."""
    root = ET.fromstring((FIXTURE_DIR / "config_isc_dhcp.xml").read_text(encoding="utf-8"))
    root.append(ET.fromstring((FIXTURE_DIR / "config_unboundplus.xml").read_text(encoding="utf-8")).find("OPNsense"))
    user = ET.SubElement(ET.SubElement(ET.SubElement(root, "system"), "user"), "name")
    user.text = "root"
    ET.SubElement(root.find("system/user"), "password").text = HASH
    return ET.tostring(root)


def mock_node(respx_mock, base, *, role, isc, dnsmasq_enabled, overrides=None, changes=None, sync_to=None):
    """Every GET the probe makes on one node (answers from the anonymised fixtures); `changes` replaces single answers. `sync_to` is the address
    a source syncs to: the receiver rule is address-based since P2-02, so it has to be an address of the other test node."""
    hasync = load(f"core_hasync_get_{role}")
    if sync_to:
        hasync["hasync"]["synchronizetoip"] = sync_to
    hasync["hasync"]["password"] = SYNC_PASSWORD     # the real answer carries it, the fixture has it removed
    dnsmasq = load("dnsmasq_settings_get")
    dnsmasq["dnsmasq"]["enable"] = "1" if dnsmasq_enabled else "0"
    unbound = load("unbound_settings_get")
    services = load("core_service_search")
    if isc:   # the lab firewall lists no `dhcpd` (plugin not running there): the service row of a firewall that runs ISC
        services["rows"].append({"id": "dhcpd", "locked": 0, "running": 1, "description": "DHCPv4", "name": "dhcpd"})
    answers = {
        "/unbound/settings/get": unbound,
        "/unbound/settings/search_host_override/": overrides or load("unbound_search_host_override"),
        "/unbound/settings/search_forward": load("unbound_search_forward"),
        "/unbound/settings/search_dot": load("unbound_search_dot"),
        "/unbound/service/status": load("unbound_service_status"),
        "/dnsmasq/settings/get": dnsmasq,
        "/dnsmasq/settings/search_range": load("dnsmasq_search_range"),
        "/dnsmasq/settings/searchHost": rows(),
        "/dnsmasq/leases/search": load("dnsmasq_leases_search"),
        "/kea/dhcpv4/get": httpx.Response(404, json={}),
        "/kea/dhcpv4/searchSubnet": rows(),
        "/kea/dhcpv4/searchReservation": rows(),
        "/kea/leases4/search": load("kea_leases4_search"),
        "/dhcpv4/leases/search_lease": load("isc_leases_search") if isc else httpx.Response(404, json={}),
        "/core/service/search": services,
        "/core/hasync/get": hasync,
        "/interfaces/overview/interfacesInfo": rows({"device": "vtnet1", "identifier": "lan", "description": "LAN", "status": "up", "ipv4": []}),
        "/interfaces/assignment/searchItem": rows(),
        "/interfaces/vlan_settings/searchItem": rows(),
        "/interfaces/vip_settings/searchItem": rows(),
        "/routing/settings/searchGateway": rows(),
        "/routes/routes/searchroute": rows(),
        "/diagnostics/interface/get_vip_status": rows(),
        "/unbound/diagnostics/dumpinfra": load("unbound_diagnostics_dumpinfra"),            # P2-23: the Phase 2 reads
        "/unbound/diagnostics/listlocaldata": load("unbound_diagnostics_listlocaldata"),
        "/kea/dhcpv4/searchPeer": load("kea_search_peer"),
    }
    answers.update(changes or {})
    for path, body in answers.items():
        reply = body if isinstance(body, httpx.Response) else httpx.Response(200, json=body)
        respx_mock.get(f"{base}/api{path}").mock(return_value=reply)
    respx_mock.get(f"{base}/api/core/backup/download/this").mock(
        return_value=httpx.Response(200, content=config_xml(), headers={"content-type": "application/octet-stream"}))


async def add_hosts(*bases, cluster="pair-wp22"):
    async with SessionLocal() as db:
        for base in bases:
            host = OpnsenseHost(name=NAMES[base], base_url=base, api_key=KEY[base], cluster_name=cluster, enabled=True)
            db.add(host)
            await db.flush()
            opnsense_secret_store.save_secret(host.id, SECRET[base])
        await db.commit()


@pytest.fixture
def pair(respx_mock):
    mock_node(respx_mock, A, role="source", isc=True, dnsmasq_enabled=False, sync_to=B.removeprefix("https://"))
    mock_node(respx_mock, B, role="receiver", isc=False, dnsmasq_enabled=False)
    return respx_mock


@pytest_asyncio.fixture
async def ro():
    """The same read-only engine the real run opens."""
    from sqlalchemy.ext.asyncio import async_sessionmaker
    engine = probe.readonly_engine(settings.database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


def guard(**kw):
    kw.setdefault("max_calls", probe.PER_HOST_CALLS * 2)
    kw.setdefault("pause", 0)
    return probe.Guard(**kw)


def requests_of(respx_mock):
    return [c.request for c in respx_mock.calls]


@pytest.mark.asyncio
async def test_a_full_run_reads_both_nodes_and_only_ever_sends_get_to_whitelisted_paths(pair, ro):
    await add_hosts(A, B)
    g = guard()
    result = await probe.run_probe(ro, g, 2)
    assert result["aborted"] is None, result["aborted"]
    assert result["db_read_only"] is True and result["host_count"] == 2
    sent = requests_of(pair)
    assert sent and {r.method for r in sent} == {"GET"}
    assert all(probe.path_allowed(probe.api_path(r.url)) for r in sent)
    assert len(sent) == g.calls == result["calls"]["made"]
    assert g.calls <= probe.PER_HOST_CALLS * 2, f"{g.calls} calls for 2 nodes"
    print(f"WP-22 measured: {g.calls} calls for 2 nodes ({g.calls / 2:.1f} per node), by status {dict(g.statuses)}")


@pytest.mark.asyncio
async def test_the_result_has_the_numbers_roles_and_preview_codes(pair, ro):
    await add_hosts(A, B)
    result = await probe.run_probe(ro, guard(), 2)
    one, two = result["nodes"]
    assert (one["node"], two["node"]) == ("node_1", "node_2") and one["cluster_nodes"] == two["cluster_nodes"] == 2
    assert (one["ha"]["dnsresolver"], two["ha"]["dnsresolver"]) == ("source", "receiver")
    assert one["dns"]["source"] == "settings" and isinstance(one["dns"]["overrides"], int)
    assert one["dhcp"]["backend"] == "isc" and one["dhcp"]["isc"]["installed"] is True
    assert one["dhcp"]["leases"]["total"] == 3 and one["dhcp"]["isc_config"]["staticmaps"] == 1
    assert two["dhcp"]["backend"] == "none" and two["dhcp"]["dnsmasq"]["ranges"] == len(load("dnsmasq_search_range")["rows"]) > 0
    assert "dns_open_resolver" in one["findings"] and set(one["findings"]) <= {k for k in one["findings"] if k.startswith(("dns_", "dhcp_"))}
    assert two["preview"]["blocks"] == ["dns_ha_sync_target"] and two["preview"]["can_execute"] is False
    assert "dns_apply_right_missing" not in one["preview"]["blocks"] and one["errors"] == {} and two["errors"] == {}
    ids = {e["id"]: e["ok"] for e in result["expectations"]}
    assert ids["ha_one_source_one_receiver"] is True and ids["preview_receiver_blocked_by_ha_sync"] is True
    assert ids["preview_source_no_apply_right_block"] is True and ids["dhcp_primary_isc"] is True
    assert ids["dhcp_secondary_none_with_orphan_ranges"] is True
    assert result["deviations"] == sum(1 for v in ids.values() if v is False)


@pytest.mark.asyncio
async def test_the_probe_prints_no_address_or_mac(pair, ro):
    await add_hosts(A, B)
    g = guard()
    result = await probe.run_probe(ro, g, 2)
    printed = probe.render(result, g.forbidden)
    for pattern in (probe.IPV4_RE, probe.IPV6_RE, probe.MAC_RE, probe.UUID_RE, probe.FQDN_RE, probe.URL_RE):
        assert not pattern.search(printed), pattern.pattern
    for token in (*NAMES.values(), *KEY.values(), *SECRET.values(), SYNC_PASSWORD, HASH, "example.test", "00:00:5e", "192.0.2", "internal"):
        assert token.lower() not in printed.lower(), token
    assert {*NAMES.values(), *KEY.values(), *SECRET.values()} <= g.forbidden, "names and credentials are on the leak list"
    probe.validate_output(json.loads(printed))


@pytest.mark.asyncio
async def test_secrets_are_scrubbed_before_the_services_see_them(pair, ro, monkeypatch):
    await add_hosts(A, B)
    seen = []
    original = opnsense_client.get_hasync

    async def spy(host):
        answer = await original(host)
        seen.append(json.dumps(answer))
        return answer

    monkeypatch.setattr(opnsense_client, "get_hasync", spy)
    g = guard()
    await probe.run_probe(ro, g, 2)
    assert seen and all(SYNC_PASSWORD not in s for s in seen)
    assert g.scrubbed_fields == len(seen) and g.scrubbed_xml == 2        # one password element in each config.xml


CARP_PASSWORD = "CARP-PASSWORD-y7"


@pytest.mark.asyncio
async def test_a_carp_pair_with_vip_rows_is_read_to_the_end_and_the_carp_password_never_shows(pair, ro):
    """The first prod run (plan 1.44, section 7, P-1) ended with secret_in_response on the VIP list: a real CARP pair has VIP rows,
    and each carries the CARP password. The mock pair had none. Now the value is emptied in the transport and the run completes."""
    await add_hosts(A, B)
    for base in (A, B):
        vips = rows({"uuid": "00000000-0000-4000-8000-0000000000a1", "interface": "lan", "mode": "carp", "subnet": "192.0.2.254",
                     "subnet_bits": "24", "vhid": "1", "advbase": "1", "advskew": "0" if base == A else "100", "descr": "",
                     "password": CARP_PASSWORD})
        pair.get(f"{base}/api/interfaces/vip_settings/searchItem").mock(return_value=httpx.Response(200, json=vips))
    g = guard()
    result = await probe.run_probe(ro, g, 2)
    assert result["aborted"] is None, result["aborted"]
    assert [n["errors"] for n in result["nodes"]] == [{}, {}]
    assert "preview" in result["nodes"][0] and "preview" in result["nodes"][1]
    printed = probe.render(result, g.forbidden)
    assert CARP_PASSWORD not in printed and g.scrubbed_fields >= 2


@pytest.mark.asyncio
async def test_a_write_attempt_deep_inside_a_service_ends_the_run_and_nothing_is_sent(pair, ro, monkeypatch):
    from app.services import network_change_service
    await add_hosts(A, B)

    async def writes(db, host, kind, action, uuid, fields):
        await opnsense_client._request(host, "POST", "/unbound/settings/addHostOverride", json={"host": fields})
        return {}

    monkeypatch.setattr(network_change_service, "preview", writes)
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] == {"code": "method_not_allowed", "detail": "post"}
    assert result["expectations"] == []
    assert "POST" not in {r.method for r in requests_of(pair)}


@pytest.mark.asyncio
async def test_a_write_hidden_in_a_swallowing_service_is_not_swallowed(pair, ro, monkeypatch):
    """The services catch Exception around their reads; the guard's abort is a BaseException and passes through."""
    from app.services import dhcp_service
    await add_hosts(A, B)

    async def bad(host, *, fresh=False):
        try:
            await opnsense_client._request(host, "DELETE", "/unbound/settings/delHostOverride/x")
        except Exception:  # noqa: BLE001
            return None

    monkeypatch.setattr(dhcp_service, "detect", bad)
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"]["code"] == "method_not_allowed"


@pytest.mark.asyncio
async def test_an_unexpected_5xx_ends_the_run_with_what_was_read_so_far(pair, ro):
    await add_hosts(A, B)
    pair.get(f"{A}/api/dnsmasq/leases/search").mock(return_value=httpx.Response(503, json={}))
    pair.get(f"{A}/api/kea/leases4/search").mock(return_value=httpx.Response(503, json={}))
    pair.get(f"{A}/api/core/service/search").mock(return_value=httpx.Response(503, json={}))
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"]["code"] == "server_error" and result["expectations"] == []
    assert len(result["nodes"]) <= 1


@pytest.mark.asyncio
async def test_a_secret_field_in_an_unexpected_answer_ends_the_run(pair, ro):
    await add_hosts(A, B)
    leaky = load("unbound_search_forward")
    leaky["rows"][0]["api_token"] = "LEAKED-TOKEN"
    pair.get(f"{A}/api/unbound/settings/search_forward").mock(return_value=httpx.Response(200, json=leaky))
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] == {"code": "secret_in_response", "detail": "unbound_settings_search_forward"}
    assert "LEAKED-TOKEN" not in json.dumps(result)


@pytest.mark.asyncio
async def test_the_call_limit_ends_the_run(pair, ro):
    await add_hosts(A, B)
    g = guard(max_calls=9)
    result = await probe.run_probe(ro, g, 2)
    assert result["aborted"]["code"] == "call_cap" and len(requests_of(pair)) == 9


@pytest.mark.asyncio
async def test_a_host_count_other_than_expected_is_refused_before_the_first_request(pair, ro):
    await add_hosts(A, B)
    result = await probe.run_probe(ro, guard(), 3)
    assert result["aborted"]["code"] == "host_count_differs" and requests_of(pair) == []


@pytest.mark.asyncio
async def test_a_reserved_lab_firewall_is_refused_before_the_first_request(pair, ro):
    NAMES[A] = "test-fw-5"
    try:
        await add_hosts(A, B)
        result = await probe.run_probe(ro, guard(), 2)
    finally:
        NAMES[A] = "fw-wp22-alpha"
    assert result["aborted"]["code"] == "reserved_host_present" and requests_of(pair) == []


@pytest.mark.asyncio
async def test_disabled_hosts_are_not_read(pair, ro):
    await add_hosts(A, B)
    async with SessionLocal() as db:
        from sqlalchemy import update
        await db.execute(update(OpnsenseHost).where(OpnsenseHost.name == NAMES[B]).values(enabled=False))
        await db.commit()
    result = await probe.run_probe(ro, guard(), 1)
    assert result["aborted"] is None and result["host_count"] == 1
    assert {r.url.host for r in requests_of(pair)} == {"192.0.2.11"}


@pytest.mark.asyncio
async def test_the_database_connection_is_read_only_and_a_writable_one_is_refused(pair, ro):
    await add_hosts(A, B)
    async with ro() as db:
        assert (await db.execute(text("SHOW default_transaction_read_only"))).scalar() == "on"
        with pytest.raises(DBAPIError) as refused:
            await db.execute(text("create table wp22_probe_must_not_exist (x int)"))
        assert "read-only" in str(refused.value).lower()
    # A session that is not read-only (the app's own) stops the run before any request.
    result = await probe.run_probe(SessionLocal, guard(), 2)
    assert result["aborted"]["code"] == "db_not_read_only" and requests_of(pair) == []


@pytest.mark.asyncio
async def test_a_database_write_refusal_during_the_run_ends_it(pair, ro, monkeypatch):
    from app.services import ha_sync_service
    await add_hosts(A, B)

    async def writes(db, host, item):
        await db.execute(text("create table wp22_probe_must_not_exist (x int)"))

    monkeypatch.setattr(ha_sync_service, "sync_role", writes)
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"]["code"] == "db_write_attempt"


@pytest.mark.asyncio
async def test_the_client_hook_is_removed_after_the_run(pair, ro):
    await add_hosts(A, B)
    before = opnsense_client._client
    await probe.run_probe(ro, guard(), 2)
    assert opnsense_client._client is before


def test_the_plan_paths_cover_what_the_run_sends():
    """The static plan (dry run) and the real calls use the same whitelist: nothing in the plan is refused."""
    assert all(probe.path_allowed(p) for s in probe.PLAN_STEPS for p in s["paths"])


def _opts(*extra):
    opts = probe.parse_args(["--expect-hosts", "2", *extra])
    assert probe.refuse(opts) is None
    opts.pause = 0       # the command line refuses less than 0.2 s; the test must not wait for 50 pauses
    return opts


@pytest.mark.asyncio
async def test_the_real_entry_point_prints_the_result_and_writes_the_file_once(pair, capsys, tmp_path):
    await add_hosts(A, B)
    target = tmp_path / "probe-result.json"
    assert await probe.real_run(_opts("--out", str(target))) == 0
    printed = capsys.readouterr().out
    assert json.loads(printed)["host_count"] == 2 and target.read_text(encoding="utf-8") == printed
    assert probe.refuse(probe.parse_args(["--expect-hosts", "2", "--out", str(target)])), "an existing file is never overwritten"


@pytest.mark.asyncio
async def test_the_real_entry_point_reports_an_abort_with_exit_4_and_what_was_read(pair, capsys):
    await add_hosts(A, B)
    pair.get(f"{B}/api/core/hasync/get").mock(return_value=httpx.Response(502, json={}))
    assert await probe.real_run(_opts()) == 4
    captured = capsys.readouterr()
    assert json.loads(captured.out)["aborted"]["code"] == "server_error" and "server_error" in captured.err
    assert "192.0.2" not in captured.out + captured.err


@pytest.mark.asyncio
async def test_a_failed_leak_check_prints_and_writes_nothing(pair, capsys, tmp_path, monkeypatch):
    await add_hosts(A, B)

    async def leaky(*args, **kwargs):
        return {"probe_version": 1, "aborted": None, "nodes": [{"node": "node_1", "note": "192.0.2.77"}]}

    monkeypatch.setattr(probe, "run_probe", leaky)
    target = tmp_path / "must-not-exist.json"
    assert await probe.real_run(_opts("--out", str(target))) == 3
    captured = capsys.readouterr()
    assert captured.out == "" and not target.exists() and "192.0.2.77" not in captured.err


# ── P2-23: the Phase 2 reading parts ────────────────────────────────────────────────────────────────────────────────────────────────

def kea_with_ha(respx_mock, *bases, ha=True, peer_secret=None):
    """Kea is installed and has HA switched on (the shape of the fixture kea_dhcpv4_get_ha, derived: the lab has no Kea HA) on the given nodes."""
    answer = load("kea_dhcpv4_get_ha" if ha else "kea_dhcpv4_get")
    answer["dhcpv4"]["general"]["manual_config"] = "0"
    peers = load("kea_search_peer")
    if peer_secret:
        for row in peers["rows"]:
            row["password"] = peer_secret
    for base in bases:
        respx_mock.get(f"{base}/api/kea/dhcpv4/get").mock(return_value=httpx.Response(200, json=answer))
        respx_mock.get(f"{base}/api/kea/dhcpv4/searchPeer").mock(return_value=httpx.Response(200, json=peers))
        # 1.45 H6: with HA on, kea_ha_service.read also asks the Control Agent and the service state (two more GETs per node)
        respx_mock.get(f"{base}/api/kea/ctrl_agent/get").mock(return_value=httpx.Response(200, json=load("kea_ctrl_agent_get")))
        respx_mock.get(f"{base}/api/kea/service/status").mock(return_value=httpx.Response(200, json=load("kea_service_status_running")))


@pytest.mark.asyncio
async def test_the_phase_2_parts_come_out_as_numbers_for_both_nodes(pair, ro):
    await add_hosts(A, B)
    g = guard()
    result = await probe.run_probe(ro, g, 2)
    assert result["aborted"] is None, result["aborted"]
    one, two = result["nodes"]
    assert one["errors"] == {} and two["errors"] == {} and result["cluster_errors"] == {}
    for node in (one, two):
        assert set(node["dhcp_checks"]) >= {"dhcp_orphan_config", "dhcp_range_outside_interface_net", "dhcp_isc_and_other", "dhcp_kea_and_dnsmasq"}
        assert len(node["dhcp_checks"]) == 17 and all(set(v) == {"severity", "passed", "count", "reason"} for v in node["dhcp_checks"].values())
        assert node["kea_ha"] == {"status": "none"}
        assert node["dns_diagnostics"]["infra"]["rows"] == len(load("unbound_diagnostics_dumpinfra")["data"])
        assert node["dns_diagnostics"]["infra"]["rows_with_address"] == 5 and node["dns_diagnostics"]["localdata"]["rows"] == 6
        assert node["dns_diagnostics"]["localdata"]["rows_parsed"] == 6
        assert set(node["settings"]) == {"unbound_settings", "dnsmasq_settings"}, "Kea is not installed: its settings are not asked"
        assert node["settings"]["unbound_settings"]["flags_on"] + node["settings"]["unbound_settings"]["flags_off"] + node["settings"]["unbound_settings"]["flags_unknown"] \
            == len(probe.SETTINGS_TABLE["unbound_settings"]["flags"])
        assert node["dhcp_inventory"]["isc_interfaces"] == (node["dhcp"]["isc_config"]["interfaces"] if "isc_config" in node["dhcp"] else 0)
        assert node["addresses"]["total"] == sum(node["addresses"]["by_source"].values()) and node["addresses"]["by_source"]["firewall"] == 1
    assert two["dhcp_checks"]["dhcp_orphan_config"]["passed"] is False, "the dnsmasq ranges of a switched-off dnsmasq"
    assert one["migration"]["stats"]["interfaces"] == one["dhcp"]["isc_config"]["interfaces"]
    assert one["migration"]["stats"]["staticmaps"] == one["dhcp"]["isc_config"]["staticmaps"] == 1
    assert "migration" not in two and "isc_config" not in two["dhcp"]
    assert one["pools"]["isc"] and one["pools"]["count"] >= 1
    for node in (one, two):
        infra = node["dns_diagnostics"]["infra"]
        assert (infra["configured"], infra["configured_known"], infra["configured_lame"], infra["rows_lame"]) == (1, 1, 0, 1), infra
    lease_check = one["dhcp_checks"]["dhcp_reservation_lease_conflict"]
    assert lease_check["reason"] is None and lease_check["passed"] is not None, "the leases of node A were read and handed to the check"
    assert [c["nodes"] for c in result["clusters"]] == [2] and result["clusters"][0]["cluster"] == "cluster_1"
    assert result["clusters"][0]["drift"]["by_category"]["dhcp_service"] == {"different": 1}, "ISC installed on one node only"
    assert set(result["address_conflicts"]) == {"total", "by_id"}
    ids = {e["id"]: e["ok"] for e in result["expectations"]}
    assert ids["secondary_dhcp_orphan_config_found"] is True and ids["cluster_dhcp_service_differs"] is True
    assert ids["kea_ha_not_active_on_any_node"] is True
    assert result["deviations"] == sum(1 for v in ids.values() if v is False)
    print(f"P2-23 measured: {g.calls} calls for 2 nodes ({g.calls / 2:.1f} per node)")


@pytest.mark.asyncio
async def test_phase_2_asks_only_get_on_the_whitelist_and_for_the_new_paths_too(pair, ro):
    await add_hosts(A, B)
    kea_with_ha(pair, A, B)
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] is None, result["aborted"]
    sent = requests_of(pair)
    assert {r.method for r in sent} == {"GET"} and all(probe.path_allowed(probe.api_path(r.url)) for r in sent)
    paths = {probe.api_path(r.url) for r in sent}
    assert {"/kea/dhcpv4/searchPeer", "/unbound/diagnostics/dumpinfra", "/unbound/diagnostics/listlocaldata", "/kea/dhcpv4/get"} <= paths


@pytest.mark.asyncio
async def test_kea_ha_switched_on_is_read_as_flags_and_counts_without_a_name_or_an_address(pair, ro):
    await add_hosts(A, B)
    kea_with_ha(pair, A, B, peer_secret="PEER-SECRET-z3")
    g = guard()
    result = await probe.run_probe(ro, g, 2)
    assert result["aborted"] is None, result["aborted"]
    for node in result["nodes"]:
        ha = node["kea_ha"]
        assert (ha["status"], ha["enabled"], ha["peers"], ha["peer_roles"]) == ("ok", True, 2, {"primary": 1, "standby": 1}), ha
        assert set(node["settings"]) == {"unbound_settings", "dnsmasq_settings", "kea_settings"}
        assert node["settings"]["kea_settings"]["flags"]["general_enabled"] is False
        assert node["settings"]["kea_settings"]["counts"] == {"general_interfaces": 0}
    cluster = result["clusters"][0]
    assert cluster["kea_ha"]["compared"] == 2 and cluster["kea_ha"]["unreachable"] == 0 and cluster["kea_ha"]["findings"]
    assert "kea_ha" not in cluster["drift"]["by_category"], "the nodes hold the same peers"
    ids = {e["id"]: e["ok"] for e in result["expectations"]}
    assert ids["kea_ha_not_active_on_any_node"] is False
    printed = probe.render(result, g.forbidden)
    for token in ("host-a", "host-b", "8000", "192.0.2", "PEER-SECRET-z3", "http"):
        assert token not in printed, token
    assert {"host-a", "host-b"} <= g.forbidden and g.scrubbed_fields >= 4


@pytest.mark.asyncio
async def test_a_kea_ha_that_differs_between_the_nodes_is_a_row_of_the_comparison(pair, ro):
    await add_hosts(A, B)
    kea_with_ha(pair, A)
    kea_with_ha(pair, B, ha=False)
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] is None, result["aborted"]
    assert [n["kea_ha"]["enabled"] for n in result["nodes"]] == [True, False]
    drift = result["clusters"][0]["drift"]["by_category"]
    assert "kea_ha" in drift and "dhcp_service" in drift
    assert result["clusters"][0]["kea_ha"]["findings"]["kea_ha_enabled_on_one_node"]["passed"] is False


@pytest.mark.asyncio
async def test_a_secret_in_an_answer_the_probe_does_not_know_still_ends_the_run(pair, ro):
    await add_hosts(A, B)
    leaky = load("unbound_diagnostics_listlocaldata")
    leaky["data"][0]["api_token"] = "LEAKED-LOCALDATA"
    pair.get(f"{A}/api/unbound/diagnostics/listlocaldata").mock(return_value=httpx.Response(200, json=leaky))
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] == {"code": "secret_in_response", "detail": "unbound_diagnostics_listlocaldata"}
    assert "LEAKED-LOCALDATA" not in json.dumps(result)


@pytest.mark.asyncio
async def test_a_write_hidden_in_a_phase_2_read_is_stopped_and_nothing_is_sent(pair, ro, monkeypatch):
    await add_hosts(A, B)

    async def writes(host):
        try:
            await opnsense_client._request(host, "POST", "/unbound/diagnostics/dumpinfra", json={})
        except Exception:  # noqa: BLE001
            return {}

    monkeypatch.setattr(opnsense_client, "unbound_listlocaldata", writes)
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] == {"code": "method_not_allowed", "detail": "post"}
    assert "POST" not in {r.method for r in requests_of(pair)}


@pytest.mark.asyncio
async def test_a_phase_2_part_that_cannot_be_read_is_a_code_and_the_rest_continues(pair, ro):
    await add_hosts(A, B)
    pair.get(f"{A}/api/unbound/diagnostics/dumpinfra").mock(return_value=httpx.Response(403, json={}))
    pair.get(f"{B}/api/unbound/diagnostics/listlocaldata").mock(return_value=httpx.Response(404, json={}))
    result = await probe.run_probe(ro, guard(), 2)
    one, two = result["nodes"]
    assert result["aborted"] is None and one["errors"] == {"dns_infra": "forbidden"} and two["errors"] == {"dns_localdata": "not_found"}
    assert "infra" not in one["dns_diagnostics"] and "localdata" in one["dns_diagnostics"] and "infra" in two["dns_diagnostics"]
    assert "dhcp_checks" in one and "migration" in one


@pytest.mark.asyncio
async def test_unbound_switched_off_is_not_asked_for_its_caches(pair, ro):
    await add_hosts(A, B)
    off = load("unbound_settings_get")
    off["unbound"]["general"]["enabled"] = "0"
    pair.get(f"{B}/api/unbound/settings/get").mock(return_value=httpx.Response(200, json=off))
    result = await probe.run_probe(ro, guard(), 2)
    assert result["nodes"][1]["dns_diagnostics"] == {"unbound_enabled": False}
    assert {r.url.host for r in requests_of(pair) if probe.api_path(r.url).startswith("/unbound/diagnostics")} == {"192.0.2.11"}


@pytest.mark.asyncio
async def test_the_phase_2_output_has_no_address_mac_name_or_uuid_even_with_a_busy_firewall(pair, ro):
    """Reservations, ISC assignments, a CARP VIP and DNS names are all around: none of it may reach the output."""
    await add_hosts(A, B)
    kea_with_ha(pair, A, B)
    reservations = rows({"uuid": "00000000-0000-4000-8000-0000000000b1", "subnet": "00000000-0000-4000-8000-0000000000c1", "ip_address": "192.0.2.50",
                         "hw_address": "00:00:5e:00:53:50", "hostname": "printer-secret-name", "description": "device of somebody"})
    for base in (A, B):
        pair.get(f"{base}/api/kea/dhcpv4/searchReservation").mock(return_value=httpx.Response(200, json=reservations))
    g = guard()
    result = await probe.run_probe(ro, g, 2)
    assert result["aborted"] is None, result["aborted"]
    printed = probe.render(result, g.forbidden)
    for pattern in (probe.IPV4_RE, probe.IPV6_RE, probe.MAC_RE, probe.UUID_RE, probe.FQDN_RE, probe.URL_RE):
        assert not pattern.search(printed), pattern.pattern
    for token in ("printer-secret-name", "device of somebody", "00:00:5e", "example.test", "192.0.2"):
        assert token not in printed, token
    probe.validate_output(json.loads(printed))
    assert result["nodes"][0]["dhcp_inventory"]["kea_reservations"] == 1


@pytest.mark.asyncio
async def test_phase_2_stays_inside_the_call_budget(pair, ro):
    await add_hosts(A, B)
    kea_with_ha(pair, A, B)
    g = guard()
    result = await probe.run_probe(ro, g, 2)
    assert result["aborted"] is None and g.calls <= probe.PER_HOST_CALLS * 2, g.calls


@pytest.mark.asyncio
async def test_a_single_firewall_without_a_cluster_gets_no_cluster_part_but_the_rest(pair, ro):
    await add_hosts(A, B)
    async with SessionLocal() as db:
        from sqlalchemy import update
        await db.execute(update(OpnsenseHost).where(OpnsenseHost.name == NAMES[B]).values(enabled=False))
        await db.execute(update(OpnsenseHost).where(OpnsenseHost.name == NAMES[A]).values(cluster_name=None))
        await db.commit()
    result = await probe.run_probe(ro, guard(), 1)
    assert result["aborted"] is None and result["clusters"] == []
    assert "dhcp_checks" in result["nodes"][0] and result["address_conflicts"]["total"] >= 0
    assert {e["id"]: e["ok"] for e in result["expectations"]}["cluster_dhcp_service_differs"] is None


@pytest.mark.asyncio
async def test_the_dhcp_checks_are_built_with_the_isc_assignments_the_probe_may_see(pair, ro, monkeypatch):
    from app.services import dhcp_checks
    seen = []
    real = dhcp_checks.build_inventory
    monkeypatch.setattr(dhcp_checks, "build_inventory", lambda *a, **k: (seen.append(k.get("show_isc_assignments")), real(*a, **k))[1])
    await add_hosts(A, B)
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] is None and seen == [True, True]


@pytest.mark.asyncio
async def test_a_cluster_with_one_enabled_member_is_not_compared(pair, ro):
    await add_hosts(A, B)
    async with SessionLocal() as db:
        from sqlalchemy import update
        await db.execute(update(OpnsenseHost).where(OpnsenseHost.name == NAMES[B]).values(enabled=False))
        await db.commit()
    result = await probe.run_probe(ro, guard(), 1)
    assert result["aborted"] is None and result["clusters"] == [], "the second member of the cluster is switched off"


@pytest.mark.asyncio
async def test_firewalls_without_a_cluster_are_not_compared_as_if_they_were_one(pair, ro):
    await add_hosts(A, B)
    async with SessionLocal() as db:
        from sqlalchemy import update
        await db.execute(update(OpnsenseHost).values(cluster_name=None))
        await db.commit()
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] is None and result["clusters"] == []
    assert {e["id"]: e["ok"] for e in result["expectations"]}["cluster_dhcp_service_differs"] is None


@pytest.mark.asyncio
async def test_kea_ha_is_only_compared_when_kea_is_on_both_nodes_of_the_cluster(pair, ro):
    await add_hosts(A, B)
    kea_with_ha(pair, A)
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] is None and result["cluster_errors"] == {}
    assert len(result["clusters"]) == 1 and "kea_ha" not in result["clusters"][0]
    assert not [r for r in requests_of(pair) if probe.api_path(r.url).startswith("/kea/dhcpv4/searchPeer") and str(r.url).startswith(B)]


@pytest.mark.asyncio
async def test_the_address_conflicts_are_asked_for_with_the_isc_assignments_too(pair, ro, monkeypatch):
    from app.services import address_conflicts
    seen = []
    real = address_conflicts.evaluate
    monkeypatch.setattr(address_conflicts, "evaluate", lambda *a, **k: (seen.append(k.get("may_leases")), real(*a, **k))[1])
    await add_hosts(A, B)
    result = await probe.run_probe(ro, guard(), 2)
    assert result["aborted"] is None and seen == [True]
