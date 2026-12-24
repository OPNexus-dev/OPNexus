"""Read-only HA readiness of a cluster (part 1 of the HA setup assistant). hasync shapes copied from live 26.7.x
firewalls (`core/hasync/get`: select fields as {key: {value, selected}})."""
import httpx
import pytest

from app.schemas.ha_readiness import HaNode
from app.services.ha_readiness_service import evaluate


def _node(name, **kw):
    base = dict(host_id=name, host_name=name, reachable=True, role=None, firmware="26.7.7",
                pfsync_interface=None, interfaces={"wan": ["203.0.113.%d/24" % (2 if name == "a" else 3)],
                                                   "lan": ["198.51.100.%d/24" % (2 if name == "a" else 3)]},
                carp_vips=[])
    base.update(kw)
    return HaNode(**base)


def _codes(checks):
    return {c.code: c.level for c in checks}


def test_fresh_pair_is_ready_but_not_configured():
    state, ready, checks = evaluate([_node("a"), _node("b")])
    assert state == "not_configured" and ready is True
    assert _codes(checks)["firmware_same"] == "ok" and _codes(checks)["interfaces_match"] == "ok"


def test_single_node_is_not_ready():
    state, ready, checks = evaluate([_node("a")])
    assert ready is False and _codes(checks)["needs_two_nodes"] == "block"


def test_unreachable_node_blocks():
    state, ready, checks = evaluate([_node("a"), HaNode(host_id="b", host_name="b", reachable=False)])
    assert ready is False and state in ("not_configured", "partial")
    assert _codes(checks)["node_unreachable"] == "block"


def test_different_interfaces_block_and_firmware_warns():
    b = _node("b", firmware="26.7.5", interfaces={"wan": ["203.0.113.3/24"]})
    state, ready, checks = evaluate([_node("a"), b])
    codes = _codes(checks)
    assert ready is False and codes["interfaces_differ"] == "block" and codes["firmware_differs"] == "warn"


def test_configured_pair_with_matching_peers():
    vip = {"interface": "lan", "address": "198.51.100.1/24", "vhid": "10", "advskew": "0"}
    a = _node("a", role="MASTER", pfsync_interface="lan", pfsync_peer_ip="198.51.100.3", carp_vips=[vip], config_sync_target="198.51.100.3")
    b = _node("b", role="BACKUP", pfsync_interface="lan", pfsync_peer_ip="198.51.100.2",
              carp_vips=[{**vip, "advskew": "100"}])
    state, ready, checks = evaluate([a, b])
    codes = _codes(checks)
    assert state == "configured"           # pfsync, CARP and a config sync target on the MASTER (since 1.47 the target is part of "set up")
    assert codes["carp_roles_ok"] == "ok" and codes["carp_vhid_match"] == "ok"
    assert "peer_ip_unknown" not in codes and "carp_same_advskew" not in codes


def test_wrong_peer_ip_and_split_brain():
    vip = {"interface": "lan", "address": "198.51.100.1/24", "vhid": "10", "advskew": "0"}
    a = _node("a", role="MASTER", pfsync_interface="lan", pfsync_peer_ip="198.51.100.99", carp_vips=[vip])
    b = _node("b", role="MASTER", pfsync_interface="lan", carp_vips=[vip])
    state, _, checks = evaluate([a, b])
    codes = _codes(checks)
    assert codes["peer_ip_unknown"] == "warn" and codes["carp_split_brain"] == "block"
    assert codes["carp_same_advskew"] == "warn"
    assert state == "partial"


def test_vhid_mismatch_blocks_and_missing_pfsync_on_one_node_is_partial():
    a = _node("a", pfsync_interface="lan", carp_vips=[{"interface": "lan", "address": "x", "vhid": "10", "advskew": "0"}])
    b = _node("b", carp_vips=[{"interface": "lan", "address": "x", "vhid": "11", "advskew": "100"}])
    state, ready, checks = evaluate([a, b])
    codes = _codes(checks)
    assert state == "partial" and ready is False
    assert codes["carp_vhid_differs"] == "block" and codes["pfsync_missing"] == "warn"


def test_config_sync_collision_is_flagged():
    a = _node("a", pfsync_interface="lan", config_sync_target="198.51.100.3", config_sync_user="sync",
              config_sync_password_set=True, sync_items=["aliases", "rules", "users"])
    state, _, checks = evaluate([a, _node("b", pfsync_interface="lan")])
    codes = _codes(checks)
    assert codes["config_sync_active"] == "info" and codes["config_sync_collides"] == "warn"
    assert "config_sync_no_credentials" not in codes


def test_unreadable_firmware_is_not_reported_as_same():
    b = _node("b", firmware=None, unavailable=["firmware"])
    _, _, checks = evaluate([_node("a"), b])
    codes = _codes(checks)
    assert "firmware_same" not in codes and "firmware_differs" not in codes and codes["node_incomplete"] == "warn"


def test_scoped_link_local_peer_is_matched_without_the_scope():
    a = _node("a", pfsync_interface="lan", pfsync_peer_ip="fe80::2%vtnet1")
    b = _node("b", pfsync_interface="lan", interfaces={"wan": ["203.0.113.3/24"], "lan": ["fe80::2%vtnet1"]})
    _, _, checks = evaluate([a, b])
    assert "peer_ip_unknown" not in _codes(checks)


def test_sync_interface_without_address_blocks():
    a = _node("a", pfsync_interface="opt1", interfaces={"wan": ["203.0.113.2/24"], "opt1": []})
    b = _node("b", pfsync_interface="opt1", interfaces={"wan": ["203.0.113.3/24"], "opt1": []})
    state, ready, checks = evaluate([a, b])
    assert _codes(checks)["sync_interface_no_address"] == "block" and ready is False and state == "partial"


# ── through the API with the real response shapes ──────────────────────────

def _hasync(iface, peer, sync_to="", items=None, password=""):
    options = {"": {"value": "Disabled", "selected": 0 if iface else 1}}
    options["lan"] = {"value": "LAN", "selected": 1 if iface == "lan" else 0}
    return {"hasync": {
        "pfsyncinterface": options, "pfsyncpeerip": peer, "pfsyncversion": {"1400": {"value": "x", "selected": 1}},
        "synchronizetoip": sync_to, "username": "sync" if sync_to else "", "password": password,
        "syncitems": {k: {"value": k, "selected": 1 if k in (items or []) else 0} for k in ("aliases", "rules", "nat", "users")},
    }}


def _mock_node(respx_mock, base, *, lan_ip, role, hasync, skew):
    api = f"{base}/api"
    respx_mock.get(url__regex=rf"{base}/api/diagnostics/interface/get_vip_status").mock(return_value=httpx.Response(
        200, json={"carp": {"allow": "1"}, "rows": [{"vhid": "10", "status": role}]}))
    respx_mock.get(f"{api}/core/hasync/get").mock(return_value=httpx.Response(200, json=hasync))
    respx_mock.get(f"{api}/core/firmware/info").mock(return_value=httpx.Response(200, json={"product_version": "26.7.7"}))
    respx_mock.get(f"{api}/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(200, json={"rows": [
        {"device": "vtnet1", "identifier": "lan", "ipv4": [{"ipaddr": f"{lan_ip}/24"},
                                                           {"ipaddr": "198.51.100.1/24", "vhid": "10", "status": role}]}]}))
    respx_mock.get(f"{api}/interfaces/vip_settings/searchItem").mock(return_value=httpx.Response(200, json={"rows": [
        {"uuid": "v", "interface": "lan", "mode": "carp", "address": "198.51.100.1/24", "vhid": "10",
         "advskew": skew, "password": "SUPER-SECRET-CARP"}]}))


@pytest.mark.asyncio
async def test_cluster_ha_endpoint_reads_pair_and_hides_secrets(client, respx_mock):
    for name, base in (("ha-a", "https://192.0.2.2"), ("ha-b", "https://192.0.2.3")):
        respx_mock.get(url__regex=rf"{base}/api/diagnostics/interface/get_vip_status").mock(
            return_value=httpx.Response(200, json={"rows": []}))
        r = await client.post("/api/hosts", json={"name": name, "base_url": base, "api_key": "k", "api_secret": "s",
                                                  "cluster_name": "ha-test"})
        assert r.status_code == 201, r.text
    _mock_node(respx_mock, "https://192.0.2.2", lan_ip="198.51.100.2", role="MASTER", skew="0",
               hasync=_hasync("lan", "198.51.100.3", sync_to="198.51.100.3", items=["users"], password="TOPSECRET-SYNC"))
    _mock_node(respx_mock, "https://192.0.2.3", lan_ip="198.51.100.3", role="BACKUP", skew="100",
               hasync=_hasync("lan", "198.51.100.2"))

    resp = await client.get("/api/cluster/ha", params={"cluster_name": "ha-test"})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["state"] == "configured" and data["ready_for_setup"] is True
    a = next(n for n in data["nodes"] if n["host_name"] == "ha-a")
    assert a["pfsync_interface"] == "lan" and a["config_sync_target"] == "198.51.100.3"
    assert a["config_sync_password_set"] is True and a["sync_items"] == ["users"]
    assert a["role"] == "MASTER" and a["firmware"] == "26.7.7"
    assert "TOPSECRET-SYNC" not in resp.text and "SUPER-SECRET-CARP" not in resp.text


@pytest.mark.asyncio
async def test_cluster_ha_unknown_cluster_is_empty(client):
    resp = await client.get("/api/cluster/ha", params={"cluster_name": "nope"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["nodes"] == [] and data["state"] == "unknown" and data["ready_for_setup"] is False


# ── 1.47 live test B, findings 3 and 4 ─────────────────────────────────────

def test_a_pair_with_pfsync_but_no_config_sync_target_is_partial_not_configured():
    a = _node("a", pfsync_interface="lan", sync_items=["aliases", "nat", "rules"], carp_vips=[{"interface": "lan", "address": "198.51.100.1/24", "vhid": "10", "advskew": "0"}], role="MASTER")
    b = _node("b", pfsync_interface="lan", carp_vips=[{"interface": "lan", "address": "198.51.100.1/24", "vhid": "10", "advskew": "100"}], role="BACKUP")
    for n in (a, b):
        n.interfaces["lan"] = ["198.51.100.%d/24" % (2 if n.host_name == "a" else 3)]
    state, ready, checks = evaluate([a, b])
    assert state == "partial" and _codes(checks)["config_sync_missing"] == "info" and ready is True
    a.config_sync_target = "198.51.100.3"                     # one node pushes: the pair is set up
    state, _ready, checks = evaluate([a, b])
    assert state == "configured" and "config_sync_missing" not in _codes(checks)


@pytest.mark.asyncio
async def test_a_slow_firmware_info_does_not_hold_up_the_answer_and_shows_as_unknown(client, respx_mock, monkeypatch):
    import time
    from app.services import ha_readiness_service as svc
    calls = []

    async def slow(host, *, read_timeout=None):
        calls.append(read_timeout)
        raise svc.OpnsenseAPIError("timeout")
    monkeypatch.setattr(svc.opnsense_client, "get_firmware_info", slow)
    for name, base in (("ha-a", "https://192.0.2.12"), ("ha-b", "https://192.0.2.13")):
        respx_mock.get(url__regex=rf"{base}/api/diagnostics/interface/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
        assert (await client.post("/api/hosts", json={"name": name, "base_url": base, "api_key": "k", "api_secret": "s", "cluster_name": "ha-slow"})).status_code == 201
    _mock_node(respx_mock, "https://192.0.2.12", lan_ip="198.51.100.2", role="MASTER", skew="0", hasync=_hasync("lan", "198.51.100.3", sync_to="198.51.100.3"))
    _mock_node(respx_mock, "https://192.0.2.13", lan_ip="198.51.100.3", role="BACKUP", skew="100", hasync=_hasync("lan", "198.51.100.2"))
    started = time.monotonic()
    data = (await client.get("/api/cluster/ha", params={"cluster_name": "ha-slow"})).json()
    assert calls and set(calls) == {svc.FIRMWARE_READ_TIMEOUT}          # the read has its own short limit
    assert all(n["firmware"] is None and "firmware" in n["unavailable"] for n in data["nodes"])
    codes = {c["code"] for c in data["checks"]}
    assert "node_incomplete" in codes and "firmware_same" not in codes and "firmware_differs" not in codes     # unknown, never a guessed version
    n_calls = len(calls)
    await client.get("/api/cluster/ha", params={"cluster_name": "ha-slow"})
    assert len(calls) == n_calls                                         # the failure is remembered for a minute: no new wait
    assert time.monotonic() - started < 5


@pytest.mark.asyncio
async def test_the_firmware_of_both_nodes_is_read_at_the_same_time_and_answers_are_cached(client, respx_mock, monkeypatch):
    import asyncio
    from app.services import ha_readiness_service as svc
    running, peak, calls = [0], [0], []

    async def fake(host, *, read_timeout=None):
        calls.append(host.name)
        running[0] += 1
        peak[0] = max(peak[0], running[0])
        await asyncio.sleep(0.05)
        running[0] -= 1
        return {"product_version": "26.7.7"}
    monkeypatch.setattr(svc.opnsense_client, "get_firmware_info", fake)
    for name, base in (("ha-c", "https://192.0.2.14"), ("ha-d", "https://192.0.2.15")):
        respx_mock.get(url__regex=rf"{base}/api/diagnostics/interface/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
        assert (await client.post("/api/hosts", json={"name": name, "base_url": base, "api_key": "k", "api_secret": "s", "cluster_name": "ha-par"})).status_code == 201
    _mock_node(respx_mock, "https://192.0.2.14", lan_ip="198.51.100.2", role="MASTER", skew="0", hasync=_hasync("lan", "198.51.100.3", sync_to="198.51.100.3"))
    _mock_node(respx_mock, "https://192.0.2.15", lan_ip="198.51.100.3", role="BACKUP", skew="100", hasync=_hasync("lan", "198.51.100.2"))
    first = (await client.get("/api/cluster/ha", params={"cluster_name": "ha-par"})).json()
    assert peak[0] == 2 and sorted(calls) == ["ha-c", "ha-d"]
    assert [n["firmware"] for n in first["nodes"]] == ["26.7.7", "26.7.7"] and "firmware_same" in {c["code"] for c in first["checks"]}
    await client.get("/api/cluster/ha", params={"cluster_name": "ha-par"})
    assert len(calls) == 2                                               # the second page load asks neither firewall again
