"""R12 G7/G8: a port forward or a 1:1 mapping that takes the management traffic away from the firewall is refused until
acknowledged. The rows are the ones a firewall returns (dotted keys, automatic anti-lockout rows first)."""
import copy

import httpx
import pytest

from app.services import opnsense_client
from app.services.rule_analysis import context as ctx_mod
from tests.test_rule_analysis import FIXTURE
from tests.test_rule_analysis_api import FW, _mock_fw
from tests.test_rules import _create_host

ADMIN_PC = "10.20.30.50"
ANTI_LOCKOUT = [{"uuid": f"automatic_pf_{n}", "ipprotocol": "", "protocol": "tcp", "disabled": "0", "nordr": "1", "interface": "lan",
                 "source.network": "", "source.port": "", "destination.network": "lanip", "destination.port": str(port), "target": "",
                 "local-port": "", "natreflection": "", "descr": "Anti-lockout", "is_automatic": True} for n, port in ((1, 22), (2, 80), (3, 443))]


@pytest.fixture(autouse=True)
def _fresh_cache():
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()
    yield
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()


def _own(monkeypatch, address=ADMIN_PC):
    async def seen_from(host):
        return address
    monkeypatch.setattr(opnsense_client, "own_source_address", seen_from)


def _forward(**over) -> dict:
    row = {"uuid": "pf-live", "ipprotocol": "inet", "protocol": "tcp", "disabled": "0", "nordr": "0", "interface": "lan", "source.network": "any",
           "source.port": "", "destination.network": "any", "destination.port": "443", "target": "10.0.1.20", "local-port": "8443", "descr": "live"}
    row.update(over)
    return row


def _fw(respx_mock, forwards=(), binats=()):
    _mock_fw(respx_mock)
    respx_mock.get(f"{FW}/api/firewall/d_nat/searchRule").mock(return_value=httpx.Response(200, json={"rows": [*ANTI_LOCKOUT, *forwards]}))
    respx_mock.get(f"{FW}/api/firewall/one_to_one/searchRule").mock(return_value=httpx.Response(200, json={"rows": list(binats)}))
    respx_mock.post(f"{FW}/api/firewall/d_nat/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "pf-new"}))
    respx_mock.post(f"{FW}/api/firewall/d_nat/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    respx_mock.post(f"{FW}/api/firewall/one_to_one/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "o2o-new"}))
    respx_mock.post(f"{FW}/api/firewall/one_to_one/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))


async def _pf(client, host_id, **over):
    payload = {"description": "Web", "interface": "lan", "protocol": "tcp", "source_net": "any", "destination_net": "any", "destination_port": "443",
               "target": "10.0.1.20", "local_port": "8443", "target_host_ids": [host_id]}
    payload.update(over)
    resp = await client.post("/api/port-forward", json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _o2o(client, host_id, **over):
    payload = {"description": "Mapping", "interface": "lan", "type": "binat", "source_net": "10.0.1.20", "destination_net": "any", "external": "198.51.100.200",
               "target_host_ids": [host_id]}
    payload.update(over)
    resp = await client.post("/api/one-to-one", json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _check(client, kind, rule):
    resp = await client.get(f"/api/{kind}/{rule['id']}/management-check")
    assert resp.status_code == 200, resp.text
    return resp.json()


def _pushed(respx_mock, path):
    return [c for c in respx_mock.calls if c.request.method == "POST" and c.request.url.path.endswith(path)]


# ── Port forwards ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_forward_of_the_web_interface_port_to_another_machine_is_refused_until_acknowledged(client, respx_mock, monkeypatch):
    _fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _pf(client, host["id"])
    hint = await _check(client, "port-forward", rule)
    assert hint["risk"] == "blocks" and any(f["verdict"] == "redirect" for f in hint["hosts"][0]["findings"])
    refused = await client.post(f"/api/port-forward/{rule['id']}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and _pushed(respx_mock, "/d_nat/addRule") == []
    token = (await client.get(f"/api/port-forward/{rule['id']}/preview")).json()["token"]
    ok = await client.post(f"/api/port-forward/{rule['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert ok.status_code == 200 and len(_pushed(respx_mock, "/d_nat/addRule")) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("over", [
    {"destination_port": "8443"},                         # another port
    {"destination_net": "10.9.9.9"},                      # another destination
    {"interface": "wan"},                                 # the admin PC does not arrive on the WAN
    {"protocol": "udp"},                                  # the web interface is TCP
    {"enabled": False},                                   # switched off
    {"source_net": "192.0.2.0/24"},                       # only for sources the admin PC is not in
])
async def test_forwards_that_do_not_touch_the_way_in_do_not_warn(client, respx_mock, monkeypatch, over):
    _fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _pf(client, host["id"], **over)
    body = await _check(client, "port-forward", rule)
    assert body["risk"] == "none", body


@pytest.mark.asyncio
async def test_the_anti_lockout_rows_protect_the_lan_address_of_the_firewall(client, respx_mock, monkeypatch):
    """A forward for "any:443" on the LAN would take every address of the firewall; the generated "no redirect" rows come
    first and keep the LAN address (and so a way in) alive, so only the other addresses are lost."""
    _fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    only_lan_address = await _pf(client, host["id"], destination_net="lanip")
    assert (await _check(client, "port-forward", only_lan_address))["risk"] == "none"
    any_address = await _pf(client, host["id"], description="all", destination_net="any")
    assert (await _check(client, "port-forward", any_address))["risk"] == "blocks"


@pytest.mark.asyncio
async def test_an_earlier_live_exclusion_keeps_the_way_open(client, respx_mock, monkeypatch):
    """A "no redirect" rule the administrator made decides first (the rows are tried in order)."""
    _fw(respx_mock, forwards=[_forward(uuid="pf-no", nordr="1", **{"destination.network": "any", "destination.port": "443"})])
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    assert (await _check(client, "port-forward", await _pf(client, host["id"])))["risk"] == "none"


@pytest.mark.asyncio
async def test_a_firewall_that_cannot_list_its_forwards_is_unclear_not_none(client, respx_mock, monkeypatch):
    _fw(respx_mock)
    respx_mock.get(f"{FW}/api/firewall/d_nat/searchRule").mock(return_value=httpx.Response(500, text="boom"))
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _pf(client, host["id"])
    hint = await _check(client, "port-forward", rule)
    assert hint["risk"] == "unknown" and hint["hosts"][0]["findings"][0]["reason"] == "unreadable_firewall_data"
    assert (await client.post(f"/api/port-forward/{rule['id']}/deploy")).status_code != 409          # a hint, never a stop


@pytest.mark.asyncio
async def test_an_address_the_analysis_cannot_resolve_is_a_hint_not_a_stop(client, respx_mock, monkeypatch):
    _fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _pf(client, host["id"], destination_net="SOME_ALIAS_THE_FIREWALL_DOES_NOT_HAVE")
    assert (await _check(client, "port-forward", rule))["risk"] in ("none", "unknown")
    assert (await client.post(f"/api/port-forward/{rule['id']}/deploy")).status_code != 409


@pytest.mark.asyncio
async def test_the_address_of_an_interface_is_read_as_such(client, respx_mock, monkeypatch):
    """OPNexus writes the WAN address as "wan_address"; the analysis knows it as "wanip" and finds the packets sent to it."""
    _fw(respx_mock)
    _own(monkeypatch, "203.0.113.99")                      # an admin on the WAN side
    host = await _create_host(client, "fw-a", FW)
    rule = await _pf(client, host["id"], interface="wan", destination_net="wan_address")
    assert (await _check(client, "port-forward", rule))["risk"] == "blocks"


@pytest.mark.asyncio
async def test_a_changed_forward_replaces_the_deployed_one_instead_of_adding_to_it(client, respx_mock, monkeypatch):
    from app.database import SessionLocal
    from app.models.port_forward_deployment import PortForwardDeployment
    import uuid
    _fw(respx_mock, forwards=[_forward(uuid="pf-live", **{"destination.port": "443"})])
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _pf(client, host["id"], destination_port="8443")                      # the draft moved the forward away from 443
    async with SessionLocal() as db:
        db.add(PortForwardDeployment(port_forward_id=uuid.UUID(rule["id"]), host_id=uuid.UUID(host["id"]), status="success",
                                     opnsense_port_forward_uuid="pf-live", last_payload={}))
        await db.commit()
    assert (await _check(client, "port-forward", rule))["risk"] == "none"                # live: takes 443; draft: no longer


# ── 1:1 NAT ──────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_mapping_of_the_address_of_the_firewall_is_refused_until_acknowledged(client, respx_mock, monkeypatch):
    _fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _o2o(client, host["id"])                                                  # external = the address OPNexus uses
    assert (await _check(client, "one-to-one", rule))["risk"] == "blocks"
    refused = await client.post(f"/api/one-to-one/{rule['id']}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and _pushed(respx_mock, "/one_to_one/addRule") == []
    token = (await client.get(f"/api/one-to-one/{rule['id']}/preview")).json()["token"]
    ok = await client.post(f"/api/one-to-one/{rule['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert ok.status_code == 200 and len(_pushed(respx_mock, "/one_to_one/addRule")) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("over", [
    {"external": "198.51.100.77"},                         # another address
    {"type": "nat"},                                       # translates what leaves the firewall only
    {"interface": "wan"},                                  # not where the admin PC arrives
    {"destination_net": "192.0.2.0/24"},                   # only for peers the admin PC is not in
    {"enabled": False},
])
async def test_mappings_that_do_not_touch_the_way_in_do_not_warn(client, respx_mock, monkeypatch, over):
    _fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _o2o(client, host["id"], **over)
    assert (await _check(client, "one-to-one", rule))["risk"] == "none"


@pytest.mark.asyncio
async def test_a_firewall_that_cannot_list_its_mappings_does_not_stop_a_deploy(client, respx_mock, monkeypatch):
    _fw(respx_mock)
    respx_mock.get(f"{FW}/api/firewall/one_to_one/searchRule").mock(return_value=httpx.Response(500, text="boom"))
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _o2o(client, host["id"])
    hint = await _check(client, "one-to-one", rule)
    assert hint["risk"] == "unknown" and hint["hosts"][0]["findings"][0]["reason"] == "unreadable_firewall_data"   # review L3: not "none"
    assert (await client.post(f"/api/one-to-one/{rule['id']}/deploy")).status_code != 409


@pytest.mark.asyncio
async def test_the_nat_checks_write_nothing(client, respx_mock, monkeypatch):
    _fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    await _check(client, "port-forward", await _pf(client, host["id"]))
    await _check(client, "one-to-one", await _o2o(client, host["id"]))
    assert all(c.request.method == "GET" or c.request.url.path.endswith("findReferences") for c in respx_mock.calls)
