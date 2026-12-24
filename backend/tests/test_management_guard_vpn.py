"""R12 G10: a VPN has no way back, so a change to a tunnel that carries the management traffic (a management source lies on
the far side of it) or whose answer cannot be told is refused until acknowledged."""
import uuid

import httpx
import pytest

from app.database import SessionLocal
from app.models.ipsec_tunnel_deployment import IpsecTunnelDeployment
from app.services import opnsense_client, vpn_management_guard
from app.services.rule_analysis import context as ctx_mod
from tests.test_ipsec import _tunnel_payload as _ipsec
from tests.test_openvpn import _instance_payload as _ovpn
from tests.test_rule_analysis_api import FW, _mock_fw
from tests.test_rules import _create_host
from tests.test_wireguard import _tunnel_payload as _wg

ADMIN_PC = "10.20.30.50"


@pytest.fixture(autouse=True)
def _fresh():
    ctx_mod.clear_cache()
    yield
    ctx_mod.clear_cache()


def _own(monkeypatch, address=ADMIN_PC):
    async def seen_from(host):
        return address
    monkeypatch.setattr(opnsense_client, "own_source_address", seen_from)


def _ipsec_firewall(respx_mock):
    """Whatever the IPsec API is asked, the firewall says yes (the tests are about what happens BEFORE it is asked)."""
    ok = httpx.Response(200, json={"result": "saved", "uuid": "u-1", "status": "ok", "rows": []})
    respx_mock.post(f"{FW}/api/ipsec/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    respx_mock.post(url__regex=rf"{FW}/api/ipsec/[a-z_]+/del[A-Za-z]+/.*").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    respx_mock.post(url__regex=rf"{FW}/api/ipsec/.*").mock(return_value=ok)
    respx_mock.get(url__regex=rf"{FW}/api/ipsec/.*").mock(return_value=ok)


def _calls(respx_mock):
    return [c for c in respx_mock.calls if c.request.method == "POST" and "/api/ipsec/" in c.request.url.path]


async def _ipsec_tunnel(client, host_id, remote="10.20.30.0/24"):
    resp = await client.post("/api/ipsec/tunnels", json=_ipsec([host_id], remote_networks=remote))
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _token(client, kind, tunnel):
    return (await client.get(f"/api/{kind}/{tunnel['id']}/preview")).json()["token"]


def test_the_far_side_networks_are_read_per_kind():
    class T:  # noqa: D401
        pass
    ipsec, wg, ovpn_server, ovpn_client = T(), T(), T(), T()
    ipsec.remote_networks = "10.1.0.0/24, 10.2.0.0/24"
    wg.peer_allowed_ips = "10.9.0.2/32,192.168.5.0/24"
    ovpn_server.role, ovpn_server.server_network = "server", "10.8.0.0/24"
    ovpn_client.role, ovpn_client.server_network = "client", "10.8.0.0/24"
    assert vpn_management_guard.far_side_networks("ipsec", ipsec) == ["10.1.0.0/24", "10.2.0.0/24"]
    assert vpn_management_guard.far_side_networks("wireguard", wg) == ["10.9.0.2/32", "192.168.5.0/24"]
    assert vpn_management_guard.far_side_networks("openvpn", ovpn_server) == ["10.8.0.0/24"]
    assert vpn_management_guard.far_side_networks("openvpn", ovpn_client) == []            # a client holds no pool of its own


@pytest.mark.asyncio
async def test_a_tunnel_whose_far_side_holds_the_admin_pc_is_refused_until_acknowledged(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _ipsec_firewall(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    tunnel = await _ipsec_tunnel(client, host["id"])
    hint = (await client.get(f"/api/ipsec/tunnels/{tunnel['id']}/management-check")).json()
    assert hint["risk"] == "blocks" and hint["hosts"][0]["findings"][0]["network"] == "10.20.30.0/24"
    token = await _token(client, "ipsec/tunnels", tunnel)
    refused = await client.post(f"/api/ipsec/tunnels/{tunnel['id']}/deploy", json={"preview_token": token})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and _calls(respx_mock) == []
    again = await client.post(f"/api/ipsec/tunnels/{tunnel['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert again.status_code == 200 and len(_calls(respx_mock)) > 0                          # acknowledged: it goes through to the firewall


@pytest.mark.asyncio
async def test_a_tunnel_that_does_not_carry_the_management_traffic_is_not_held_back(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _ipsec_firewall(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    tunnel = await _ipsec_tunnel(client, host["id"], remote="192.0.2.0/24")
    assert (await client.get(f"/api/ipsec/tunnels/{tunnel['id']}/management-check")).json()["risk"] == "none"
    went_through = await client.post(f"/api/ipsec/tunnels/{tunnel['id']}/deploy", json={"preview_token": await _token(client, "ipsec/tunnels", tunnel)})
    assert went_through.status_code == 200 and len(_calls(respx_mock)) > 0                   # no acknowledgement needed


@pytest.mark.asyncio
async def test_a_configured_management_source_on_the_far_side_counts_too(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch, "203.0.113.200")                                             # OPNexus itself arrives elsewhere
    assert (await client.put("/api/settings/governance", json={"cleanup_management_sources": ["10.20.30.0/24"]})).status_code == 200
    host = await _create_host(client, "fw-a", FW)
    tunnel = await _ipsec_tunnel(client, host["id"])
    findings = (await client.get(f"/api/ipsec/tunnels/{tunnel['id']}/management-check")).json()["hosts"][0]["findings"]
    assert [f["who"] for f in findings] == ["admin"]


@pytest.mark.asyncio
async def test_an_unknown_own_address_is_unclear_even_with_a_management_source_configured(client, respx_mock, monkeypatch):
    """Review L2: a VPN has no way back, so the path of OPNexus itself that could not be tested must not read as "none"."""
    _mock_fw(respx_mock)
    _own(monkeypatch, None)
    assert (await client.put("/api/settings/governance", json={"cleanup_management_sources": ["198.51.100.0/24"]})).status_code == 200
    host = await _create_host(client, "fw-a", FW)
    tunnel = await _ipsec_tunnel(client, host["id"], remote="192.0.2.0/24")
    hint = (await client.get(f"/api/ipsec/tunnels/{tunnel['id']}/management-check")).json()["hosts"][0]
    assert hint["risk"] == "unknown" and hint["findings"][0]["reason"] == "own_address_unknown"


@pytest.mark.asyncio
async def test_a_name_instead_of_a_network_is_unclear_and_unclear_needs_the_acknowledgement_too(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    tunnel = await _ipsec_tunnel(client, host["id"], remote="{{BRANCH_NETS}}")
    hint = (await client.get(f"/api/ipsec/tunnels/{tunnel['id']}/management-check")).json()
    assert hint["risk"] == "unknown" and hint["hosts"][0]["findings"][0]["reason"] == "unreadable_network"
    refused = await client.post(f"/api/ipsec/tunnels/{tunnel['id']}/deploy", json={"preview_token": await _token(client, "ipsec/tunnels", tunnel)})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"


@pytest.mark.asyncio
async def test_an_unknown_own_address_without_a_management_source_is_unclear(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch, None)
    host = await _create_host(client, "fw-a", FW)
    tunnel = await _ipsec_tunnel(client, host["id"], remote="192.0.2.0/24")
    assert (await client.get(f"/api/ipsec/tunnels/{tunnel['id']}/management-check")).json()["risk"] == "unknown"


@pytest.mark.asyncio
async def test_a_firewall_that_cannot_be_asked_does_not_stop_a_change(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-a", "https://fw-a.test")
    tunnel = await _ipsec_tunnel(client, host["id"])
    assert (await client.get(f"/api/ipsec/tunnels/{tunnel['id']}/management-check")).json()["hosts"][0]["status"] == "unavailable"


@pytest.mark.asyncio
async def test_deleting_a_tunnel_that_carries_the_way_in_asks_too(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _ipsec_firewall(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    tunnel = await _ipsec_tunnel(client, host["id"])
    async with SessionLocal() as db:
        db.add(IpsecTunnelDeployment(tunnel_id=uuid.UUID(tunnel["id"]), host_id=uuid.UUID(host["id"]), status="success", opnsense_connection_uuid="c-1", last_payload={}))
        await db.commit()
    refused = await client.delete(f"/api/ipsec/tunnels/{tunnel['id']}")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and _calls(respx_mock) == []
    assert (await client.get("/api/ipsec/tunnels")).json()[0]["id"] == tunnel["id"]
    done = await client.delete(f"/api/ipsec/tunnels/{tunnel['id']}", params={"acknowledge_management_risk": "true"})
    assert done.status_code == 204, done.text


@pytest.mark.asyncio
async def test_a_tunnel_nobody_deployed_is_deleted_without_a_question(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    tunnel = await _ipsec_tunnel(client, host["id"])
    assert (await client.delete(f"/api/ipsec/tunnels/{tunnel['id']}")).status_code == 204


@pytest.mark.asyncio
async def test_wireguard_and_openvpn_ask_the_same_question(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    wg = await client.post("/api/wireguard/tunnels", json=_wg([host["id"]], peer_allowed_ips="10.20.30.0/24"))
    assert wg.status_code == 201, wg.text
    assert (await client.get(f"/api/wireguard/tunnels/{wg.json()['id']}/management-check")).json()["risk"] == "blocks"
    refused = await client.post(f"/api/wireguard/tunnels/{wg.json()['id']}/deploy", json={"preview_token": await _token(client, "wireguard/tunnels", wg.json())})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"
    ov = await client.post("/api/openvpn/instances", json=_ovpn([host["id"]], server_network="10.20.30.0/24"))
    assert ov.status_code == 201, ov.text
    assert (await client.get(f"/api/openvpn/instances/{ov.json()['id']}/management-check")).json()["risk"] == "blocks"
    harmless = await client.post("/api/openvpn/instances", json=_ovpn([host["id"]], description="other", server_network="10.8.0.0/24"))
    assert (await client.get(f"/api/openvpn/instances/{harmless.json()['id']}/management-check")).json()["risk"] == "none"
