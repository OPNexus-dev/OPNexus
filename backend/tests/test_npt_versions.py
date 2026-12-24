"""NPTv6 across OPNsense versions (1.47, B-6, S0 result): searchRule has 6 columns on 24.1-25.7 and 8 columns (with interface and log) from 25.7.x/26.1."""
import httpx
import pytest
from httpx import AsyncClient

from tests.test_rules import _create_host

INTERNAL = "fd00:1234:5678::/48"
EXTERNAL = "2001:db8:abcd::/48"


@pytest.mark.asyncio
async def test_a_full_search_row_is_used_as_it_is_without_asking_for_each_rule(client: AsyncClient, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get("https://fw1.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [
        {"uuid": "u1", "enabled": "1", "interface": "wan", "log": "0", "source_net": INTERNAL, "destination_net": EXTERNAL, "trackif": "", "description": "x"}]}))
    get_rule = respx_mock.get(url__regex=r".*/firewall/npt/getRule/.*").mock(return_value=httpx.Response(500))
    resp = await client.get(f"/api/npt/hosts/{host['id']}/live")
    assert resp.status_code == 200, resp.text
    assert resp.json()["rules"][0]["interface"] == "wan"
    assert get_rule.call_count == 0


@pytest.mark.asyncio
async def test_a_firewall_without_nptv6_is_reported_not_crashed(client: AsyncClient, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get("https://fw1.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(404, json={}))
    resp = await client.get(f"/api/npt/hosts/{host['id']}/live")
    assert resp.status_code in (404, 502), resp.text
