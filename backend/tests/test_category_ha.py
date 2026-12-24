"""Categories and the HA config sync (1.47, B-1a): a node that only receives the item "Firewall Categories" is refused, a pair that syncs rules or aliases
without the categories gets a warning, and after a sync the category is found again by its name. Pattern: test_npt_ha.py."""
import httpx
import pytest

from tests import opnsense_fixtures as fx
from tests.test_categories import _category_payload, _mock_live, _mock_push, _mock_vip
from tests.test_ha_sync_service import A, B, _add, _hasync, _to
from tests.test_rules import _create_host


def _source(categories: bool):
    answer = _to(fx.load("core_hasync_get_source"), B)
    answer["hasync"]["syncitems"]["categories"]["selected"] = 1 if categories else 0
    return answer


async def _pair(client, respx_mock, *, categories: bool):
    """fw-a syncs rules, aliases and NAT (and the categories when ``categories``) to fw-b: fw-b only receives them."""
    a = await _add(client, respx_mock, "fw-a", A)
    b = await _add(client, respx_mock, "fw-b", B)
    _hasync(respx_mock, A, _source(categories))
    _hasync(respx_mock, B, fx.load("core_hasync_get_receiver"))
    for base in (A, B):
        _mock_live(respx_mock, base)
    return a, b


def _by_name(check):
    return {h["host_name"]: h for h in check["hosts"]}


def _codes(entries):
    return {e["code"] for e in entries}


@pytest.mark.asyncio
async def test_a_standalone_firewall_is_never_blocked_by_the_sync_check(client, respx_mock):
    _mock_live(respx_mock, "https://fw1.test")
    host = await _create_host(client, "fw1", "https://fw1.test")
    category_id = (await client.post("/api/categories", json=_category_payload([host["id"]]))).json()["id"]
    check = (await client.get(f"/api/categories/{category_id}/target-check")).json()
    assert check["hosts"][0]["blocks"] == [] and check["hosts"][0]["warnings"] == []


@pytest.mark.asyncio
async def test_a_pure_receiver_is_refused_by_the_deploy(client, respx_mock):
    _, b = await _pair(client, respx_mock, categories=True)
    category_id = (await client.post("/api/categories", json=_category_payload([b]))).json()["id"]
    add, _, _ = _mock_push(respx_mock, B)
    resp = await client.post(f"/api/categories/{category_id}/deploy")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "CATEGORY_HA_SYNC_RECEIVER"
    assert add.call_count == 0


@pytest.mark.asyncio
async def test_the_target_check_blocks_the_receiver_but_not_the_source(client, respx_mock):
    a, b = await _pair(client, respx_mock, categories=True)
    only_b = (await client.post("/api/categories", json=_category_payload([b]))).json()["id"]
    check = _by_name((await client.get(f"/api/categories/{only_b}/target-check")).json())
    assert "category_ha_sync_receiver" in _codes(check["fw-b"]["blocks"])
    only_a = (await client.post("/api/categories", json=_category_payload([a], name="Only A"))).json()["id"]
    check = _by_name((await client.get(f"/api/categories/{only_a}/target-check")).json())
    assert check["fw-a"]["blocks"] == [] and "category_sync_incomplete" not in _codes(check["fw-a"]["warnings"])


@pytest.mark.asyncio
async def test_both_nodes_as_targets_are_allowed(client, respx_mock):
    a, b = await _pair(client, respx_mock, categories=True)
    category_id = (await client.post("/api/categories", json=_category_payload([a, b]))).json()["id"]
    check = _by_name((await client.get(f"/api/categories/{category_id}/target-check")).json())
    assert check["fw-a"]["blocks"] == [] and check["fw-b"]["blocks"] == []


@pytest.mark.asyncio
async def test_a_pair_that_syncs_rules_without_the_categories_gets_a_warning_not_a_block(client, respx_mock):
    a, b = await _pair(client, respx_mock, categories=False)
    category_id = (await client.post("/api/categories", json=_category_payload([a, b]))).json()["id"]
    check = _by_name((await client.get(f"/api/categories/{category_id}/target-check")).json())
    assert check["fw-a"]["blocks"] == [] and check["fw-b"]["blocks"] == []
    incomplete = [w for w in check["fw-a"]["warnings"] if w["code"] == "category_sync_incomplete"]
    assert incomplete and incomplete[0]["params"]["receiver"] == "fw-b" and "Firewall Rules" in incomplete[0]["params"]["items"]
    # deploying is allowed: the categories are not synced, so a pure receiver is a node of its own for them
    _mock_push(respx_mock, A)
    _mock_push(respx_mock, B)
    assert (await client.post(f"/api/categories/{category_id}/deploy")).status_code == 200


@pytest.mark.asyncio
async def test_the_target_check_blocks_a_missing_api_right(client, respx_mock):
    _mock_vip(respx_mock)
    host = await _create_host(client, "fw-lim", "https://fw-lim.test")
    respx_mock.get("https://fw-lim.test/api/firewall/category/search_item").mock(return_value=httpx.Response(403, json={}))
    respx_mock.get("https://fw-lim.test/api/firewall/category/searchItem").mock(return_value=httpx.Response(403, json={}))
    category_id = (await client.post("/api/categories", json=_category_payload([host["id"]]))).json()["id"]
    check = (await client.get(f"/api/categories/{category_id}/target-check")).json()
    assert "category_forbidden" in _codes(check["hosts"][0]["blocks"])


@pytest.mark.asyncio
async def test_the_target_check_says_a_same_name_automatic_category_is_taken_over(client, respx_mock):
    _mock_live(respx_mock, "https://fw1.test", rows=[{"uuid": "u1", "name": "Office", "color": "", "auto": "1"}])
    host = await _create_host(client, "fw1", "https://fw1.test")
    category_id = (await client.post("/api/categories", json=_category_payload([host["id"]]))).json()["id"]
    codes = _codes((await client.get(f"/api/categories/{category_id}/target-check")).json()["hosts"][0]["warnings"])
    assert {"category_will_link", "category_was_auto"} <= codes
