"""Categories as a central object (1.47, B-1a): create, edit, name rules, deploy, confirm, take-over of an existing category, delete, preview.
Pattern: tests/test_npt.py. A category is identified by its name, not by a UUID (that differs on every firewall)."""
import json

import httpx
import pytest
from httpx import AsyncClient

from tests.test_rules import _create_host

BASE = "https://fw1.test"


def _category_payload(target_host_ids: list[str], **overrides) -> dict:
    payload = {"name": "Office", "color": "3366ff", "target_host_ids": target_host_ids}
    payload.update(overrides)
    return payload


def _mock_live(respx_mock, base_url: str, rows: list | None = None):
    """What a deploy reads before it writes: the category list of the firewall (take over instead of overwrite); and the VIP state a new host reads."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(f"{base_url}/api/firewall/category/search_item").mock(return_value=httpx.Response(200, json={"rows": rows or []}))
    # a delete asks the firewall whether any rule still carries the category (fix A, finding 3); by default none does
    respx_mock.get(f"{base_url}/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={"rows": []}))


def _mock_vip(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


def _mock_push(respx_mock, base_url: str, uuid_: str = "cat-uuid-1"):
    add = respx_mock.post(f"{base_url}/api/firewall/category/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": uuid_}))
    set_ = respx_mock.post(f"{base_url}/api/firewall/category/setItem/{uuid_}").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    delete = respx_mock.post(f"{base_url}/api/firewall/category/delItem/{uuid_}").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    return add, set_, delete


async def _create(client: AsyncClient, respx_mock, **overrides):
    _mock_live(respx_mock, BASE)
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/categories", json=_category_payload([host["id"]], **overrides))
    return host, resp


@pytest.mark.asyncio
async def test_create_category(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["name"] == "Office" and body["color"] == "3366ff"
    assert body["target_host_ids"] == [host["id"]] and body["deployments"] == [] and body["workflow_state"] == "draft"
    assert (await client.get("/api/categories")).json()[0]["id"] == body["id"]


@pytest.mark.asyncio
@pytest.mark.parametrize("overrides", [
    {"name": "   "}, {"name": "a,b"}, {"name": "x" * 65}, {"color": "12345"}, {"color": "gggggg"},
])
async def test_name_and_colour_rules(client: AsyncClient, respx_mock, overrides):
    _, resp = await _create(client, respx_mock, **overrides)
    assert resp.status_code == 422, resp.text


@pytest.mark.asyncio
@pytest.mark.parametrize("sent, stored", [("#3b82f6", "3b82f6"), ("#3B82F6", "3b82f6"), ("  #3b82f6 ", "3b82f6"), ("3B82F6", "3b82f6"), ("#", "")])
async def test_a_colour_with_the_hash_sign_is_accepted_and_stored_without_it(client: AsyncClient, respx_mock, sent, stored):
    """Live finding 4: the colour picker and the OPNsense GUI write '#3b82f6'; it is stored the way OPNsense stores it (no '#')."""
    _, resp = await _create(client, respx_mock, color=sent)
    assert resp.status_code == 201, resp.text
    assert resp.json()["color"] == stored


@pytest.mark.asyncio
@pytest.mark.parametrize("sent", ["#3b82f6ab", "3b82f6a", "zzzzzz", "#zzzzzz", "12345", "##3b82f6", "red"])
async def test_a_wrong_colour_gets_the_hint_with_an_example_not_a_length_message(client: AsyncClient, respx_mock, sent):
    _, resp = await _create(client, respx_mock, color=sent)
    assert resp.status_code == 422, resp.text
    assert "at most 6 characters" not in resp.text, "the length limit must not come before the hint"
    assert "example: 3b82f6" in resp.text


@pytest.mark.asyncio
async def test_the_hash_sign_is_also_accepted_when_editing(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    category = resp.json()
    edited = await client.put(f"/api/categories/{category['id']}", json=_category_payload([host["id"]], color="#ABCDEF", expected_updated_at=category["updated_at"]))
    assert edited.status_code == 200 and edited.json()["color"] == "abcdef"


@pytest.mark.asyncio
async def test_colour_may_be_empty_and_is_stored_in_lower_case(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock, color="")
    assert resp.status_code == 201 and resp.json()["color"] == ""
    resp = await client.post("/api/categories", json=_category_payload([host["id"]], name="Other", color="AABBCC"))
    assert resp.status_code == 201 and resp.json()["color"] == "aabbcc"


@pytest.mark.asyncio
async def test_names_are_unique_without_regard_to_case(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    assert resp.status_code == 201
    again = await client.post("/api/categories", json=_category_payload([host["id"]], name="OFFICE"))
    assert again.status_code == 409 and again.json()["detail"]["code"] == "CATEGORY_NAME_EXISTS"


@pytest.mark.asyncio
async def test_edit_writes_revisions_and_a_stale_editor_is_refused(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    category = resp.json()
    edited = await client.put(f"/api/categories/{category['id']}", json=_category_payload([host["id"]], color="ff0000", expected_updated_at=category["updated_at"]))
    assert edited.status_code == 200, edited.text
    assert edited.json()["color"] == "ff0000"
    history = (await client.get(f"/api/categories/{category['id']}/revisions")).json()
    assert len(history) == 2 and history[1]["snapshot"]["color"] == "3366ff"
    stale = await client.put(f"/api/categories/{category['id']}", json=_category_payload([host["id"]], expected_updated_at=category["updated_at"]))
    assert stale.status_code == 409


@pytest.mark.asyncio
async def test_edit_cannot_take_the_name_of_another_category(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    other = (await client.post("/api/categories", json=_category_payload([host["id"]], name="Guests"))).json()
    clash = await client.put(f"/api/categories/{other['id']}", json=_category_payload([host["id"]], name="office", expected_updated_at=other["updated_at"]))
    assert clash.status_code == 409 and clash.json()["detail"]["code"] == "CATEGORY_NAME_EXISTS"


@pytest.mark.asyncio
async def test_unknown_category_is_404_with_its_own_code(client: AsyncClient):
    resp = await client.get("/api/categories/00000000-0000-0000-0000-000000000001/preview")
    assert resp.status_code == 404 and resp.json()["detail"]["code"] == "CATEGORY_NOT_FOUND"


@pytest.mark.asyncio
async def test_deploy_sends_name_colour_and_auto_zero_then_confirm(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    category_id = resp.json()["id"]
    add, _, _ = _mock_push(respx_mock, BASE)
    deployed = await client.post(f"/api/categories/{category_id}/deploy")
    assert deployed.status_code == 200, deployed.text
    dep = deployed.json()["deployments"][0]
    assert dep["status"] == "pending" and dep["revert_deadline"] is not None
    assert json.loads(add.calls.last.request.content) == {"category": {"name": "Office", "color": "3366ff", "auto": "0"}}
    assert not any(c.request.url.path.endswith("/apply") for c in respx_mock.calls)         # a category needs no apply
    confirmed = await client.post(f"/api/categories/{category_id}/confirm")
    assert confirmed.json()["deployments"][0]["status"] == "success"


@pytest.mark.asyncio
async def test_second_deploy_after_an_edit_sets_the_same_firewall_category(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    category = resp.json()
    add, set_, _ = _mock_push(respx_mock, BASE)
    assert (await client.post(f"/api/categories/{category['id']}/deploy")).status_code == 200
    assert (await client.post(f"/api/categories/{category['id']}/confirm")).status_code == 200
    _mock_live(respx_mock, BASE, rows=[{"uuid": "cat-uuid-1", "name": "Office", "color": "3366ff", "auto": "0"}])
    assert (await client.put(f"/api/categories/{category['id']}", json=_category_payload([host["id"]], color="00ff00", expected_updated_at=category["updated_at"]))).status_code == 200
    assert (await client.post(f"/api/categories/{category['id']}/deploy")).status_code == 200
    assert add.call_count == 1 and set_.call_count == 1
    assert json.loads(set_.calls.last.request.content)["category"]["color"] == "00ff00"


@pytest.mark.asyncio
async def test_a_category_without_targets_cannot_be_deployed(client: AsyncClient, respx_mock):
    _mock_live(respx_mock, BASE)
    resp = await client.post("/api/categories", json=_category_payload([]))
    assert resp.status_code == 201
    deployed = await client.post(f"/api/categories/{resp.json()['id']}/deploy")
    assert deployed.status_code in (400, 409, 422), deployed.text


@pytest.mark.asyncio
async def test_mixed_host_failure(client: AsyncClient, respx_mock):
    _mock_live(respx_mock, "https://fw-ok.test")
    _mock_live(respx_mock, "https://fw-down.test")
    ok = await _create_host(client, "fw-ok", "https://fw-ok.test")
    down = await _create_host(client, "fw-down", "https://fw-down.test")
    category_id = (await client.post("/api/categories", json=_category_payload([ok["id"], down["id"]]))).json()["id"]
    _mock_push(respx_mock, "https://fw-ok.test")
    respx_mock.post("https://fw-down.test/api/firewall/category/addItem").mock(side_effect=httpx.ConnectError("connection refused"))
    resp = await client.post(f"/api/categories/{category_id}/deploy")
    assert resp.status_code == 200, resp.text
    states = {d["host_id"]: d for d in resp.json()["deployments"]}
    assert states[ok["id"]]["status"] == "pending"
    assert states[down["id"]]["status"] == "error" and states[down["id"]]["message"]


@pytest.mark.asyncio
async def test_delete_removes_a_category_opnexus_made_from_the_firewall(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    category_id = resp.json()["id"]
    _, _, delete = _mock_push(respx_mock, BASE)
    assert (await client.post(f"/api/categories/{category_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/categories/{category_id}/confirm")).status_code == 200
    _mock_live(respx_mock, BASE, rows=[{"uuid": "cat-uuid-1", "name": "Office", "color": "3366ff", "auto": "0"}])
    assert (await client.delete(f"/api/categories/{category_id}")).status_code == 204
    assert (await client.get("/api/categories")).json() == []
    assert delete.call_count == 1


@pytest.mark.asyncio
async def test_delete_of_a_draft(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock)
    assert (await client.delete(f"/api/categories/{resp.json()['id']}")).status_code == 204


@pytest.mark.asyncio
async def test_deleting_while_the_deployment_is_open_is_refused(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock)
    _mock_push(respx_mock, BASE)
    await client.post(f"/api/categories/{resp.json()['id']}/deploy")
    assert (await client.delete(f"/api/categories/{resp.json()['id']}")).status_code == 409


@pytest.mark.asyncio
async def test_a_firewall_that_refuses_the_delete_keeps_the_category(client: AsyncClient, respx_mock):
    """The firewall refuses to delete a category a rule still uses: the central category stays, the deployment shows the error."""
    host, resp = await _create(client, respx_mock)
    category_id = resp.json()["id"]
    _, _, delete = _mock_push(respx_mock, BASE)
    await client.post(f"/api/categories/{category_id}/deploy")
    await client.post(f"/api/categories/{category_id}/confirm")
    _mock_live(respx_mock, BASE, rows=[{"uuid": "cat-uuid-1", "name": "Office", "color": "3366ff", "auto": "0"}])
    delete.mock(return_value=httpx.Response(200, json={"result": "failed", "errorMessage": "Cannot delete a category which is still in use"}))
    refused = await client.delete(f"/api/categories/{category_id}")
    assert refused.status_code == 502, refused.text
    assert (await client.get("/api/categories")).json()[0]["id"] == category_id


@pytest.mark.asyncio
async def test_preview_has_a_token_hosts_and_changes(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    plan = (await client.get(f"/api/categories/{resp.json()['id']}/preview")).json()
    assert plan["token"] and plan["hosts"][0]["host_id"] == host["id"] and plan["hosts"][0]["action"] == "create"


@pytest.mark.asyncio
async def test_the_token_changes_with_the_content(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    category = resp.json()
    before = (await client.get(f"/api/categories/{category['id']}/preview")).json()["token"]
    await client.put(f"/api/categories/{category['id']}", json=_category_payload([host["id"]], color="000000", expected_updated_at=category["updated_at"]))
    assert (await client.get(f"/api/categories/{category['id']}/preview")).json()["token"] != before


@pytest.mark.asyncio
async def test_usage_is_empty_until_rules_carry_the_category(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock)
    body = (await client.get(f"/api/categories/{resp.json()['id']}/usage")).json()
    assert body["total"] == 0 and body["items"] == []


@pytest.mark.asyncio
async def test_live_list(client: AsyncClient, respx_mock):
    _mock_vip(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    _mock_live(respx_mock, BASE, rows=[{"uuid": "u1", "name": "Office", "color": "#3366FF", "auto": "0", "used": 2}, {"uuid": "", "name": "broken"}])
    rows = (await client.get(f"/api/categories/hosts/{host['id']}/live")).json()["categories"]
    assert rows == [{"uuid": "u1", "name": "Office", "color": "3366ff", "auto": False}]


@pytest.mark.asyncio
async def test_the_list_falls_back_to_the_camel_case_path(client: AsyncClient, respx_mock):
    _mock_vip(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    respx_mock.get(f"{BASE}/api/firewall/category/search_item").mock(return_value=httpx.Response(404, json={}))
    respx_mock.get(f"{BASE}/api/firewall/category/searchItem").mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "u2", "name": "Guests", "color": "", "auto": "0"}]}))
    rows = (await client.get(f"/api/categories/hosts/{host['id']}/live")).json()["categories"]
    assert [r["name"] for r in rows] == ["Guests"]


# ── deleting on several firewalls is all or nothing (fix A, finding 3) ────────────────────────────────────────────

BASE_A, BASE_B = "https://fw-a.test", "https://fw-b.test"
IN_USE_BODY = {"errorMessage": "Filter - hand-rule edited {Filter.rules.rule.11111111-2222-3333-4444-555555555555}\n",
               "errorTitle": "Item categories.category {Office} in use by:", "errorLevel": "error"}


def _rules_route(respx_mock, base_url: str):
    return respx_mock.get(f"{base_url}/api/firewall/filter/searchRule")


async def _deployed_on_two_firewalls(client, respx_mock):
    """Office is rolled out and confirmed on fw-A (uuid cat-a) and fw-B (uuid cat-b); both firewalls list it afterwards."""
    hosts = []
    for name, base in (("fw-A", BASE_A), ("fw-B", BASE_B)):
        _mock_live(respx_mock, base)
        hosts.append(await _create_host(client, name, base))
    category_id = (await client.post("/api/categories", json=_category_payload([h["id"] for h in hosts]))).json()["id"]
    deletes = {}
    for base, uuid_ in ((BASE_A, "cat-a"), (BASE_B, "cat-b")):
        deletes[base] = _mock_push(respx_mock, base, uuid_=uuid_)[2]
    assert (await client.post(f"/api/categories/{category_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/categories/{category_id}/confirm")).status_code == 200
    for base, uuid_ in ((BASE_A, "cat-a"), (BASE_B, "cat-b")):
        _mock_live(respx_mock, base, rows=[{"uuid": uuid_, "name": "Office", "color": "3366ff", "auto": "0"}])
    return hosts, category_id, deletes


@pytest.mark.asyncio
async def test_a_category_used_on_one_firewall_is_deleted_on_none(client: AsyncClient, respx_mock):
    hosts, category_id, deletes = await _deployed_on_two_firewalls(client, respx_mock)
    _rules_route(respx_mock, BASE_B).mock(return_value=httpx.Response(200, json={"rows": [
        {"uuid": "r1", "description": "hand-rule", "categories": "cat-b", "%categories": "Office"},
        {"uuid": "r2", "description": "other", "categories": "x-uuid,cat-b", "%categories": "Other,Office"},
        {"uuid": "r3", "description": "unrelated", "categories": "x-uuid", "%categories": "Other"},
        {"uuid": "r4", "description": "no categories at all"}]}))
    refused = await client.delete(f"/api/categories/{category_id}")
    assert refused.status_code == 409, refused.text
    detail = refused.json()["detail"]
    assert detail["code"] == "CATEGORY_IN_USE_ON_HOST" and detail["params"]["host"] == "fw-B" and detail["params"]["count"] == 2
    assert all(route.call_count == 0 for route in deletes.values()), "not one delete was sent, also not to fw-A"
    shown = (await client.get("/api/categories")).json()[0]
    assert sorted(d["status"] for d in shown["deployments"]) == ["success", "success"]


@pytest.mark.asyncio
async def test_the_rule_of_another_firewall_with_the_same_uuid_does_not_count(client: AsyncClient, respx_mock):
    """The UUID of a category is different on every firewall: only the UUID of THIS firewall's category counts."""
    _, category_id, deletes = await _deployed_on_two_firewalls(client, respx_mock)
    _rules_route(respx_mock, BASE_A).mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "r1", "description": "uses the one of fw-B", "categories": "cat-b"}]}))
    assert (await client.delete(f"/api/categories/{category_id}")).status_code == 204
    assert all(route.call_count == 1 for route in deletes.values())


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    httpx.Response(500, json={"errorMessage": "Unexpected error"}), httpx.Response(200, json={"status": "ok"}), httpx.Response(200, json={"rows": "none"}),
    httpx.ConnectError("refused")])
async def test_when_the_use_cannot_be_determined_nothing_is_deleted(client: AsyncClient, respx_mock, answer):
    _, category_id, deletes = await _deployed_on_two_firewalls(client, respx_mock)
    route = _rules_route(respx_mock, BASE_B)
    route.mock(side_effect=answer) if isinstance(answer, Exception) else route.mock(return_value=answer)
    refused = await client.delete(f"/api/categories/{category_id}")
    assert refused.status_code == 502, refused.text
    detail = refused.json()["detail"]
    assert detail["code"] == "CATEGORY_USE_CHECK_FAILED" and detail["params"]["host"] == "fw-B"
    assert all(route.call_count == 0 for route in deletes.values())
    assert (await client.get("/api/categories")).json()[0]["id"] == category_id


@pytest.mark.asyncio
async def test_a_category_that_was_there_before_is_not_checked_because_it_is_not_deleted(client: AsyncClient, respx_mock):
    """Taken over from a firewall that had it: removing only lets go of it, so a rule using it there is no reason to refuse."""
    _mock_live(respx_mock, BASE_A, rows=[{"uuid": "theirs", "name": "Office", "color": "111111", "auto": "0"}])
    host = await _create_host(client, "fw-A", BASE_A)
    category_id = (await client.post("/api/categories", json=_category_payload([host["id"]]))).json()["id"]
    _, _, delete = _mock_push(respx_mock, BASE_A, uuid_="theirs")
    await client.post(f"/api/categories/{category_id}/deploy")
    await client.post(f"/api/categories/{category_id}/confirm")
    rules = _rules_route(respx_mock, BASE_A).mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "r1", "description": "x", "categories": "theirs"}]}))
    assert (await client.delete(f"/api/categories/{category_id}")).status_code == 204
    assert delete.call_count == 0 and rules.call_count == 0


@pytest.mark.asyncio
async def test_a_refusal_that_comes_in_between_is_a_sentence_and_the_second_try_goes_on(client: AsyncClient, respx_mock):
    """The check said "free", then somebody used the category: fw-B refuses (HTTP 500, as OPNsense does). fw-A is deleted by then; the view shows
    that honestly, and the second delete takes only what is left."""
    hosts, category_id, deletes = await _deployed_on_two_firewalls(client, respx_mock)
    deletes[BASE_B].mock(return_value=httpx.Response(500, json=IN_USE_BODY))
    refused = await client.delete(f"/api/categories/{category_id}")
    assert refused.status_code == 502, refused.text
    detail = refused.json()["detail"]
    assert detail["code"] == "UPSTREAM_REJECTED"
    assert detail["params"]["reason"] == "fw-B: Kategorie wird noch von Regeln benutzt: hand-rule"
    assert "{" not in detail["params"]["reason"]
    shown = (await client.get("/api/categories")).json()[0]
    states = {d["host_name"]: d for d in shown["deployments"]}
    assert set(states) == {"fw-B"} and states["fw-B"]["status"] == "error"
    assert states["fw-B"]["message"] == "Kategorie wird noch von Regeln benutzt: hand-rule"
    assert shown["workflow_state"] == "attention"
    plan = {h["host_name"]: h for h in (await client.get(f"/api/categories/{category_id}/preview")).json()["hosts"]}
    assert plan["fw-A"]["action"] == "create", "fw-A no longer has it, the preview says so"
    # the reason is gone: the second try goes through, fw-A is not asked again
    deletes[BASE_B].mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    calls_a = deletes[BASE_A].call_count
    assert (await client.delete(f"/api/categories/{category_id}")).status_code == 204
    assert deletes[BASE_A].call_count == calls_a and (await client.get("/api/categories")).json() == []


@pytest.mark.asyncio
async def test_the_refusal_of_a_single_firewall_is_the_plain_sentence(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    category_id = resp.json()["id"]
    _, _, delete = _mock_push(respx_mock, BASE)
    await client.post(f"/api/categories/{category_id}/deploy")
    await client.post(f"/api/categories/{category_id}/confirm")
    _mock_live(respx_mock, BASE, rows=[{"uuid": "cat-uuid-1", "name": "Office", "color": "3366ff", "auto": "0"}])
    delete.mock(return_value=httpx.Response(500, json=dict(IN_USE_BODY, errorMessage="\n".join(
        f"Filter - rule {i} edited {{Filter.rules.rule.11111111-2222-3333-4444-5555555555{i:02d}}}" for i in range(5)))))
    refused = await client.delete(f"/api/categories/{category_id}")
    assert refused.status_code == 502
    assert refused.json()["detail"]["params"]["reason"] == "Kategorie wird noch von Regeln benutzt: rule 0, rule 1, rule 2 und weitere"
