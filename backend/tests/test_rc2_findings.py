"""Findings of the second lab acceptance of 1.48: the colour of a category that a take-over does not find in the alias row (R1) and the refusal of a variable
that is a fixed address, shown in the preview already (R4). Against mocked firewalls."""
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.category import CategoryDeployment, FirewallCategory
from app.services import baseline_map
from app.services.category_deploy_service import sweep_expired_category_deployments
from tests.test_hierarchy_variables import _preview, _values, _world
from tests.test_hierarchy_variables import _writes as _rule_writes
from tests.test_object_adopt import API, _host, _search, _writes, alias_row
from tests.test_rule_inet46 import _variable_rule

RED = {"uuid": "cat-red", "name": "Red", "color": "ff0000", "auto": "0"}


def _red_alias(name="Tagged", **over):
    """An alias search row as OPNsense 26.7 answers it: the category by UUID and name, no colour."""
    return alias_row(name, categories="cat-red", **{"%categories": "Red"}, **over)


def _categories(respx_mock, rows=None):
    answer = httpx.Response(200, json={"rows": rows}) if rows is not None else httpx.Response(403, json={"message": "Forbidden"})
    for path in ("category/search_item", "category/searchItem"):
        respx_mock.get(f"{API}/{path}").mock(return_value=answer)


def _category_writes(respx_mock) -> list[dict]:
    respx_mock.post(url__regex=rf"{API}/category/setItem/.*").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    return respx_mock


def _sent(respx_mock) -> list[dict]:
    return [json.loads(c.request.content)["category"] for c in respx_mock.calls if "/category/setItem/" in str(c.request.url)]


async def _central() -> tuple[list, list]:
    async with SessionLocal() as db:
        return (await db.scalars(select(FirewallCategory))).all(), (await db.scalars(select(CategoryDeployment))).all()


async def _adopt_alias(client, host_id, name="Tagged", **body):
    return await client.post("/api/aliases/adopt", json={"host_id": host_id, "uuid": f"uuid-{name}", **body})


async def _edit_category(client, category_id, **over):
    current = next(c for c in (await client.get("/api/categories")).json() if c["id"] == str(category_id))
    body = {"name": current["name"], "color": current["color"], "target_host_ids": current["target_host_ids"],
            "expected_updated_at": current["updated_at"], **over}
    resp = await client.put(f"/api/categories/{category_id}", json=body)
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_a_taken_over_alias_category_has_the_colour_of_the_firewall(client, respx_mock):
    host_id = await _host(client, respx_mock)
    _search(respx_mock, "alias/searchItem", [_red_alias()])
    _categories(respx_mock, [RED])
    assert (await _adopt_alias(client, host_id)).status_code == 201
    (category,), (deployment,) = await _central()
    assert category.color == "ff0000" and deployment.last_payload["color"] == "ff0000"
    preview = (await client.get(f"/api/categories/{category.id}/preview")).json()
    assert [h["action"] for h in preview["hosts"]] == ["unchanged"] and _writes(respx_mock) == []
    _category_writes(respx_mock)
    await _edit_category(client, category.id, name="Crimson")
    assert (await client.post(f"/api/categories/{category.id}/deploy")).status_code == 200
    assert _sent(respx_mock)[-1] == {"name": "Crimson", "color": "ff0000", "auto": "0"}
    await client.post(f"/api/categories/{category.id}/confirm")
    await _edit_category(client, category.id, color="")          # cleared on purpose: that is still sent
    assert (await client.post(f"/api/categories/{category.id}/deploy")).status_code == 200
    assert _sent(respx_mock)[-1]["color"] == ""


@pytest.mark.asyncio
async def test_a_category_list_that_cannot_be_read_keeps_the_categories(client, respx_mock):
    host_id = await _host(client, respx_mock)
    _search(respx_mock, "alias/searchItem", [_red_alias()])
    _categories(respx_mock, None)
    resp = await _adopt_alias(client, host_id)
    assert resp.status_code == 201, resp.text
    assert resp.json()["categories_managed"] is False      # they stay as they are on the firewall
    assert await _central() == ([], [])


@pytest.mark.asyncio
@pytest.mark.parametrize("readable", [True, False])
async def test_a_link_records_the_colour_the_firewall_has_or_nothing(client, respx_mock, readable):
    host_id = await _host(client, respx_mock)
    category = (await client.post("/api/categories", json={"name": "Red", "color": "00ff00", "target_host_ids": [host_id]})).json()
    alias = (await client.post("/api/aliases", json={"name": "Tagged", "type": "host", "content": "10.9.9.1\n10.9.9.2", "description": "Tagged desc",
                                                     "target_host_ids": [host_id], "category_ids": [category["id"]]})).json()
    _search(respx_mock, "alias/searchItem", [_red_alias()])
    _categories(respx_mock, [RED] if readable else None)
    resp = await _adopt_alias(client, host_id, link_to=alias["id"])
    assert resp.status_code == 201, resp.text
    _, deployments = await _central()
    # unreadable: the category is not recorded on the firewall (its rollout reads the colour then), never with an empty colour
    assert [d.last_payload["color"] for d in deployments] == (["ff0000"] if readable else [])
    assert _writes(respx_mock) == []


@pytest.mark.asyncio
async def test_a_link_that_has_to_choose_categories_is_refused_without_the_colour(client, respx_mock):
    host_id = await _host(client, respx_mock)
    alias = (await client.post("/api/aliases", json={"name": "Tagged", "type": "host", "content": "10.9.9.1\n10.9.9.2", "description": "Tagged desc",
                                                     "target_host_ids": [host_id], "category_ids": []})).json()
    _search(respx_mock, "alias/searchItem", [_red_alias()])
    _categories(respx_mock, None)
    resp = await _adopt_alias(client, host_id, link_to=alias["id"], categories_from="firewall")
    assert resp.status_code == 409 and "categories_unreadable" in resp.json()["detail"]["params"]["reasons"], resp.text
    assert await _central() == ([], [])


async def _legacy_row(client, respx_mock):
    """What 1.47 stored when it took over an alias: the central category and the record of the firewall without a colour; the firewall shows red."""
    host_id = await _host(client, respx_mock)
    _search(respx_mock, "alias/searchItem", [_red_alias()])
    _categories(respx_mock, [RED])
    assert (await _adopt_alias(client, host_id)).status_code == 201
    async with SessionLocal() as db:
        category = (await db.scalars(select(FirewallCategory))).one()
        deployment = (await db.scalars(select(CategoryDeployment))).one()
        category.color = ""
        deployment.last_payload = {**deployment.last_payload, "color": ""}
        await db.commit()
    _category_writes(respx_mock)
    return category.id


async def _roll_out(client, category_id):
    assert (await client.post(f"/api/categories/{category_id}/deploy")).status_code == 200


async def _let_it_revert():
    async with SessionLocal() as db:
        deployment = (await db.scalars(select(CategoryDeployment))).one()
        deployment.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()
        await sweep_expired_category_deployments(db)


@pytest.mark.asyncio
async def test_a_colour_that_was_never_recorded_survives_a_revert_and_the_next_rollout(client, respx_mock):
    category_id = await _legacy_row(client, respx_mock)
    await _edit_category(client, category_id, name="Crimson")
    await _roll_out(client, category_id)
    assert _sent(respx_mock) == [{"name": "Crimson", "auto": "0"}]
    await _let_it_revert()
    assert _sent(respx_mock)[-1] == {"name": "Red", "auto": "0"}
    assert (await _central())[1][0].last_payload["color"] == ""      # nothing was posted, so nothing counts as recorded
    await _roll_out(client, category_id)
    assert _sent(respx_mock)[-1] == {"name": "Crimson", "auto": "0"}


@pytest.mark.asyncio
async def test_a_colour_posted_over_an_unrecorded_one_is_taken_back(client, respx_mock):
    category_id = await _legacy_row(client, respx_mock)
    await _edit_category(client, category_id, color="00ff00")
    await _roll_out(client, category_id)
    await _let_it_revert()
    assert _sent(respx_mock)[-1] == {"name": "Red", "color": "ff0000", "auto": "0"}


@pytest.mark.asyncio
async def test_a_new_uuid_after_an_ha_sync_does_not_turn_the_colour_into_a_recorded_one(client, respx_mock):
    category_id = await _legacy_row(client, respx_mock)
    _categories(respx_mock, [{**RED, "uuid": "cat-new"}])
    await _edit_category(client, category_id, name="Crimson")
    await _roll_out(client, category_id)
    assert _sent(respx_mock) == [{"name": "Crimson", "auto": "0"}]
    assert str(respx_mock.calls.last.request.url).endswith("/category/setItem/cat-new")
    await _let_it_revert()
    assert _sent(respx_mock)[-1] == {"name": "Red", "auto": "0"}
    await _roll_out(client, category_id)
    assert _sent(respx_mock)[-1] == {"name": "Crimson", "auto": "0"}


def test_the_baseline_leaves_an_unowned_colour_alone_but_still_sees_a_hand_change():
    ident = "11111111-aaaa-4bbb-8ccc-000000000000"
    xml = (f'<opnsense><OPNsense><Firewall><Category version="1.0.0"><categories><category uuid="{ident}"><name>Crimson</name><auto>0</auto>'
           f"<color>ff0000</color></category></categories></Category></Firewall></OPNsense></opnsense>").encode()
    sent = {"name": "Crimson", "color": "", "auto": "0"}       # rolled out without the colour field
    fields = baseline_map.Objects(xml).fields("category", ident)
    assert baseline_map.matches_payload("category", fields, sent) is True
    assert baseline_map.matches_payload("category", fields, {**sent, "name": "Red"}) is False
    assert baseline_map.matches_payload("category", fields, {**sent, "color": "00ff00"}) is False      # an owned colour is compared
    expected = baseline_map.Expectation(xml, {("category", ident): (sent, "2026-12-29T10:00:00+00:00")})
    path = f"OPNsense/Firewall/Category/categories/category[{ident}]/"
    assert expected("rules", "changed", {"path": path + "name"})
    assert not expected("rules", "changed", {"path": path + "color"})


@pytest.mark.asyncio
async def test_the_hierarchy_preview_blocks_a_variable_that_is_an_address(client, respx_mock):
    _, (h1, h2), rule = await _world(client, respx_mock, ipprotocol="inet46", source_net="{{NET}}", destination_net="any")
    await _values(client, h1, NET="10.0.0.0/8")
    await _values(client, h2, NET="OFFICE_NETS")
    plan = await _preview(client, rule)
    assert plan["can_deploy"] is False
    assert plan["deploy_blocks"] == [{"code": "RULE_HYBRID_LITERAL", "params": {"host": "fw1", "field": "source_net", "value": "10.0.0.0/8"}}]


@pytest.mark.asyncio
@pytest.mark.parametrize("family,blocked", [("inet", True), ("inet46", True), ("inet6", False)])
async def test_the_preview_blocks_icmp6_from_a_variable_on_that_firewall(client, respx_mock, family, blocked):
    _, (h1, h2), rule = await _world(client, respx_mock, ipprotocol=family, protocol="{{PROTO}}", destination_net="any", destination_port="")
    await _values(client, h1, PROTO="IPV6-ICMP")
    await _values(client, h2, PROTO="TCP")
    routes = _rule_writes(respx_mock, "fw1", "fw2")
    plan = await _preview(client, rule)
    assert plan.get("deploy_blocks") == ([{"code": "RULE_ICMP6_FAMILY", "params": {"host": "fw1"}}] if blocked else None)
    assert plan["can_deploy"] is not blocked
    resp = await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy", json={"preview_token": plan["token"]})
    if blocked:
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "RULE_ICMP6_FAMILY", resp.text
        assert not any(route.called for one in routes.values() for route in one)
    else:
        assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_a_missing_variable_is_no_block_of_its_own(client, respx_mock):
    _, (h1, _h2), rule = await _world(client, respx_mock, ipprotocol="inet46", source_net="{{NET}}", destination_net="any")
    await _values(client, h1, NET="10.0.0.0/8")                  # fw2 lacks NET
    plan = await _preview(client, rule)
    assert [b["params"]["host"] for b in plan["deploy_blocks"]] == ["fw1"] and plan["can_deploy"] is False
    await _values(client, h1, NET="OFFICE_NETS")
    plan = await _preview(client, rule)
    assert "deploy_blocks" not in plan and plan["can_deploy"] is False
    assert [r["action"] for r in plan["hosts"] if r["host_name"] == "fw2"] == ["missing_variable"]


@pytest.mark.asyncio
async def test_the_preview_shows_a_variable_that_is_an_address(client, respx_mock):
    rule_id, _ = await _variable_rule(client, respx_mock, "10.0.0.0/8")
    plan = (await client.get(f"/api/rules/{rule_id}/preview")).json()
    assert plan["can_deploy"] is False
    assert plan["deploy_blocks"] == [{"code": "RULE_HYBRID_LITERAL", "params": {"host": "fw1", "field": "source_net", "value": "10.0.0.0/8"}}]


@pytest.mark.asyncio
@pytest.mark.parametrize("value,over,blocked", [("OFFICE_NETS", {}, False), ("10.0.0.0/8", {"enabled": False}, False), ("10.0.0.0/8", {}, True)])
async def test_the_preview_blocks_exactly_what_the_deploy_refuses(client, respx_mock, value, over, blocked):
    rule_id, _ = await _variable_rule(client, respx_mock, value, **over)
    plan = (await client.get(f"/api/rules/{rule_id}/preview")).json()
    assert ("deploy_blocks" in plan, plan["can_deploy"]) == (blocked, not blocked)
