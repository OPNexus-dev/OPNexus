"""Taking over hand-made rules and aliases that carry categories (1.47, B-1b): matched by name, nothing is written to the firewall, a missing category is taken
over with it, categories that cannot be matched are kept, and an exact twin with other categories is only a hint."""
import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.category import FirewallCategory
from tests.test_adopt_link import A, B, SYSTEM_ALIASES, _host as _two_host, _live_writes, _search
from tests.test_object_adopt import alias_row
from tests.test_rule_adopt import _row as rule_row

CAT = {"uuid": "cat-uuid-web", "name": "Web", "color": "#3366FF"}


def _with(row, *cats):
    row = dict(row)
    row["categories"] = ",".join(c["uuid"] for c in cats)
    row["%categories"] = ",".join(c["name"] for c in cats)
    row["category_colors"] = list(cats)
    return row


async def _centrals():
    async with SessionLocal() as db:
        from sqlalchemy.orm import selectinload
        return (await db.scalars(select(FirewallCategory).options(selectinload(FirewallCategory.deployments), selectinload(FirewallCategory.targets)))).unique().all()


@pytest.fixture
async def hosts(client, respx_mock):
    a = await _two_host(client, respx_mock, A, "fw-link-a")
    b = await _two_host(client, respx_mock, B, "fw-link-b")
    return a, b


@pytest.mark.asyncio
async def test_a_rule_with_a_category_is_taken_over_with_it_and_nothing_is_written(client, respx_mock, hosts):
    a, _ = hosts
    _search(respx_mock, A, "filter/searchRule", [_with(rule_row("r1"), CAT)])
    listed = (await client.get(f"/api/rules/unmanaged?host_id={a}")).json()
    assert listed[0]["categories"] == ["Web"] and listed[0]["kept"] == []
    resp = await client.post("/api/rules/adopt", json={"host_id": a, "rule_uuid": "r1"})
    assert resp.status_code == 201, resp.text
    rule = resp.json()
    central = await _centrals()
    assert [c.name for c in central] == ["Web"] and central[0].color == "3366ff"
    assert rule["categories_managed"] is True and rule["category_ids"] == [str(central[0].id)]
    assert [(d.opnsense_category_uuid, d.status) for d in central[0].deployments] == [("cat-uuid-web", "success")]
    assert [str(t.id) for t in central[0].targets] == [a]
    assert not _live_writes(respx_mock)
    preview = (await client.get(f"/api/rules/{rule['id']}/preview")).json()
    assert [h["action"] for h in preview["hosts"]] == ["unchanged"] and preview["category_blocks"] == []


@pytest.mark.asyncio
async def test_a_rule_without_a_category_stays_unmanaged(client, respx_mock, hosts):
    a, _ = hosts
    _search(respx_mock, A, "filter/searchRule", [rule_row("r1")])
    rule = (await client.post("/api/rules/adopt", json={"host_id": a, "rule_uuid": "r1"})).json()
    assert rule["categories_managed"] is False and rule["category_ids"] == [] and await _centrals() == []


@pytest.mark.asyncio
async def test_an_existing_central_category_gets_the_firewall_as_target(client, respx_mock, hosts):
    a, b = hosts
    _search(respx_mock, A, "filter/searchRule", [_with(rule_row("r1"), CAT)])
    await client.post("/api/rules/adopt", json={"host_id": a, "rule_uuid": "r1"})
    _search(respx_mock, B, "filter/searchRule", [_with(rule_row("r2", description="Other"), {**CAT, "uuid": "cat-uuid-web-b"})])
    resp = await client.post("/api/rules/adopt", json={"host_id": b, "rule_uuid": "r2"})
    assert resp.status_code == 201, resp.text
    central = await _centrals()
    assert len(central) == 1 and sorted(d.opnsense_category_uuid for d in central[0].deployments) == ["cat-uuid-web", "cat-uuid-web-b"]
    assert sorted(str(t.id) for t in central[0].targets) == sorted([a, b])


@pytest.mark.asyncio
async def test_categories_that_cannot_be_matched_are_kept_and_nothing_is_created(client, respx_mock, hosts):
    a, _ = hosts
    only_uuid = rule_row("r1")
    only_uuid["categories"] = "cat-uuid-web"         # no name for it: never guessed
    _search(respx_mock, A, "filter/searchRule", [only_uuid])
    listed = (await client.get(f"/api/rules/unmanaged?host_id={a}")).json()
    assert listed[0]["kept"] == ["categories"]
    rule = (await client.post("/api/rules/adopt", json={"host_id": a, "rule_uuid": "r1"})).json()
    assert rule["categories_managed"] is False and await _centrals() == []


@pytest.mark.asyncio
async def test_a_central_category_in_another_spelling_is_kept(client, respx_mock, hosts):
    a, _ = hosts
    await client.post("/api/categories", json={"name": "web", "color": "3366ff", "target_host_ids": [a]})
    _search(respx_mock, A, "filter/searchRule", [_with(rule_row("r1"), CAT)])
    assert (await client.get(f"/api/rules/unmanaged?host_id={a}")).json()[0]["kept"] == ["categories"]
    rule = (await client.post("/api/rules/adopt", json={"host_id": a, "rule_uuid": "r1"})).json()
    assert rule["categories_managed"] is False and [c.name for c in await _centrals()] == ["web"]


@pytest.mark.asyncio
async def test_an_exact_rule_twin_with_other_categories_is_only_a_hint(client, respx_mock, hosts):
    a, b = hosts
    _search(respx_mock, A, "filter/searchRule", [_with(rule_row("r1"), CAT)])
    first = (await client.post("/api/rules/adopt", json={"host_id": a, "rule_uuid": "r1"})).json()
    _search(respx_mock, B, "filter/searchRule", [rule_row("r2")])               # same rule, no category
    row = (await client.get(f"/api/rules/unmanaged?host_id={b}")).json()[0]
    assert row["matches"] == [] and [m["id"] for m in row["similar"]] == [first["id"]]
    assert any(d["field"] == "categories" for d in row["similar"][0]["diff"])
    _search(respx_mock, B, "filter/searchRule", [_with(rule_row("r2"), {**CAT, "uuid": "cat-uuid-web-b"})])      # same categories: a real twin
    row = (await client.get(f"/api/rules/unmanaged?host_id={b}")).json()[0]
    assert [m["id"] for m in row["matches"]] == [first["id"]]
    linked = await client.post("/api/rules/adopt", json={"host_id": b, "rule_uuid": "r2", "link_to": first["id"]})
    assert linked.status_code == 201, linked.text
    central = await _centrals()
    assert sorted(d.opnsense_category_uuid for d in central[0].deployments) == ["cat-uuid-web", "cat-uuid-web-b"]
    preview = (await client.get(f"/api/rules/{first['id']}/preview")).json()
    assert sorted(h["action"] for h in preview["hosts"]) == ["unchanged", "unchanged"] and preview["category_blocks"] == []


@pytest.mark.asyncio
async def test_an_alias_with_a_category_is_taken_over_with_it(client, respx_mock, hosts):
    a, _ = hosts
    _search(respx_mock, A, "alias/searchItem", SYSTEM_ALIASES + [_with(alias_row("web_servers", uuid="uuid-a"), CAT)])
    listed = [r for r in (await client.get(f"/api/aliases/unmanaged?host_id={a}")).json() if r["uuid"] == "uuid-a"][0]
    assert listed["info"]["categories"] == "Web" and listed["kept"] == []
    resp = await client.post("/api/aliases/adopt", json={"host_id": a, "uuid": "uuid-a"})
    assert resp.status_code == 201, resp.text
    alias = resp.json()
    central = await _centrals()
    assert alias["categories_managed"] is True and alias["category_ids"] == [str(central[0].id)] and central[0].name == "Web"
    assert not _live_writes(respx_mock)
    preview = (await client.get(f"/api/aliases/{alias['id']}/preview")).json()
    assert [h["action"] for h in preview["hosts"]] == ["unchanged"]


@pytest.mark.asyncio
async def test_an_alias_row_with_an_empty_category_value_is_unmanaged(client, respx_mock, hosts):
    a, _ = hosts
    _search(respx_mock, A, "alias/searchItem", SYSTEM_ALIASES + [alias_row("plain", uuid="uuid-p")])
    alias = (await client.post("/api/aliases/adopt", json={"host_id": a, "uuid": "uuid-p"})).json()
    assert alias["categories_managed"] is False and await _centrals() == []


@pytest.mark.asyncio
async def test_an_alias_twin_on_a_second_firewall_is_linked_and_the_category_is_known_there(client, respx_mock, hosts):
    a, b = hosts
    _search(respx_mock, A, "alias/searchItem", SYSTEM_ALIASES + [_with(alias_row("web_servers", uuid="uuid-a"), CAT)])
    first = (await client.post("/api/aliases/adopt", json={"host_id": a, "uuid": "uuid-a"})).json()
    _search(respx_mock, B, "alias/searchItem", SYSTEM_ALIASES + [alias_row("web_servers", uuid="uuid-b")])        # no category on B
    row = [r for r in (await client.get(f"/api/aliases/unmanaged?host_id={b}")).json() if r["uuid"] == "uuid-b"][0]
    assert row["matches"] == [] and [m["id"] for m in row["similar"]] == [first["id"]]
    refused = await client.post("/api/aliases/adopt", json={"host_id": b, "uuid": "uuid-b", "link_to": first["id"]})
    assert refused.status_code == 409
    _search(respx_mock, B, "alias/searchItem", SYSTEM_ALIASES + [_with(alias_row("web_servers", uuid="uuid-b"), {**CAT, "uuid": "cat-uuid-web-b"})])
    linked = await client.post("/api/aliases/adopt", json={"host_id": b, "uuid": "uuid-b", "link_to": first["id"]})
    assert linked.status_code == 201, linked.text
    assert sorted(d.opnsense_category_uuid for d in (await _centrals())[0].deployments) == ["cat-uuid-web", "cat-uuid-web-b"]
