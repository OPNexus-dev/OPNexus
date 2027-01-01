"""GitHub issue #9, taking over aliases from several firewalls: the order of the entries of an alias has no meaning, and an alias whose categories differ
from the central one can be linked once the operator says which side counts."""
import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.category import FirewallCategory
from app.services import alias_content, baseline_compare
from tests import test_baseline_compare as compare
from tests.test_adopt_link import A, B, SYSTEM_ALIASES, _live_writes, _search, two  # noqa: F401 - `two` is a fixture
from tests.test_alias_site_variable_exception import NAME, VALUES, Firewall, _assert_deployed, _writes
from tests.test_alias_site_variable_exception import _world as _variable_world
from tests.test_baseline_reassert import _deployment, _guard_quiet, _run, _world as _reassert_world  # noqa: F401 - `_guard_quiet` is a fixture
from tests.test_category_assignment_adopt import CAT, _with
from tests.test_object_adopt import alias_row
from tests.test_rules import _create_host, _rule_payload

PORTS, REVERSED = "1024:65535\n319:320", "319:320\n1024:65535"


# ── when two contents mean the same ──────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("a, b, equal", [
    (PORTS, REVERSED, True),
    ("10.0.0.1\n!10.0.0.2\nhost.example", " host.example \n\n!10.0.0.2\n10.0.0.1\n", True),
    ("10.0.0.1\n!10.0.0.2", "10.0.0.1\n10.0.0.2", False),       # a negation is another entry
    ("10.0.0.1\n10.0.0.2", "10.0.0.1", False),
    ("10.0.0.1\n10.0.0.1\n10.0.0.2", "10.0.0.1\n10.0.0.2\n10.0.0.2", False),
    ("80\n81", "80:81", False),                                 # no merging of ranges
    ("10.0.0.1\n!10.0.0.1", "!10.0.0.1\n10.0.0.1", False),      # contradicts itself: the order counts
    ("", None, True),
])
def test_what_counts_as_the_same_content(a, b, equal):
    assert alias_content.same(a, b) is equal


# ── linking, the assistant, adopt all ────────────────────────────────────────────────────────────────────────

async def _adopt_on_a(client, respx_mock, two, **live):
    a, b = two
    _search(respx_mock, A, "alias/searchItem", SYSTEM_ALIASES + [live.pop("row_a", alias_row("web_ports", "port", PORTS, uuid="uuid-a", **live))])
    resp = await client.post("/api/aliases/adopt", json={"host_id": a, "uuid": "uuid-a"})
    assert resp.status_code == 201, resp.text
    return a, b, resp.json()["id"]


async def _payloads(alias_id):
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AliasDeployment))).all()
        return {str(r.host_id): r.last_payload for r in rows if str(r.alias_id) == alias_id}


@pytest.mark.parametrize("how", ["link", "adopt-all", "assistant"])
@pytest.mark.asyncio
async def test_the_same_entries_in_another_order_are_linked(client, respx_mock, two, how):  # noqa: F811
    a, b, central = await _adopt_on_a(client, respx_mock, two)
    _search(respx_mock, B, "alias/searchItem", SYSTEM_ALIASES + [alias_row("web_ports", "port", REVERSED, uuid="uuid-b", description="web_ports desc")])
    row = next(r for r in (await client.get(f"/api/aliases/unmanaged?host_id={b}")).json() if r["uuid"] == "uuid-b")
    assert row["linkable"] is True and row["similar"] == [] and row["matches"][0]["diff"] == [] and row["bulk_action"] == "link"
    if how == "link":
        resp = await client.post("/api/aliases/adopt", json={"host_id": b, "uuid": "uuid-b", "link_to": central})
        assert resp.status_code == 201, resp.text
    elif how == "adopt-all":
        resp = await client.post("/api/aliases/adopt-all", json={"host_id": b, "link_existing": True})
        assert [x["linked"] for x in resp.json()["adopted"]] == [True], resp.text
    else:
        for path in ("filter/searchRule", "d_nat/searchRule", "one_to_one/searchRule", "source_nat/searchRule", "npt/searchRule", "category/search_item"):
            _search(respx_mock, B, path, [])
        sections = (await client.get(f"/api/adopt/overview?host_id={b}")).json()["sections"]
        item = next(s for s in sections if s["kind"] == "alias")["items"][0]
        assert (item["choice"], item["link_to"]) == ("link", central)
        resp = await client.post("/api/adopt/apply", json={"host_id": b, "choices": [{"kind": "alias", "uuid": "uuid-b", "action": "link", "link_to": central}]})
        assert [r["outcome"] for r in resp.json()["results"]] == ["linked"], resp.text
    preview = (await client.get(f"/api/aliases/{central}/preview")).json()
    assert sorted(h["action"] for h in preview["hosts"]) == ["unchanged", "unchanged"]
    assert {p["content"] for p in (await _payloads(central)).values()} == {PORTS}      # what OPNexus would write keeps its order
    assert not _live_writes(respx_mock)


@pytest.mark.asyncio
async def test_other_entries_stay_unlinkable(client, respx_mock, two):  # noqa: F811
    _, b, central = await _adopt_on_a(client, respx_mock, two)
    _search(respx_mock, B, "alias/searchItem", [alias_row("web_ports", "port", "319\n1024:65535", uuid="uuid-b", description="web_ports desc")])
    row = (await client.get(f"/api/aliases/unmanaged?host_id={b}")).json()[0]
    assert row["matches"] == [] and [d["field"] for d in row["similar"][0]["diff"]] == ["content"] and row["similar"][0]["choose"] == []
    resp = await client.post("/api/aliases/adopt", json={"host_id": b, "uuid": "uuid-b", "link_to": central,
                                                         "description_from": "firewall", "categories_from": "firewall"})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ADOPT_LINK_TARGET_CHANGED"


# ── rollout targets and site variables ───────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_two_targets_may_hold_a_plain_alias_in_another_order(client, respx_mock):
    firewalls = [Firewall(respx_mock, f"https://fw{i}.test") for i in (1, 2)]
    hosts = [await _create_host(client, f"fw{i}", f"https://fw{i}.test") for i in (1, 2)]
    for fw, content in zip(firewalls, (PORTS, REVERSED)):
        fw.aliases["x"] = {"uuid": "x", "name": NAME, "type": "port", "enabled": "1", "content": content, "description": ""}
    rule = await client.post("/api/rules", json=_rule_payload([h["id"] for h in hosts], source_net=NAME))
    resp = await client.post(f"/api/rules/{rule.json()['id']}/deploy")
    assert resp.status_code == 200, resp.text
    assert (await client.post(f"/api/rules/{rule.json()['id']}/confirm")).status_code == 200
    firewalls[1].aliases["x"]["content"] = "319\n1024:65535"
    resp = await client.post(f"/api/rules/{rule.json()['id']}/deploy")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ALIAS_CONTENT_DIFFERS", resp.text


@pytest.mark.asyncio
async def test_a_variable_alias_in_another_order_holds_its_definition(client, respx_mock):
    world = await _variable_world(client, respx_mock)
    await world.roll_out_alias()
    world.firewalls[0].by_hand(content="\n".join(reversed(world.firewalls[0].row()["content"].split("\n"))))
    reordered = world.firewalls[0].row()["content"]
    assert reordered != "\n".join(VALUES[0].split(", "))
    _assert_deployed(world, await world.deploy_rule())
    preview = (await client.get(f"/api/aliases/{world.alias['id']}/preview")).json()
    assert [h["action"] for h in preview["hosts"]] == ["unchanged", "unchanged"], preview
    before = len(_writes(respx_mock, "fw1.test"))
    done = await client.post(f"/api/aliases/{world.alias['id']}/deploy")
    assert done.status_code == 200, done.text
    assert len(_writes(respx_mock, "fw1.test")) == before and world.firewalls[0].row()["content"] == reordered


# ── baseline and repair ──────────────────────────────────────────────────────────────────────────────────────

def test_the_baseline_comparison_ignores_a_new_order_of_the_entries_only():
    old = compare.cfg(alias_ip="203.0.113.7\n203.0.113.8")
    result = baseline_compare.compare(old, compare.cfg(alias_ip="203.0.113.8\n203.0.113.7"), compare.KEY)
    assert result["clean"] is True and result["sections"] == {} and result["suppressed"]["aliases"] >= 1
    result = baseline_compare.compare(old, compare.cfg(alias_ip="203.0.113.8\n203.0.113.9"), compare.KEY)
    assert result["clean"] is False and result["sections"]["aliases"]["counts"]["changed"] == 1


@pytest.mark.asyncio
async def test_a_repair_writes_nothing_over_the_same_entries_in_another_order(client, respx_mock):
    fw, object_id, host_id, payload = await _reassert_world(client, respx_mock, "alias", hand=False)
    fw.rows[0]["content"] = "\n".join(reversed(payload["content"].split("\n")))
    result = await _run("alias", object_id, host_id)
    assert result.written is False and fw.writes() == []
    assert (await _deployment("alias", object_id)).status == "success"


# ── categories ───────────────────────────────────────────────────────────────────────────────────────────────

OFFICE = {"uuid": "cat-uuid-office", "name": "Office", "color": "#aa0000"}


async def _categorised(client, respx_mock, two, *live_cats, **live_b):
    """The central alias (from A) manages the category Web; B holds the same alias with ``live_cats``."""
    _, b, central = await _adopt_on_a(client, respx_mock, two, row_a=_with(alias_row("web_ports", "port", PORTS, uuid="uuid-a"), CAT))
    row = alias_row("web_ports", "port", REVERSED, uuid="uuid-b", **live_b)
    _search(respx_mock, B, "alias/searchItem", [_with(row, *live_cats) if live_cats else row])
    return b, central


async def _central_names(alias_id):
    async with SessionLocal() as db:
        alias = next(a for a in (await db.scalars(select(FirewallAlias))).unique().all() if str(a.id) == alias_id)
        return [c.name for c in alias.categories], alias.categories_managed, alias.description


async def _category_ids():
    async with SessionLocal() as db:
        return {c.name: str(c.id) for c in (await db.scalars(select(FirewallCategory))).unique().all()}


async def _listed(client, host_id):
    return (await client.get(f"/api/aliases/unmanaged?host_id={host_id}")).json()[0]


@pytest.mark.parametrize("side", ["central", "firewall"])
@pytest.mark.asyncio
async def test_other_categories_are_linked_with_the_side_that_was_chosen(client, respx_mock, two, side):  # noqa: F811
    b, central = await _categorised(client, respx_mock, two, OFFICE, description="web_ports desc")
    row = await _listed(client, b)
    assert row["linkable"] is False and row["bulk_action"] == "skip" and row["similar"][0]["choose"] == ["categories"]
    assert row["similar"][0]["diff"] == [{"field": "categories", "central": "Web", "live": "Office"}]
    body = {"host_id": b, "uuid": "uuid-b", "link_to": central}
    assert (await client.post("/api/aliases/adopt", json=body)).status_code == 409                      # never without saying which side counts
    assert (await client.post("/api/aliases/adopt", json={**body, "description_from": "firewall"})).status_code == 409
    assert list(await _category_ids()) == ["Web"]                                                      # a refusal creates nothing
    resp = await client.post("/api/aliases/adopt", json={**body, "categories_from": side})
    assert resp.status_code == 201, resp.text
    ids = await _category_ids()
    assert sorted(ids) == ["Office", "Web"]                                                            # needed to record the way back
    assert (await _central_names(central))[:2] == (["Office" if side == "firewall" else "Web"], True)
    assert (await _payloads(central))[b]["categories"] == ids["Office"]                                  # what B holds now
    preview = (await client.get(f"/api/aliases/{central}/preview")).json()
    actions = {h["host_id"]: h["action"] for h in preview["hosts"]}
    assert actions[b] == ("unchanged" if side == "firewall" else "update")
    assert actions[two[0]] == ("update" if side == "firewall" else "unchanged")
    assert not _live_writes(respx_mock)


@pytest.mark.parametrize("side", ["central", "firewall"])
@pytest.mark.asyncio
async def test_a_firewall_without_categories(client, respx_mock, two, side):  # noqa: F811
    b, central = await _categorised(client, respx_mock, two, description="web_ports desc")
    resp = await client.post("/api/aliases/adopt", json={"host_id": b, "uuid": "uuid-b", "link_to": central, "categories_from": side})
    assert resp.status_code == 201, resp.text
    assert (await _central_names(central))[:2] == ([] if side == "firewall" else ["Web"], True)
    assert (await _payloads(central))[b]["categories"] == ""


@pytest.mark.parametrize("description_side, categories_side", [("central", "firewall"), ("firewall", "central")])
@pytest.mark.asyncio
async def test_description_and_categories_are_chosen_separately(client, respx_mock, two, description_side, categories_side):  # noqa: F811
    b, central = await _categorised(client, respx_mock, two, OFFICE, description="made on B")
    row = await _listed(client, b)
    assert row["similar"][0]["choose"] == ["description", "categories"]
    body = {"host_id": b, "uuid": "uuid-b", "link_to": central}
    for half in ({"description_from": description_side}, {"categories_from": categories_side}):
        assert (await client.post("/api/aliases/adopt", json={**body, **half})).status_code == 409
    resp = await client.post("/api/aliases/adopt", json={**body, "description_from": description_side, "categories_from": categories_side})
    assert resp.status_code == 201, resp.text
    names, _, description = await _central_names(central)
    assert names == (["Office"] if categories_side == "firewall" else ["Web"])
    assert description == ("made on B" if description_side == "firewall" else "web_ports desc")
    recorded = (await _payloads(central))[b]
    assert recorded["description"] == "made on B" and recorded["categories"] == (await _category_ids())["Office"]


@pytest.mark.asyncio
async def test_a_category_opnexus_cannot_represent_blocks_the_link_and_says_so(client, respx_mock, two):  # noqa: F811
    b, central = await _categorised(client, respx_mock, two, {"uuid": "cat-uuid-lower", "name": "web", "color": ""}, description="web_ports desc")
    row = await _listed(client, b)
    assert row["similar"][0]["choose"] == [] and row["similar"][0]["categories_blocked"] == ["web"]
    for side in ("central", "firewall"):
        resp = await client.post("/api/aliases/adopt", json={"host_id": b, "uuid": "uuid-b", "link_to": central, "categories_from": side})
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "OBJECT_NOT_ADOPTABLE", resp.text
        assert resp.json()["detail"]["params"]["reasons"] == "categories_unmatched"
    assert list(await _category_ids()) == ["Web"] and list(await _payloads(central)) == [two[0]]


@pytest.mark.asyncio
async def test_the_assistant_suggests_nothing_and_takes_both_choices(client, respx_mock, two):  # noqa: F811
    b, central = await _categorised(client, respx_mock, two, OFFICE, description="made on B")
    for path in ("filter/searchRule", "d_nat/searchRule", "one_to_one/searchRule", "source_nat/searchRule", "npt/searchRule", "category/search_item"):
        _search(respx_mock, B, path, [])
    sections = (await client.get(f"/api/adopt/overview?host_id={b}")).json()["sections"]
    item = next(s for s in sections if s["kind"] == "alias")["items"][0]
    assert (item["choice"], item["why"]) == ("skip", "description_categories")
    choice = {"kind": "alias", "uuid": "uuid-b", "action": "link", "link_to": central, "description_from": "firewall", "categories_from": "firewall"}
    resp = await client.post("/api/adopt/apply", json={"host_id": b, "choices": [choice]})
    assert [r["outcome"] for r in resp.json()["results"]] == ["linked"], resp.text
    assert await _central_names(central) == (["Office"], True, "made on B")
