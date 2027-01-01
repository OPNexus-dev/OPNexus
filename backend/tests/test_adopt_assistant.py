"""The take-over assistant (services/adopt_assistant_service.py): order, suggestions, one run with per-object outcomes, second node of a cluster."""
import httpx
import pytest
from sqlalchemy import func, select

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.rule import FirewallRule
from app.services.adopt_assistant_service import suggest
from tests.test_api_tokens import _login
from tests.test_object_adopt import alias_row, pf_row
from tests.test_rule_adopt import _row as rule_row

A = "https://fw-assist-a.test"
B = "https://fw-assist-b.test"
ORDER = ["category", "alias", "port_forward", "one_to_one", "outbound_nat", "npt", "rule"]


async def _host(client, respx_mock, base, name, cluster=None):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    r = await client.post("/api/hosts", json={"name": name, "base_url": base, "api_key": "k", "api_secret": "s", "cluster_name": cluster})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _firewall(respx_mock, base, aliases=(), forwards=(), rules=()):
    """Only the lists under test answer with rows; every other list of this firewall is empty."""
    def answer(rows):
        return httpx.Response(200, json={"rows": list(rows), "total": len(rows)})
    respx_mock.route(url__regex=rf"{base}/api/firewall/alias/search_?[iI]tem.*").mock(return_value=answer(aliases))
    respx_mock.route(url__regex=rf"{base}/api/firewall/d_nat/search_?[rR]ule.*").mock(return_value=answer(forwards))
    respx_mock.route(url__regex=rf"{base}/api/firewall/filter/search_?[rR]ule.*").mock(return_value=answer(rules))
    respx_mock.get(f"{base}/api/firewall/source_nat/get").mock(return_value=httpx.Response(
        200, json={"filter": {"general": {"snat_mode": {m: {"selected": 1 if m == "automatic" else 0} for m in ("automatic", "hybrid", "advanced", "disabled")}}}}))
    respx_mock.route(url__regex=rf"{base}/api/.*").mock(return_value=answer(()))


async def _overview(client, host):
    r = await client.get("/api/adopt/overview", params={"host_id": host})
    assert r.status_code == 200, r.text
    body = r.json()
    assert [s["kind"] for s in body["sections"]] == ORDER
    return body, {s["kind"]: s for s in body["sections"]}


def _choices(sections):
    return [{"kind": kind, "uuid": i["uuid"], "action": i["choice"], "link_to": i["link_to"]}
            for kind in ORDER for i in sections[kind]["items"] if i["choice"] != "skip"]


async def _apply(client, host, choices):
    r = await client.post("/api/adopt/apply", json={"host_id": host, "choices": choices})
    assert r.status_code == 200, r.text
    return {x["uuid"]: x for x in r.json()["results"]}


def _writes(respx_mock):
    return [c for c in respx_mock.calls if c.request.method != "GET" and "search" not in str(c.request.url).lower()]


async def _count(model):
    async with SessionLocal() as db:
        return await db.scalar(select(func.count()).select_from(model))


INNER = alias_row("inner_hosts", content="198.51.100.1")
OUTER = alias_row("outer_group", "networkgroup", "inner_hosts")
URL = alias_row("feed", "external", "")       # a type OPNexus does not manage (URL tables are adopted since 1.48)


@pytest.mark.asyncio
async def test_overview_and_apply_take_over_in_order_and_report_what_did_not_work(client, respx_mock):
    a = await _host(client, respx_mock, A, "fw-assist-a")
    # the referring alias is listed before its target: the run has to order them
    _firewall(respx_mock, A, aliases=[OUTER, URL, INNER], forwards=[pf_row()], rules=[rule_row(uuid="r-1", description="Allow web")])
    body, sections = await _overview(client, a)
    assert body["peers"] == []
    by_title = {i["title"]: i for i in sections["alias"]["items"]}
    assert (by_title["inner_hosts"]["choice"], by_title["outer_group"]["choice"], by_title["feed"]["choice"]) == ("new", "new", "skip")
    assert sections["port_forward"]["items"][0]["choice"] == "new" and sections["rule"]["items"][0]["choice"] == "new"
    assert sections["outbound_nat"]["error_code"] == "OUTBOUND_MODE_BLOCKS_ADOPT"      # one unreadable kind does not hide the others

    results = await _apply(client, a, _choices(sections) + [
        {"kind": "alias", "uuid": "uuid-feed", "action": "new"}, {"kind": "rule", "uuid": "gone", "action": "new"}])
    assert {u: r["outcome"] for u, r in results.items()} == {
        "uuid-inner_hosts": "adopted", "uuid-outer_group": "adopted", "uuid-feed": "failed", "pf-1": "adopted", "r-1": "adopted", "gone": "failed"}
    assert results["uuid-feed"]["reasons"] == ["unsupported_type"]
    assert results["gone"]["error_code"]
    assert await _count(FirewallAlias) == 2 and await _count(FirewallRule) == 1
    assert _writes(respx_mock) == []


@pytest.mark.asyncio
async def test_a_skipped_dependency_fails_alone_and_the_rest_is_kept(client, respx_mock):
    a = await _host(client, respx_mock, A, "fw-assist-a")
    _firewall(respx_mock, A, aliases=[OUTER, INNER], rules=[rule_row(uuid="r-1")])
    results = await _apply(client, a, [{"kind": "alias", "uuid": "uuid-outer_group", "action": "new"}, {"kind": "rule", "uuid": "r-1", "action": "new"},
                                       {"kind": "rule", "uuid": "r-1", "action": "new"}])
    assert results["uuid-outer_group"]["reasons"] == ["references_unmanaged_alias"]
    assert results["uuid-outer_group"]["reason_details"]["references_unmanaged_alias"] == "inner_hosts"
    assert results["r-1"]["outcome"] == "adopted"
    assert await _count(FirewallAlias) == 0 and await _count(FirewallRule) == 1


@pytest.mark.asyncio
async def test_second_node_of_a_cluster_links_instead_of_creating_doubles(client, respx_mock):
    a = await _host(client, respx_mock, A, "fw-assist-a", "pair")
    b = await _host(client, respx_mock, B, "fw-assist-b", "pair")
    for base in (A, B):
        _firewall(respx_mock, base, aliases=[OUTER, INNER], forwards=[pf_row()], rules=[rule_row(uuid="r-1"), rule_row(uuid="r-2")])     # r-1 / r-2 are twins
    _, first = await _overview(client, a)
    await _apply(client, a, _choices(first))
    counts = (await _count(FirewallAlias), await _count(FirewallRule))

    body, second = await _overview(client, b)
    assert body["peers"] == ["fw-assist-a"]
    items = [i for kind in ORDER for i in second[kind]["items"]]
    assert len(items) == 5 and {i["choice"] for i in items} == {"link"}
    assert len({i["link_to"] for i in items}) == 5
    results = await _apply(client, b, _choices(second))
    assert {r["outcome"] for r in results.values()} == {"linked"}, results
    assert (await _count(FirewallAlias), await _count(FirewallRule)) == counts
    _, again = await _overview(client, b)
    assert not [i for kind in ORDER for i in again[kind]["items"]]
    assert _writes(respx_mock) == []


@pytest.mark.asyncio
async def test_link_target_that_changed_fails_alone(client, respx_mock):
    a = await _host(client, respx_mock, A, "fw-assist-a")
    b = await _host(client, respx_mock, B, "fw-assist-b")
    _firewall(respx_mock, A, aliases=[INNER])
    _firewall(respx_mock, B, aliases=[alias_row("inner_hosts", content="198.51.100.9")], rules=[rule_row(uuid="r-1")])
    _, first = await _overview(client, a)
    central = (await _apply(client, a, _choices(first)))["uuid-inner_hosts"]
    assert central["outcome"] == "adopted"
    async with SessionLocal() as db:
        central_id = str(await db.scalar(select(FirewallAlias.id)))
    _, second = await _overview(client, b)
    assert (second["alias"]["items"][0]["choice"], second["alias"]["items"][0]["why"]) == ("skip", "similar")
    results = await _apply(client, b, [{"kind": "alias", "uuid": "uuid-inner_hosts", "action": "link", "link_to": central_id},
                                       {"kind": "rule", "uuid": "r-1", "action": "new"}])
    assert results["uuid-inner_hosts"]["error_code"] == "ADOPT_LINK_TARGET_CHANGED"
    assert results["r-1"]["outcome"] == "adopted"


@pytest.mark.asyncio
async def test_rights_and_input(client, respx_mock):
    a = await _host(client, respx_mock, A, "fw-assist-a")
    _firewall(respx_mock, A)
    assert (await client.post("/api/adopt/apply", json={"host_id": a, "choices": [{"kind": "rule", "uuid": "x", "action": "link"}]})).status_code == 422
    assert (await client.post("/api/adopt/apply", json={"host_id": a, "choices": []})).status_code == 422
    assert (await client.post("/api/users", json={"username": "viewer", "password": "viewer-pw-123456", "role": "read_only"})).status_code == 201
    viewer = await _login("viewer", "viewer-pw-123456")
    try:
        assert (await viewer.get("/api/adopt/overview", params={"host_id": a})).status_code == 200
        assert (await viewer.post("/api/adopt/apply", json={"host_id": a, "choices": [{"kind": "rule", "uuid": "x", "action": "new"}]})).status_code == 403
    finally:
        await viewer.aclose()


def test_suggestion_never_guesses_between_two_twins_and_prefers_the_partner():
    def item(uid, *ids, busy=False):
        return {"uuid": uid, "linkable": bool(ids) and not busy, "adoptable": True, "bulk_adoptable": True, "similar": [],
                "matches": [{"id": i, "busy": busy} for i in ids]}

    items = [item("u1", "c1", "c2"), item("u2", "c3", busy=True), item("u3")]
    suggest(items, {})
    assert [(i["choice"], i["why"]) for i in items] == [("skip", "several_twins"), ("skip", "twin_busy"), ("new", None)]
    items = [item("u1", "c1", "c2")]
    suggest(items, {"c2": {"u1"}})
    assert (items[0]["choice"], items[0]["link_to"]) == ("link", "c2")


@pytest.mark.asyncio
async def test_a_url_table_is_taken_over_with_its_interval(client, respx_mock):
    a = await _host(client, respx_mock, A, "fw-assist-a")
    _firewall(respx_mock, A, aliases=[alias_row("threats", "urltable", "https://example.test/list", updatefreq="0.5")])
    results = await _apply(client, a, [{"kind": "alias", "uuid": "uuid-threats", "action": "new"}])
    assert results["uuid-threats"]["outcome"] == "adopted", results
    alias = (await client.get("/api/aliases")).json()[0]
    assert (alias["type"], alias["content"], alias["update_days"]) == ("urltable", "https://example.test/list", 0.5)
    assert _writes(respx_mock) == []
