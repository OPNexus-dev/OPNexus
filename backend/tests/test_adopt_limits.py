"""1.48, take-over and aliases: a rule whose categories differ can be linked once the operator says which side counts, an ASN alias keeps its IP
version, and a host alias refuses a prefix length (the firewall does)."""
import json

import httpx
import pytest
import yaml
from sqlalchemy import select

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.category import FirewallCategory
from app.models.policy import AliasRevision
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.schemas.alias import AliasCreate
from app.services import baseline_map as bm
from tests import test_baseline_fix as fix_tests
from tests import test_baseline_map as base_map
from tests.test_adopt_link import A, B, _live_writes, _search, two  # noqa: F401 - `two` is a fixture
from tests.test_baseline_reassert import TABLE, _guard_quiet, _run  # noqa: F401 - `_guard_quiet` is a fixture
from tests.test_category_assignment_adopt import CAT, _with
from tests.test_object_adopt import alias_row
from tests.test_rule_adopt import _row as rule_row
from tests.test_rules import _create_host
from tests.test_rv9_validation import messages

OFFICE = {"uuid": "cat-uuid-office", "name": "Office", "color": "#aa0000"}
OTHER_SECTIONS = ("alias/searchItem", "d_nat/searchRule", "one_to_one/searchRule", "source_nat/searchRule", "npt/searchRule", "category/search_item")


# ── filter rules that differ in their categories ─────────────────────────────────────────────────────────────

async def _rule_world(client, respx_mock, two, *live_cats, **live_b):
    """The central rule (from A) manages the category Web; B holds the same rule with ``live_cats``."""
    a, b = two
    _search(respx_mock, A, "filter/searchRule", [_with(rule_row("r-a"), CAT)])
    first = await client.post("/api/rules/adopt", json={"host_id": a, "rule_uuid": "r-a"})
    assert first.status_code == 201, first.text
    row = rule_row("r-b", **live_b)
    _search(respx_mock, B, "filter/searchRule", [_with(row, *live_cats) if live_cats else row])
    return a, b, first.json()["id"]


async def _listed(client, host_id):
    return (await client.get(f"/api/rules/unmanaged?host_id={host_id}")).json()[0]


async def _central_rule(rule_id):
    async with SessionLocal() as db:
        rule = next(r for r in (await db.scalars(select(FirewallRule))).unique().all() if str(r.id) == rule_id)
        return [c.name for c in rule.categories], rule.categories_managed


async def _recorded(rule_id):
    async with SessionLocal() as db:
        return {str(d.host_id): d.last_payload for d in (await db.scalars(select(RuleDeployment))).all() if str(d.rule_id) == rule_id}


async def _category_ids():
    async with SessionLocal() as db:
        return {c.name: str(c.id) for c in (await db.scalars(select(FirewallCategory))).unique().all()}


@pytest.mark.parametrize("side", ["central", "firewall"])
@pytest.mark.asyncio
async def test_a_rule_with_other_categories_is_linked_with_the_chosen_side(client, respx_mock, two, side):  # noqa: F811
    a, b, central = await _rule_world(client, respx_mock, two, OFFICE)
    row = await _listed(client, b)
    assert row["linkable"] is False and row["adoptable"] is True
    assert row["similar"][0]["choose"] == ["categories"] and row["similar"][0]["categories_blocked"] == []
    body = {"host_id": b, "rule_uuid": "r-b", "link_to": central}
    refused = await client.post("/api/rules/adopt", json=body)                              # never without saying which side counts
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ADOPT_LINK_TARGET_CHANGED"
    assert list(await _category_ids()) == ["Web"]
    resp = await client.post("/api/rules/adopt", json={**body, "categories_from": side})
    assert resp.status_code == 201, resp.text
    ids = await _category_ids()
    assert sorted(ids) == ["Office", "Web"]
    assert await _central_rule(central) == (["Office" if side == "firewall" else "Web"], True)
    assert (await _recorded(central))[b]["categories"] == ids["Office"]                     # what B holds now
    preview = (await client.get(f"/api/rules/{central}/preview")).json()
    actions = {h["host_id"]: h["action"] for h in preview["hosts"]}
    assert actions[b] == ("unchanged" if side == "firewall" else "update")
    assert actions[a] == ("update" if side == "firewall" else "unchanged")
    again = await client.post("/api/rules/adopt", json={**body, "categories_from": side})   # second click
    assert again.status_code == 201 and len(again.json()["deployments"]) == 2
    assert not _live_writes(respx_mock)


@pytest.mark.asyncio
async def test_a_rule_category_opnexus_cannot_represent_blocks_the_link(client, respx_mock, two):  # noqa: F811
    a, b, central = await _rule_world(client, respx_mock, two, {"uuid": "cat-uuid-lower", "name": "web", "color": ""})
    row = await _listed(client, b)
    assert row["similar"][0]["choose"] == [] and row["similar"][0]["categories_blocked"] == ["web"]
    for side in ("central", "firewall"):
        resp = await client.post("/api/rules/adopt", json={"host_id": b, "rule_uuid": "r-b", "link_to": central, "categories_from": side})
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "RULE_NOT_ADOPTABLE", resp.text
        assert resp.json()["detail"]["params"]["reasons"] == "categories_unmatched"
    assert list(await _category_ids()) == ["Web"] and list(await _recorded(central)) == [a]


@pytest.mark.parametrize("live", [{"destination_port": "2222"}, {"destination_port": "2222", "source_net": "10.1.0.0/16"}])
@pytest.mark.asyncio
async def test_other_differences_of_a_rule_stay_unlinkable(client, respx_mock, two, live):  # noqa: F811
    a, b, central = await _rule_world(client, respx_mock, two, OFFICE, **live)
    similar = (await _listed(client, b))["similar"][0]
    assert similar["choose"] == [] and similar["categories_blocked"] == []
    resp = await client.post("/api/rules/adopt", json={"host_id": b, "rule_uuid": "r-b", "link_to": central, "categories_from": "firewall"})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ADOPT_LINK_TARGET_CHANGED"
    assert list(await _category_ids()) == ["Web"] and list(await _recorded(central)) == [a]


@pytest.mark.asyncio
async def test_a_rule_that_cannot_be_taken_over_offers_no_choice(client, respx_mock, two):  # noqa: F811
    _, b, _ = await _rule_world(client, respx_mock, two, OFFICE, source_not="1")
    row = await _listed(client, b)
    assert row["reasons"] == ["negated_source"] and all(not s["choose"] for s in row["similar"])


@pytest.mark.parametrize("side", ["central", "firewall"])
@pytest.mark.asyncio
async def test_the_assistant_links_a_rule_with_the_chosen_categories(client, respx_mock, two, side):  # noqa: F811
    _, b, central = await _rule_world(client, respx_mock, two, OFFICE)
    for path in OTHER_SECTIONS:
        _search(respx_mock, B, path, [])
    sections = (await client.get(f"/api/adopt/overview?host_id={b}")).json()["sections"]
    item = next(s for s in sections if s["kind"] == "rule")["items"][0]
    assert (item["choice"], item["why"], item["similar"][0]["choose"]) == ("skip", "categories_only", ["categories"])
    choice = {"kind": "rule", "uuid": "r-b", "action": "link", "link_to": central, "categories_from": side}
    resp = await client.post("/api/adopt/apply", json={"host_id": b, "choices": [choice]})
    assert [r["outcome"] for r in resp.json()["results"]] == ["linked"], resp.text
    assert await _central_rule(central) == (["Office" if side == "firewall" else "Web"], True)
    assert not _live_writes(respx_mock)


# ── ASN aliases with an IP version ───────────────────────────────────────────────────────────────────────────

def _asn_body(hosts, **over):
    return {"name": "Some_AS", "type": "asn", "content": "64496", "target_host_ids": hosts, **over}


async def _alias(alias_id):
    async with SessionLocal() as db:
        return next(a for a in (await db.scalars(select(FirewallAlias))).unique().all() if str(a.id) == alias_id)


def _push_mocks(respx_mock, base):
    added = respx_mock.post(f"{base}/api/firewall/alias/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "u-1"}))
    changed = respx_mock.post(f"{base}/api/firewall/alias/setItem/u-1").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.get(f"{base}/api/firewall/alias/getItem/u-1").mock(return_value=httpx.Response(200, json={"alias": {}}))
    respx_mock.post(f"{base}/api/firewall/alias/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    return added, changed


def _sent(route, index=-1):
    return json.loads(route.calls[index].request.content)["alias"]


async def _edit(client, alias_id, body):
    current = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == alias_id)
    resp = await client.put(f"/api/aliases/{alias_id}", json={**body, "expected_updated_at": current["updated_at"]})
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.parametrize("value, stored", [("IPv4", "IPv4"), ("IPv6,IPv4", "IPv4,IPv6"), ("", "")])
@pytest.mark.asyncio
async def test_an_asn_alias_is_taken_over_with_its_ip_version(client, respx_mock, two, value, stored):  # noqa: F811
    a, _ = two
    _search(respx_mock, A, "alias/searchItem", [alias_row("some_as", "asn", "64496", proto=value)])
    resp = await client.post("/api/aliases/adopt", json={"host_id": a, "uuid": "uuid-some_as"})
    assert resp.status_code == 201, resp.text
    assert resp.json()["proto"] == (stored.split(",") if stored else None)
    payload = (await _only_payload())
    assert payload.get("proto") == (stored or None) and ("proto" in payload) is bool(stored)
    preview = (await client.get(f"/api/aliases/{resp.json()['id']}/preview")).json()
    assert [h["action"] for h in preview["hosts"]] == ["unchanged"]
    assert not _live_writes(respx_mock)


async def _only_payload():
    async with SessionLocal() as db:
        return (await db.scalars(select(AliasDeployment))).one().last_payload


@pytest.mark.asyncio
async def test_asn_aliases_that_differ_in_the_ip_version_are_not_linked(client, respx_mock, two):  # noqa: F811
    a, b = two
    _search(respx_mock, A, "alias/searchItem", [alias_row("some_as", "asn", "64496", uuid="uuid-a")])
    central = (await client.post("/api/aliases/adopt", json={"host_id": a, "uuid": "uuid-a"})).json()["id"]
    _search(respx_mock, B, "alias/searchItem", [alias_row("some_as", "asn", "64496", uuid="uuid-b", proto="IPv6")])
    row = (await client.get(f"/api/aliases/unmanaged?host_id={b}")).json()[0]
    assert row["matches"] == [] and row["similar"][0]["diff"] == [{"field": "proto", "central": "", "live": "IPv6"}]
    resp = await client.post("/api/aliases/adopt", json={"host_id": b, "uuid": "uuid-b", "link_to": central})
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_an_asn_alias_without_a_setting_keeps_its_payload_and_a_set_one_is_sent_and_emptied(client, respx_mock):
    added, changed = _push_mocks(respx_mock, A)
    host = await _create_host(client, "fw1", A)
    created = (await client.post("/api/aliases", json=_asn_body([host["id"]]))).json()
    assert created["proto"] is None
    assert (await client.post(f"/api/aliases/{created['id']}/deploy")).status_code == 200
    assert sorted(_sent(added)) == ["content", "description", "enabled", "name", "type"]     # as before 1.48: not a changed alias
    async with SessionLocal() as db:
        assert all("proto" not in r.snapshot for r in (await db.scalars(select(AliasRevision))).all())
    await client.post(f"/api/aliases/{created['id']}/confirm")

    edited = await _edit(client, created["id"], _asn_body([host["id"]], proto=["IPv4"]))
    assert edited["proto"] == ["IPv4"]
    assert (await client.post(f"/api/aliases/{created['id']}/deploy")).status_code == 200
    assert _sent(changed)["proto"] == "IPv4"
    await client.post(f"/api/aliases/{created['id']}/confirm")

    assert (await _edit(client, created["id"], _asn_body([host["id"]], proto=None)))["proto"] is None
    shown = (await client.get(f"/api/aliases/{created['id']}/preview")).json()["hosts"][0]          # the emptying is in the preview
    assert shown["action"] == "update" and shown["changes"] == [{"field": "proto", "before": "IPv4", "after": ""}]
    assert (await client.post(f"/api/aliases/{created['id']}/deploy")).status_code == 200
    assert _sent(changed)["proto"] == ""                                                     # cleared: the firewall keeps a field it is not sent


@pytest.mark.asyncio
async def test_other_alias_types_never_keep_an_ip_version():
    assert AliasCreate(name="h", type="host", content="192.0.2.1", proto=["IPv4"]).proto is None
    assert AliasCreate(name="a", type="asn", content="64496", proto=[]).proto is None
    assert AliasCreate(name="a", type="asn", content="64496", proto=["IPv6", "IPv4"]).proto == ["IPv4", "IPv6"]


@pytest.mark.asyncio
async def test_a_repair_empties_an_ip_version_set_by_hand_on_the_firewall(client, respx_mock):
    _, changed = _push_mocks(respx_mock, A)
    host = await _create_host(client, "fw1", A)
    created = (await client.post("/api/aliases", json=_asn_body([host["id"]]))).json()
    assert (await client.post(f"/api/aliases/{created['id']}/deploy")).status_code == 200
    await client.post(f"/api/aliases/{created['id']}/confirm")
    _search(respx_mock, A, "alias/searchItem", [alias_row("Some_AS", "asn", "64496", uuid="u-1", proto="IPv4", description="")])
    async with SessionLocal() as db:
        object_id = (await db.scalars(select(AliasDeployment))).one().alias_id
    import uuid
    result = await _run("alias", object_id, uuid.UUID(host["id"]))
    assert result.written is True and _sent(changed)["proto"] == ""


@pytest.mark.asyncio
async def test_asn_ip_version_survives_export_and_import(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", A)
    await client.post("/api/aliases", json=_asn_body([host["id"]], proto=["IPv6"]))
    await client.post("/api/aliases", json=_asn_body([host["id"]], name="Plain_AS"))
    text = (await client.get("/api/config/export")).text
    by_name = {a["name"]: a for a in yaml.safe_load(text)["aliases"]}
    assert by_name["Some_AS"]["proto"] == ["IPv6"] and "proto" not in by_name["Plain_AS"]
    plan = (await client.post("/api/config/import/plan", json={"yaml": text})).json()
    assert plan["items"] == [] and plan["applicable"], plan

    data = yaml.safe_load(text)
    for alias in data["aliases"]:
        alias["proto"] = ["IPv4"] if alias["name"] == "Plain_AS" else None
    changed = yaml.safe_dump(data, sort_keys=False)
    plan = (await client.post("/api/config/import/plan", json={"yaml": changed})).json()
    resp = await client.post("/api/config/import/apply", json={"yaml": changed, "plan_token": plan["token"]})
    assert resp.status_code == 200, resp.text
    stored = {a["name"]: a["proto"] for a in (await client.get("/api/aliases")).json()}
    assert stored == {"Plain_AS": ["IPv4"], "Some_AS": None}


# ── host aliases and prefix lengths (measured on OPNsense 26.7) ──────────────────────────────────────────────

FULL = "Ein Host-Alias nimmt keine Präfixlänge. Die Adresse ohne /{} eintragen oder den Typ Netzwerk verwenden"
NET = "Ein Host-Alias nimmt keine Netze. Den Typ Netzwerk verwenden"


@pytest.mark.parametrize("line, sentence", [
    ("192.0.2.7/32", FULL.format(32)), ("!192.0.2.7/32", FULL.format(32)), ("2001:db8::1/128", FULL.format(128)), ("!2001:db8::1/128", FULL.format(128)),
    ("192.0.2.0/24", NET), ("!198.51.100.0/24", NET), ("2001:db8::/48", NET), ("192.0.2.1/0", NET),
])
def test_a_host_alias_refuses_a_prefix_length_and_says_what_to_do(line, sentence):
    assert messages(AliasCreate, name="h", type="host", content=f"192.0.2.1\n{line}") == [f"Value error, Inhalt, Zeile 2 ({line}): {sentence}"]


@pytest.mark.parametrize("line", ["192.0.2.7", "!192.0.2.7", "!2001:db8::1", "192.0.2.5-192.0.2.9", "2001:db8::1-2001:db8::9", "host.example.com", "{{SITE_HOST}}/32"])
def test_a_host_alias_takes_what_the_firewall_takes(line):
    assert AliasCreate(name="h", type="host", content=line).content == line


def test_a_network_alias_keeps_prefix_lengths():
    content = "192.0.2.7/32\n!198.51.100.0/24\n2001:db8::1/128"
    assert AliasCreate(name="n", type="network", content=content).content == content


# ── an unrestricted ASN alias: the IP version is OPNexus's field all the same ─────────────────────────────────

def _asn_object():
    return FirewallAlias(name="some_as", type="asn", content="64496", description="", enabled=True, proto=None)


def test_the_removal_of_an_ip_version_by_opnexus_is_no_deviation_and_a_hand_set_one_is():
    ident = base_map.UUIDS["alias"]
    sent = bm.SPECS["alias"].payload(_asn_object())
    assert "proto" not in sent

    def item(proto):
        return base_map._item("alias", ident, name="some_as", type="asn", content="64496", description="", proto=proto).replace(
            "<rule ", "<alias ").replace("</rule>", "</alias>")

    hook = lambda newest: bm.Expectation(newest, {("alias", ident): (sent, base_map.WHEN)})     # noqa: E731
    entry = {"path": f"OPNsense/Firewall/Alias/aliases/alias[{ident}]/proto"}
    assert hook(base_map._xml(alias=[item("")]))("aliases", "changed", entry)["deployed_at"] == base_map.WHEN
    assert hook(base_map._xml(alias=[item("IPv4")]))("aliases", "changed", entry) is False


@pytest.mark.asyncio
async def test_a_hand_set_ip_version_can_be_repaired_from_the_baseline(client, respx_mock, monkeypatch):
    monkeypatch.setitem(base_map.OBJECTS, "alias", (_asn_object, "proto", "IPv4"))
    monkeypatch.setitem(TABLE, "alias", (_asn_object, *TABLE["alias"][1:7], "proto", "IPv4"))
    fw, _, host_id, _ = await fix_tests._fix_world(client, respx_mock, "alias")
    plan = await fix_tests._plan(client, host_id)
    assert [a["kind"] for a in plan["actions"]] == ["alias"], plan
    assert {e["reason"] for e in plan["entries"]} == {None}
    action_id, preview = await fix_tests._ready(client, host_id)
    assert preview["actions"][0]["fields"] == [{"field": "proto", "live": "IPv4", "desired": ""}]
    done = await fix_tests._fix(client, host_id, [action_id], preview["token"])
    assert done.status_code == 200, done.text
    body = next(c for c in respx_mock.calls if c.request.method == "POST" and "/setItem/" in c.request.url.path)
    assert json.loads(body.request.content)["alias"]["proto"] == ""


@pytest.mark.asyncio
async def test_a_rollout_over_a_hand_change_leaves_an_ip_version_opnexus_never_set(client, respx_mock):
    """ASN alias with a site variable: the firewall is compared before "nothing to write". What is written back is the definition;
    a version somebody set there stays, as for an ASN alias without variables."""
    _, changed = _push_mocks(respx_mock, A)
    host = await _create_host(client, "fw1", A)
    assert (await client.put(f"/api/hosts/{host['id']}/variables", json={"variables": {"SITE_AS": "64496"}})).status_code == 200
    created = (await client.post("/api/aliases", json=_asn_body([host["id"]], content="{{SITE_AS}}"))).json()
    assert (await client.post(f"/api/aliases/{created['id']}/deploy")).status_code == 200
    await client.post(f"/api/aliases/{created['id']}/confirm")
    _search(respx_mock, A, "alias/searchItem", [alias_row("Some_AS", "asn", "64497", uuid="u-1", proto="IPv4", description="")])
    assert (await client.post(f"/api/aliases/{created['id']}/deploy")).status_code == 200
    assert _sent(changed)["content"] == "64496" and "proto" not in _sent(changed)


# ── a config import with a host alias stored by 1.47 (prefix length) ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_stored_host_alias_with_a_prefix_length_does_not_block_a_config_import(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    assert (await client.post("/api/aliases", json={"name": "old_hosts", "type": "host", "content": "192.0.2.1"})).status_code == 201
    async with SessionLocal() as db:                                    # as 1.47 stored it
        row = (await db.scalars(select(FirewallAlias))).unique().one()
        row.content = "192.0.2.1\n192.0.2.7/32"
        await db.commit()
    data = yaml.safe_load((await client.get("/api/config/export")).text)
    data["aliases"][0]["description"] = "changed"
    text = yaml.safe_dump(data, sort_keys=False)
    plan = (await client.post("/api/config/import/plan", json={"yaml": text})).json()
    assert plan["applicable"] and [i["action"] for i in plan["items"]] == ["update"], plan
    warning = next(w for w in plan["warnings"] if w["code"] == "alias_entry_refused")
    assert warning["path"] == "aliases[0].entries" and FULL.format(32) in warning["params"]["message"]
    done = await client.post("/api/config/import/apply", json={"yaml": text, "plan_token": plan["token"]})
    assert done.status_code == 200, done.text
    stored = (await client.get("/api/aliases")).json()[0]
    assert stored["content"] == "192.0.2.1\n192.0.2.7/32" and stored["description"] == "changed"

    data["aliases"][0]["entries"].append("192.0.2.8/32")                # changed entries: refused, with the sentence and the field
    resp = await client.post("/api/config/import/plan", json={"yaml": yaml.safe_dump(data, sort_keys=False)})
    assert resp.status_code == 422, resp.text
    error = resp.json()["detail"]["params"]["errors"][0]
    assert error["path"] == "aliases[0].entries" and FULL.format(32) in error["params"]["message"]
