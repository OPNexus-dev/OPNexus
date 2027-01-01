"""Review of the site-variable exception and the checks of Guarded Change (1.48): what the review tried to break."""
import json
import uuid

import httpx
import pytest
from fastapi import HTTPException

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.category import CategoryDeployment, FirewallCategory
from app.models.host import OpnsenseHost
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.services import checked_deploy, deploy_flow, opnsense_client, rule_lifecycle_service as job, rule_management_guard_service
from app.services.guarded_change import engine
from tests import test_alias_site_variable_exception as alias_world
from tests.test_alias_site_variable_exception import Firewall, NAME, VALUES, _assert_deployed, _world
from tests.test_aliases import _alias_payload
from tests.test_guarded_change import FakePlugin, make_host, make_profile, run
from tests.test_guarded_change_cleared_fields import RuleFirewall, recorded
from tests.test_guarded_change_deploy_checks import _alias_change, _stored
from tests.test_guarded_change_rule_link import make_rule
from tests.test_rule_lifecycle_job import _arm, _none_guard, _row, _run
from tests.test_rules import _rule_payload


@pytest.mark.parametrize("value", ["198.51.100.50 ", " 198.51.100.50"])
async def test_a_blank_around_a_value_does_not_refuse_a_rolled_out_alias(client, respx_mock, value):
    """The page takes a value with a blank at its end; the firewall's row is compared without it, so the definition has to be too."""
    world = await _world(client, respx_mock)
    await world.set_value(1, value)
    await world.roll_out_alias()
    _assert_deployed(world, await world.deploy_rule())


@pytest.mark.parametrize("status", ["reverted", "error"])
async def test_an_alias_whose_last_rollout_was_taken_back_is_still_managed(client, respx_mock, status):
    """A changed content that nobody confirmed went back to the one before: the alias is still OPNexus' and on the firewall. Changed there
    directly, the next rollout would find its own record unchanged and report "success" without writing."""
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    async with SessionLocal() as db:
        alias = FirewallAlias(id=uuid.uuid4(), name="OURS", type="host", content="192.0.2.110")
        db.add(alias)
        await db.flush()
        db.add(AliasDeployment(alias_id=alias.id, host_id=host.id, status=status, opnsense_alias_uuid=str(uuid.uuid4()), last_payload={"name": "OURS"}))
        await db.commit()
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": str(profile.id), "change": _alias_change("OURS")})
    assert r.status_code == 422 and "Diesen Alias verwaltet OPNexus" in r.text, r.text


async def test_an_alias_that_never_reached_the_firewall_is_not_managed_there(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    async with SessionLocal() as db:
        alias = FirewallAlias(id=uuid.uuid4(), name="OURS", type="host", content="192.0.2.110")
        db.add(alias)
        await db.flush()
        db.add(AliasDeployment(alias_id=alias.id, host_id=host.id, status="error", last_payload=None))
        await db.commit()
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": str(profile.id), "change": _alias_change("OURS")})
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("status", ["reverted", "error"])
async def test_a_rule_whose_last_rollout_was_taken_back_is_still_managed(client, respx_mock, status):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    on_firewall = str(uuid.uuid4())
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=rule.id, host_id=host.id, status=status, opnsense_rule_uuid=on_firewall, last_payload={}))
        await db.commit()
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                          json={"profile_id": str(profile.id), "change": {"op": "delete", "uuid": on_firewall}})
    assert r.status_code == 422 and "Diese Regel verwaltet OPNexus" in r.text, r.text


async def test_a_rollout_records_the_categories_of_the_rule(client, respx_mock):
    """The record of a guarded deploy holds the central category ids, in a rollout too: else the rule shows "changes pending" for ever."""
    firewalls = [RuleFirewall(respx_mock, host=name) for name in ("fw1", "fw2")]
    for name in ("fw1", "fw2"):
        respx_mock.get(f"https://{name}.test/api/firewall/filter/getRule").respond(json={"rule": {"interface": {"lan": {"value": "LAN"}}}})
        respx_mock.get(url__startswith=f"https://{name}.test/api/firewall/alias/searchItem").respond(json={"rows": []})
    hosts = [await make_host(name) for name in ("fw1", "fw2")]
    profiles = [await make_profile(h) for h in hosts]
    rule = await make_rule(categories_managed=True)
    async with SessionLocal() as db:
        row = await db.get(FirewallRule, rule.id)
        await db.refresh(row, attribute_names=["targets"])
        row.targets = [await db.get(OpnsenseHost, h.id) for h in hosts]
        category = FirewallCategory(id=uuid.uuid4(), name="web", color="")
        db.add(category)
        for i, (fw, host) in enumerate(zip(firewalls, hosts)):
            on_fw = f"aaaaaaaa-0000-0000-0000-00000000000{i}"
            db.add(CategoryDeployment(category_id=category.id, host_id=host.id, status="success", opnsense_category_uuid=on_fw, last_payload={"name": "web"}))
            fw.categories.append({"uuid": on_fw, "name": "web", "color": "", "auto": "0"})
        row.categories.append(category)
        await db.commit()
    steps = []
    for host, profile in zip(hosts, profiles):
        built = await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")
        assert built.status_code == 200, built.text
        steps.append({"profile_id": str(profile.id), "change": built.json()["change"], "source_rule_id": str(rule.id)})
    started = await client.post("/api/guarded-change/rollouts", json={"steps": steps})
    assert started.status_code == 200, started.text
    await run((await _stored())[0][0].id)
    await engine.tick()
    ops = (await _stored())[0]
    assert len(ops) == 2
    for op in ops:
        assert (await run(op.id)).outcome == "confirmed"
    for host in hosts:
        last, payload = await recorded(rule, host)
        assert payload["categories"] == str(category.id) and last["categories"] == payload["categories"]


# ── Findings 1, 2 and 4 of the review ───────────────────────────────────────────────────────────────────────────────────

def _by_hand_alias(firewall, name, content, type_="network"):
    firewall.aliases[name] = {"uuid": name, "name": name, "type": type_, "enabled": "1", "content": content, "description": ""}


def _assert_not_as_defined(world, resp, alias=NAME, hosts="fw2"):
    assert resp.status_code == 409, resp.text
    assert resp.json()["detail"]["code"] == "ALIAS_NOT_AS_DEFINED", resp.text
    params = resp.json()["detail"]["params"]
    assert (params["alias"], params["hosts"]) == (alias, hosts), resp.text
    assert [fw.rules for fw in world.firewalls] == [[]] * len(world.firewalls)


def _assert_differs(world, resp, alias):
    assert resp.status_code == 409, resp.text
    assert resp.json()["detail"]["code"] == "ALIAS_CONTENT_DIFFERS", resp.text
    assert resp.json()["detail"]["params"]["alias"] == alias, resp.text
    assert [fw.rules for fw in world.firewalls] == [[]] * len(world.firewalls)


async def test_finding_equal_live_contents_are_refused_when_one_site_holds_the_other_sites_entries(client, respx_mock):
    """By hand (or by an HA sync) a site got the other site's entries: all targets look equal, the definition says otherwise."""
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    world.firewalls[1].by_hand(content=world.firewalls[0].row()["content"])
    _assert_not_as_defined(world, await world.deploy_rule())


async def test_equal_contents_that_are_wrong_on_every_target_are_refused(client, respx_mock):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    for firewall in world.firewalls:
        firewall.by_hand(content="203.0.113.99")
    _assert_not_as_defined(world, await world.deploy_rule(), hosts="fw1, fw2")


async def test_a_target_without_the_variable_alias_is_refused(client, respx_mock):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    world.firewalls[1].aliases.clear()
    _assert_not_as_defined(world, await world.deploy_rule())


async def test_equal_values_on_all_sites_pass_without_a_deployment(client, respx_mock):
    """The same value everywhere and the right entries: nothing to refuse, however the alias got there (an HA sync)."""
    world = await _world(client, respx_mock, alias_on=[0])
    await world.set_value(1, VALUES[0])
    await world.roll_out_alias()
    _by_hand_alias(world.firewalls[1], NAME, world.firewalls[0].row()["content"], "host")
    _assert_deployed(world, await world.deploy_rule())


async def test_finding_an_unmanaged_alias_named_inside_the_variable_alias_is_compared(client, respx_mock):
    world = await _world(client, respx_mock, content="{{CHROMECAST_STREAMERS}}\nNESTED")
    for fw, content in zip(world.firewalls, ("192.0.2.1", "0.0.0.0/0")):
        _by_hand_alias(fw, "NESTED", content)
    await world.roll_out_alias()
    _assert_differs(world, await world.deploy_rule(), f"{NAME} → NESTED")


@pytest.mark.parametrize("entry", ["NESTED", "!NESTED"])
async def test_the_comparison_goes_all_the_way_down_and_ends_in_a_cycle(client, respx_mock, entry):
    """NAME -> NESTED -> DEEPER -> NAME again: DEEPER differs; made equal, the cycle ends and the rule passes."""
    world = await _world(client, respx_mock, content="{{CHROMECAST_STREAMERS}}\n" + entry)
    for fw, content in zip(world.firewalls, ("192.0.2.1", "192.0.2.2")):
        _by_hand_alias(fw, "NESTED", "DEEPER")
        _by_hand_alias(fw, "DEEPER", f"{content}\nNESTED\n{NAME}")
    await world.roll_out_alias()
    _assert_differs(world, await world.deploy_rule(), f"{NAME} → NESTED → DEEPER")
    world.firewalls[1].aliases["DEEPER"]["content"] = world.firewalls[0].aliases["DEEPER"]["content"]
    _assert_deployed(world, await world.deploy_rule())


async def test_a_variable_that_names_a_different_alias_per_site_is_followed_on_each(client, respx_mock):
    """The value itself is the name of an alias: each site's own one is walked into."""
    world = await _world(client, respx_mock, content="{{CHROMECAST_STREAMERS}}")
    await world.set_value(0, "SITE_A")
    await world.set_value(1, "SITE_B")
    _by_hand_alias(world.firewalls[0], "SITE_A", "192.0.2.1")
    _by_hand_alias(world.firewalls[1], "SITE_B", "198.51.100.1")
    await world.roll_out_alias()
    _assert_deployed(world, await world.deploy_rule())


async def _central(world, name, content, client):
    resp = await client.post("/api/aliases", json=_alias_payload([h["id"] for h in world.hosts], name=name, content=content, description=name))
    assert resp.status_code == 201, resp.text
    done = await client.post(f"/api/aliases/{resp.json()['id']}/deploy")
    assert done.status_code == 200, done.text
    done = await client.post(f"/api/aliases/{resp.json()['id']}/confirm")
    assert done.status_code == 200, done.text


@pytest.mark.parametrize("outer", ["OUTER_PLAIN", "OUTER_{{CHROMECAST_STREAMERS}}"], ids=["inside a plain alias", "inside another variable alias"])
async def test_a_variable_alias_nested_in_another_alias_is_compared_with_its_definition(client, respx_mock, outer):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    for index, firewall in enumerate(world.firewalls):
        content = NAME if outer == "OUTER_PLAIN" else f"{NAME}\n{VALUES[1] if index else '192.0.2.200'}"
        _by_hand_alias(firewall, "OUTER", content)

    async def deploy():
        rule = await client.post("/api/rules", json=_rule_payload([h["id"] for h in world.hosts], source_net="OUTER"))
        assert rule.status_code == 201, rule.text
        return await client.post(f"/api/rules/{rule.json()['id']}/deploy")

    if outer != "OUTER_PLAIN":      # a variable alias of OPNexus around it: linked by rolling out
        await world.set_value(0, "192.0.2.110, 192.0.2.111, 192.0.2.112")
        for firewall in world.firewalls:
            del firewall.aliases["OUTER"]
        await _central(world, "OUTER", NAME + "\n{{CHROMECAST_STREAMERS}}", client)
    good = world.firewalls[1].row()["content"]
    world.firewalls[1].by_hand(content=world.firewalls[0].row()["content"])
    resp = await deploy()
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ALIAS_NOT_AS_DEFINED", resp.text
    assert resp.json()["detail"]["params"]["alias"] == f"OUTER → {NAME}"
    world.firewalls[1].by_hand(content=good)
    resp = await deploy()
    assert resp.status_code == 200, resp.text


async def test_a_nested_alias_under_a_plain_alias_is_not_compared_as_before(client, respx_mock):
    world = await _world(client, respx_mock, content="192.0.2.110\nNESTED")
    for fw, content in zip(world.firewalls, ("192.0.2.1", "192.0.2.2")):
        _by_hand_alias(fw, "NESTED", content)
    await world.roll_out_alias()
    _assert_deployed(world, await world.deploy_rule())


@pytest.mark.parametrize("limit", [1, 8])
async def test_nested_aliases_do_not_multiply_the_reads(client, respx_mock, monkeypatch, limit):
    """The check of one rule reads the alias list of a firewall a bounded number of times, however deep the nesting goes."""
    monkeypatch.setattr(deploy_flow, "parallel_limit", lambda: limit)
    world = await _world(client, respx_mock, content="{{CHROMECAST_STREAMERS}}\nN1")
    for firewall in world.firewalls:
        for i in range(1, 6):
            _by_hand_alias(firewall, f"N{i}", f"N{i + 1}" if i < 5 else "192.0.2.1")
    await world.roll_out_alias()
    rule = await client.post("/api/rules", json=_rule_payload([h["id"] for h in world.hosts], source_net=NAME, destination_net=NAME))
    assert rule.status_code == 201, rule.text
    before = len(_alias_reads(respx_mock))
    async with SessionLocal() as db:
        with opnsense_client.operation_reads(limit > 1):       # as deploy_checked and the bulk rollout share their reads
            await checked_deploy.prepare_checked(db, checked_deploy.RULE, uuid.UUID(rule.json()["id"]), origin="job")
    # shared reads: one per firewall. Without sharing: as before one per field with a value (source, destination, destination port) and
    # firewall, plus one per firewall for the whole walk
    assert len(_alias_reads(respx_mock)) - before == (2 if limit > 1 else 8)


def _alias_reads(respx_mock):
    return [c for c in respx_mock.calls if c.request.url.path.endswith("/firewall/alias/searchItem")]


async def test_finding_a_rule_that_is_switched_off_is_rolled_out_although_the_alias_is_not(client, respx_mock):
    """The value changed, the alias was not rolled out: an enabled rule is refused, switching it off is not."""
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    await world.set_value(1, "198.51.100.60")
    hosts = [h["id"] for h in world.hosts]
    enabled = await client.post("/api/rules", json=_rule_payload(hosts, source_net=NAME))
    refused = await client.post(f"/api/rules/{enabled.json()['id']}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ALIAS_NOT_AS_DEFINED", refused.text
    disabled = await client.post("/api/rules", json=_rule_payload(hosts, source_net=NAME, enabled=False))
    assert disabled.status_code == 201, disabled.text
    done = await client.post(f"/api/rules/{disabled.json()['id']}/deploy")
    assert done.status_code == 200, done.text
    assert [[r["enabled"] for r in fw.rules] for fw in world.firewalls] == [["0"], ["0"]]


async def test_a_switched_off_rule_still_waits_for_an_unconfirmed_alias(client, respx_mock):
    world = await _world(client, respx_mock)
    await world.roll_out_alias(confirm=False)
    rule = await client.post("/api/rules", json=_rule_payload([h["id"] for h in world.hosts], source_net=NAME, enabled=False))
    done = await client.post(f"/api/rules/{rule.json()['id']}/deploy")
    assert done.status_code == 409 and done.json()["detail"]["code"] == "ALIAS_NOCH_NICHT_BESTAETIGT", done.text


@pytest.mark.parametrize("enabled", [True, False])
async def test_the_guarded_deploy_compares_as_the_normal_one(client, respx_mock, enabled):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    world.firewalls[1].by_hand(content=world.firewalls[0].row()["content"])
    rule = await client.post("/api/rules", json=_rule_payload([h["id"] for h in world.hosts], source_net=NAME, enabled=enabled))
    assert rule.status_code == 201, rule.text
    async with SessionLocal() as db:
        check = checked_deploy.ensure_rule_fits_target(db, checked_deploy.RULE, uuid.UUID(rule.json()["id"]), uuid.UUID(world.hosts[0]["id"]))
        if not enabled:
            await check
            return
        with pytest.raises(HTTPException) as refused:
            await check
    assert refused.value.detail["code"] == "ALIAS_NOT_AS_DEFINED"


class ExpiryFirewall(Firewall):
    """A firewall of the alias tests that also keeps its filter rules, for the expiry job's write and read-back."""

    def __init__(self, respx_mock, base):
        self.kept: dict[str, dict] = {}
        super().__init__(respx_mock, base)

    def answer(self, request):
        path = request.url.path
        if path.endswith("/firewall/filter/addRule") or "/firewall/filter/setRule/" in path:
            uid = str(uuid.uuid4()) if path.endswith("addRule") else path.rsplit("/", 1)[1]
            self.kept[uid] = json.loads(request.content)["rule"]
            return httpx.Response(200, json={"result": "saved", "uuid": uid})
        if "/firewall/filter/getRule/" in path:
            return httpx.Response(200, json={"rule": {"enabled": self.kept[path.rsplit("/", 1)[1]]["enabled"]}})
        return super().answer(request)


async def test_an_expired_rule_is_switched_off_although_a_changed_value_is_not_rolled_out(client, respx_mock, monkeypatch):
    monkeypatch.setattr(alias_world, "Firewall", ExpiryFirewall)
    monkeypatch.setattr(job, "VERIFY_WAIT_SECONDS", 0)
    monkeypatch.setattr(rule_management_guard_service, "check_rule", _none_guard())
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    created = await client.post("/api/rules", json=_rule_payload([h["id"] for h in world.hosts], source_net=NAME))
    rule_id = uuid.UUID(created.json()["id"])
    assert (await client.post(f"/api/rules/{rule_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/rules/{rule_id}/confirm")).status_code == 200
    await world.set_value(1, "198.51.100.60")      # not rolled out: an enabled deploy of this rule would be refused
    await _arm(client, rule_id)
    assert await _run() == {"done": 1}, (await _row(rule_id)).expiry_detail
    assert [[r["enabled"] for r in fw.kept.values()] for fw in world.firewalls] == [["0"], ["0"]]
