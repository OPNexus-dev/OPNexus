"""A guarded rule deploy is refused by what refuses the normal one about the rule and its targets (checked_deploy, the same functions): the
firewall is an enabled target, interface and aliases mean the same on all targets (site-variable exception included), the aliases are confirmed.
Refused before anything is staged on a firewall, at the start and again when a later rollout step starts. A guarded removal is not judged."""
import asyncio
import uuid

import pytest
from sqlalchemy import select, update

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.alias_deployment import AliasDeployment
from app.models.audit import AuditEvent
from app.models.guarded_change import GuardedChangeOperation, GuardedChangeRollout
from app.models.host import OpnsenseHost
from app.models.host_variable import HostVariable
from app.models.rule import FirewallRule
from app.services.guarded_change import engine, service
from tests.approval_flow_support import ask, ask_ok, code_of, login, make_user
from tests.approval_support import set_mode
from tests.test_alias_site_variable_exception import NAME, VALUES, _world
from tests.test_guarded_change import FakePlugin, make_host, make_profile, run
from tests.test_rules import _rule_payload

LITERAL = "192.0.2.110"


async def _setup(client, respx_mock, content=LITERAL, **rule):
    """Two firewalls with the central alias rolled out and confirmed, and a rule that names it on both."""
    plugins = [FakePlugin(respx_mock, host=name) for name in ("fw1", "fw2")]      # before the catch-all of the firewalls
    world = await _world(client, respx_mock, content=content)
    await world.roll_out_alias()
    payload = _rule_payload([h["id"] for h in world.hosts], **{"source_net": NAME, **rule})
    made = await client.post("/api/rules", json=payload)
    assert made.status_code == 201, made.text
    async with SessionLocal() as db:
        hosts = [await db.get(OpnsenseHost, uuid.UUID(h["id"])) for h in world.hosts]
    profiles = [await make_profile(h) for h in hosts]
    for plugin in plugins:
        plugin.calls.clear()      # the alias rollout asked each plugin whether another installation holds the firewall
    return world, plugins, profiles, made.json()["id"]


async def _step(client, profile, rule_id):
    built = await client.get(f"/api/guarded-change/hosts/{profile.host_id}/rules/{rule_id}/change")
    assert built.status_code == 200, built.text
    return {"profile_id": str(profile.id), "change": built.json()["change"], "source_rule_id": rule_id}


async def _start(client, profile, rule_id):
    return await client.post(f"/api/guarded-change/hosts/{profile.host_id}/operations", json=await _step(client, profile, rule_id))


async def _stored():
    async with SessionLocal() as db:
        return (list((await db.scalars(select(GuardedChangeOperation))).all()),
                list((await db.scalars(select(GuardedChangeRollout))).all()))


async def _assert_refused_at_start(client, plugins, profiles, rule_id, code, status=409):
    """Single and rollout: the named refusal, nothing stored and nothing sent to the plugin of any firewall."""
    single = await _start(client, profiles[0], rule_id)
    assert single.status_code == status and single.json()["detail"]["code"] == code, single.text
    rollout = await client.post("/api/guarded-change/rollouts", json={"steps": [await _step(client, p, rule_id) for p in profiles]})
    assert rollout.status_code == status and rollout.json()["detail"]["code"] == code, rollout.text
    assert await _stored() == ([], [])
    assert [p.calls for p in plugins] == [[]] * len(plugins)


async def test_an_alias_that_means_something_else_on_another_target_is_refused(client, respx_mock):
    world, plugins, profiles, rule_id = await _setup(client, respx_mock)
    world.firewalls[1].by_hand(content="198.51.100.50")
    await _assert_refused_at_start(client, plugins, profiles, rule_id, "ALIAS_CONTENT_DIFFERS")


async def test_a_variable_alias_that_differs_per_site_is_allowed(client, respx_mock):
    world, plugins, profiles, rule_id = await _setup(client, respx_mock, content="{{CHROMECAST_STREAMERS}}")
    assert world.firewalls[0].row()["content"] != world.firewalls[1].row()["content"]
    started = await _start(client, profiles[0], rule_id)
    assert started.status_code == 200, started.text
    assert (await run(uuid.UUID(started.json()["id"]))).outcome == "confirmed"


async def test_a_variable_alias_changed_by_hand_is_refused(client, respx_mock):
    world, plugins, profiles, rule_id = await _setup(client, respx_mock, content="{{CHROMECAST_STREAMERS}}")
    world.firewalls[1].by_hand(content="198.51.100.51")
    assert VALUES[1] != "198.51.100.51"
    await _assert_refused_at_start(client, plugins, profiles, rule_id, "ALIAS_NOT_AS_DEFINED")


async def test_an_interface_that_means_something_else_on_another_target_is_refused(client, respx_mock):
    world, plugins, profiles, rule_id = await _setup(client, respx_mock)
    world.firewalls[1].lan_label = "GUEST"
    await _assert_refused_at_start(client, plugins, profiles, rule_id, "INTERFACE_MEANING_DIFFERS")


async def test_an_interface_role_that_names_no_interface_on_another_target_is_refused(client, respx_mock):
    world, plugins, profiles, _ = await _setup(client, respx_mock)
    async with SessionLocal() as db:      # directly: the page accepts an interface only while the firewall has it, and it went away since
        for host, value in zip(world.hosts, ("lan", "opt9")):
            db.add(HostVariable(host_id=uuid.UUID(host["id"]), name="IF_CLIENTS", value=value))
        await db.commit()
    made = await client.post("/api/rules", json=_rule_payload([h["id"] for h in world.hosts], interface="{{IF_CLIENTS}}"))
    assert made.status_code == 201, made.text
    await _assert_refused_at_start_of_first(client, plugins, profiles, made.json()["id"], "ROLE_INTERFACE_UNKNOWN")


async def _assert_refused_at_start_of_first(client, plugins, profiles, rule_id, code):
    single = await _start(client, profiles[0], rule_id)
    assert single.status_code == 409 and single.json()["detail"]["code"] == code, single.text
    assert await _stored() == ([], []) and [p.calls for p in plugins] == [[]] * len(plugins)


@pytest.mark.parametrize("status", ["pending", "revert_failed", "error"])
async def test_an_alias_that_is_not_confirmed_on_the_firewall_written_to_is_refused(client, respx_mock, status):
    world, plugins, profiles, rule_id = await _setup(client, respx_mock)
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).where(AliasDeployment.host_id == profiles[0].host_id).values(status=status))
        await db.commit()
    r = await _start(client, profiles[0], rule_id)
    if status == "error":      # a failed rollout without an open revert window is settled, as for the normal deploy
        assert r.status_code == 200, r.text
        return
    assert r.status_code == 409 and r.json()["detail"]["code"] == "ALIAS_NOCH_NICHT_BESTAETIGT", r.text
    assert await _stored() == ([], []) and [p.calls for p in plugins] == [[], []]


@pytest.mark.parametrize("how", ["not a target", "disabled"])
async def test_a_firewall_that_is_not_an_active_target_is_refused(client, respx_mock, how):
    world, plugins, profiles, rule_id = await _setup(client, respx_mock)
    async with SessionLocal() as db:
        if how == "disabled":
            (await db.get(OpnsenseHost, profiles[0].host_id)).enabled = False
        else:
            rule = await db.get(FirewallRule, uuid.UUID(rule_id))
            await db.refresh(rule, attribute_names=["targets"])
            rule.targets = [h for h in rule.targets if h.id != profiles[0].host_id]
        await db.commit()
    r = await _start(client, profiles[0], rule_id)
    assert r.status_code == 422 and "kein aktives Ziel" in r.text, r.text
    assert await _stored() == ([], []) and [p.calls for p in plugins] == [[], []]


async def test_the_rule_is_judged_under_the_slot_too(client, respx_mock):
    """Without the route's own look: the operation itself refuses (what a later step and a start that waited run through)."""
    world, plugins, profiles, rule_id = await _setup(client, respx_mock)
    step = await _step(client, profiles[0], rule_id)
    world.firewalls[1].by_hand(content="198.51.100.50")
    async with SessionLocal() as db:
        with pytest.raises(Exception) as refused:
            await service.create_operation(db, profile=profiles[0], change=step["change"], actor="admin",
                                           source={"kind": "rule", "rule_id": rule_id})
    assert refused.value.detail["code"] == "ALIAS_CONTENT_DIFFERS"
    assert await _stored() == ([], []) and plugins[0].calls == []


@pytest.mark.parametrize("what, words", [("alias", "ALIAS_CONTENT_DIFFERS"), ("interface", "INTERFACE_MEANING_DIFFERS"),
                                         ("target", "kein aktives Ziel")])
async def test_a_later_rollout_step_is_judged_again_before_it_starts(client, respx_mock, what, words):
    world, plugins, profiles, rule_id = await _setup(client, respx_mock)
    started = await client.post("/api/guarded-change/rollouts", json={"steps": [await _step(client, p, rule_id) for p in profiles]})
    assert started.status_code == 200, started.text
    if what == "alias":
        world.firewalls[1].by_hand(content="198.51.100.50")
    elif what == "interface":
        world.firewalls[1].lan_label = "GUEST"
    else:
        async with SessionLocal() as db:
            rule = await db.get(FirewallRule, uuid.UUID(rule_id))
            await db.refresh(rule, attribute_names=["targets"])
            rule.targets = [h for h in rule.targets if h.id != profiles[1].host_id]
            await db.commit()
    (ops, _), before = await _stored(), list(plugins[1].calls)
    assert len(ops) == 1
    await run(ops[0].id)
    await engine.tick()
    ops, rollouts = await _stored()
    assert rollouts[0].status == "stopped" and words in rollouts[0].stop_reason and len(ops) == 1, rollouts[0].stop_reason
    assert before == [] and plugins[1].calls == []


async def test_a_guarded_removal_is_not_judged(client, respx_mock):
    world, plugins, profiles, rule_id = await _setup(client, respx_mock)
    started = await _start(client, profiles[0], rule_id)
    assert started.status_code == 200, started.text
    assert (await run(uuid.UUID(started.json()["id"]))).outcome == "confirmed"
    world.firewalls[1].by_hand(content="198.51.100.50")
    change = (await client.get(f"/api/guarded-change/hosts/{profiles[0].host_id}/rules/{rule_id}/removal-change")).json()["change"]
    r = await client.post(f"/api/guarded-change/hosts/{profiles[0].host_id}/operations",
                          json={"profile_id": str(profiles[0].id), "change": change, "source_rule_id": rule_id, "source_rule_action": "remove"})
    assert r.status_code == 200, r.text


async def test_the_engine_loop_does_not_wait_for_a_step_that_is_starting(monkeypatch):
    """Starting a later step reads every target of its rule: an unreachable one must not hold back the operations of other firewalls."""
    entered, release = asyncio.Event(), asyncio.Event()

    async def slow():
        entered.set()
        await release.wait()
    monkeypatch.setattr(engine, "advance_finished_steps", slow)
    monkeypatch.setattr(engine, "_advanced", float("-inf"))
    await asyncio.wait_for(engine.tick(wait=False), 5)
    await asyncio.wait_for(entered.wait(), 5)
    first = engine._advancing
    monkeypatch.setattr(engine, "_advanced", float("-inf"))
    await asyncio.wait_for(engine.tick(wait=False), 5)
    assert engine._advancing is first and not first.done()          # one at a time
    release.set()
    await asyncio.wait_for(first, 5)


# ------------------------------------------------------------------ the comment of the deploy (R4), mandatory like the normal deploy's

async def _require_comment(client, on=True):
    r = await client.put("/api/settings/governance", json={"operators_may_deploy": True, "require_deploy_comment": on})
    assert r.status_code == 200, r.text


async def _plain(plugin_hosts, respx_mock, client):
    """Firewalls with the plugin and one rule without an alias on all of them."""
    plugins = [FakePlugin(respx_mock, host=name) for name in plugin_hosts]
    for name in plugin_hosts:      # a rule for two firewalls reads what its interface and its aliases mean on each
        respx_mock.get(f"https://{name}.test/api/firewall/filter/getRule").respond(json={"rule": {"interface": {"lan": {"value": "LAN"}}}})
        respx_mock.get(url__startswith=f"https://{name}.test/api/firewall/alias/searchItem").respond(json={"rows": []})
    hosts = [await make_host(name) for name in plugin_hosts]
    profiles = [await make_profile(h) for h in hosts]
    made = await client.post("/api/rules", json=_rule_payload([str(h.id) for h in hosts]))
    assert made.status_code == 201, made.text
    return plugins, profiles, made.json()["id"]


async def _events(kind):
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.kind == kind).order_by(AuditEvent.created_at))).all())


async def _deployment_entries():
    """The audit entries the deployments themselves write (not the request entries of the calls)."""
    return [e for e in await _events("rule") if "remote_uuid" in (e.details or {})]


@pytest.mark.parametrize("comment", [None, "", "   "])
async def test_a_guarded_rule_deploy_without_the_mandatory_comment_is_refused(client, respx_mock, comment):
    plugins, profiles, rule_id = await _plain(["fw1", "fw2"], respx_mock, client)
    await _require_comment(client)
    step = await _step(client, profiles[0], rule_id)
    single = await client.post(f"/api/guarded-change/hosts/{profiles[0].host_id}/operations", json={**step, "comment": comment})
    assert single.status_code == 422 and single.json()["detail"]["code"] == "DEPLOY_COMMENT_REQUIRED", single.text
    steps = [await _step(client, p, rule_id) for p in profiles]
    # a comment inside a step is not the rollout's comment
    rollout = await client.post("/api/guarded-change/rollouts", json={"steps": [{**s, "comment": "in the step"} for s in steps], "comment": comment})
    assert rollout.status_code == 422 and rollout.json()["detail"]["code"] == "DEPLOY_COMMENT_REQUIRED", rollout.text
    assert await _stored() == ([], []) and [p.calls for p in plugins] == [[], []]


async def test_the_comment_is_on_the_deployment_entry_as_after_the_normal_deploy(client, respx_mock):
    plugins, profiles, rule_id = await _plain(["fw1"], respx_mock, client)
    await _require_comment(client)
    step = await _step(client, profiles[0], rule_id)
    started = await client.post(f"/api/guarded-change/hosts/{profiles[0].host_id}/operations", json={**step, "comment": "  ticket 4711 "})
    assert started.status_code == 200, started.text
    assert (await run(uuid.UUID(started.json()["id"]))).outcome == "confirmed"
    (entry,) = await _deployment_entries()
    (outcome,) = [e for e in await _events("guarded_change") if e.action == "operation" and e.status == "success"]
    assert entry.action == "deploy" and entry.status == "success" and entry.details["comment"] == "ticket 4711"
    assert entry.actor.endswith("(Guarded Change)") and entry.correlation_id == outcome.correlation_id
    assert outcome.details["comment"] == "ticket 4711"


async def test_a_rollouts_one_comment_reaches_every_firewall(client, respx_mock):
    plugins, profiles, rule_id = await _plain(["fw1", "fw2"], respx_mock, client)
    await _require_comment(client)
    started = await client.post("/api/guarded-change/rollouts",
                                json={"steps": [await _step(client, p, rule_id) for p in profiles], "comment": "change 12"})
    assert started.status_code == 200, started.text
    await run((await _stored())[0][0].id)
    await engine.tick()
    ops = (await _stored())[0]
    assert len(ops) == 2
    for op in ops:
        assert (await run(op.id)).outcome == "confirmed"
    entries = await _deployment_entries()
    assert [(e.action, e.details["comment"]) for e in entries] == [("deploy", "change 12")] * 2
    assert {e.host_name for e in entries} == {"fw1", "fw2"}


async def test_without_the_duty_the_comment_is_optional_and_a_removal_never_needs_one(client, respx_mock):
    plugins, profiles, rule_id = await _plain(["fw1"], respx_mock, client)
    started = await _start(client, profiles[0], rule_id)
    assert started.status_code == 200, started.text
    assert (await run(uuid.UUID(started.json()["id"]))).outcome == "confirmed"
    (entry,) = await _deployment_entries()
    assert entry.action == "deploy" and "comment" not in entry.details
    await _require_comment(client)
    change = (await client.get(f"/api/guarded-change/hosts/{profiles[0].host_id}/rules/{rule_id}/removal-change")).json()["change"]
    removal = await client.post(f"/api/guarded-change/hosts/{profiles[0].host_id}/operations",
                                json={"profile_id": str(profiles[0].id), "change": change, "source_rule_id": rule_id, "source_rule_action": "remove"})
    assert removal.status_code == 200, removal.text
    assert (await run(uuid.UUID(removal.json()["id"]))).outcome == "confirmed"
    last = (await _deployment_entries())[-1]
    assert (last.action, last.status) == ("remove", "removed") and "comment" not in last.details


async def test_a_request_for_a_guarded_rule_deploy_carries_the_comment(client, respx_mock):
    plugins, profiles, rule_id = await _plain(["fw1"], respx_mock, client)
    await _require_comment(client)
    await make_user(client, "scop1", "operator")
    op = await login("scop1")
    await set_mode("all")
    call = {"method": "POST", "path": f"/api/guarded-change/hosts/{profiles[0].host_id}/operations", "body": await _step(client, profiles[0], rule_id)}
    refused = await ask(op, call, comment="")
    assert refused.status_code == 422 and code_of(refused) == "APPROVAL_COMMENT_REQUIRED", refused.text
    made = await ask_ok(op, call, comment="please, ticket 9")
    done = await client.post(f"/api/approvals/{made['id']}/approve")
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed", done.text
    assert (await run((await _stored())[0][0].id)).outcome == "confirmed"
    (entry,) = await _deployment_entries()
    assert entry.details["comment"] == "please, ticket 9"


# ------------------------------------------------------------------ an alias OPNexus manages is changed on the alias page

async def _managed_alias(host_id, name, status="success"):
    async with SessionLocal() as db:
        alias = FirewallAlias(id=uuid.uuid4(), name=name, type="host", content=LITERAL)
        db.add(alias)
        await db.flush()
        db.add(AliasDeployment(alias_id=alias.id, host_id=host_id, status=status, last_payload={"name": name}))
        await db.commit()


def _alias_change(name):
    return {"type": "alias", "op": "set", "name": name, "content": ["198.18.110.61"]}


@pytest.mark.parametrize("status", ["success", "pending", "revert_failed"])
async def test_a_direct_change_of_a_managed_alias_is_refused(client, respx_mock, status):
    plugin = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    await _managed_alias(host.id, "OURS", status)
    url = f"/api/guarded-change/hosts/{host.id}/operations"
    changeset = {"type": "changeset", "op": "apply", "parts": [_alias_change("HAND_MADE"), _alias_change("OURS")]}
    for change in (_alias_change("OURS"), changeset):
        single = await client.post(url, json={"profile_id": str(profile.id), "change": change})
        assert single.status_code == 422 and "Diesen Alias verwaltet OPNexus" in single.text, single.text
        rollout = await client.post("/api/guarded-change/rollouts", json={"steps": [{"profile_id": str(profile.id), "change": change}]})
        assert rollout.status_code == 422 and "Diesen Alias verwaltet OPNexus" in rollout.text, rollout.text
    assert await _stored() == ([], []) and plugin.calls == []


async def test_a_hand_made_alias_and_one_managed_elsewhere_stay_editable(client, respx_mock):
    FakePlugin(respx_mock)
    host, other = await make_host(), await make_host("fw2")
    profile = await make_profile(host)
    await _managed_alias(other.id, "OURS")
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": str(profile.id), "change": _alias_change("OURS")})
    assert r.status_code == 200, r.text


async def test_the_alias_list_of_a_firewall_marks_the_managed_ones(client, respx_mock):
    host = await make_host()
    await _managed_alias(host.id, "OURS")
    respx_mock.get("https://fw1.test/api/firewall/alias/searchItem").respond(json={"rows": [
        {"name": "OURS", "type": "host", "content": LITERAL, "enabled": "1"}, {"name": "HAND_MADE", "type": "host", "content": LITERAL, "enabled": "1"}]})
    r = await client.get(f"/api/hosts/{host.id}/aliases")
    assert r.status_code == 200, r.text
    assert [(a["name"], a.get("managed", False)) for a in r.json()] == [("OURS", True), ("HAND_MADE", False)]
