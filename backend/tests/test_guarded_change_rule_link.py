"""Deploy guarded: an OPNexus rule deployed through Guarded Change. The change is what the normal deploy would write; once the
firewall confirms, OPNexus records the deployment (rule_deployments) in the same commit - the rule is in the inventory."""
import uuid

from sqlalchemy import select

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from tests.test_guarded_change import FakePlugin, make_host, make_profile, run


async def make_rule(**kw):
    rid = uuid.uuid4()
    fields = dict(description="Block 18085", interface="lan", direction="in", ipprotocol="inet", protocol="TCP", action="block",
                  source_net="any", destination_net="198.18.110.61", destination_port="18085", enabled=True, log=True, placement="end")
    fields.update(kw)
    async with SessionLocal() as db:
        # like a real rule it has targets: every firewall that exists by now (a guarded deploy goes to a target only)
        rule = FirewallRule(id=rid, config_key=f"rule-{rid.hex[:12]}", targets=list((await db.scalars(select(OpnsenseHost))).all()), **fields)
        db.add(rule)
        await db.commit()
        return rule


async def test_a_new_rule_is_added_and_recorded_as_deployed_after_the_confirmation(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(placement="top")
    r = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()
    assert r["change"]["op"] == "add" and r["deployment"] is None and r["suggested_sequence"] == "1"
    assert r["change"]["rule"] == {"enabled": "1", "action": "block", "quick": "1", "interface": "lan", "direction": "in",
                                   "ipprotocol": "inet", "protocol": "TCP", "source_net": "any", "source_port": "", "destination_net": "198.18.110.61",
                                   "destination_port": "18085", "description": "Block 18085", "log": "1"}
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change?sequence=1")).json()["change"]
    assert change["rule"]["sequence"] == "1"
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                                json={"profile_id": str(profile.id), "change": change, "source_rule_id": str(rule.id)})
    assert started.status_code == 200, started.text
    op = await run(uuid.UUID(started.json()["id"]))
    assert op.outcome == "confirmed"
    async with SessionLocal() as db:
        dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.host_id == host.id))
    assert dep is not None and dep.status == "success" and dep.opnsense_rule_uuid == "11111111-2222-3333-4444-555555555555"
    assert dep.last_payload["destination_port"] == fw.rule["destination_port"]
    assert any(e["event"] == "rule_deployment_recorded" for e in op.events)
    # now the rule is on the firewall: the next guarded deploy is a set on that UUID
    nxt = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()
    assert nxt["change"]["op"] == "set" and nxt["change"]["uuid"] == dep.opnsense_rule_uuid


async def test_a_change_that_is_not_the_rule_any_more_is_refused(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()["change"]
    change["rule"]["destination_port"] = "22"          # not what the rule says
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                          json={"profile_id": str(profile.id), "change": change, "source_rule_id": str(rule.id)})
    assert r.status_code == 422 and "geändert" in r.text


async def test_a_rolled_back_guarded_deploy_records_nothing(client, respx_mock):
    fw = FakePlugin(respx_mock)
    fw.post_overall = "failed"
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()["change"]
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                                json={"profile_id": str(profile.id), "change": change, "source_rule_id": str(rule.id)})
    op = await run(uuid.UUID(started.json()["id"]))
    assert op.change_state == "rolled_back"
    async with SessionLocal() as db:
        assert await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id)) is None


async def test_an_open_normal_deploy_of_the_rule_blocks_the_guarded_one(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=rule.id, host_id=host.id, status="pending", opnsense_rule_uuid="22222222-2222-3333-4444-555555555555"))
        await db.commit()
    built = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()
    assert built["normal_deploy_open"] is True
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                          json={"profile_id": str(profile.id), "change": built["change"], "source_rule_id": str(rule.id)})
    assert r.status_code == 422 and "normales Deployment" in r.text



async def test_a_top_placed_rule_reads_unchanged_after_the_guarded_deploy(client, respx_mock):
    """Live finding GD1: the recorded payload lacked "placement", so the preview said "update" (placement - -> top)."""
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(placement="top")
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change?sequence=1")).json()["change"]
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                                json={"profile_id": str(profile.id), "change": change, "source_rule_id": str(rule.id)})
    op = await run(uuid.UUID(started.json()["id"]))
    assert op.outcome == "confirmed"
    async with SessionLocal() as db:
        dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.host_id == host.id))
    assert dep.last_payload.get("placement") == "top"


async def test_the_recorded_payload_keeps_the_rules_own_letter_case(client, respx_mock):
    """Live finding 2026-12-14: OPNsense writes "TCP" for a rule stored as "tcp"; the recorded payload took the firewall's
    spelling, so the rules page kept saying "changes pending" after a confirmed guarded deploy."""
    FakePlugin(respx_mock)                                        # the fake firewall writes protocol "TCP"
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(placement="top", protocol="tcp")
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change?sequence=1")).json()["change"]
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                                json={"profile_id": str(profile.id), "change": change, "source_rule_id": str(rule.id)})
    op = await run(uuid.UUID(started.json()["id"]))
    assert op.outcome == "confirmed"
    async with SessionLocal() as db:
        dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.host_id == host.id))
    assert dep.last_payload["protocol"] == "tcp"


# ------------------------------------------------------------------ remove guarded (b25 follow-up, first hands-on test)

FW_UUID = "11111111-2222-3333-4444-555555555555"


async def _deployed(rule, host, status="success"):
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=rule.id, host_id=host.id, status=status, opnsense_rule_uuid=FW_UUID,
                              last_payload={"action": "block"}))
        await db.commit()


async def _dep(rule, host):
    async with SessionLocal() as db:
        return await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.host_id == host.id))


async def test_the_removal_change_is_the_delete_of_the_uuid_opnexus_deployed(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    rule = await make_rule()
    url = f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/removal-change"
    assert (await client.get(url)).json()["change"] is None                  # not deployed there: nothing to remove
    await _deployed(rule, host)
    r = (await client.get(url)).json()
    assert r["change"] == {"op": "delete", "uuid": FW_UUID} and r["normal_deploy_open"] is False


async def test_a_confirmed_guarded_removal_takes_the_deployment_away_and_keeps_the_rule(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    await _deployed(rule, host)
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/removal-change")).json()["change"]
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={
        "profile_id": str(profile.id), "change": change, "source_rule_id": str(rule.id), "source_rule_action": "remove"})
    assert started.status_code == 200, started.text
    op = await run(uuid.UUID(started.json()["id"]))
    assert op.outcome == "confirmed"
    assert any(e["event"] == "rule_deployment_removed" for e in op.events)
    assert await _dep(rule, host) is None
    async with SessionLocal() as db:
        assert await db.get(FirewallRule, rule.id) is not None


async def test_a_rolled_back_guarded_removal_keeps_the_deployment(client, respx_mock):
    fw = FakePlugin(respx_mock)
    fw.post_overall = "failed"
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    await _deployed(rule, host)
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/removal-change")).json()["change"]
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={
        "profile_id": str(profile.id), "change": change, "source_rule_id": str(rule.id), "source_rule_action": "remove"})
    op = await run(uuid.UUID(started.json()["id"]))
    assert op.change_state == "rolled_back"
    assert (await _dep(rule, host)).status == "success"


async def test_a_removal_needs_exactly_the_delete_opnexus_builds(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    await _deployed(rule, host)
    body = {"profile_id": str(profile.id), "source_rule_id": str(rule.id), "source_rule_action": "remove"}
    other = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                              json={**body, "change": {"op": "delete", "uuid": "99999999-2222-3333-4444-555555555555"}})
    assert other.status_code == 422 and "geändert" in other.text
    # not deployed on another firewall: nothing to remove there
    host2 = await make_host(name="fw2")
    profile2 = await make_profile(host2)
    none = await client.post(f"/api/guarded-change/hosts/{host2.id}/operations",
                             json={**body, "profile_id": str(profile2.id), "change": {"op": "delete", "uuid": FW_UUID}})
    assert none.status_code == 422 and "nichts zu entfernen" in none.text


async def test_the_direct_delete_of_a_managed_rule_stays_refused(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    await _deployed(rule, host)
    r = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                          json={"profile_id": str(profile.id), "change": {"op": "delete", "uuid": FW_UUID}})
    assert r.status_code == 422 and "OPNexus" in r.text


# ------------------------------------------------------------------ delete guarded (remove from every firewall, then the rule)

async def _rule_on_two(rule_kw=None):
    h1, h2 = await make_host("fw1"), await make_host("fw2")
    p1, p2 = await make_profile(h1), await make_profile(h2)
    rule = await make_rule(**(rule_kw or {}))
    await _deployed(rule, h1)
    await _deployed(rule, h2)
    return rule, (h1, p1), (h2, p2)


async def _removal_steps(client, rule, *hp):
    steps = []
    for host, prof in hp:
        ch = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/removal-change")).json()["change"]
        steps.append({"profile_id": str(prof.id), "change": ch, "source_rule_id": str(rule.id), "source_rule_action": "remove"})
    return steps


async def _run_rollout(ro_id, limit=80):
    from app.models.guarded_change import GuardedChangeOperation, GuardedChangeRollout
    from app.services.guarded_change import engine
    for _ in range(limit):
        async with SessionLocal() as db:
            ids = [o.id for o in (await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == ro_id))).all()]
        for i in ids:
            await engine.process(i)
        async with SessionLocal() as db:
            ro = await db.get(GuardedChangeRollout, ro_id)
            if ro.status != "running":
                return ro
    return ro


async def _rule_exists(rule):
    async with SessionLocal() as db:
        return await db.get(FirewallRule, rule.id) is not None


async def test_delete_guarded_removes_the_rule_from_every_firewall_and_then_deletes_it(client, respx_mock):
    FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    rule, a, b = await _rule_on_two()
    steps = await _removal_steps(client, rule, a, b)
    r = await client.post("/api/guarded-change/rollouts", json={"name": "delete", "steps": steps, "delete_rule_after": str(rule.id)})
    assert r.status_code == 200, r.text
    ro = await _run_rollout(uuid.UUID(r.json()["id"]))
    assert ro.status == "completed"
    assert not await _rule_exists(rule)
    assert await _dep(rule, a[0]) is None and await _dep(rule, b[0]) is None


async def test_delete_guarded_keeps_the_rule_when_a_later_firewall_does_not_confirm(client, respx_mock):
    fw1, fw2 = FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    fw2.post_overall = "failed"                      # the post-test on the second firewall fails: rolled back there
    rule, a, b = await _rule_on_two()
    steps = await _removal_steps(client, rule, a, b)
    r = await client.post("/api/guarded-change/rollouts", json={"steps": steps, "delete_rule_after": str(rule.id)})
    assert r.status_code == 200, r.text
    ro = await _run_rollout(uuid.UUID(r.json()["id"]))
    assert ro.status == "stopped"
    assert await _rule_exists(rule)
    assert await _dep(rule, a[0]) is None            # taken off the first firewall (confirmed)
    assert await _dep(rule, b[0]) is not None        # still deployed on the second


async def test_delete_guarded_must_cover_every_firewall_the_rule_is_deployed_to(client, respx_mock):
    FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    rule, a, b = await _rule_on_two()
    steps = await _removal_steps(client, rule, a)    # fw2 has no step
    r = await client.post("/api/guarded-change/rollouts", json={"steps": steps, "delete_rule_after": str(rule.id)})
    assert r.status_code == 422 and "fw2" in r.text and "bereitgestellt" in r.text


async def test_delete_guarded_takes_only_removal_steps_of_that_rule(client, respx_mock):
    FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    rule, a, b = await _rule_on_two()
    other = await make_rule(description="other")
    steps = await _removal_steps(client, rule, a, b)
    r = await client.post("/api/guarded-change/rollouts", json={"steps": steps, "delete_rule_after": str(other.id)})
    assert r.status_code == 422 and "genau diese Regel" in r.text
    assert await _rule_exists(rule) and await _rule_exists(other)


async def test_delete_guarded_on_one_firewall_is_a_rollout_of_one_step(client, respx_mock):
    FakePlugin(respx_mock, "fw1")
    h1 = await make_host("fw1")
    p1 = await make_profile(h1)
    rule = await make_rule()
    await _deployed(rule, h1)
    steps = await _removal_steps(client, rule, (h1, p1))
    r = await client.post("/api/guarded-change/rollouts", json={"steps": steps, "delete_rule_after": str(rule.id)})
    assert r.status_code == 200, r.text
    ro = await _run_rollout(uuid.UUID(r.json()["id"]))
    assert ro.status == "completed" and not await _rule_exists(rule)
