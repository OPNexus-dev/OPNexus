"""1.48 L4: several rules as ONE operation - bulk rollout, bulk delete and the batched revert sweep.

Per firewall the rules are written one after the other and applied once, the firewalls work at the same time. What must hold is in
``services/deploy_flow.py`` (S1-S5) and, for deletes: a row leaves the database only after its firewall confirmed delete AND apply."""
import asyncio
import uuid
from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.services import deploy_flow, management_guard, opnsense_client
from app.services import rule_management_guard_service as guard_service
from app.services.rule_deploy_service import sweep_expired_deployments
from tests import test_rules
from tests.test_deploy_parallel import RULE, Fleet, backdate, gate, limit, lock_is_free, lost, refuses


async def setup(client, respx_mock, hosts=2, rules=3, prefix="fw"):
    names = [f"{prefix}{i + 1}" for i in range(hosts)]
    fleet = Fleet(respx_mock, RULE, names)
    ids = [(await test_rules._create_host(client, n, fleet.base(n)))["id"] for n in names]
    made = []
    for i in range(rules):
        resp = await client.post("/api/rules", json=test_rules._rule_payload(ids, description=f"rule {i + 1}", destination_port=str(2000 + i)))
        assert resp.status_code == 201, resp.text
        made.append(resp.json()["id"])
    return fleet, made


async def rows(names_of=None):
    """{(rule description, host name): row} of everything that is committed."""
    from app.models.host import OpnsenseHost
    async with SessionLocal() as db:
        found = (await db.execute(select(FirewallRule.description, OpnsenseHost.name, RuleDeployment)
                                  .join(RuleDeployment, RuleDeployment.rule_id == FirewallRule.id)
                                  .join(OpnsenseHost, OpnsenseHost.id == RuleDeployment.host_id))).all()
    return {(rule[-1], host): dep for rule, host, dep in found}


async def central():
    async with SessionLocal() as db:
        return sorted(r.description[-1] for r in (await db.scalars(select(FirewallRule))).all())


async def deploy(client, rule_ids, **extra):
    items = [{"rule_id": r, "preview_token": (await client.get(f"/api/rules/{r}/preview")).json()["token"], **extra} for r in rule_ids]
    resp = await client.post("/api/rules/bulk/deploy", json={"items": items})
    assert resp.status_code == 200, resp.text
    return resp.json()


async def delete(client, rule_ids, **extra):
    resp = await client.post("/api/rules/bulk/delete", json={"items": [{"rule_id": r} for r in rule_ids], **extra})
    assert resp.status_code == 200, resp.text
    return resp.json()


def acts(fleet, host):
    return [a for _h, a in fleet.writes(host)]


def states(found):
    return {key: dep.status for key, dep in found.items()}


# ── bulk rollout ──────────────────────────────────────────────────────────────────────────────────────────────────────

async def test_one_apply_per_firewall_and_the_firewalls_work_at_once(client, respx_mock):
    fleet, ids = await setup(client, respx_mock)
    together = gate(2)
    for name in fleet.names:
        fleet.hooks[(name, "add")] = together
    request = asyncio.create_task(deploy(client, ids))
    await asyncio.wait_for(together.all_in.wait(), 10)
    together.release()
    body = await request
    assert (body["deployed"], body["attention"], body["failed"]) == (3, 0, 0)
    for name in fleet.names:
        assert acts(fleet, name) == ["add", "add", "add", "apply"]
    found = await rows()
    assert set(states(found).values()) == {"pending"} and len(found) == 6
    assert len({d.revert_deadline for d in found.values()}) == 1            # all windows start together
    assert await lock_is_free()


async def test_with_the_setting_at_one_every_rule_is_applied_on_its_own(client, respx_mock, monkeypatch):
    limit(monkeypatch, 1)
    fleet, ids = await setup(client, respx_mock)
    assert (await deploy(client, ids))["deployed"] == 3
    for name in fleet.names:
        assert acts(fleet, name) == ["add", "apply"] * 3


async def test_every_intent_is_committed_before_the_first_write_and_every_uuid_before_the_apply(client, respx_mock):
    fleet, ids = await setup(client, respx_mock)
    violations = []

    async def at_write(request):
        found = await rows()
        if len(found) != 6:
            violations.append(("intent", len(found)))

    async def at_apply(request):
        host = request.url.host.split(".")[0]
        for (rule, name), dep in (await rows()).items():
            if name == host and (dep.status != "pending" or not dep.opnsense_rule_uuid or dep.revert_deadline is None):
                violations.append(("uuid", rule, name, dep.status))

    for name in fleet.names:
        fleet.hooks[(name, "add")] = at_write
        fleet.hooks[(name, "apply")] = at_apply
    assert (await deploy(client, ids))["deployed"] == 3
    assert violations == []


async def test_a_refused_rule_drops_out_and_the_others_go_on(client, respx_mock):
    fleet, ids = await setup(client, respx_mock)
    items = [{"rule_id": r, "preview_token": (await client.get(f"/api/rules/{r}/preview")).json()["token"]} for r in ids]
    items[1]["preview_token"] = "0" * 64
    body = (await client.post("/api/rules/bulk/deploy", json={"items": items})).json()
    assert [r["status"] for r in body["results"]] == ["deployed", "failed", "deployed"]
    assert acts(fleet, "fw1") == ["add", "add", "apply"]
    assert sorted({k[0] for k in await rows()}) == ["1", "3"]


async def test_a_failed_joint_apply_marks_every_rule_of_that_firewall_with_the_revert_armed(client, respx_mock):
    fleet, ids = await setup(client, respx_mock)
    fleet.hooks[("fw1", "apply")] = lost
    body = await deploy(client, ids)
    assert [r["status"] for r in body["results"]] == ["attention"] * 3
    found = await rows()
    for (rule, host), dep in found.items():
        assert dep.status == ("error" if host == "fw1" else "pending"), (rule, host)
        assert dep.revert_deadline is not None and dep.opnsense_rule_uuid


async def test_a_refused_write_leaves_the_others_of_the_firewall_to_be_applied(client, respx_mock):
    fleet, ids = await setup(client, respx_mock)
    count = []

    async def second_is_refused(request):
        count.append(1)
        if len(count) == 2:
            return await refuses(request)

    fleet.hooks[("fw1", "add")] = second_is_refused
    await deploy(client, ids)
    assert acts(fleet, "fw1") == ["add", "add", "add", "apply"]
    found = await rows()
    assert (found[("2", "fw1")].status, found[("2", "fw1")].revert_deadline) == ("error", None)
    assert {found[(r, "fw1")].status for r in "13"} == {"pending"}


async def test_after_a_lost_write_nothing_more_is_sent_to_that_firewall(client, respx_mock):
    fleet, ids = await setup(client, respx_mock)
    count = []

    async def second_is_lost(request):
        count.append(1)
        if len(count) == 2:
            return await lost(request)

    fleet.hooks[("fw1", "add")] = second_is_lost
    await deploy(client, ids)
    assert acts(fleet, "fw1") == ["add", "add", "apply"]
    found = await rows()
    assert found[("1", "fw1")].status == "pending"
    assert found[("2", "fw1")].status == "revert_failed"                       # outcome unknown
    assert (found[("3", "fw1")].status, found[("3", "fw1")].opnsense_rule_uuid) == ("error", None)      # never sent
    assert "Nicht geschrieben" in found[("3", "fw1")].message
    assert {found[(r, "fw2")].status for r in "123"} == {"pending"}


async def test_a_partly_written_firewall_is_not_applied_when_that_would_cut_the_way_in(client, respx_mock, monkeypatch):
    fleet, ids = await setup(client, respx_mock)
    real = guard_service.check_rules

    async def check(db, pairs, *, fresh=False, contexts=None):
        answer = await real(db, pairs, fresh=fresh, contexts=contexts)
        if contexts and len(pairs) == 2:            # the question about the written rules only
            for h in answer["hosts"]:
                h["risk"], h["findings"] = "blocks", [{"who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "reason": "rule", "sure": True}]
        return answer

    monkeypatch.setattr(guard_service, "check_rules", check)
    count = []

    async def second_is_refused(request):
        count.append(1)
        if len(count) == 2:
            return await refuses(request)

    fleet.hooks[("fw1", "add")] = second_is_refused
    await deploy(client, ids)
    assert acts(fleet, "fw1") == ["add", "add", "add", "del", "del"] and acts(fleet, "fw2")[-1] == "apply"      # taken back, not applied
    found = await rows()
    for rule in "13":
        dep = found[(rule, "fw1")]
        assert (dep.status, dep.revert_deadline, dep.opnsense_rule_uuid) == ("error", None, None) and "Nicht angewendet" in dep.message
    fleet.calls.clear()
    async with SessionLocal() as db:
        await sweep_expired_deployments(db)
    assert acts(fleet, "fw1") == []


async def test_a_crash_after_the_first_write_keeps_every_rule_on_record(client, respx_mock, monkeypatch):
    fleet, ids = await setup(client, respx_mock)

    def broken(*args, **kwargs):
        raise RuntimeError("database gone")

    monkeypatch.setattr(deploy_flow, "_record_written", broken)
    body = await deploy(client, ids)
    assert [r["status"] for r in body["results"]] == ["failed"] * 3
    assert not [w for w in fleet.writes() if w[1] == "apply"]
    found = await rows()
    assert len(found) == 6 and set(states(found).values()) == {"revert_failed"}
    assert await lock_is_free()


async def test_the_sum_is_judged_and_a_finding_drops_every_rule_of_that_firewall(client, respx_mock, monkeypatch):
    fleet, ids = await setup(client, respx_mock)

    async def check(db, pairs, *, fresh=False, contexts=None):
        hosts = {h.id: h for _, on in pairs for h in on}.values()
        return management_guard.combine([{**management_guard.new_result(h), **(
            {"risk": "blocks", "findings": [{"who": "opnexus", "port": 443, "sure": True}]} if h.name == "fw1" else {})} for h in hosts])

    async def alone(db, rule, hosts, *, fresh=False):
        return management_guard.combine([])

    monkeypatch.setattr(guard_service, "check_rules", check)
    monkeypatch.setattr(guard_service, "check_rule", alone)
    body = await deploy(client, ids)
    assert {r["error"]["code"] for r in body["results"]} == {"MANAGEMENT_PATH_AT_RISK"}
    assert fleet.writes() == [] and await rows() == {}
    # one acknowledged rule does not cover a finding that only the combination has
    items = [{"rule_id": r, "preview_token": (await client.get(f"/api/rules/{r}/preview")).json()["token"],
              "acknowledge_management_risk": i == 0} for i, r in enumerate(ids)]
    body = (await client.post("/api/rules/bulk/deploy", json={"items": items})).json()
    assert body["failed"] == 3 and fleet.writes() == []
    # the combined finding acknowledged for every rule
    assert (await deploy(client, ids, acknowledge_management_risk=True))["deployed"] == 3


async def test_reverting_one_rule_after_the_joint_apply_leaves_the_others(client, respx_mock):
    fleet, ids = await setup(client, respx_mock)
    await deploy(client, ids)
    before = await rows()
    fleet.calls.clear()
    await backdate(RULE, uuid.UUID(ids[1]))
    async with SessionLocal() as db:
        await sweep_expired_deployments(db)
    for name in fleet.names:
        assert acts(fleet, name) == ["del", "apply"]
        assert [p for h, m, p in fleet.calls if h == name and "delRule" in p] == [f"/api/firewall/filter/delRule/{before[('2', name)].opnsense_rule_uuid}"]
    assert sorted({k[0] for k in await rows()}) == ["1", "3"]
    assert (await client.post("/api/rules/bulk/confirm", json={"rule_ids": ids})).json()["confirmed"] == 4


async def test_the_sweeper_reverts_all_rules_of_a_firewall_with_one_apply(client, respx_mock):
    fleet, ids = await setup(client, respx_mock)
    await deploy(client, ids)
    fleet.calls.clear()
    await backdate(RULE)
    together = gate(2)
    for name in fleet.names:
        fleet.hooks[(name, "apply")] = together

    async def sweep():
        async with SessionLocal() as db:
            return await sweep_expired_deployments(db)

    running = asyncio.create_task(sweep())
    await asyncio.wait_for(together.all_in.wait(), 10)
    assert len(await rows()) == 6                                    # nothing is gone before the apply is confirmed
    together.release()
    assert len(await running) == 6
    for name in fleet.names:
        assert acts(fleet, name) == ["del", "del", "del", "apply"]
    assert await rows() == {}


async def test_a_failed_apply_in_the_sweep_keeps_the_rows_of_that_firewall(client, respx_mock):
    fleet, ids = await setup(client, respx_mock)
    await deploy(client, ids)
    await backdate(RULE)
    fleet.hooks[("fw1", "apply")] = lost
    async with SessionLocal() as db:
        await sweep_expired_deployments(db)
    found = await rows()
    assert {k[1] for k in found} == {"fw1"} and set(states(found).values()) == {"revert_failed"} and len(found) == 3


# ── bulk delete ───────────────────────────────────────────────────────────────────────────────────────────────────────

async def deployed(client, respx_mock, **kw):
    fleet, ids = await setup(client, respx_mock, **kw)
    await deploy(client, ids)
    await client.post("/api/rules/bulk/confirm", json={"rule_ids": ids})
    fleet.calls.clear()
    return fleet, ids


async def test_bulk_delete_one_apply_per_firewall_at_once_and_rows_leave_after_it(client, respx_mock):
    fleet, ids = await deployed(client, respx_mock)
    together = gate(2)
    for name in fleet.names:
        fleet.hooks[(name, "apply")] = together
    request = asyncio.create_task(delete(client, ids))
    await asyncio.wait_for(together.all_in.wait(), 10)
    assert len(await rows()) == 6 and await central() == ["1", "2", "3"]
    together.release()
    body = await request
    assert (body["deleted"], body["failed"]) == (3, 0)
    for name in fleet.names:
        assert acts(fleet, name) == ["del", "del", "del", "apply"]
    assert await rows() == {} and await central() == []


async def test_bulk_delete_keeps_what_the_apply_did_not_confirm(client, respx_mock):
    fleet, ids = await deployed(client, respx_mock)
    fleet.hooks[("fw1", "apply")] = lost
    body = await delete(client, ids)
    assert (body["deleted"], body["failed"]) == (0, 3)
    found = await rows()
    assert {k[1] for k in found} == {"fw1"} and len(found) == 3 and set(states(found).values()) == {"error"}
    assert await central() == ["1", "2", "3"]
    fleet.hooks.clear()                                              # a second try: "not found" is fine, apply again
    assert (await delete(client, ids))["deleted"] == 3
    assert await rows() == {}


async def test_bulk_delete_one_refused_delete_keeps_only_that_rule(client, respx_mock):
    fleet, ids = await deployed(client, respx_mock)

    of_rule_2 = (await rows())[("2", "fw1")].opnsense_rule_uuid

    async def second_is_refused(request):
        if request.url.path.endswith(of_rule_2):
            return await refuses(request)

    fleet.hooks[("fw1", "del")] = second_is_refused
    body = await delete(client, ids)
    assert body["deleted"] == 2 and body["failed"] == 1
    assert list(await rows()) == [("2", "fw1")] and await central() == ["2"]
    assert acts(fleet, "fw1") == ["del", "del", "del", "apply"]


@pytest.mark.parametrize("phase", ["del", "apply"])
async def test_an_aborted_bulk_delete_removes_nothing_from_the_database(client, respx_mock, phase):
    from app.models.host import OpnsenseHost
    from app.services import bulk_rule_service, checked_deploy
    fleet, ids = await deployed(client, respx_mock)
    stuck = gate(2)
    for name in fleet.names:
        fleet.hooks[(name, phase)] = stuck

    class Item:
        def __init__(self, rule_id):
            self.rule_id, self.acknowledge_management_risk = uuid.UUID(rule_id), False

    async def run():
        async with SessionLocal() as db:
            await bulk_rule_service.delete(db, [Item(i) for i in ids], lambda rid: checked_deploy.load_rule(db, rid))

    task = asyncio.create_task(run())
    await asyncio.wait_for(stuck.all_in.wait(), 10)
    assert not await lock_is_free()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 20)
    assert len(await rows()) == 6 and await central() == ["1", "2", "3"]
    assert await lock_is_free()


async def test_bulk_delete_refuses_an_open_rule_and_deletes_the_others(client, respx_mock):
    fleet, ids = await deployed(client, respx_mock)
    async with SessionLocal() as db:
        dep = (await db.scalars(select(RuleDeployment).where(RuleDeployment.rule_id == uuid.UUID(ids[0])))).first()
        dep.status = "pending"
        await db.commit()
    body = await delete(client, ids)
    assert [r["status"] for r in body["results"]] == ["failed", "deleted", "deleted"]
    assert await central() == ["1"]


async def test_bulk_delete_keep_on_firewalls_sends_nothing(client, respx_mock):
    fleet, ids = await deployed(client, respx_mock)
    assert (await delete(client, ids, keep_on_firewalls=True))["deleted"] == 3
    assert fleet.writes() == [] and await central() == []


async def test_a_single_delete_works_on_the_firewalls_at_once(client, respx_mock):
    fleet, ids = await deployed(client, respx_mock, hosts=3, rules=1)
    together = gate(3)
    for name in fleet.names:
        fleet.hooks[(name, "del")] = together
    request = asyncio.create_task(client.delete(f"/api/rules/{ids[0]}"))
    await asyncio.wait_for(together.all_in.wait(), 10)
    together.release()
    assert (await request).status_code == 204
    assert await rows() == {}


async def test_a_single_delete_that_one_firewall_refuses_keeps_the_rule(client, respx_mock):
    fleet, ids = await deployed(client, respx_mock, hosts=3, rules=1)
    fleet.hooks[("fw2", "del")] = refuses
    assert (await client.delete(f"/api/rules/{ids[0]}")).status_code == 502
    assert list(await rows()) == [("1", "fw2")] and await central() == ["1"]


async def test_an_unexpected_error_in_a_check_skips_the_rest_and_rolls_out_what_passed(client, respx_mock, monkeypatch):
    from app.services import checked_deploy
    fleet, ids = await setup(client, respx_mock)
    real, seen = checked_deploy.prepare_checked, []

    async def prepare(db, kind, object_id, **kw):
        seen.append(object_id)
        if len(seen) == 2:
            raise RuntimeError("database went away")
        return await real(db, kind, object_id, **kw)

    monkeypatch.setattr(checked_deploy, "prepare_checked", prepare)
    body = await deploy(client, ids)
    assert [r["status"] for r in body["results"]] == ["deployed", "failed", "skipped"]
    assert body["results"][1]["error"]["code"] == "BULK_DEPLOY_UNEXPECTED"
    assert acts(fleet, "fw1") == ["add", "apply"]
