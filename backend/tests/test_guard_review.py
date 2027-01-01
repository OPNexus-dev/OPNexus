"""1.48 review of the management-path guard (E1-E4): a fake firewall that keeps the stored configuration and the running rules apart,
so that "was it applied?" and "what would the next apply load?" can both be asked."""
import asyncio
import copy
from datetime import datetime, timedelta, timezone
import json
import uuid

import httpx
import pytest
from sqlalchemy import select, text

from app.database import SessionLocal, engine
from app.models.alias_deployment import AliasDeployment
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.rule_deployment import RuleDeployment
from app.services import audit_service, deploy_flow, management_guard, opnsense_client, rule_deploy_service, rule_management_guard_service
from app.services import checked_deploy, policy_hierarchy_deploy_service
from app.services.alias_deploy_service import sweep_expired_alias_deployments
from app.services.rule_analysis import context as ctx_mod
from app.services.rule_deploy_service import sweep_expired_deployments
from tests.test_aliases import _alias_payload
from tests.test_deploy_parallel import limit
from tests.test_guard_recheck import meanwhile, takes_the_lock
from tests.test_outbound_nat import _nat_payload
from tests.test_port_forward import _pf_payload
from tests.test_policy_hierarchy import _create_group, _create_host_in_group, _hrule_payload
from tests.test_rule_analysis_api import FIXTURE, FW, _mock_fw
from tests.test_rule_usage_overlap import _deploy_row, _rule
from tests.test_rules import _create_host

PC, PC2 = "10.20.30.50", "10.20.30.60"


@pytest.fixture(autouse=True)
def _fresh():
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()
    yield
    ctx_mod.clear_cache()


class Box:
    """``rows`` = the configuration (what searchRule shows), ``running`` = what the last apply loaded. ``refuse``: (verb, uuid or
    description) answered with "failed"."""

    def __init__(self, respx_mock, rows):
        _mock_fw(respx_mock)
        self.rows, self.running, self.refuse, self.log, self.n = rows, copy.deepcopy(rows), set(), [], 0
        self.moves, self.bad_moves = 0, set()      # the numbers of the moveRuleBefore calls the firewall refuses
        self.silent_moves = set()      # carried out, the answer never arrives
        self.refuse_to_end = False     # setRule that only sets the sequence (a rule back to the end of its group) is refused
        respx_mock.get(f"{FW}/api/firewall/filter/searchRule").mock(
            side_effect=lambda r: httpx.Response(200, json={"rows": copy.deepcopy(self.rows), "total": len(self.rows)}))
        respx_mock.get(f"{FW}/api/diagnostics/firewall/pf_statistics/rules").mock(return_value=httpx.Response(404, json={}))
        respx_mock.post(url__regex=rf"{FW}/api/firewall/filter/.*").mock(side_effect=self.post)
        respx_mock.post(f"{FW}/api/firewall/alias/reconfigure").mock(side_effect=self.reconfigure_aliases)

    async def reconfigure_aliases(self, request):
        self.log.append("alias/reconfigure")
        self.running = copy.deepcopy(self.rows)      # as live (26.7): it reloads the whole filter
        return httpx.Response(200, json={"status": "ok"})

    async def post(self, request):
        path = request.url.path.split("/filter/")[1]
        verb, _, u = path.partition("/")
        body = json.loads(request.content or b"{}").get("rule", {})
        await asyncio.sleep(0.05)
        self.log.append(path)
        if (verb, u) in self.refuse or (verb, body.get("description")) in self.refuse or (self.refuse_to_end and set(body) == {"sequence"}):
            return httpx.Response(200, json={"result": "failed", "validations": {"x": "no"}})
        if verb == "toggleRule":
            target, state = u.split("/")
            next(r for r in self.rows if r["uuid"] == target)["enabled"] = state
            return httpx.Response(200, json={"result": "enabled" if state == "1" else "disabled"})
        if verb == "moveRuleBefore":
            moved, _, target = u.partition("/")
            self.moves += 1
            if self.moves in self.bad_moves:
                return httpx.Response(200, json={"status": "error"})
            order = sorted(self.rows, key=lambda r: r["sort_order"])
            item = next(r for r in order if r["uuid"] == moved)
            order.remove(item)
            order.insert([r["uuid"] for r in order].index(target), item)
            for n, r in enumerate(order):
                r["sort_order"] = f"400000.{n + 1:07d}"
            if self.moves in self.silent_moves:
                raise httpx.ReadTimeout("no answer")
            return httpx.Response(200, json={"status": "ok"})
        if verb == "setRule":
            found = next((r for r in self.rows if r["uuid"] == u), None)
            if found is None:      # as live (26.7): "saved", and the deleted rule exists again, at the end
                self.rows.append({**row(u, 9999), **body})
            elif set(body) == {"sequence"}:
                order = sorted(self.rows, key=lambda r: r["sort_order"])
                order.remove(found)
                for n, r in enumerate([*order, found]):
                    r["sort_order"] = f"400000.{n + 1:07d}"
            else:
                found.update(body)
        elif verb == "delRule":
            had = any(r["uuid"] == u for r in self.rows)
            self.rows = [r for r in self.rows if r["uuid"] != u]
            return httpx.Response(200, json={"result": "deleted" if had else "not found"})
        elif verb == "addRule":
            self.n += 1
            self.rows.append({**self.rows[0], **body, "uuid": f"new-{self.n}", "sort_order": f"400000.{9000 + self.n:07d}"})
            return httpx.Response(200, json={"result": "saved", "uuid": f"new-{self.n}"})
        elif verb == "apply":
            self.running = copy.deepcopy(self.rows)
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(200, json={"result": "saved", "status": "ok"})


def row(u, n, **over):
    r = {"uuid": u, "description": u, "enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in",
         "ipprotocol": "inet", "protocol": "any", "source_net": "any", "source_port": "", "destination_net": "any",
         "destination_port": "", "sort_order": f"400000.{n:07d}", "is_automatic": None}
    r.update(over)
    return r


def own(monkeypatch, address=PC):
    async def f(host):
        return address
    monkeypatch.setattr(opnsense_client, "own_source_address", f)


def open_way(rows):
    """Does the fake let OPNexus in: the first enabled test rule by order decides (all of them match it)."""
    for r in sorted(rows, key=lambda r: r["sort_order"]):
        if str(r["enabled"]) == "1" and r["uuid"] in ("a", "b", "p1", "p2"):
            return r["action"] == "pass"
    return True


async def deployed(client, respx_mock, monkeypatch, specs):
    """``specs``: (uuid on the firewall, action, enabled of the CENTRAL rule); the firewall has all of them switched on."""
    own(monkeypatch)
    box = Box(respx_mock, [row(u, i + 1, action=a) for i, (u, a, _) in enumerate(specs)])
    host = await _create_host(client, "fw-a", FW)
    ids = {}
    for u, a, enabled in specs:
        r = await _rule(client, [host["id"]], u, protocol="any", source_net="any", destination_port="", action=a, enabled=enabled)
        await _deploy_row(r["id"], host["id"], u)
        async with SessionLocal() as db:      # what was rolled out: the rule, switched on
            dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.opnsense_rule_uuid == u))
            dep.last_payload = {k: v for k, v in box.rows[[x["uuid"] for x in box.rows].index(u)].items()
                                if k not in ("uuid", "sort_order", "is_automatic")}
            await db.commit()
        ids[u] = r["id"]
    return box, host, ids


async def bulk(client, ids, ack=()):
    items = [{"rule_id": i, "preview_token": (await client.get(f"/api/rules/{i}/preview")).json()["token"],
              "acknowledge_management_risk": i in ack} for i in ids]
    r = await client.post("/api/rules/bulk/deploy", json={"items": items})
    assert r.status_code == 200, r.text
    return r.json()["results"]


async def deployments():
    async with SessionLocal() as db:
        return {d.opnsense_rule_uuid: d for d in (await db.scalars(select(RuleDeployment))).all()}


async def sweep():
    async with SessionLocal() as db:
        await sweep_expired_deployments(db)


# ── E3: an acknowledgement covers its own source and destination ─────────────────────────────────────────────

@pytest.mark.parametrize("value", [8, 1])
@pytest.mark.parametrize("other", ["source", "destination"])
async def test_an_acknowledgement_does_not_cover_another_path(client, respx_mock, monkeypatch, value, other):
    limit(monkeypatch, value)
    own(monkeypatch, "10.20.30.99")
    governance = {"cleanup_management_sources": [PC, PC2] if other == "source" else [PC]}
    assert (await client.put("/api/settings/governance", json=governance)).status_code == 200
    box = Box(respx_mock, [row("a", 50)])
    host = await _create_host(client, "fw-a", FW)
    first = dict(source_net=PC, destination_net="any" if other == "source" else "198.51.100.200")     # the address in base_url
    second = dict(source_net=PC2, destination_net="any") if other == "source" else dict(source_net=PC, destination_net="203.0.113.57")   # WAN
    x = await _rule(client, [host["id"]], "x", protocol="tcp", destination_port="443", placement="top", **first)
    y = await _rule(client, [host["id"]], "y", protocol="tcp", destination_port="443", placement="top", **second)
    singles = [(await client.get(f"/api/rules/{r['id']}/management-check")).json() for r in (x, y)]
    assert [s["risk"] for s in singles] == ["blocks", "blocks"]
    assert all(set(f) <= {"who", "port", "interface", "verdict", "reason", "sure"} for s in singles for f in s["hosts"][0]["findings"])
    results = await bulk(client, [x["id"], y["id"]], ack={x["id"]})
    refused = [r["error"] and r["error"]["code"] for r in results]
    if value > 1:       # one operation: the acknowledged rule does not carry the other one through
        assert refused == ["MANAGEMENT_PATH_AT_RISK"] * 2 and box.log == []
    else:               # rule after rule: the second one is refused on its own
        assert refused == [None, "MANAGEMENT_PATH_AT_RISK"] and sum(p == "addRule" for p in box.log) == 1


# ── E4: two pushes at once ──────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value", [8, 1])
async def test_two_pushes_at_once_cannot_close_the_way_in_together(client, respx_mock, monkeypatch, value):
    limit(monkeypatch, value)
    box, _host, ids = await deployed(client, respx_mock, monkeypatch, [("p1", "pass", False), ("p2", "pass", False), ("b", "block", True)])
    from app.routers.governance import get_settings as governance
    async with SessionLocal() as db:
        await governance(db)
        await db.commit()

    async def one(i):
        token = (await client.get(f"/api/rules/{i}/preview")).json()["token"]
        return await client.post(f"/api/rules/{i}/deploy", json={"preview_token": token})

    done = await asyncio.gather(one(ids["p1"]), one(ids["p2"]))
    assert sorted(r.status_code for r in done) == [200, 409]
    assert next(r for r in done if r.status_code == 409).json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert open_way(box.running) and open_way(box.rows)
    refused = (await deployments())["p1" if done[0].status_code == 409 else "p2"]
    assert (refused.status, refused.revert_deadline) == ("success", None)      # the intent is withdrawn


# ── E2: a held-back bulk rollout leaves nothing for the next apply ──────────────────────────────────────────

@pytest.mark.parametrize("value", [8, 1])
async def test_a_refused_bulk_rollout_is_taken_back_before_the_next_push(client, respx_mock, monkeypatch, value):
    limit(monkeypatch, value)
    box, host, ids = await deployed(client, respx_mock, monkeypatch, [("a", "pass", False), ("b", "block", False)])
    box.refuse.add(("setRule", "b"))
    await bulk(client, [ids["b"], ids["a"]])
    assert open_way(box.running) and open_way(box.rows)
    other = await _rule(client, [host["id"]], "unrelated", action="pass", destination_port="8123")
    await bulk(client, [other["id"]])
    assert open_way(box.running)


async def test_what_cannot_be_taken_back_blocks_every_other_apply_until_it_is(client, respx_mock, monkeypatch):
    limit(monkeypatch, 8)
    box, host, ids = await deployed(client, respx_mock, monkeypatch, [("a", "pass", False), ("b", "block", False)])
    box.refuse.add(("setRule", "b"))
    real = box.post

    async def take_back_fails(request):
        if request.url.path.endswith("setRule/a") and json.loads(request.content)["rule"]["enabled"] == "1":
            box.log.append("setRule/a (refused)")
            return httpx.Response(200, json={"result": "failed", "validations": {"x": "no"}})
        return await real(request)

    respx_mock.post(url__regex=rf"{FW}/api/firewall/filter/.*").mock(side_effect=take_back_fails)
    await bulk(client, [ids["b"], ids["a"]])
    assert open_way(box.running) and not open_way(box.rows)           # still in the configuration
    held = (await deployments())["a"]
    assert held.status == "error" and held.message.startswith("Noch in der Firewall-Konfiguration")
    other = await _rule(client, [host["id"]], "unrelated", action="pass", destination_port="8123")
    result = (await bulk(client, [other["id"]]))[0]
    assert result["error"]["code"] == "FIREWALL_HOLDS_UNAPPLIED_CHANGE"
    await sweep()                                                     # still refused: stays marked, nothing applied
    held = (await deployments())["a"]
    assert held.status == "revert_failed" and held.message.startswith("Noch in der Firewall-Konfiguration")
    assert "apply" not in box.log and open_way(box.running)
    respx_mock.post(url__regex=rf"{FW}/api/firewall/filter/.*").mock(side_effect=real)
    token = (await client.get(f"/api/rules/{ids['a']}/preview")).json()["token"]
    retried = await client.post(f"/api/rules/{ids['a']}/deployments/{host['id']}/retry-rollback", json={"preview_token": token})
    assert retried.status_code == 204, retried.text
    assert open_way(box.running) and open_way(box.rows)
    assert (await bulk(client, [other["id"]]))[0]["status"] == "deployed"


# ── E1: a bulk delete is reversible until the deletes are accepted ──────────────────────────────────────────

async def delete(client, *ids):
    r = await client.post("/api/rules/bulk/delete", json={"items": [{"rule_id": i} for i in ids]})
    assert r.status_code == 200, r.text
    return r.json()["results"]


def switches(rows):
    return {r["uuid"]: r["enabled"] for r in rows}


async def pass_and_block(client, respx_mock, monkeypatch, value=8):
    limit(monkeypatch, value)
    return await deployed(client, respx_mock, monkeypatch, [("a", "pass", True), ("b", "block", True)])


@pytest.mark.parametrize("value", [8, 1])
async def test_a_bulk_delete_with_a_refused_delete_does_not_lock_out_when_repeated(client, respx_mock, monkeypatch, value):
    box, _host, ids = await pass_and_block(client, respx_mock, monkeypatch, value)
    box.refuse.add(("delRule", "b"))
    await delete(client, ids["b"], ids["a"])
    await sweep()
    assert open_way(box.running) and open_way(box.rows)
    box.refuse.clear()
    await delete(client, ids["a"] if "a" in await deployments() else ids["b"])
    assert open_way(box.running) and open_way(box.rows)


async def test_a_refused_switch_off_puts_the_others_back(client, respx_mock, monkeypatch):
    box, _host, ids = await pass_and_block(client, respx_mock, monkeypatch)
    box.refuse.add(("toggleRule", "b/0"))
    results = await delete(client, ids["b"], ids["a"])
    assert [r["status"] for r in results] == ["failed", "failed"]
    assert switches(box.rows) == {"a": "1", "b": "1"} and box.log[-1] == "toggleRule/a/1"
    assert not [p for p in box.log if p == "apply" or p.startswith("delRule")]
    assert {(d.status, d.revert_deadline) for d in (await deployments()).values()} == {("error", None)}
    box.log.clear()
    assert (await delete(client, ids["a"]))[0]["error"]["code"] == "MANAGEMENT_PATH_AT_RISK" and box.log == []


async def test_a_rule_that_cannot_be_switched_on_again_is_held_and_the_sweeper_does_it(client, respx_mock, monkeypatch):
    box, host, ids = await pass_and_block(client, respx_mock, monkeypatch)
    box.refuse |= {("toggleRule", "b/0"), ("toggleRule", "a/1")}
    await delete(client, ids["b"], ids["a"])
    held = (await deployments())["a"]
    assert switches(box.rows)["a"] == "0" and held.status == "error" and held.message.startswith("Noch in der Firewall-Konfiguration")
    other = await _rule(client, [host["id"]], "unrelated", action="pass", destination_port="8123")
    assert (await bulk(client, [other["id"]]))[0]["error"]["code"] == "FIREWALL_HOLDS_UNAPPLIED_CHANGE"
    assert (await delete(client, ids["b"]))[0]["error"]["code"] == "FIREWALL_HOLDS_UNAPPLIED_CHANGE"
    assert "apply" not in box.log
    await sweep()
    assert switches(box.rows) == {"a": "1", "b": "1"} and open_way(box.running)
    assert (await bulk(client, [other["id"]]))[0]["status"] == "deployed"


async def test_a_bulk_delete_that_dies_while_switching_off_is_undone_by_the_sweeper(client, respx_mock, monkeypatch):
    box, _host, ids = await pass_and_block(client, respx_mock, monkeypatch)
    real = opnsense_client.toggle_rule

    async def dies(host, uuid_, enabled):
        if uuid_ == "b" and not enabled:
            raise RuntimeError("process gone")
        return await real(host, uuid_, enabled)

    monkeypatch.setattr(opnsense_client, "toggle_rule", dies)
    with pytest.raises(RuntimeError):
        await delete(client, ids["a"], ids["b"])
    assert switches(box.rows)["a"] == "0" and open_way(box.running)
    await sweep()
    assert switches(box.rows) == {"a": "1", "b": "1"} and open_way(box.running)
    assert {d.status for d in (await deployments()).values()} == {"reverted"}


async def test_a_bulk_delete_goes_through(client, respx_mock, monkeypatch):
    limit(monkeypatch, 8)
    box, _host, ids = await deployed(client, respx_mock, monkeypatch, [("p1", "pass", True), ("p2", "pass", True)])
    assert [r["status"] for r in await delete(client, ids["p1"], ids["p2"])] == ["deleted", "deleted"]
    assert box.rows == [] and box.running == [] and await deployments() == {} and box.log.count("apply") == 1


# ── E6: a lost lock stops a delete before the apply ─────────────────────────────────────────────────────────

async def test_a_lost_lock_stops_a_bulk_delete_before_the_apply(client, respx_mock, monkeypatch):
    limit(monkeypatch, 8)
    box, _host, ids = await deployed(client, respx_mock, monkeypatch, [("p1", "pass", True), ("p2", "pass", True)])
    real = box.post

    async def lose_the_lock(request):
        if "delRule/p2" in request.url.path:
            async with engine.connect() as conn:
                await conn.execute(text("select pg_terminate_backend(pid) from pg_locks where locktype='advisory' and objid=728194031 and granted"))
        return await real(request)

    respx_mock.post(url__regex=rf"{FW}/api/firewall/filter/.*").mock(side_effect=lose_the_lock)
    with pytest.raises(Exception):  # noqa: B017 - whatever the driver says about the dead connection
        await delete(client, ids["p1"], ids["p2"])
    assert "apply" not in box.log


# ── E7: what planning records is written only with the plan ─────────────────────────────────────────────────

@pytest.mark.parametrize("value", [8, 1])
async def test_an_entry_of_a_failed_plan_is_not_written(client, monkeypatch, value):
    limit(monkeypatch, value)

    async def plan(number):
        async with SessionLocal() as other:
            assert not (await other.scalars(select(AuditEvent).where(AuditEvent.action == "relink"))).all()
        if number == 2:
            raise RuntimeError("second firewall cannot be planned")
        await audit_service.persist_planned(db, kind="alias", action="relink", status="accepted", entity_id="x", entity_name="x")
        return object()

    async with SessionLocal() as db:
        with pytest.raises(RuntimeError):
            async with deploy_flow.push_hosts(db, [1, 2], plan):
                pass
    async with SessionLocal() as other:
        assert not (await other.scalars(select(AuditEvent).where(AuditEvent.action == "relink"))).all()


# ── which addresses of the firewall are asked about ─────────────────────────

async def test_every_interface_address_is_asked_about_and_link_local_takes_no_place(client, respx_mock, monkeypatch):
    """The rule blocks the way to the address of the LAST of many interfaces: it used to be beyond the first four addresses."""
    own(monkeypatch, PC)
    Box(respx_mock, [row("a", 50)])
    info = copy.deepcopy(FIXTURE["interfaces"])
    info["rows"] += [{"identifier": f"opt{n}", "device": f"vlan0.{n}", "description": f"VLAN{n}", "ipv4": [{"ipaddr": f"198.18.{n}.1/24"}],
                      "ipv6": [{"ipaddr": f"fe80::{n}/64"}], "gateways": None, "routes": [], "vlan_tag": str(n)} for n in range(1, 9)]
    respx_mock.get(f"{FW}/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(200, json=info))
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, [host["id"]], "x", protocol="tcp", source_net=PC, destination_net="198.18.8.1", destination_port="443",
                       placement="top")
    answer = (await client.get(f"/api/rules/{rule['id']}/management-check")).json()
    assert answer["risk"] == "blocks", answer

    ctx = await ctx_mod.load_context(await _host_row(host["id"]), use_cache=False)
    targets, _, cut = management_guard._ports(await _host_row(host["id"]), ctx, ())
    assert not cut and not any(a.is_link_local for a in targets)
    assert {str(a) for a in targets} >= {f"198.18.{n}.1" for n in range(1, 9)}
    monkeypatch.setattr(management_guard, "MAX_DESTINATIONS", 3)      # more addresses than the bound: never "nothing to lose"
    answer = (await client.get(f"/api/rules/{rule['id']}/management-check")).json()
    assert answer["risk"] != "none", answer


async def _host_row(host_id):
    async with SessionLocal() as db:
        return await db.get(OpnsenseHost, uuid.UUID(host_id))


# ── F1 (third review): a move that is refused after other rules were written ─────────────────────────────────

def way(rows):
    """Is the way in open in ``rows``: the first enabled of the old pass rule, the block and the management pass decides."""
    for r in sorted(rows, key=lambda r: r["sort_order"]):
        if str(r["enabled"]) == "1" and r["description"] in ("a", "blk", "mgmt"):
            return r["action"] == "pass"
    return True


async def block_and_pass(client, respx_mock, monkeypatch, bad_moves):
    limit(monkeypatch, 8)
    own(monkeypatch)
    box = Box(respx_mock, [row("a", 50)])
    box.bad_moves = bad_moves
    host = await _create_host(client, "fw-a", FW)
    blk = await _rule(client, [host["id"]], "blk", protocol="any", source_net="any", destination_port="", placement="top")
    mgmt = await _rule(client, [host["id"]], "mgmt", action="pass", protocol="any", source_net=PC, destination_port="", placement="top")
    return box, host, blk, mgmt


async def test_a_refused_move_takes_the_written_rules_back(client, respx_mock, monkeypatch):
    box, _, blk, mgmt = await block_and_pass(client, respx_mock, monkeypatch, {2, 3, 4, 5})      # the block moves up, the pass rule cannot
    results = await bulk(client, [blk["id"], mgmt["id"]])
    assert "apply" not in box.log and [r["uuid"] for r in box.rows] == ["a"], box.log
    assert all(d.revert_deadline is None and d.message == deploy_flow.POSITION_REFUSED for d in (await deployments()).values()), results
    assert way(box.rows) and way(box.running)


async def test_an_existing_rule_that_was_moved_goes_back_to_its_place(client, respx_mock, monkeypatch):
    box, host, blk, mgmt = await block_and_pass(client, respx_mock, monkeypatch, set())
    await deployed_at_the_end(box, host, blk)
    box.bad_moves = {box.moves + 2}      # the existing block rule moves up, the new pass rule cannot
    box.log.clear()
    await bulk(client, [blk["id"], mgmt["id"]])
    assert "moveRuleBefore/blk-uuid/a" in box.log, box.log      # it did move up
    assert [r["description"] for r in sorted(box.rows, key=lambda r: r["sort_order"])] == ["a", "blk"], box.log
    assert not any(deploy_flow.is_held_back(d) for d in (await deployments()).values())


@pytest.mark.parametrize("retry", [True, False])
async def test_a_rule_that_cannot_be_put_back_holds_the_firewall(client, respx_mock, monkeypatch, retry):
    box, host, blk, mgmt = await block_and_pass(client, respx_mock, monkeypatch, set())
    await deployed_at_the_end(box, host, blk)
    box.bad_moves, box.refuse_to_end = {box.moves + 2}, True      # neither can the pass rule move up, nor the block rule back to the end
    await bulk(client, [blk["id"], mgmt["id"]])
    held = (await deployments())["blk-uuid"]
    assert deploy_flow.is_order_held(held) and held.revert_deadline is None, held.message
    assert "apply" not in box.log
    other = await _rule(client, [host["id"]], "unrelated", action="pass", destination_port="8123")
    refused = (await bulk(client, [other["id"]]))[0]
    assert refused["error"]["code"] == "FIREWALL_HOLDS_UNAPPLIED_CHANGE", refused
    async with SessionLocal() as db:      # nor by anything that does not ask first: the request that would load it is not sent
        with pytest.raises(opnsense_client.OpnsenseAPIError):
            await opnsense_client.reconfigure_aliases(await db.get(OpnsenseHost, uuid.UUID(host["id"])))
    await sweep()
    assert "apply" not in box.log and "alias/reconfigure" not in box.log
    if retry:      # the person has put the order right by hand and asks again
        box.bad_moves, box.refuse_to_end = set(), False
        token = (await client.get(f"/api/rules/{blk['id']}/preview")).json()["token"]
        answer = await client.post(f"/api/rules/{blk['id']}/deployments/{host['id']}/retry-rollback", json={"preview_token": token})
        assert answer.status_code == 204, answer.text
        assert "apply" in box.log and not any(deploy_flow.is_held_back(d) for d in (await deployments()).values())


async def deployed_at_the_end(box, host, rule):
    """``rule`` was rolled out before, not "top": it stands at the end of the list, switched on and applied, as a harmless pass rule."""
    box.rows.append(row("blk-uuid", 60, description="blk", source_net="192.0.2.1", action="block"))
    box.running = copy.deepcopy(box.rows)
    await _deploy_row(rule["id"], host["id"], "blk-uuid")
    async with SessionLocal() as db:
        dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.opnsense_rule_uuid == "blk-uuid"))
        dep.last_payload = {k: v for k, v in box.rows[-1].items() if k not in ("uuid", "sort_order", "is_automatic")}
        await db.commit()


# ── live facts 26.7: setRule on a deleted rule creates it again ──────────────────────────────────────────────

@pytest.mark.parametrize("value", [8, 1])
async def test_a_rollback_never_brings_a_deleted_rule_back(client, respx_mock, monkeypatch, value):
    limit(monkeypatch, value)
    box, host, ids = await deployed(client, respx_mock, monkeypatch, [("a", "pass", True), ("b", "pass", True)])
    async with SessionLocal() as db:
        for dep in (await db.scalars(select(RuleDeployment))).all():
            dep.status, dep.previous_payload, dep.revert_deadline = "pending", dict(dep.last_payload), datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()
    box.rows = [r for r in box.rows if r["uuid"] != "b"]      # somebody deleted it on the firewall
    await sweep()
    assert [r["uuid"] for r in box.rows] == ["a"]
    gone = (await deployments())["b"]
    assert gone.status == "revert_failed" and deploy_flow.RULE_GONE in gone.message
    token = (await client.get(f"/api/rules/{ids['b']}/preview")).json()["token"]
    answer = await client.post(f"/api/rules/{ids['b']}/deployments/{host['id']}/retry-rollback", json={"preview_token": token})
    assert answer.status_code == 204, answer.text
    assert "b" not in await deployments() and [r["uuid"] for r in box.rows] == ["a"]


# ── live facts 26.7: an alias reconfigure reloads the whole filter ───────────────────────────────────────────

async def test_the_alias_sweep_waits_while_a_rule_change_is_held(client, respx_mock, monkeypatch):
    box, host, _ = await deployed(client, respx_mock, monkeypatch, [("a", "pass", True)])
    made = await client.post("/api/aliases", json=_alias_payload([host["id"]], name="web"))
    assert made.status_code == 201, made.text
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    async with SessionLocal() as db:
        db.add(AliasDeployment(alias_id=uuid.UUID(made.json()["id"]), host_id=uuid.UUID(host["id"]), status="pending",
                               opnsense_alias_uuid="al-1", last_payload={}, previous_payload=None, revert_deadline=past, deployed_at=past))
        held = (await db.scalars(select(RuleDeployment))).one()
        held.status, held.message, held.revert_deadline = "revert_failed", deploy_flow.HELD_PREFIX + "x", None
        await db.commit()
    async with SessionLocal() as db:
        assert await sweep_expired_alias_deployments(db) == []
    async with SessionLocal() as db:
        kept = (await db.scalars(select(AliasDeployment))).one()
    assert kept.status == "pending" and kept.revert_deadline is not None and "alias/reconfigure" not in box.log


# ── Fourth review: a deploy that MOVES a rule is judged where the rule lands (G2) ────────────────────────────


async def at_the_end(client, respx_mock, monkeypatch, value=8, live=None, **central):
    """``a`` = pass any (first), ``blk`` = block any, deployed at the END (harmless). The central rule now says ``central``."""
    limit(monkeypatch, value)
    own(monkeypatch)
    box = Box(respx_mock, [row("a", 50), row("blk-uuid", 60, **{"description": "blk", "action": "block", **(live or {})})])
    host = await _create_host(client, "fw-a", FW)
    wanted = dict(action="block", protocol="any", source_net="any", destination_port="", placement="top")
    blk = await _rule(client, [host["id"]], "blk", **{**wanted, **central})
    await _deploy_row(blk["id"], host["id"], "blk-uuid")
    async with SessionLocal() as db:
        dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.opnsense_rule_uuid == "blk-uuid"))
        dep.last_payload = {k: v for k, v in box.rows[1].items() if k not in ("uuid", "sort_order", "is_automatic")}
        await db.commit()
    return box, host, blk


async def single(client, rule, **body):
    token = (await client.get(f"/api/rules/{rule['id']}/preview")).json()["token"]
    return await client.post(f"/api/rules/{rule['id']}/deploy", json={"preview_token": token, **body})


@pytest.mark.parametrize("retry", [False, True])
async def test_a_rule_that_the_deploy_moves_to_the_top_is_judged_there(client, respx_mock, monkeypatch, retry):
    box, host, blk = await at_the_end(client, respx_mock, monkeypatch)
    if retry:      # "top" was asked for before and the move failed
        async with SessionLocal() as db:
            dep = await db.scalar(select(RuleDeployment))
            dep.last_payload, dep.status = {**dep.last_payload, "placement": "top"}, "error"
            await db.commit()
    assert (await client.get(f"/api/rules/{blk['id']}/management-check")).json()["risk"] == "blocks"
    one = await single(client, blk)
    assert one.status_code == 409, one.text
    many = await bulk(client, [blk["id"]])
    assert many[0]["status"] != "ok", many
    assert not box.log, box.log
    hint = (await client.get(f"/api/rules/{blk['id']}/overlap")).json()["hosts"][0]
    assert hint["makes_pointless_total"] == 1, hint      # the hint puts it first too, in front of "a"


async def test_a_rule_that_is_already_on_top_stays_where_it_is(client, respx_mock, monkeypatch):
    box, host, blk = await at_the_end(client, respx_mock, monkeypatch)
    async with SessionLocal() as db:
        dep = await db.scalar(select(RuleDeployment))
        dep.last_payload = {**dep.last_payload, "placement": "top", "log": "1"}
        await db.commit()
    assert (await client.get(f"/api/rules/{blk['id']}/management-check")).json()["risk"] == "none"


async def test_the_second_look_judges_a_moving_rule_at_the_top_too(client, respx_mock, monkeypatch):
    """After the intent commit the row says "pending" with the new payload: the decision taken before must survive that."""
    box, host, blk = await at_the_end(client, respx_mock, monkeypatch)
    seen = []
    real = rule_deploy_service.moves_to_top

    def spy(payload, deployment):
        answer = real(payload, deployment)
        seen.append((None if deployment is None else deployment.status, answer))
        return answer
    monkeypatch.setattr(rule_management_guard_service, "moves_to_top", spy)
    monkeypatch.setattr(management_guard, "enforce", lambda guard, *a, **k: [])      # let it through, to see both looks
    meanwhile(monkeypatch, takes_the_lock)                                            # alone, there is no second look
    assert (await single(client, blk)).status_code == 200
    assert {s for s, _ in seen} >= {"success", "pending"} and all(answer for _, answer in seen), seen


@pytest.mark.parametrize("block_last", [True, False])
async def test_two_new_top_rules_are_judged_in_the_order_they_end_up_in(client, respx_mock, monkeypatch, block_last):
    limit(monkeypatch, 8)
    own(monkeypatch)
    box = Box(respx_mock, [row("a", 1)])      # first on the firewall: no free number in front of it for two
    host = await _create_host(client, "fw-a", FW)
    block = await _rule(client, [host["id"]], "blk", action="block", protocol="any", source_net="any", destination_port="", placement="top")
    mgmt = await _rule(client, [host["id"]], "mgmt", action="pass", protocol="any", source_net=PC, destination_port="", placement="top")
    ids = [mgmt["id"], block["id"]] if block_last else [block["id"], mgmt["id"]]
    result = await bulk(client, ids)
    if block_last:      # written last = first on the firewall
        assert not box.log and any(r["status"] != "ok" for r in result), (box.log, result)
    else:
        assert [r["status"] for r in result] == ["deployed", "deployed"] and way(box.running), (result, box.log)


# ── Fourth review (3): a rollback restores content, not position ─────────────────────────────────────────────


async def test_the_old_content_at_the_top_needs_the_acknowledgement(client, respx_mock, monkeypatch):
    """The new content (a narrowed block) is harmless at the top; after a rollback "block any" would stand there."""
    box, host, blk = await at_the_end(client, respx_mock, monkeypatch, source_net="192.0.2.7")
    check = (await client.get(f"/api/rules/{blk['id']}/management-check")).json()
    assert check["risk"] == "blocks" and len(check["hosts"]) == 1, check
    assert (await single(client, blk)).status_code == 409
    assert (await bulk(client, [blk["id"]]))[0]["status"] != "deployed" and not box.log
    assert (await single(client, blk, acknowledge_management_risk=True)).status_code == 200
    assert way([r for r in box.running if r["source_net"] != "192.0.2.7"])


async def test_an_old_pass_rule_that_moves_to_the_top_asks_nothing(client, respx_mock, monkeypatch):
    box, host, blk = await at_the_end(client, respx_mock, monkeypatch, live={"action": "pass"}, action="pass", source_net="192.0.2.7")
    assert (await client.get(f"/api/rules/{blk['id']}/management-check")).json()["risk"] == "none"


# ── Fourth review (G1): a moved rule goes back in front of a rule that stays ─────────────────────────────────


@pytest.mark.parametrize("fails", ["refused", "silent"])
@pytest.mark.parametrize("move", [1, 2, 3])
async def test_a_moved_rule_is_not_left_where_a_deleted_new_rule_stood(client, respx_mock, monkeypatch, move, fails):
    """blk (existing, at the end) and two new rules all move to the top. blk was last, so only rules of this bulk follow it once they
    are added: none of them may be the place it goes back to. ``move``: which of the three moves fails."""
    box, host, blk = await at_the_end(client, respx_mock, monkeypatch)
    mgmt = await _rule(client, [host["id"]], "mgmt", action="pass", protocol="any", source_net=PC, destination_port="", placement="top")
    third = await _rule(client, [host["id"]], "third", action="pass", destination_port="8124", placement="top")
    setattr(box, "bad_moves" if fails == "refused" else "silent_moves", {move})
    result = await bulk(client, [blk["id"], mgmt["id"], third["id"]], ack=(blk["id"],))
    assert all(r["status"] != "deployed" for r in result), result
    assert [r["description"] for r in sorted(box.rows, key=lambda r: r["sort_order"])] == ["a", "blk"], box.log
    assert way(box.rows) and way(box.running) and "apply" not in box.log, box.log
    assert not any(deploy_flow.is_held_back(d) for d in (await deployments()).values())


async def test_an_order_that_is_not_as_before_holds_the_firewall(client, respx_mock, monkeypatch):
    box, host, blk = await at_the_end(client, respx_mock, monkeypatch)
    mgmt = await _rule(client, [host["id"]], "mgmt", action="pass", protocol="any", source_net=PC, destination_port="", placement="top")

    async def nothing(*args):      # "put back" without doing it
        return None
    monkeypatch.setattr(rule_deploy_service, "place_before", nothing)
    box.bad_moves = {2}
    await bulk(client, [blk["id"], mgmt["id"]], ack=(blk["id"],))
    assert (await deployments())["blk-uuid"].status == "revert_failed"
    assert deploy_flow.is_held_back((await deployments())["blk-uuid"])
    other = await _rule(client, [host["id"]], "unrelated", action="pass", destination_port="8123")
    assert (await bulk(client, [other["id"]]))[0]["status"] != "deployed" and "apply" not in box.log


# ── Fifth review (H1, H2): a hierarchy rule is judged in its slot of the hierarchy order ─────────────────────


async def hierarchy(client, respx_mock, monkeypatch, rulebase, live, out_of_place=False):
    """A root and a leaf group, one firewall in the leaf. ``live``: (name, action, source) of the deployed rules of the root group, in
    their order; ``out_of_place``: the firewall has them the other way round."""
    own(monkeypatch)
    root = await _create_group(client, "root")
    leaf = await _create_group(client, "leaf", root["id"])
    shown = live[::-1] if out_of_place else live
    box = Box(respx_mock, [row(u, 10 + n, action=a, source_net=s, prio_group="400000") for n, (u, a, s) in enumerate(shown)])
    host = await _create_host_in_group(client, "fw-a", FW, leaf["id"])
    rules = []
    for u, a, s in live:
        made = await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(root["id"], rulebase=rulebase, description=u, action=a, **{**ANY, "source_net": s}))
        assert made.status_code == 201, made.text
        rules.append(made.json())
        async with SessionLocal() as db:      # as rolled out: the payload of the rule
            rule = await db.get(PolicyHierarchyRule, uuid.UUID(made.json()["id"]))
            db.add(PolicyHierarchyRuleDeployment(
                policy_hierarchy_id=rule.id, host_id=uuid.UUID(host["id"]), status="success", opnsense_policy_hierarchy_uuid=u,
                last_payload=policy_hierarchy_deploy_service._build_payload(rule, await db.get(OpnsenseHost, uuid.UUID(host["id"])))))
            await db.commit()
    return box, root, leaf, rules


ANY = dict(protocol="any", source_net="any", destination_net="any", destination_port="")


async def edited(client, root, rulebase, rule, live, **change):
    name, action, source = live
    body = _hrule_payload(root["id"], rulebase=rulebase, description=name, action=action, **{**ANY, "source_net": source})
    body.update(change, expected_updated_at=rule["updated_at"])
    answer = await client.put(f"/api/policy-hierarchy/rules/{rule['id']}", json=body)
    assert answer.status_code == 200, answer.text
    return answer.json()


async def judged(client, rule):
    """(the management check's answer, the deploy's status code)"""
    risk = (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/management-check")).json()["risk"]
    token = (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/preview")).json()["token"]
    return risk, (await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy", json={"preview_token": token})).status_code


@pytest.mark.parametrize("rulebase,live,which,change,expected", [
    ("post", [("q1", "block", "192.0.2.7"), ("q2", "pass", "any")], 0, dict(source_net="any"), ("blocks", 409)),
    ("post", [("q1", "pass", "any"), ("q2", "block", "any")], 0, dict(description="q1 new name"), ("none", 200)),
    ("pre", [("q1", "pass", "any"), ("q2", "block", "any")], 1, dict(description="q2 new name"), ("none", 200)),
], ids=["post_block_widened", "post_pass_renamed", "pre_block_renamed"])
async def test_a_hierarchy_rule_is_judged_in_its_slot(client, respx_mock, monkeypatch, rulebase, live, which, change, expected):
    box, root, _, rules = await hierarchy(client, respx_mock, monkeypatch, rulebase, live)
    rule = await edited(client, root, rulebase, rules[which], live[which], **change)
    assert await judged(client, rule) == expected, box.log
    deciding = next(r for r in sorted(box.running, key=lambda r: r["sort_order"]) if r["source_net"] in ("any", PC))      # the way is still open
    assert deciding["action"] == "pass", box.running


async def test_a_leaf_post_rule_is_judged_in_front_of_the_root_one(client, respx_mock, monkeypatch):
    box, _, leaf, _ = await hierarchy(client, respx_mock, monkeypatch, "post", [("a", "pass", "any")])
    made = await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(leaf["id"], rulebase="post", description="blk", action="block", **ANY))
    assert await judged(client, made.json()) == ("blocks", 409) and not box.log, box.log


async def test_a_deploy_that_re_slots_another_rule_is_judged_with_it(client, respx_mock, monkeypatch):
    """The two deployed rules stand the wrong way round (the block behind the pass rule). ANY deploy of one of them swaps them."""
    live = [("q1", "block", "any"), ("q2", "pass", "any")]
    box, root, _, rules = await hierarchy(client, respx_mock, monkeypatch, "post", live, out_of_place=True)
    assert (await client.get(f"/api/policy-hierarchy/rules/{rules[1]['id']}/management-check")).json()["risk"] == "none"      # unchanged: nothing is written
    rule = await edited(client, root, "post", rules[1], live[1], description="q2 new name")
    assert await judged(client, rule) == ("blocks", 409) and not box.log, box.log


# ── Sixth review (J1-J4): every state a deploy passes through, the hierarchy re-ordering included ────────────


async def move_down(client, rule):
    answer = await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/move", json={"direction": "down"})
    assert answer.status_code == 200, answer.text
    return answer.json()


async def refused(client, rule, base):
    """(the management check's answer, the deploy's status code and error code)"""
    risk = (await client.get(f"{base}/{rule['id']}/management-check")).json()["risk"]
    token = (await client.get(f"{base}/{rule['id']}/preview")).json()["token"]
    answer = await client.post(f"{base}/{rule['id']}/deploy", json={"preview_token": token})
    return risk, answer.status_code, (answer.json().get("detail") or {}).get("code") if answer.status_code >= 400 else None


HIERARCHY, CENTRAL = "/api/policy-hierarchy/rules", "/api/rules"
BLOCKED = ("blocks", 409, "MANAGEMENT_PATH_AT_RISK")


async def test_the_first_apply_of_a_moved_rule_is_judged(client, respx_mock, monkeypatch):
    """J1: q1 is written and applied where it still stands, only then re-ordered."""
    live = [("q1", "block", "192.0.2.7"), ("q2", "pass", "any")]
    box, root, _, rules = await hierarchy(client, respx_mock, monkeypatch, "post", live)
    moved = await move_down(client, rules[0])
    rule = await edited(client, root, "post", moved, live[0], source_net="any")
    assert await refused(client, rule, HIERARCHY) == BLOCKED and not box.log, box.log


async def test_the_old_content_in_the_new_place_is_judged(client, respx_mock, monkeypatch):
    """J2: q2 (block any) moves to the front; harmless as narrowed, not as the rollback would leave it."""
    live = [("q1", "pass", "any"), ("q2", "block", "any")]
    box, root, _, rules = await hierarchy(client, respx_mock, monkeypatch, "post", live)
    await move_down(client, rules[0])
    now = next(r for r in (await client.get(HIERARCHY)).json() if r["id"] == rules[1]["id"])
    rule = await edited(client, root, "post", now, live[1], source_net="192.0.2.7")
    assert await refused(client, rule, HIERARCHY) == BLOCKED and not box.log, box.log


@pytest.mark.parametrize("value", [8, 1])
async def test_a_central_block_in_front_of_the_post_rules_is_refused(client, respx_mock, monkeypatch, value):
    """J3, single and bulk."""
    limit(monkeypatch, value)
    box, *_ = await hierarchy(client, respx_mock, monkeypatch, "post", [("q1", "pass", "any")])
    host = (await client.get("/api/hosts")).json()[0]
    rule = await _rule(client, [host["id"]], "blk", action="block", protocol="any", source_net="any", destination_port="")
    assert await refused(client, rule, CENTRAL) == BLOCKED
    assert (await bulk(client, [rule["id"]]))[0]["status"] != "deployed" and not box.log, box.log


@pytest.mark.parametrize("harmless", [True, False])
async def test_a_stored_order_that_any_deploy_would_apply_is_judged(client, respx_mock, monkeypatch, harmless):
    """J4: the swap of the post rules is stored, not rolled out. An unrelated central rule would roll it out."""
    second = ("q2", "pass" if harmless else "block", "any")
    box, _, _, rules = await hierarchy(client, respx_mock, monkeypatch, "post", [("q1", "pass", "any"), second])
    await move_down(client, rules[0])
    host = (await client.get("/api/hosts")).json()[0]
    rule = await _rule(client, [host["id"]], "unrelated", action="pass", destination_port="8123", source_net="192.0.2.9")
    if harmless:
        assert (await refused(client, rule, CENTRAL))[:2] == ("none", 200), box.log
    else:
        assert await refused(client, rule, CENTRAL) == BLOCKED and not box.log, box.log


async def test_an_alias_deploy_that_would_apply_a_stored_order_is_judged(client, respx_mock, monkeypatch):
    box, _, _, rules = await hierarchy(client, respx_mock, monkeypatch, "post", [("q1", "pass", "any"), ("q2", "block", "any")])
    await move_down(client, rules[0])
    host = (await client.get("/api/hosts")).json()[0]
    made = await client.post("/api/aliases", json=_alias_payload([host["id"]]))
    assert made.status_code == 201, made.text
    answer = (await client.get(f"/api/aliases/{made.json()['id']}/management-check")).json()
    assert answer["risk"] == "blocks", answer


async def test_a_nat_deploy_that_would_apply_a_stored_order_is_refused(client, respx_mock, monkeypatch):
    """Outbound NAT itself can take nothing away, but its deploy re-asserts the order like every other."""
    box, _, _, rules = await hierarchy(client, respx_mock, monkeypatch, "post", [("q1", "pass", "any"), ("q2", "block", "any")])
    await move_down(client, rules[0])

    async def manual(host):
        return None
    monkeypatch.setattr(checked_deploy, "require_manual_mode", manual)
    host = (await client.get("/api/hosts")).json()[0]
    forward = await client.post("/api/port-forward", json=_pf_payload([host["id"]], interface="lan"))
    assert forward.status_code == 201, forward.text
    assert (await client.get(f"/api/port-forward/{forward.json()['id']}/management-check")).json()["risk"] == "blocks"
    made = await client.post("/api/outbound-nat", json=_nat_payload([host["id"]], interface="lan"))
    assert made.status_code == 201, made.text
    token = (await client.get(f"/api/outbound-nat/{made.json()['id']}/preview")).json()["token"]
    answer = await client.post(f"/api/outbound-nat/{made.json()['id']}/deploy", json={"preview_token": token})
    assert answer.status_code == 409 and answer.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and not box.log, answer.text


async def test_the_expiry_job_that_does_not_reorder_does_not_ask_about_it(client, respx_mock, monkeypatch):
    box, _, _, rules = await hierarchy(client, respx_mock, monkeypatch, "post", [("q1", "pass", "any"), ("q2", "block", "any")])
    await move_down(client, rules[0])
    host = (await client.get("/api/hosts")).json()[0]
    rule = await _rule(client, [host["id"]], "unrelated", action="pass", destination_port="8123", source_net="192.0.2.9")
    async with SessionLocal() as db:
        entity = await checked_deploy.RULE.load(db, uuid.UUID(rule["id"]))
        hosts = [await db.get(OpnsenseHost, uuid.UUID(host["id"]))]
        assert (await rule_management_guard_service.check_rule(db, entity, hosts))["risk"] == "blocks"
        with rule_management_guard_service.without_reorder():
            assert (await rule_management_guard_service.check_rule(db, entity, hosts))["risk"] == "none"


async def test_a_firewall_without_hierarchy_rules_is_read_and_asked_as_before(client, respx_mock, monkeypatch):
    own(monkeypatch)
    Box(respx_mock, [row("a", 50)])
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, [host["id"]], "x", destination_port="8123")

    async def never(*args, **kwargs):
        raise AssertionError("asked about a re-ordering")
    monkeypatch.setattr(rule_management_guard_service, "_reordered", never)
    monkeypatch.setattr(policy_hierarchy_deploy_service, "desired_order", never)
    assert (await client.get(f"/api/rules/{rule['id']}/management-check")).json()["risk"] == "none"
