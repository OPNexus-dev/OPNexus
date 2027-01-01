"""1.48 part C: port forward, 1:1, outbound NAT, NPTv6, policy hierarchy rules and categories also write to several firewalls at once
(``deploy_flow.push_hosts``, the machinery of tests/test_deploy_parallel.py). Checked here: each kind really is at once and commits its intent
before the first write, the outcome is the same with a limit of 1 and of 8, the HA sync re-link happens before the write, and the hierarchy
positioning stays per firewall."""
import asyncio
import json
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.config import settings
from app.database import SessionLocal
from app.models.category import CategoryDeployment, FirewallCategory
from app.models.host import OpnsenseHost
from app.models.npt import NptDeployment
from app.models.one_to_one_deployment import OneToOneDeployment
from app.models.outbound_nat_deployment import OutboundNatDeployment
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.port_forward_deployment import PortForwardDeployment
from app.services import sync_link
from tests import test_categories, test_npt, test_one_to_one, test_outbound_nat, test_policy_hierarchy, test_port_forward, test_rules, test_sync_link_ha
from tests.test_deploy_parallel import gate, lock_is_free, lost, refuses


class Kind:
    def __init__(self, name, url, dep, fk, uuid_attr, module, payload, apply=True):
        self.name, self.url, self.dep, self.fk, self.uuid_attr, self.payload = name, url, dep, fk, uuid_attr, payload
        item = {"category": "Item"}.get(name, "Rule")
        self.add, self.setter = f"/firewall/{module}/add{item}", f"/firewall/{module}/set{item}/"
        self.apply = f"/firewall/{module}/apply" if apply else None


KINDS = [
    Kind("port_forward", "/api/port-forward", PortForwardDeployment, "port_forward_id", "opnsense_port_forward_uuid", "d_nat",
         lambda ids: test_port_forward._pf_payload(ids)),
    Kind("one_to_one", "/api/one-to-one", OneToOneDeployment, "one_to_one_id", "opnsense_one_to_one_uuid", "one_to_one",
         lambda ids: test_one_to_one._nat_payload(ids)),
    Kind("outbound_nat", "/api/outbound-nat", OutboundNatDeployment, "outbound_nat_id", "opnsense_outbound_nat_uuid", "source_nat",
         lambda ids: test_outbound_nat._nat_payload(ids)),
    Kind("npt", "/api/npt", NptDeployment, "npt_id", "opnsense_npt_uuid", "npt", lambda ids: test_npt._npt_payload(ids)),
    Kind("category", "/api/categories", CategoryDeployment, "category_id", "opnsense_category_uuid", "category",
         lambda ids: test_categories._category_payload(ids), apply=False),
]
PARAMS = [pytest.param(k, id=k.name) for k in KINDS]


class Fleet:
    """Fake firewalls; ``hooks[(host, "add"|"set"|"apply")]`` is awaited before the answer and may answer or raise."""

    def __init__(self, respx_mock, kind, names):
        self.kind, self.names, self.calls, self.hooks, self.counter = kind, list(names), [], {}, 0
        for name in names:
            respx_mock.route(url__startswith=f"https://{name}.test/").mock(side_effect=self._answer)

    def action(self, path):
        for action, marker in (("add", self.kind.add), ("set", self.kind.setter), ("apply", self.kind.apply)):
            if marker and marker in path:
                return action
        return "read"

    async def _answer(self, request):
        host, path = request.url.host.split(".")[0], request.url.path
        action = self.action(path)
        self.calls.append((host, action, path))
        hook = self.hooks.get((host, action))
        if hook is not None and (answered := await hook(request)) is not None:
            return answered
        if action == "add":
            self.counter += 1
            return httpx.Response(200, json={"result": "saved", "uuid": f"{host}-uuid-{self.counter}"})
        if action == "apply":
            return httpx.Response(200, json={"status": "ok"})
        if path.endswith("source_nat/get"):
            return httpx.Response(200, json={"filter": {"general": {"snat_mode": {"hybrid": {"selected": 1}}}}})
        if request.method == "POST":
            return httpx.Response(200, json={"result": "saved", "status": "ok"})
        return httpx.Response(200, json={"rows": [], "total": 0})

    def did(self, action, host=None):
        return [h for h, a, _p in self.calls if a == action and (host is None or h == host)]


async def setup(client, respx_mock, kind, count=3, prefix="fw"):
    names = [f"{prefix}{i + 1}" for i in range(count)]
    fleet = Fleet(respx_mock, kind, names)
    ids = [(await test_rules._create_host(client, n, f"https://{n}.test"))["id"] for n in names]
    resp = await client.post(kind.url, json=kind.payload(ids))
    assert resp.status_code == 201, resp.text
    return fleet, uuid.UUID(resp.json()["id"])


async def rows(kind, object_id):
    async with SessionLocal() as db:
        found = (await db.execute(select(OpnsenseHost.name, kind.dep).join(kind.dep, kind.dep.host_id == OpnsenseHost.id)
                                  .where(getattr(kind.dep, kind.fk) == object_id))).all()
    return dict(found)


@pytest.mark.parametrize("kind", PARAMS)
async def test_the_firewalls_are_written_at_the_same_time_and_the_intent_is_committed_first(client, respx_mock, kind):
    fleet, object_id = await setup(client, respx_mock, kind)
    together = gate(3)
    for name in fleet.names:
        fleet.hooks[(name, "add")] = together
    request = asyncio.create_task(client.post(f"{kind.url}/{object_id}/deploy"))
    try:
        await asyncio.wait_for(together.all_in.wait(), 10)          # sequential writes would never get here
        on_record = await rows(kind, object_id)
        # no UUID yet: the record of a first push says that the outcome is unknown until the firewall answered
        assert {r.status for r in on_record.values()} == {"revert_failed"} and len(on_record) == 3
        assert not fleet.did("apply")
    finally:
        together.release()          # a failed assertion must not leave the push holding the write lock
    assert (await request).status_code == 200
    done = await rows(kind, object_id)
    assert {r.status for r in done.values()} == {"pending"}
    assert all(getattr(r, kind.uuid_attr) for r in done.values())
    assert sorted(fleet.did("apply")) == (fleet.names if kind.apply else [])
    assert await lock_is_free()


@pytest.mark.parametrize("kind", PARAMS)
async def test_mixed_outcomes_are_the_same_with_one_and_with_eight(client, respx_mock, monkeypatch, kind):
    seen = {}
    for value in (1, 8):
        monkeypatch.setattr(settings, "deploy_parallel_firewalls", value)
        prefix = f"p{value}fw"
        def payload(ids, value=value):          # an object of its own per run
            body = kind.payload(ids)
            body["name" if kind.name == "category" else "description"] = f"run with {value}"
            return body

        fleet, object_id = await setup(client, respx_mock, _with(kind, payload), prefix=prefix)
        fleet.hooks[(f"{prefix}2", "add")] = refuses
        if kind.apply:
            fleet.hooks[(f"{prefix}3", "apply")] = lost
        else:
            fleet.hooks[(f"{prefix}3", "add")] = lost
        assert (await client.post(f"{kind.url}/{object_id}/deploy")).status_code == 200
        found = await rows(kind, object_id)
        seen[value] = {name.removeprefix(prefix): (r.status, r.revert_deadline is not None, bool(getattr(r, kind.uuid_attr))) for name, r in found.items()}
        assert await lock_is_free()
    assert seen[1] == seen[8]
    assert seen[8]["1"][0] == "pending"
    # no answer: to the apply the revert stays armed; to the write of a new object (no UUID) the record says the outcome is unknown
    assert seen[8]["3"][:2] == (("error", True) if kind.apply else ("revert_failed", False))


def _with(kind, payload):
    copy = Kind.__new__(Kind)
    copy.__dict__.update(kind.__dict__, payload=payload)
    return copy


# ── the HA config sync: the copy is found before anything is written ─────────────────────────────────────────────────

@pytest.mark.parametrize("kind,url", [(sync_link.PORT_FORWARD, "/api/port-forward"), (sync_link.ONE_TO_ONE, "/api/one-to-one")],
                         ids=["port_forward", "one_to_one"])
async def test_the_copy_of_the_sync_is_relinked_before_the_parallel_write(client, respx_mock, monkeypatch, kind, url):
    object_id, (_a, b) = await test_sync_link_ha._pair(client, respx_mock, kind, url)
    written = []

    async def answer(request):
        path = request.url.path
        if request.method == "GET":
            return httpx.Response(200, json={"rows": [{"uuid": "uuid-a"}], "total": 1})
        if "/add" in path or "/setRule/" in path:
            written.append((request.url.host.split(".")[0], path.rsplit("/", 2)[1:]))
        return httpx.Response(200, json={"status": "ok"} if path.endswith("/apply") else {"result": "saved"})

    for base in (test_sync_link_ha.A, test_sync_link_ha.B):
        respx_mock.route(url__startswith=base).mock(side_effect=answer)
    service = __import__(f"app.services.{kind.audit}_deploy_service", fromlist=["x"])
    from app.services import checked_deploy
    async with SessionLocal() as db:
        entity = await getattr(checked_deploy, f"load_{kind.audit}")(db, object_id)
        await getattr(service, f"deploy_{kind.audit}")(db, entity, list(entity.targets))
    assert sorted(written) == [("sync-a", ["setRule", "uuid-a"]), ("sync-b", ["setRule", "uuid-a"])]      # never the dead UUID, never an add
    async with SessionLocal() as db:
        row = await db.scalar(select(kind.deployment).where(kind.deployment.host_id == uuid.UUID(b)))
    assert getattr(row, kind.uuid_column) == "uuid-a" and row.status == "pending" and row.message, row.message


# ── policy hierarchy: written at once, positioned per firewall ──────────────────────────────────────────────────────

async def _hierarchy(client, respx_mock, count=3):
    test_policy_hierarchy.mock_status(respx_mock)
    group = await test_policy_hierarchy._create_group(client, "Root")
    names = [f"fw{i + 1}" for i in range(count)]
    fleet = Fleet(respx_mock, Kind("hierarchy_rule", "", None, "", "", "filter", None), names)
    for name in names:
        await test_policy_hierarchy._create_host_in_group(client, name, f"https://{name}.test", group["id"])
    ids = []
    for description in ("First", "Second"):
        resp = await client.post("/api/policy-hierarchy/rules", json=test_policy_hierarchy._hrule_payload(group["id"], description=description))
        ids.append(resp.json()["id"])
    return fleet, ids


async def _hrows(rule_id):
    async with SessionLocal() as db:
        found = (await db.execute(select(OpnsenseHost.name, PolicyHierarchyRuleDeployment)
                                  .join(PolicyHierarchyRuleDeployment, PolicyHierarchyRuleDeployment.host_id == OpnsenseHost.id)
                                  .where(PolicyHierarchyRuleDeployment.policy_hierarchy_id == uuid.UUID(rule_id)))).all()
    return dict(found)


@pytest.mark.parametrize("value", [1, 8])
async def test_hierarchy_one_firewall_that_cannot_position_does_not_touch_the_others(client, respx_mock, monkeypatch, value):
    monkeypatch.setattr(settings, "deploy_parallel_firewalls", value)
    fleet, (first, second) = await _hierarchy(client, respx_mock)
    assert (await client.post(f"/api/policy-hierarchy/rules/{first}/deploy")).status_code == 200

    async def move(request):
        if request.url.host.startswith("fw2"):
            return httpx.Response(500, json={"message": "no"})
        return httpx.Response(200, json={"status": "ok"})

    respx_mock.routes.clear()
    test_policy_hierarchy.mock_status(respx_mock)
    respx_mock.post(url__regex=r".*/filter/moveRuleBefore/.*").mock(side_effect=move)
    for name in fleet.names:
        respx_mock.route(url__startswith=f"https://{name}.test/").mock(side_effect=fleet._answer)
    fleet.calls.clear()
    assert (await client.post(f"/api/policy-hierarchy/rules/{second}/deploy")).status_code == 200
    found = await _hrows(second)
    assert {name: r.status for name, r in found.items()} == {"fw1": "pending", "fw2": "error", "fw3": "pending"}
    assert found["fw2"].revert_deadline is not None and "Positionierung" in found["fw2"].message
    assert sorted(fleet.did("apply", "fw1")) == ["fw1", "fw1"]          # the write, then the move
    assert fleet.did("apply", "fw2") == ["fw2"]
    assert await lock_is_free()


async def test_hierarchy_firewalls_are_written_at_the_same_time(client, respx_mock):
    fleet, (first, _second) = await _hierarchy(client, respx_mock)
    together = gate(3)
    for name in fleet.names:
        fleet.hooks[(name, "add")] = together
    request = asyncio.create_task(client.post(f"/api/policy-hierarchy/rules/{first}/deploy"))
    try:
        await asyncio.wait_for(together.all_in.wait(), 10)
        assert {r.status for r in (await _hrows(first)).values()} == {"revert_failed"}
    finally:
        together.release()
    assert (await request).status_code == 200
    assert sorted(fleet.did("apply")) == fleet.names
