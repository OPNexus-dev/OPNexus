"""moveRuleBefore only changes the firewall configuration: every reorder has to be followed by an apply (1.48 P0-5), and
a firewall whose order is already right gets neither a move nor an extra apply. The tests assert the order of the calls."""
import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.services.policy_hierarchy_deploy_service import reassert_after_managed_change, reassert_group_ordering
from tests.test_policy_hierarchy import _create_group, _create_host_in_group, _hrule_payload, mock_status

FW = "https://fw1.test/api/firewall/filter"


class Firewall:
    """A rule list that behaves like OPNsense's: addRule appends, moveRuleBefore moves; every write is logged."""

    def __init__(self, respx_mock, rows=()):
        self.rows = [dict(r) for r in rows]
        self.calls: list[str] = []
        self.new_ids = iter(["uuid-1", "uuid-2", "uuid-3"])
        self.apply_answers: list[int] = []      # HTTP status per apply, empty = 200
        respx_mock.get(f"{FW}/searchRule").mock(side_effect=lambda request: httpx.Response(200, json={"rows": self.rows}))
        respx_mock.post(f"{FW}/addRule").mock(side_effect=self.add)
        respx_mock.post(url__regex=rf"{FW}/moveRuleBefore/.*").mock(side_effect=self.move)
        respx_mock.post(f"{FW}/apply").mock(side_effect=self.apply)

    def add(self, request):
        uuid_ = next(self.new_ids)
        self.rows.append(row(uuid_))
        self.calls.append(f"add {uuid_}")
        return httpx.Response(200, json={"result": "saved", "uuid": uuid_})

    def move(self, request):
        selected, target = request.url.path.split("/")[-2:]
        moved = next(r for r in self.rows if r["uuid"] == selected)
        self.rows.remove(moved)
        self.rows.insert([r["uuid"] for r in self.rows].index(target), moved)
        self.calls.append(f"move {selected} {target}")
        return httpx.Response(200, json={"status": "ok"})

    def apply(self, request):
        self.calls.append("apply")
        status = self.apply_answers.pop(0) if self.apply_answers else 200
        return httpx.Response(status, json={"status": "ok"})

    def order(self):
        return [r["uuid"] for r in self.rows]


def row(uuid_, interface="lan", prio_group="400000"):
    return {"uuid": uuid_, "interface": interface, "prio_group": prio_group}


async def _setup(client, respx_mock, rows):
    fw = Firewall(respx_mock, rows)      # first: the earlier route wins over the empty searchRule of mock_status
    mock_status(respx_mock)
    group = await _create_group(client, "Root")
    await _create_host_in_group(client, "fw1", "https://fw1.test", group["id"])
    rule = (await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"], description="Pre"))).json()
    return fw, group, rule


async def _deploy(client, rule):
    resp = await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy")
    assert resp.status_code == 200, resp.text
    return resp.json()["deployments"][0]


@pytest.mark.asyncio
async def test_hierarchy_deploy_applies_again_after_moving(client, respx_mock):
    fw, _group, rule = await _setup(client, respx_mock, [row("local")])
    assert (await _deploy(client, rule))["status"] == "pending"
    assert fw.calls == ["add uuid-1", "apply", "move uuid-1 local", "apply"]
    assert fw.order() == ["uuid-1", "local"]


@pytest.mark.asyncio
async def test_hierarchy_deploy_without_move_applies_once(client, respx_mock):
    fw, _group, rule = await _setup(client, respx_mock, [])
    await _deploy(client, rule)
    assert fw.calls == ["add uuid-1", "apply"]


@pytest.mark.asyncio
async def test_failed_second_apply_keeps_the_revert_deadline(client, respx_mock):
    fw, _group, rule = await _setup(client, respx_mock, [row("local")])
    fw.apply_answers = [200, 500]
    deployment = await _deploy(client, rule)
    assert deployment["status"] == "error"
    assert deployment["revert_deadline"] is not None
    assert fw.calls[-2:] == ["move uuid-1 local", "apply"]


async def _managed_change():
    async with SessionLocal() as db:
        host = (await db.scalars(select(OpnsenseHost))).one()
        await reassert_after_managed_change(db, host)


@pytest.mark.asyncio
async def test_managed_change_moves_then_applies_and_leaves_a_right_order_alone(client, respx_mock):
    fw, _group, rule = await _setup(client, respx_mock, [])
    await _deploy(client, rule)
    fw.rows = [row("local"), row("uuid-1")]      # something put a local rule in front
    fw.calls.clear()
    await _managed_change()
    assert fw.calls == ["move uuid-1 local", "apply"]
    assert fw.order() == ["uuid-1", "local"]
    fw.calls.clear()
    await _managed_change()
    assert fw.calls == []


@pytest.mark.asyncio
async def test_rules_of_other_interfaces_in_front_do_not_count(client, respx_mock):
    fw, _group, rule = await _setup(client, respx_mock, [])
    await _deploy(client, rule)
    fw.rows = [row("wan-rule", "wan"), row("uuid-1"), row("local")]
    fw.calls.clear()
    await _managed_change()
    assert fw.calls == []


@pytest.mark.asyncio
async def test_group_reassert_always_applies(client, respx_mock):
    """The explicit repair action: the configuration can be right while pf still runs the old ruleset."""
    fw, _group, rule = await _setup(client, respx_mock, [])
    await _deploy(client, rule)

    async def reassert():
        async with SessionLocal() as db:
            return await reassert_group_ordering(db, (await db.scalars(select(PolicyHierarchyGroup))).one())

    fw.calls.clear()
    assert await reassert() == []
    assert fw.calls == ["apply"]
    fw.calls.clear()
    fw.rows = [row("local"), row("uuid-1")]
    assert await reassert() == []
    assert fw.calls[0].startswith("move") and fw.calls[1:] == ["apply"]
    fw.rows = [row("local"), row("uuid-1")]
    fw.apply_answers = [500]
    errors = await reassert()
    assert len(errors) == 1 and errors[0].startswith("fw1:")
