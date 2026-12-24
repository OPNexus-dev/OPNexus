"""Categories on central rules (1.47, B-1b): the assignment, the payload (unchanged for a rule that does not manage categories), the translation to the UUIDs of
each firewall, the checks in front of a write, the rollback, the delete guard and the list filter. All against mocked firewalls."""
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.rule_deployment import RuleDeployment
from app.services import category_wire
from app.services.rule_deploy_service import sweep_expired_deployments
from tests.category_assign_support import Firewall, host, rolled_out_category
from tests.test_rules import _rule_payload

BASE1, BASE2 = "https://fw1.test", "https://fw2.test"


async def _one_firewall(client, respx_mock):
    fw = Firewall(respx_mock, BASE1, uuid_prefix="fw1")
    h = await host(client, "fw1", BASE1)
    return fw, h


async def _rule(client, host_ids, **overrides):
    resp = await client.post("/api/rules", json=_rule_payload(host_ids, **overrides))
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _deployment() -> RuleDeployment:
    async with SessionLocal() as db:
        return (await db.execute(select(RuleDeployment))).scalar_one()


# ── the wire format lives in ONE function ────────────────────────────────────────────────────────────────────────────────

def test_categories_value_is_stable_sorted_and_without_duplicates():
    assert category_wire.categories_value([]) == ""
    assert category_wire.categories_value(["b"]) == "b"
    assert category_wire.categories_value(["b", "a", "b", " a ", ""]) == "a,b"
    assert category_wire.categories_value(iter(["c", "a", "b"])) == category_wire.categories_value(["b", "c", "a"]) == "a,b,c"
    assert category_wire.split_value("a, b,,c") == ["a", "b", "c"]


# ── a rule that does not manage categories: nothing changes ─────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_unmanaged_rule_has_the_payload_it_always_had_and_never_sends_categories(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    rule = await _rule(client, [h["id"]])
    assert rule["categories_managed"] is False and rule["category_ids"] == []
    plan = (await client.get(f"/api/rules/{rule['id']}/preview")).json()
    assert "category_blocks" not in plan                       # the answer of a rule without categories is the answer it was
    assert (await client.post(f"/api/rules/{rule['id']}/deploy")).status_code == 200
    assert fw.rule_bodies() == [{
        "enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "tcp",
        "source_net": "any", "source_port": "", "destination_net": "lan", "destination_port": "22", "description": "Allow SSH", "log": "0"}]
    dep = await _deployment()
    assert "categories" not in dep.last_payload and list(dep.last_payload) == [
        "enabled", "action", "quick", "interface", "direction", "ipprotocol", "protocol", "source_net", "source_port", "destination_net",
        "destination_port", "description", "log"]
    assert fw.list_route.call_count == 0                       # not even the category list is read


@pytest.mark.asyncio
async def test_an_edit_without_category_ids_keeps_an_unmanaged_rule_unmanaged(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    rule = await _rule(client, [h["id"]])
    edited = await client.put(f"/api/rules/{rule['id']}", json={**_rule_payload([h["id"]], description="Allow SSH 2"), "expected_updated_at": rule["updated_at"]})
    assert edited.status_code == 200 and edited.json()["categories_managed"] is False


# ── the assignment ───────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_create_edit_and_clear_the_categories_of_a_rule(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    mgmt = await rolled_out_category(client, "Management", [h["id"]], color="ff0000")
    rule = await _rule(client, [h["id"]], category_ids=[web["id"], mgmt["id"], web["id"]])      # a double entry is one entry
    assert rule["categories_managed"] is True and sorted(rule["category_ids"]) == sorted([web["id"], mgmt["id"]])
    one = await client.put(f"/api/rules/{rule['id']}", json={**_rule_payload([h["id"]], category_ids=[web["id"]]), "expected_updated_at": rule["updated_at"]})
    assert one.json()["category_ids"] == [web["id"]]
    none = await client.put(f"/api/rules/{rule['id']}", json={**_rule_payload([h["id"]], category_ids=[]), "expected_updated_at": one.json()["updated_at"]})
    assert none.json()["categories_managed"] is True and none.json()["category_ids"] == []       # "none" is managed: the field is sent, empty
    off = await client.put(f"/api/rules/{rule['id']}", json={**_rule_payload([h["id"]]), "expected_updated_at": none.json()["updated_at"]})
    assert off.json()["categories_managed"] is False and off.json()["category_ids"] == []
    history = (await client.get(f"/api/rules/{rule['id']}/revisions")).json()
    assert any(r["snapshot"].get("category_ids") == [web["id"]] for r in history)
    assert not any("category_ids" in r["snapshot"] for r in history if r["note"] == "Vor erster Bearbeitung")     # a rule without categories snapshots as before


@pytest.mark.asyncio
async def test_an_unknown_category_is_refused(client, respx_mock):
    _, h = await _one_firewall(client, respx_mock)
    resp = await client.post("/api/rules", json=_rule_payload([h["id"]], category_ids=[str(uuid.uuid4())]))
    assert resp.status_code == 400 and resp.json()["detail"]["code"] == "CATEGORY_NOT_FOUND"


@pytest.mark.asyncio
async def test_the_list_filters_by_category(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    tagged = await _rule(client, [h["id"]], description="tagged", category_ids=[web["id"]])
    await _rule(client, [h["id"]], description="plain")
    found = (await client.get("/api/rules", params={"category": web["id"]})).json()
    assert [r["id"] for r in found] == [tagged["id"]]
    assert len((await client.get("/api/rules")).json()) == 2


# ── deploy: the UUIDs of each firewall ──────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_each_firewall_gets_its_own_category_uuids_and_the_payload_stays_central(client, respx_mock):
    fw1, fw2 = Firewall(respx_mock, BASE1, uuid_prefix="one"), Firewall(respx_mock, BASE2, uuid_prefix="two")
    h1, h2 = await host(client, "fw1", BASE1), await host(client, "fw2", BASE2)
    web = await rolled_out_category(client, "Web", [h1["id"], h2["id"]])
    mgmt = await rolled_out_category(client, "Management", [h1["id"], h2["id"]])
    rule = await _rule(client, [h1["id"], h2["id"]], category_ids=[web["id"], mgmt["id"]])
    plan = (await client.get(f"/api/rules/{rule['id']}/preview")).json()
    assert plan["category_blocks"] == [] and plan["can_deploy"] is True
    wanted = ",".join(sorted([web["id"], mgmt["id"]]))
    lines = [change for row in plan["hosts"] for change in row["changes"] if change["field"] == "categories"]
    assert lines and all(change["after"] == "Management, Web" and change["before"] == "" for change in lines)       # the names, not the ids (live test C, finding 5)
    assert wanted not in str(plan["hosts"])
    done = await client.post(f"/api/rules/{rule['id']}/deploy", json={"preview_token": plan["token"]})
    assert done.status_code == 200, done.text
    # UNVERIFIED live: the comma-joined form for several categories (see services/category_wire.py)
    assert fw1.rule_bodies()[0]["categories"] == category_wire.categories_value([fw1.uuid_of("Web"), fw1.uuid_of("Management")])
    assert fw2.rule_bodies()[0]["categories"] == category_wire.categories_value([fw2.uuid_of("Web"), fw2.uuid_of("Management")])
    assert fw1.rule_bodies()[0]["categories"] != fw2.rule_bodies()[0]["categories"]
    async with SessionLocal() as db:
        assert {d.last_payload["categories"] for d in (await db.scalars(select(RuleDeployment))).all()} == {wanted}      # the stored payload is the same for both


@pytest.mark.asyncio
async def test_one_category_goes_out_as_the_plain_uuid_string(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    rule = await _rule(client, [h["id"]], category_ids=[web["id"]])
    assert (await client.post(f"/api/rules/{rule['id']}/deploy")).status_code == 200
    assert fw.rule_bodies()[0]["categories"] == fw.uuid_of("Web")       # live-verified form (OPNsense 26.7.10)


@pytest.mark.asyncio
async def test_an_empty_assignment_removes_the_categories_on_the_firewall(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    rule = await _rule(client, [h["id"]], category_ids=[web["id"]])
    await client.post(f"/api/rules/{rule['id']}/deploy")
    await client.post(f"/api/rules/{rule['id']}/confirm")
    cleared = (await client.put(f"/api/rules/{rule['id']}", json={**_rule_payload([h["id"]], category_ids=[]), "expected_updated_at": rule["updated_at"]})).json()
    assert (await client.post(f"/api/rules/{rule['id']}/deploy")).status_code == 200
    assert fw.rule_bodies()[-1]["categories"] == "" and cleared["categories_managed"] is True


@pytest.mark.asyncio
async def test_a_rule_that_stops_managing_sends_no_categories_so_the_firewall_keeps_them(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    rule = await _rule(client, [h["id"]], category_ids=[web["id"]])
    await client.post(f"/api/rules/{rule['id']}/deploy")
    await client.post(f"/api/rules/{rule['id']}/confirm")
    await client.put(f"/api/rules/{rule['id']}", json={**_rule_payload([h["id"]], description="renamed"), "expected_updated_at": rule["updated_at"]})
    assert (await client.post(f"/api/rules/{rule['id']}/deploy")).status_code == 200
    assert "categories" not in fw.rule_bodies()[-1]


@pytest.mark.asyncio
async def test_renaming_a_category_does_not_change_the_rule(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    rule = await _rule(client, [h["id"]], category_ids=[web["id"]])
    await client.post(f"/api/rules/{rule['id']}/deploy")
    await client.post(f"/api/rules/{rule['id']}/confirm")
    renamed = await client.put(f"/api/categories/{web['id']}", json={"name": "Web servers", "color": "3366ff", "target_host_ids": [h["id"]], "expected_updated_at": web["updated_at"]})
    assert renamed.status_code == 200, renamed.text
    plan = (await client.get(f"/api/rules/{rule['id']}/preview")).json()
    assert [row["action"] for row in plan["hosts"]] == ["unchanged"]


# ── the checks in front of a write ──────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_category_that_is_not_rolled_out_blocks_the_preview_and_the_deploy_and_nothing_is_written(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    category = (await client.post("/api/categories", json={"name": "Web", "color": "", "target_host_ids": [h["id"]]})).json()     # created, never rolled out
    rule = await _rule(client, [h["id"]], category_ids=[category["id"]])
    plan = (await client.get(f"/api/rules/{rule['id']}/preview")).json()
    assert plan["can_deploy"] is False
    assert plan["category_blocks"] == [{"code": "category_not_on_host", "params": {"name": "Web", "hosts": "fw1"}}]
    refused = await client.post(f"/api/rules/{rule['id']}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "CATEGORY_NOT_ON_HOST"
    assert refused.json()["detail"]["params"] == {"name": "Web", "hosts": "fw1"}
    assert fw.add_rule.call_count == 0 and fw.set_rule.call_count == 0


@pytest.mark.asyncio
async def test_a_category_that_is_still_pending_blocks_too(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    category = (await client.post("/api/categories", json={"name": "Web", "color": "", "target_host_ids": [h["id"]]})).json()
    await client.post(f"/api/categories/{category['id']}/deploy")          # pending, not confirmed
    rule = await _rule(client, [h["id"]], category_ids=[category["id"]])
    refused = await client.post(f"/api/rules/{rule['id']}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "CATEGORY_NOT_ON_HOST"


@pytest.mark.asyncio
async def test_a_category_missing_from_the_firewall_list_stops_the_write_before_anything_is_sent(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    rule = await _rule(client, [h["id"]], category_ids=[web["id"]])
    fw.rows.clear()                                                        # somebody deleted it by hand
    done = await client.post(f"/api/rules/{rule['id']}/deploy")
    assert done.status_code == 200
    dep = done.json()["deployments"][0]
    assert dep["status"] == "error" and "Web" in dep["message"]
    assert fw.add_rule.call_count == 0 and fw.set_rule.call_count == 0


@pytest.mark.asyncio
async def test_a_category_list_that_cannot_be_read_stops_the_write(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    rule = await _rule(client, [h["id"]], category_ids=[web["id"]])
    fw.list_route.mock(return_value=httpx.Response(500, json={"errorMessage": "boom"}))
    dep = (await client.post(f"/api/rules/{rule['id']}/deploy")).json()["deployments"][0]
    assert dep["status"] == "error" and fw.add_rule.call_count == 0


@pytest.mark.asyncio
async def test_a_stale_uuid_after_an_ha_sync_is_found_again_by_name(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    fw.rows[0]["uuid"] = "uuid-from-the-sync-source"                       # the sync replaced the categories: same name, other UUID
    rule = await _rule(client, [h["id"]], category_ids=[web["id"]])
    assert (await client.post(f"/api/rules/{rule['id']}/deploy")).status_code == 200
    assert fw.rule_bodies()[0]["categories"] == "uuid-from-the-sync-source"
    from app.models.category import CategoryDeployment
    async with SessionLocal() as db:
        assert (await db.scalar(select(CategoryDeployment.opnsense_category_uuid))) == "uuid-from-the-sync-source"


# ── rollback ────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _expire():
    async with SessionLocal() as db:
        deployment = (await db.execute(select(RuleDeployment))).scalar_one()
        deployment.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()


@pytest.mark.asyncio
async def test_the_rollback_writes_the_previous_categories_with_this_firewalls_uuids(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    mgmt = await rolled_out_category(client, "Management", [h["id"]])
    rule = await _rule(client, [h["id"]], category_ids=[web["id"]])
    await client.post(f"/api/rules/{rule['id']}/deploy")
    await client.post(f"/api/rules/{rule['id']}/confirm")
    await client.put(f"/api/rules/{rule['id']}", json={**_rule_payload([h["id"]], category_ids=[mgmt["id"]]), "expected_updated_at": rule["updated_at"]})
    await client.post(f"/api/rules/{rule['id']}/deploy")
    assert fw.rule_bodies()[-1]["categories"] == fw.uuid_of("Management")
    await _expire()
    async with SessionLocal() as db:
        await sweep_expired_deployments(db)
    assert fw.rule_bodies()[-1]["categories"] == fw.uuid_of("Web")
    assert (await _deployment()).status == "reverted"


@pytest.mark.asyncio
async def test_a_rollback_leaves_out_a_category_that_has_gone_and_says_so(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    mgmt = await rolled_out_category(client, "Management", [h["id"]])
    rule = await _rule(client, [h["id"]], category_ids=[web["id"], mgmt["id"]])
    await client.post(f"/api/rules/{rule['id']}/deploy")
    await client.post(f"/api/rules/{rule['id']}/confirm")
    await client.put(f"/api/rules/{rule['id']}", json={**_rule_payload([h["id"]], description="other", category_ids=[mgmt["id"]]), "expected_updated_at": rule["updated_at"]})
    await client.post(f"/api/rules/{rule['id']}/deploy")
    fw.rows[:] = [r for r in fw.rows if r["name"] != "Web"]                 # deleted by hand meanwhile
    await _expire()
    async with SessionLocal() as db:
        await sweep_expired_deployments(db)
    dep = await _deployment()
    assert dep.status == "reverted" and "Web" in (dep.message or "")      # a label never fails a rollback
    assert fw.rule_bodies()[-1]["categories"] == fw.uuid_of("Management")


# ── delete guard and usage ──────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_category_that_a_rule_carries_cannot_be_deleted_and_usage_names_the_rule(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    rule = await _rule(client, [h["id"]], description="web rule", category_ids=[web["id"]])
    used = (await client.get(f"/api/categories/{web['id']}/usage")).json()
    assert used["total"] == 1 and used["items"][0]["kind"] == "rule" and used["items"][0]["name"] == "web rule"
    refused = await client.delete(f"/api/categories/{web['id']}")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "CATEGORY_STILL_USED"
    await client.put(f"/api/rules/{rule['id']}", json={**_rule_payload([h["id"]]), "expected_updated_at": rule["updated_at"]})
    respx_mock.get(f"{BASE1}/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={"rows": []}))       # the delete first asks the firewall whether a rule still uses the category (fixa)
    assert (await client.delete(f"/api/categories/{web['id']}")).status_code == 204


@pytest.mark.asyncio
async def test_an_open_deployment_that_still_names_the_category_keeps_it(client, respx_mock):
    fw, h = await _one_firewall(client, respx_mock)
    web = await rolled_out_category(client, "Web", [h["id"]])
    rule = await _rule(client, [h["id"]], category_ids=[web["id"]])
    await client.post(f"/api/rules/{rule['id']}/deploy")               # pending: its rollback would need the category
    async with SessionLocal() as db:
        from app.models.rule import FirewallRule
        row = await db.get(FirewallRule, uuid.UUID(rule["id"]))
        row.categories, row.categories_managed = [], False                # the draft no longer carries it, the open deployment still does
        await db.commit()
    refused = await client.delete(f"/api/categories/{web['id']}")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "CATEGORY_STILL_USED"
