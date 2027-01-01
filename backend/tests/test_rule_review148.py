"""Review of the placeholder work (1.48): what a rollback or a repair writes must load in pf, and a ``{{...}}`` that is no placeholder is refused."""
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host_variable import HostVariable
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.schemas.policy_hierarchy import PolicyHierarchyRuleCreate
from app.schemas.rule import RuleCreate
from app.services import checked_deploy, policy_hierarchy_deploy_service, rule_deploy_service, rule_family
from app.services.opnsense_client import OpnsenseAPIError
from tests.helpers import deploy_approved
from tests.test_deploy_equivalence import Firewalls
from tests.test_guarded_change import FakePlugin, make_host, make_profile
from tests.test_guarded_change_rule_link import make_rule
from tests.test_policy_hierarchy import _create_group, _create_host_in_group, _hrule_payload
from tests.test_rules import _create_host, _rule_payload

UUID = "11111111-2222-3333-4444-555555555555"
BROKEN = {"enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "IPV6-ICMP",
          "source_net": "any", "source_port": "", "destination_net": "any", "destination_port": "", "description": "ping", "log": "0"}
GOOD = {**BROKEN, "ipprotocol": "inet6"}


class OneRule(Firewalls):
    """The catch-all firewall, holding the rule a rollback wants to restore."""

    def answer(self, request):
        response = super().answer(request)
        if "searchRule" in request.url.path:
            return httpx.Response(200, json={"rows": [{"uuid": UUID}], "total": 1})
        return response

    def writes(self):
        return [body["rule"] for method, url, body in self.calls if method == "POST" and ("/addRule" in url or "/setRule" in url)]


async def _rule(client, respx_mock, **over):
    firewalls = OneRule(respx_mock, ["https://fw1.test"])
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/rules", json=_rule_payload([host["id"]], destination_port=None, **over))
    assert resp.status_code == 201, resp.text
    return uuid.UUID(resp.json()["id"]), host, firewalls


async def _deployed(model, **fields) -> None:
    async with SessionLocal() as db:
        db.add(model(status="pending", revert_deadline=datetime.now(timezone.utc) - timedelta(seconds=1), **fields))
        await db.commit()


@pytest.mark.asyncio
async def test_the_repair_judges_what_it_writes_not_the_stored_placeholder(client, respx_mock):
    rule_id, host, firewalls = await _rule(client, respx_mock, protocol="{{PROTO}}")
    resp = await client.put(f"/api/hosts/{host['id']}/variables", json={"variables": {"PROTO": "IPV6-ICMP"}})
    assert resp.status_code == 200, resp.text
    async with SessionLocal() as db:
        rule = await checked_deploy.RULE.load(db, rule_id)
        target = rule.targets[0]
        payload = checked_deploy.RULE.payload_builder(rule, target)
        db.add(RuleDeployment(rule_id=rule_id, host_id=target.id, status="success", opnsense_rule_uuid=UUID, last_payload=payload))
        await db.commit()
    async with SessionLocal() as db:
        with pytest.raises(HTTPException) as info:
            await checked_deploy.reassert_checked(db, "rule", rule_id, target)
    assert info.value.detail == {"code": "RULE_ICMP6_FAMILY", "params": {"host": "fw1"}}
    assert firewalls.writes() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("way", ["one", "together"])
async def test_a_rollback_to_a_state_pf_cannot_load_is_written_switched_off(client, respx_mock, way):
    rule_id, host, firewalls = await _rule(client, respx_mock, ipprotocol="inet6", protocol="IPV6-ICMP")
    await _deployed(RuleDeployment, rule_id=rule_id, host_id=uuid.UUID(host["id"]), opnsense_rule_uuid=UUID, previous_payload=BROKEN, last_payload=GOOD)
    async with SessionLocal() as db:
        row = await db.scalar(select(RuleDeployment))
        if way == "one":
            assert await rule_deploy_service.revert_deployment(db, row)
        else:
            await rule_deploy_service.revert_together(db, [row])
        await db.commit()
    (written,) = firewalls.writes()
    assert (written["enabled"], written["ipprotocol"], written["protocol"]) == ("0", "inet", "IPV6-ICMP")
    async with SessionLocal() as db:
        row = await db.scalar(select(RuleDeployment))
    assert (row.status, row.last_payload["enabled"], row.message) == ("reverted", "0", rule_family.ROLLBACK_OFF_TEXT)


@pytest.mark.asyncio
async def test_the_hierarchy_rollback_does_the_same(client, respx_mock):
    firewalls = OneRule(respx_mock, ["https://fw1.test"])
    group = await _create_group(client, "Root")
    host = await _create_host_in_group(client, "fw1", "https://fw1.test", group["id"])
    created = await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"], ipprotocol="inet6", protocol="IPV6-ICMP", destination_port=""))
    assert created.status_code == 201, created.text
    await _deployed(PolicyHierarchyRuleDeployment, policy_hierarchy_id=uuid.UUID(created.json()["id"]), host_id=uuid.UUID(host["id"]),
                    opnsense_policy_hierarchy_uuid=UUID, previous_payload=BROKEN, last_payload=GOOD)
    async with SessionLocal() as db:
        row = await db.scalar(select(PolicyHierarchyRuleDeployment))
        assert await policy_hierarchy_deploy_service.revert_hierarchy_deployment(db, row)
        await db.commit()
    (written,) = firewalls.writes()
    assert written["enabled"] == "0"
    async with SessionLocal() as db:
        row = await db.scalar(select(PolicyHierarchyRuleDeployment))
    assert (row.status, row.last_payload["enabled"], row.message) == ("reverted", "0", rule_family.ROLLBACK_OFF_TEXT)


@pytest.mark.asyncio
async def test_a_refused_deploy_does_not_take_back_to_such_a_state_by_itself(client, respx_mock):
    """The take-back of deploy_flow applies nothing and records nothing: the row is held instead and the sweeper's rollback (above) handles it."""
    rule_id, host, firewalls = await _rule(client, respx_mock, ipprotocol="inet6", protocol="IPV6-ICMP")
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=rule_id, host_id=uuid.UUID(host["id"]), status="success", opnsense_rule_uuid=UUID, last_payload=BROKEN))
        await db.commit()
    async with SessionLocal() as db:
        rule = await checked_deploy.RULE.load(db, rule_id)
        planned = await rule_deploy_service._plan_host(db, rule, rule.targets[0])
        with pytest.raises(OpnsenseAPIError):
            await planned.undo(BROKEN)
        assert await planned.undo(GOOD)
    assert firewalls.writes() == []


FIELDS = ["description", "protocol", "source_net", "source_port", "destination_net", "destination_port"]
SCHEMAS = {
    "rule": lambda **kw: RuleCreate(**{"description": "r", "interface": "lan", **kw}),
    "hierarchy_rule": lambda **kw: PolicyHierarchyRuleCreate(**{"description": "r", "interface": "lan", "hierarchy_group_id": uuid.uuid4(), "rulebase": "pre", **kw}),
}


@pytest.mark.parametrize("kind", sorted(SCHEMAS))
@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", ["{{lan_net}}", "{{A B}}"])
def test_the_form_refuses_what_is_no_placeholder(kind, field, value):
    with pytest.raises(ValidationError) as info:
        SCHEMAS[kind](**{field: value})
    assert "Ungültiger Platzhalter" in str(info.value)
    assert SCHEMAS[kind](**{field: "{{ A }}"})


@pytest.mark.asyncio
async def test_a_stored_rule_with_one_loads_is_not_deployed_and_can_be_deleted(client, respx_mock):
    rule_id, _host, firewalls = await _rule(client, respx_mock)
    async with SessionLocal() as db:
        (await db.get(FirewallRule, rule_id)).source_net = "{{lan_net}}"
        await db.commit()
    assert (await client.get("/api/rules")).status_code == 200
    resp = await deploy_approved(client, f"/api/rules/{rule_id}/deploy")
    assert resp.status_code == 409 and resp.json()["detail"] == {"code": "RULE_PLACEHOLDER_INVALID", "params": {"text": "{{lan_net}}"}}, resp.text
    assert firewalls.writes() == []
    assert (await client.delete(f"/api/rules/{rule_id}")).status_code == 204


@pytest.mark.asyncio
async def test_a_stored_hierarchy_rule_with_one_loads_is_not_deployed_and_can_be_deleted(client, respx_mock):
    firewalls = OneRule(respx_mock, ["https://fw1.test"])
    group = await _create_group(client, "Root")
    await _create_host_in_group(client, "fw1", "https://fw1.test", group["id"])
    created = await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"]))
    assert created.status_code == 201, created.text
    rule_id = uuid.UUID(created.json()["id"])
    async with SessionLocal() as db:
        (await db.get(PolicyHierarchyRule, rule_id)).source_net = "{{lan_net}}"
        await db.commit()
    assert (await client.get("/api/policy-hierarchy/rules")).status_code == 200
    resp = await deploy_approved(client, f"/api/policy-hierarchy/rules/{rule_id}/deploy")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "RULE_PLACEHOLDER_INVALID", resp.text
    assert firewalls.writes() == []
    assert (await client.delete(f"/api/policy-hierarchy/rules/{rule_id}")).status_code == 204


@pytest.mark.asyncio
async def test_the_guarded_deploy_refuses_it_too(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(source_net="{{lan_net}}")
    built = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()
    resp = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                             json={"profile_id": str(profile.id), "change": built["change"], "source_rule_id": str(rule.id)})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "RULE_PLACEHOLDER_INVALID", resp.text
    assert "arm" not in fw.calls


@pytest.mark.asyncio
async def test_the_guarded_deploy_is_refused_when_a_variable_brings_the_protocol(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(protocol="{{PROTO}}", destination_port=None)
    async with SessionLocal() as db:
        db.add(HostVariable(host_id=host.id, name="PROTO", value="IPV6-ICMP"))
        await db.commit()
    built = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()
    assert built["change"]["rule"]["protocol"] == "IPV6-ICMP", built
    resp = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                             json={"profile_id": str(profile.id), "change": built["change"], "source_rule_id": str(rule.id)})
    assert resp.status_code == 422 and rule_family.ICMP6_TEXT in resp.text, resp.text
    assert "arm" not in fw.calls
