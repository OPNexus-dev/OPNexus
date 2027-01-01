"""The protocol IPV6-ICMP is for IPv6 only (services/rule_family.py).

With IPv4 in a filter rule OPNsense writes "inet proto ipv6-icmp", pf rejects it and loads none of the ruleset while the API still answers OK. Held here:
the forms' schemas, take-over, config as code, the refusal of a stored rule before anything is written, what still switches such a rule off, the Guarded
Change ways, and a guarded rollout with a malformed profile id."""
import uuid

import httpx
import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.config_code.loader import ConfigError
from app.database import SessionLocal
from app.models.guarded_change import GuardedChangeOperation
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.schemas.outbound_nat import OutboundNatCreate
from app.schemas.policy_hierarchy import PolicyHierarchyRuleCreate
from app.schemas.port_forward import PortForwardCreate
from app.schemas.rule import RuleCreate
from app.services import checked_deploy, object_adopt_service, rule_family
from tests.config_code_seed import seed_everything
from tests.helpers import deploy_approved
from tests.test_config_code_apply import edit, export, plan
from tests.test_deploy_equivalence import Firewalls
from tests.test_guarded_change import FakePlugin, make_host, make_profile
from tests.test_guarded_change_rule_link import make_rule
from tests.test_rule_adopt import _host, _live, _row
from tests.test_rules import _create_host, _rule_payload

SCHEMAS = {
    "rule": lambda **kw: RuleCreate(description="r", interface="lan", **kw),
    "hierarchy_rule": lambda **kw: PolicyHierarchyRuleCreate(description="r", interface="lan", hierarchy_group_id=uuid.uuid4(), rulebase="pre", **kw),
    "port_forward": lambda **kw: PortForwardCreate(description="p", interface="wan", destination_port="443", target="10.0.0.1", local_port="443", **kw),
    "outbound_nat": lambda **kw: OutboundNatCreate(description="o", interface="wan", **kw),
}


@pytest.mark.parametrize("kind", sorted(SCHEMAS))
@pytest.mark.parametrize("family", [{}, {"ipprotocol": "inet"}])
@pytest.mark.parametrize("protocol", ["IPV6-ICMP", "ipv6-icmp", "58"])
def test_icmpv6_is_refused_outside_ipv6(kind, family, protocol):
    with pytest.raises(ValidationError) as info:
        SCHEMAS[kind](protocol=protocol, **family)
    assert rule_family.ICMP6_TEXT in str(info.value)


@pytest.mark.parametrize("kind", sorted(SCHEMAS))
def test_ipv6_takes_both_icmp_protocols_and_ipv4_takes_icmp(kind):
    assert SCHEMAS[kind](ipprotocol="inet6", protocol="IPV6-ICMP").protocol == "IPV6-ICMP"
    assert SCHEMAS[kind](ipprotocol="inet6", protocol="ICMP").protocol == "ICMP"      # a filter rule's IPv6 line becomes ICMPv6 on the firewall
    assert SCHEMAS[kind](ipprotocol="inet", protocol="ICMP").protocol == "ICMP"


@pytest.mark.asyncio
async def test_the_api_refuses_it_on_create(client):
    resp = await client.post("/api/rules", json=_rule_payload([], protocol="IPV6-ICMP"))
    assert resp.status_code == 422 and "IPV6-ICMP" in resp.text, resp.text


# ── take over ───────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_take_over_refuses_it(client, respx_mock):
    host_id = await _host(client, respx_mock)
    _live(respx_mock, [_row("u-4", description="IPv4", protocol="IPV6-ICMP", destination_port=""),
                       _row("u-6", description="IPv6", protocol="IPV6-ICMP", ipprotocol="inet6", source_net="any", destination_port="")])
    listed = {r["uuid"]: r for r in (await client.get(f"/api/rules/unmanaged?host_id={host_id}")).json()}
    assert listed["u-4"]["reasons"] == ["icmp6_family"] and listed["u-6"]["reasons"] == []
    refused = await client.post("/api/rules/adopt", json={"host_id": host_id, "rule_uuid": "u-4"})
    assert refused.status_code == 409 and "icmp6_family" in refused.json()["detail"]["params"]["reasons"]


@pytest.mark.parametrize("check", [object_adopt_service._pf_check, object_adopt_service._snat_check])
def test_the_nat_take_over_refuses_it(check):
    row = {"interface": "wan", "ipprotocol": "inet", "protocol": "IPV6-ICMP", "descr": "d", "description": "d", "target": "10.0.0.1"}
    assert "icmp6_family" in check(row, {})[0]
    assert "icmp6_family" not in check({**row, "ipprotocol": "inet6"}, {})[0]
    assert "icmp6_family" not in check({**row, "protocol": "ICMP"}, {})[0]


# ── config as code ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_config_as_code_refuses_it():
    await seed_everything()

    def change(data):
        next(r for r in data["rules"] if r["key"] == "block-all")["protocol"] = "IPV6-ICMP"
    with pytest.raises(ConfigError) as info:
        await plan(edit(await export(), change))
    assert [(e["code"], e["path"]) for e in info.value.errors] == [("icmp6_family", "rules[1].protocol")]


# ── a rule that was stored before ───────────────────────────────────────────

def _writes(firewalls):
    return [c for c in firewalls.calls if c[0] == "POST" and ("/add" in c[1] or "/set" in c[1])]


async def _stored_rule(client, respx_mock, **over):
    """A rule as an older version saved it: the database holds what the schema refuses today."""
    firewalls = Firewalls(respx_mock, ["https://fw1.test"])
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/rules", json=_rule_payload([host["id"]], protocol="ICMP", destination_port=None, **over))
    assert resp.status_code == 201, resp.text
    rule_id = resp.json()["id"]
    async with SessionLocal() as db:
        (await db.get(FirewallRule, uuid.UUID(rule_id))).protocol = "IPV6-ICMP"
        await db.commit()
    return rule_id, firewalls


@pytest.mark.asyncio
async def test_a_stored_rule_is_refused_before_anything_is_written(client, respx_mock):
    rule_id, firewalls = await _stored_rule(client, respx_mock)
    resp = await deploy_approved(client, f"/api/rules/{rule_id}/deploy")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "RULE_ICMP6_FAMILY", resp.text
    token = (await client.get(f"/api/rules/{rule_id}/preview")).json()["token"]
    bulk = await client.post("/api/rules/bulk/deploy", json={"items": [{"rule_id": rule_id, "preview_token": token}]})
    assert bulk.json()["results"][0]["error"]["code"] == "RULE_ICMP6_FAMILY", bulk.text
    assert _writes(firewalls) == []


@pytest.mark.asyncio
async def test_a_stored_rule_that_is_switched_off_is_written(client, respx_mock):
    """A disabled rule is a comment in the ruleset; the expiry job switches a rule off this way."""
    rule_id, firewalls = await _stored_rule(client, respx_mock, enabled=False)
    resp = await deploy_approved(client, f"/api/rules/{rule_id}/deploy")
    assert resp.status_code == 200, resp.text
    (write,) = _writes(firewalls)
    assert write[2]["rule"]["enabled"] == "0"


@pytest.mark.asyncio
async def test_a_stored_rule_can_be_deleted(client, respx_mock):
    rule_id, _ = await _stored_rule(client, respx_mock)
    assert (await client.delete(f"/api/rules/{rule_id}")).status_code == 204


@pytest.mark.asyncio
async def test_the_write_back_of_a_hand_change_refuses_it_too(client, respx_mock):
    """Baseline fix: it writes what was last rolled out, not through deploy_checked."""
    rule_id, firewalls = await _stored_rule(client, respx_mock)
    async with SessionLocal() as db:
        rule = await checked_deploy.RULE.load(db, uuid.UUID(rule_id))
        host = rule.targets[0]
        payload = checked_deploy.RULE.payload_builder(rule, host)
        db.add(RuleDeployment(rule_id=rule.id, host_id=host.id, status="success", opnsense_rule_uuid=FW_RULE, last_payload=payload))
        await db.commit()
    async with SessionLocal() as db:
        with pytest.raises(HTTPException) as info:
            await checked_deploy.reassert_checked(db, "rule", uuid.UUID(rule_id), host)
    assert info.value.detail["code"] == "RULE_ICMP6_FAMILY"
    assert _writes(firewalls) == []


# ── Guarded Change ──────────────────────────────────────────────────────────

FW_RULE = "11111111-2222-3333-4444-555555555555"


def _rule_fields(**over):
    fields = {"enabled": "1", "action": "pass", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "TCP",
              "source_net": "any", "destination_net": "any", "description": "x"}
    fields.update(over)
    return {k: v for k, v in fields.items() if v is not None}


def _on_firewall(respx_mock, **over):
    row = {"uuid": FW_RULE, "enabled": "1", "ipprotocol": "inet", "protocol": "TCP", **over}
    return respx_mock.get("https://fw1.test/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={"rows": [row]}))


async def _start(client, host, profile, change):
    return await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": str(profile.id), "change": change})


async def _refused(client, host, profile, change):
    for resp in (await _start(client, host, profile, change),
                 await client.post("/api/guarded-change/rollouts", json={"steps": [{"profile_id": str(profile.id), "change": change}]})):
        assert resp.status_code == 422 and rule_family.ICMP6_TEXT in resp.text, resp.text
    async with SessionLocal() as db:
        assert (await db.scalars(select(GuardedChangeOperation))).all() == []


async def test_the_guarded_deploy_of_a_stored_rule_is_refused(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(protocol="IPV6-ICMP", destination_port=None)
    built = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()
    resp = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                             json={"profile_id": str(profile.id), "change": built["change"], "source_rule_id": str(rule.id)})
    assert resp.status_code == 422 and rule_family.ICMP6_TEXT in resp.text, resp.text
    assert "arm" not in fw.calls


@pytest.mark.parametrize("fields", [{"protocol": "IPV6-ICMP"}, {"protocol": "IPV6-ICMP", "ipprotocol": None}])
async def test_a_direct_guarded_add_is_refused(client, respx_mock, fields):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    await _refused(client, host, profile, {"op": "add", "rule": _rule_fields(**fields)})
    assert "arm" not in fw.calls


@pytest.mark.parametrize("live,sent", [
    ({}, {"protocol": "IPV6-ICMP", "ipprotocol": "inet"}),
    ({}, {"protocol": "IPV6-ICMP"}),                                              # the firewall's rule is IPv4
    ({"ipprotocol": "inet6", "protocol": "IPV6-ICMP"}, {"ipprotocol": "inet"}),   # switched away from IPv6, the protocol stays
    ({"enabled": "0", "protocol": "IPV6-ICMP"}, {"enabled": "1"}),                # only switched on: the stored rule is IPv4
])
async def test_a_direct_guarded_set_is_judged_with_the_rule_on_the_firewall(client, respx_mock, live, sent):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    _on_firewall(respx_mock, **live)
    await _refused(client, host, profile, {"op": "set", "uuid": FW_RULE, "rule": sent})
    assert "arm" not in fw.calls


@pytest.mark.parametrize("live,sent", [
    ({"ipprotocol": "inet6", "protocol": "TCP"}, {"protocol": "IPV6-ICMP"}),
    ({"ipprotocol": "inet6", "protocol": "IPV6-ICMP"}, {"ipprotocol": "inet", "enabled": "0"}),      # switching off stays possible
    ({"ipprotocol": "inet6", "protocol": "IPV6-ICMP"}, {"ipprotocol": "inet", "protocol": "ICMP"}),
    ({"enabled": "0", "ipprotocol": "inet6", "protocol": "IPV6-ICMP"}, {"enabled": "1"}),
])
async def test_the_allowed_direct_guarded_sets(client, respx_mock, live, sent):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    _on_firewall(respx_mock, **live)
    resp = await _start(client, host, profile, {"op": "set", "uuid": FW_RULE, "rule": sent})
    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize("profile_id", ["", "nonsense", None, 7])
async def test_a_rollout_with_a_malformed_profile_id_is_refused(client, respx_mock, profile_id):
    FakePlugin(respx_mock)
    await make_host()
    step = {"profile_id": profile_id, "change": {"op": "add", "rule": _rule_fields()}}
    resp = await client.post("/api/guarded-change/rollouts", json={"steps": [step]})
    assert resp.status_code == 422, resp.text
    assert resp.json()["detail"]["code"] == "GUARDED_CHANGE_INVALID" and "Profil unbekannt" in resp.text
