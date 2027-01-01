"""IPv4+IPv6 (ipprotocol inet46) filter rules: one rule, one firewall object, a pf line per address family.

Held here: take-over, the refusal of a fixed address (typed, or from a site variable on one firewall), the refusal of every
guarded way, the management guard per address family, the analysis of ICMP, the drift comparison and config as code."""
import copy
import json
import uuid
from datetime import datetime, timezone

import httpx
import pytest
import yaml
from pydantic import ValidationError
from sqlalchemy import select

from app.config_code import schema as config_schema
from app.config_code.loader import ConfigError
from app.database import SessionLocal
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.schemas.host import LiveRule
from app.schemas.outbound_nat import OutboundNatCreate
from app.schemas.policy_hierarchy import PolicyHierarchyRuleCreate
from app.schemas.port_forward import PortForwardCreate
from app.schemas.rule import RuleCreate
from app.services import rule_drift_service, rule_family
from app.services.guarded_change import rule_link
from app.services.rule_analysis import context as ctx_mod
from app.services.rule_analysis.normalize import _protos_for
from tests.config_code_seed import seed_everything
from tests.helpers import deploy_approved
from tests.test_config_code_apply import apply, edit, export, plan, wipe_central_objects
from tests.test_deploy_equivalence import Firewalls
from tests.test_guarded_change import FakePlugin, make_host, make_profile, run
from tests.test_guarded_change_rule_link import FW_UUID, _dep, _removal_steps, _rule_on_two, _run_rollout, make_rule
from tests.test_rule_adopt import BASE, _host, _live, _row
from tests.test_rule_analysis import FIXTURE, build, decided_by, mvc, run as analyse
from tests.test_rule_analysis_api import FW
from tests.test_rule_coverage import overlaps
from tests.test_rule_management_guard import _check, _own, _sources
from tests.test_rule_usage_overlap import _deploy_row, _rule
from tests.test_rules import _create_host, _rule_payload


@pytest.fixture(autouse=True)
def _fresh_cache():
    ctx_mod.clear_cache()
    yield
    ctx_mod.clear_cache()


# ── what may be written ─────────────────────────────────────────────────────

SCHEMAS = {
    "rule": lambda **kw: RuleCreate(description="r", interface="lan", ipprotocol="inet46", **kw),
    "hierarchy_rule": lambda **kw: PolicyHierarchyRuleCreate(description="r", interface="lan", ipprotocol="inet46",
                                                             hierarchy_group_id=uuid.uuid4(), rulebase="pre", **kw),
}


@pytest.mark.parametrize("kind", sorted(SCHEMAS))
@pytest.mark.parametrize("value", ["any", "lan", "lanip", "(self)", "bogons", "WEB_SERVERS", "{{LAN_NET}}", "WEB_SERVERS,DB_SERVERS"])
@pytest.mark.parametrize("field", ["source_net", "destination_net"])
def test_both_families_take_names_and_placeholders(kind, field, value):
    assert getattr(SCHEMAS[kind](**{field: value}), field) == value


@pytest.mark.parametrize("kind", sorted(SCHEMAS))
@pytest.mark.parametrize("value", ["10.0.0.1", "10.0.0.0/8", "2001:db8::1", "fe80::/10", "WEB_SERVERS,10.0.0.0/8", "lan,2001:db8::/32"])
@pytest.mark.parametrize("field", ["source_net", "destination_net"])
def test_both_families_refuse_a_fixed_address(kind, field, value):
    with pytest.raises(ValidationError) as info:
        SCHEMAS[kind](**{field: value})
    assert rule_family.LITERAL_TEXT in str(info.value)


def test_one_family_keeps_taking_a_fixed_address():
    assert RuleCreate(description="r", interface="lan", ipprotocol="inet", source_net="10.0.0.0/8").source_net == "10.0.0.0/8"


def test_nat_rules_stay_one_family():
    with pytest.raises(ValidationError):
        PortForwardCreate(description="p", interface="wan", ipprotocol="inet46", destination_port="443", target="10.0.0.1", local_port="443")
    with pytest.raises(ValidationError):
        OutboundNatCreate(description="o", interface="wan", ipprotocol="inet46")


@pytest.mark.parametrize("kind", sorted(SCHEMAS))
@pytest.mark.parametrize("protocol", ["IPV6-ICMP", "ipv6-icmp", "58"])
def test_both_families_refuse_icmpv6(kind, protocol):
    """OPNsense writes "inet proto ipv6-icmp" for the IPv4 line: pf rejects it and loads none of the ruleset (test_icmp6_family.py)."""
    with pytest.raises(ValidationError) as info:
        SCHEMAS[kind](protocol=protocol)
    assert rule_family.ICMP6_TEXT in str(info.value)


def test_icmp_stays_possible_for_both_and_icmpv6_for_ipv6():
    assert SCHEMAS["rule"](protocol="ICMP").protocol == "ICMP"
    assert RuleCreate(description="r", interface="lan", ipprotocol="inet6", protocol="IPV6-ICMP").protocol == "IPV6-ICMP"


# ── take over ───────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_hand_made_rule_for_both_families_is_taken_over_and_edited_in_place(client, respx_mock):
    host_id = await _host(client, respx_mock)
    _live(respx_mock, [_row("u-46", ipprotocol="inet46", source_net="lan")])
    listed = (await client.get(f"/api/rules/unmanaged?host_id={host_id}")).json()[0]
    assert listed["adoptable"] is True and listed["reasons"] == [] and listed["ipprotocol"] == "inet46"
    resp = await client.post("/api/rules/adopt", json={"host_id": host_id, "rule_uuid": "u-46"})
    assert resp.status_code == 201, resp.text
    rule = resp.json()
    assert rule["ipprotocol"] == "inet46" and rule["workflow_state"] == "synced"
    assert all(c.request.method == "GET" for c in respx_mock.calls if "/filter/" in str(c.request.url))

    body = {"description": "Manual SSH (edited)", "interface": "lan", "direction": "in", "ipprotocol": "inet46", "protocol": "TCP",
            "action": "pass", "source_net": "lan", "destination_net": "any", "destination_port": "22", "enabled": True, "log": True,
            "target_host_ids": [host_id], "target_group_ids": [], "expected_updated_at": rule["updated_at"]}
    assert (await client.put(f"/api/rules/{rule['id']}", json=body)).status_code == 200
    changed = respx_mock.post(f"{BASE}/api/firewall/filter/setRule/u-46").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.post(f"{BASE}/api/firewall/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    assert (await deploy_approved(client, f"/api/rules/{rule['id']}/deploy")).status_code == 200
    assert changed.call_count == 1
    assert json.loads(changed.calls.last.request.content)["rule"]["ipprotocol"] == "inet46"


@pytest.mark.asyncio
async def test_the_take_over_refuses_a_fixed_address_and_an_unknown_family(client, respx_mock):
    host_id = await _host(client, respx_mock)
    _live(respx_mock, [
        _row("u-lit", description="Literal", ipprotocol="inet46"),                       # source 10.0.0.0/8
        _row("u-list", description="List", ipprotocol="inet46", source_net="WEB_SERVERS,192.0.2.1"),
        _row("u-none", description="No family", ipprotocol=""),
        _row("u-icmp6", description="ICMPv6", ipprotocol="inet46", source_net="lan", protocol="IPV6-ICMP", destination_port=""),
    ])
    listed = {r["uuid"]: r for r in (await client.get(f"/api/rules/unmanaged?host_id={host_id}")).json()}
    assert listed["u-lit"]["reasons"] == ["hybrid_literal_address"] and listed["u-list"]["reasons"] == ["hybrid_literal_address"]
    assert listed["u-none"]["reasons"] == ["ipprotocol_unsupported"] and listed["u-icmp6"]["reasons"] == ["icmp6_family"]
    refused = await client.post("/api/rules/adopt", json={"host_id": host_id, "rule_uuid": "u-lit"})
    assert refused.status_code == 409 and "hybrid_literal_address" in refused.json()["detail"]["params"]["reasons"]


@pytest.mark.asyncio
async def test_a_rule_for_both_families_is_not_the_same_as_the_ipv4_rule(client, respx_mock):
    host_id = await _host(client, respx_mock)
    _live(respx_mock, [_row("u-46", ipprotocol="inet46", source_net="lan")])
    await _rule(client, [], "Manual SSH", action="pass", source_net="lan", destination_port="22", log=True)
    row = (await client.get(f"/api/rules/unmanaged?host_id={host_id}")).json()[0]
    assert row["matches"] == []


# ── a site variable that turns into an address ──────────────────────────────

async def _variables(client, host_id, values):
    assert (await client.put(f"/api/hosts/{host_id}/variables", json={"variables": values})).status_code == 200


def _writes(firewalls):
    return [c for c in firewalls.calls if c[0] == "POST" and "/add" in c[1]]


async def _variable_rule(client, respx_mock, value, **over):
    firewalls = Firewalls(respx_mock, ["https://fw1.test"])
    host = await _create_host(client, "fw1", "https://fw1.test")
    await _variables(client, host["id"], {"NET": value})
    resp = await client.post("/api/rules", json=_rule_payload([host["id"]], ipprotocol="inet46", source_net="{{NET}}", **over))
    assert resp.status_code == 201, resp.text
    return resp.json()["id"], firewalls


@pytest.mark.asyncio
async def test_a_variable_that_is_an_address_stops_the_deploy(client, respx_mock):
    rule_id, firewalls = await _variable_rule(client, respx_mock, "10.0.0.0/8")
    resp = await deploy_approved(client, f"/api/rules/{rule_id}/deploy")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "RULE_HYBRID_LITERAL", resp.text
    assert resp.json()["detail"]["params"] == {"host": "fw1", "field": "source_net", "value": "10.0.0.0/8"}
    assert _writes(firewalls) == []
    token = (await client.get(f"/api/rules/{rule_id}/preview")).json()["token"]
    bulk = await client.post("/api/rules/bulk/deploy", json={"items": [{"rule_id": rule_id, "preview_token": token}]})
    assert bulk.json()["results"][0]["error"]["code"] == "RULE_HYBRID_LITERAL", bulk.text
    assert _writes(firewalls) == []


@pytest.mark.asyncio
async def test_a_variable_that_names_an_alias_is_deployed(client, respx_mock):
    rule_id, firewalls = await _variable_rule(client, respx_mock, "OFFICE_NETS")
    resp = await deploy_approved(client, f"/api/rules/{rule_id}/deploy")
    assert resp.status_code == 200, resp.text
    (write,) = _writes(firewalls)
    assert write[2]["rule"]["ipprotocol"] == "inet46" and write[2]["rule"]["source_net"] == "OFFICE_NETS"


@pytest.mark.asyncio
async def test_a_disabled_rule_can_still_be_written(client, respx_mock):
    """It matches nothing, and the lifecycle job switches an expired rule off this way."""
    rule_id, firewalls = await _variable_rule(client, respx_mock, "10.0.0.0/8", enabled=False)
    resp = await deploy_approved(client, f"/api/rules/{rule_id}/deploy")
    assert resp.status_code == 200, resp.text
    assert len(_writes(firewalls)) == 1


# ── no guarded way ──────────────────────────────────────────────────────────

def _change_url(host, rule, kind="change"):
    return f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/{kind}"


async def _deploy_record(rule, host, **over):
    fields = dict(status="success", opnsense_rule_uuid=FW_UUID, last_payload={"action": "block", "ipprotocol": "inet"})
    fields.update(over)
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=rule.id, host_id=host.id, **fields))
        await db.commit()


async def _guarded_refused(client, host, profile, rule, action=None):
    built = (await client.get(_change_url(host, rule, "removal-change" if action else "change"))).json()
    assert built["unsupported"] == "inet46" and built["change"] is not None
    body = {"profile_id": str(profile.id), "change": built["change"], "source_rule_id": str(rule.id)}
    if action:
        body["source_rule_action"] = action
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json=body)
    assert started.status_code == 422, started.text
    assert (rule_link.HYBRID_REMOVE_TEXT if action else rule_link.HYBRID_TEXT) in started.text
    step = await client.post("/api/guarded-change/rollouts", json={"steps": [body]})
    assert step.status_code == 422, step.text
    assert "IPv4+IPv6" in step.text


async def test_guarded_deploy_and_removal_are_refused_for_both_families(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(ipprotocol="inet46", destination_net="any")
    await _guarded_refused(client, host, profile, rule)
    await _deploy_record(rule, host, last_payload={"action": "block", "ipprotocol": "inet46"})
    await _guarded_refused(client, host, profile, rule)
    await _guarded_refused(client, host, profile, rule, action="remove")
    assert "arm" not in fw.calls and "apply" not in fw.calls


async def test_a_rule_changed_back_to_ipv4_is_refused_while_the_firewall_still_holds_both(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(destination_net="any")
    await _deploy_record(rule, host, last_payload={"action": "block", "ipprotocol": "inet46"})
    await _guarded_refused(client, host, profile, rule)
    await _guarded_refused(client, host, profile, rule, action="remove")
    assert "arm" not in fw.calls


async def test_an_open_revert_to_both_families_is_refused(client, respx_mock):
    """An unconfirmed push of the IPv4 version: the firewall may still put the IPv4+IPv6 rule back."""
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(destination_net="any")
    await _deploy_record(rule, host, status="error", previous_payload={"action": "block", "ipprotocol": "inet46"}, revert_deadline=datetime.now(timezone.utc))
    await _guarded_refused(client, host, profile, rule)


async def test_an_ipv4_rule_keeps_the_guarded_way(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    built = (await client.get(_change_url(host, rule))).json()
    assert built["unsupported"] is None
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                                json={"profile_id": str(profile.id), "change": built["change"], "source_rule_id": str(rule.id)})
    assert started.status_code == 200, started.text


async def test_a_direct_guarded_add_for_both_families_is_refused(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = {"enabled": "1", "action": "pass", "interface": "lan", "direction": "in", "ipprotocol": "inet46", "protocol": "TCP",
            "source_net": "any", "destination_net": "any", "destination_port": "443", "description": "x"}
    resp = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": str(profile.id), "change": {"op": "add", "rule": rule}})
    assert resp.status_code == 422 and rule_link.HYBRID_TEXT in resp.text
    assert "arm" not in fw.calls


async def test_a_rule_changed_to_both_families_while_a_rollout_waits_is_not_written(client, respx_mock):
    fw1, fw2 = FakePlugin(respx_mock, "fw1"), FakePlugin(respx_mock, "fw2")
    rule, a, b = await _rule_on_two()
    steps = await _removal_steps(client, rule, a, b)
    started = await client.post("/api/guarded-change/rollouts", json={"steps": steps})
    assert started.status_code == 200, started.text
    async with SessionLocal() as db:
        (await db.get(FirewallRule, rule.id)).ipprotocol = "inet46"
        await db.commit()
    rollout = await _run_rollout(uuid.UUID(started.json()["id"]))
    assert rollout.status != "completed"
    assert await _dep(rule, b[0]) is not None
    assert "apply" not in fw2.calls


async def test_a_rule_changed_to_both_families_before_the_operation_runs_is_stopped(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    change = (await client.get(_change_url(host, rule))).json()["change"]
    from app.services.guarded_change import service
    async with SessionLocal() as db:
        (await db.get(FirewallRule, rule.id)).ipprotocol = "inet46"
        await db.commit()
    async with SessionLocal() as db:
        with pytest.raises(Exception) as info:
            await service._source_still_current(db, host.id, {"kind": "rule", "rule_id": str(rule.id), "action": "deploy"}, change)
    assert info.value.detail["params"]["detail"] == rule_link.HYBRID_TEXT
    assert profile and "arm" not in fw.calls


# ── management guard: each family on its own ────────────────────────────────

V6_FIREWALL, V6_ADMIN, V4_ADMIN = "2001:db8:ffff::57", "2001:db8:ffff::50", "203.0.113.50"


def _mock_dual_stack(respx_mock):
    """The fixture firewall with a global IPv6 address on WAN; management comes in on WAN through one rule for both families."""
    data = copy.deepcopy(FIXTURE)
    next(r for r in data["interfaces"]["rows"] if r["identifier"] == "wan")["ipv6"].insert(0, {"ipaddr": f"{V6_FIREWALL}/64"})
    rows = [r for r in data["rules"]["rows"] if r["description"] != "Allow ALL"]
    rows.append(mvc("acc", seq=1000, interface="wan", ipprotocol="inet46", proto="TCP", dport="443", description="access"))
    rows[-1].pop("_loaded")
    lines = {k: v for k, v in data["pf"]["rules"]["filter rules"].items() if "2ec1c6db" not in k}
    for number, af in ((900, "inet"), (901, "inet6")):
        lines[f'@{number} pass in quick on vtnet0 {af} proto tcp from any to any port = https flags S/SA keep state label "acc"'] = {}
    data["pf"]["rules"]["filter rules"] = lines
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    for path, answer in (("filter/searchRule", {"rows": rows}), ("alias/searchItem", data["aliases"]), ("group/searchItem", data["groups"]),
                         ("d_nat/searchRule", {"rows": []})):
        respx_mock.get(f"{FW}/api/firewall/{path}").mock(return_value=httpx.Response(200, json=answer))
    respx_mock.get(f"{FW}/api/diagnostics/firewall/pf_statistics/rules").mock(return_value=httpx.Response(200, json=data["pf"]))
    respx_mock.get(f"{FW}/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(200, json=data["interfaces"]))
    respx_mock.post(f"{FW}/api/firewall/alias_util/findReferences").mock(return_value=httpx.Response(200, json={"status": "ok", "matches": []}))


async def _access_rule(client, host_id):
    rule = await _rule(client, [host_id], "access", action="pass", interface="wan", source_net="any", ipprotocol="inet46")
    await _deploy_row(rule["id"], host_id, "acc")
    return rule


@pytest.mark.asyncio
@pytest.mark.parametrize("source", [V4_ADMIN, V6_ADMIN])
async def test_a_block_rule_for_both_families_is_reported_for_each(client, respx_mock, monkeypatch, source):
    _mock_dual_stack(respx_mock)
    _own(monkeypatch, source)
    host = await _create_host(client, "fw-a", FW)
    await _access_rule(client, host["id"])
    rule = await _rule(client, [host["id"]], "block all", interface="wan", source_net="any", protocol="any", destination_port="",
                       placement="top", ipprotocol="inet46")
    body = await _check(client, rule["id"])
    assert body["risk"] == "blocks", body
    assert any(f["who"] == "opnexus" for f in body["hosts"][0]["findings"])


@pytest.mark.asyncio
@pytest.mark.parametrize("family,lost,kept", [("inet", V6_ADMIN, V4_ADMIN), ("inet6", V4_ADMIN, V6_ADMIN)])
async def test_narrowing_the_access_rule_to_one_family_is_reported_for_the_other(client, respx_mock, monkeypatch, family, lost, kept):
    _mock_dual_stack(respx_mock)
    host = await _create_host(client, "fw-a", FW)
    rule = await _access_rule(client, host["id"])
    rules = (await client.get("/api/rules")).json()
    body = {**next(r for r in rules if r["id"] == rule["id"]), "ipprotocol": family, "expected_updated_at": rule["updated_at"]}
    assert (await client.put(f"/api/rules/{rule['id']}", json=body)).status_code == 200
    _own(monkeypatch, kept)
    assert (await _check(client, rule["id"]))["risk"] == "none"
    ctx_mod.clear_cache()
    _own(monkeypatch, lost)
    assert (await _check(client, rule["id"]))["risk"] == "blocks"


# ── analysis: ICMP means ICMPv6 on the IPv6 line ────────────────────────────

def test_icmp_is_read_per_family():
    assert _protos_for("icmp", "inet") == {"1"} and _protos_for("icmp", "inet6") == {"58"} and _protos_for("icmp", "inet46") == {"1", "58"}
    assert _protos_for("TCP/UDP", "inet46") == {"6", "17"} and _protos_for("any", "inet46") is None


def test_an_icmp_block_for_both_families_decides_the_ipv6_ping():
    ctx = build([mvc("noping", prio=300000, action="block", proto="ICMP", ipprotocol="inet46")])
    result = analyse(ctx, src="2001:db8::5", dst="2001:db8:1::1", proto="icmp", dport=None)
    assert decided_by(result) == "noping" and result["action"] == "block"


def test_icmp_for_both_families_covers_the_ipv6_icmp_rule():
    found = overlaps([mvc("both", seq=1000, ipprotocol="inet46", proto="icmp"), mvc("v6", seq=1001, ipprotocol="inet6", proto="ipv6-icmp")])
    assert found["v6"].by.uuid == "both"


# ── drift ───────────────────────────────────────────────────────────────────

def _live_rule(ipprotocol):
    return LiveRule(uuid="u", description="d", interface="lan", interface_label="LAN", direction="in", direction_label="In", protocol="TCP",
                    protocol_label="TCP", source_net="any", source_port=None, destination_net="any", destination_port="443", action="pass",
                    action_label="Pass", enabled=True, is_automatic=False, ipprotocol=ipprotocol)


def test_the_family_is_part_of_the_drift_fingerprint():
    keys = {rule_drift_service.fingerprint(_live_rule(f)) for f in ("inet", "inet6", "inet46")}
    assert len(keys) == 3
    assert rule_drift_service.fingerprint(_live_rule("inet")) == rule_drift_service.fingerprint(_live_rule(None))      # old keys keep


@pytest.mark.asyncio
async def test_two_nodes_that_differ_only_in_the_family_drift(monkeypatch):
    class Node:
        def __init__(self, family):
            self.id, self.family = uuid.uuid4(), family

    async def rules(node):
        return [_live_rule(node.family)]
    monkeypatch.setattr(rule_drift_service, "get_live_rules", rules)
    rows = await rule_drift_service.compute_cluster_drift([Node("inet"), Node("inet46")])
    assert sorted(r["sample"].ipprotocol for r in rows) == ["inet", "inet46"]


# ── config as code ──────────────────────────────────────────────────────────

def _make_hybrid(data):
    for kind, key in (("rules", "block-all"), ("policy_hierarchy_rules", "ph-allow-mgmt")):
        next(r for r in data[kind] if r["key"] == key)["ipprotocol"] = "inet46"


@pytest.mark.asyncio
async def test_config_as_code_round_trip():
    await seed_everything()
    text = edit(await export(), _make_hybrid)
    await apply(text)
    written = await export()
    data = yaml.safe_load(written)
    assert [r["ipprotocol"] for r in data["rules"]] == ["inet", "inet46"]
    assert next(r for r in data["policy_hierarchy_rules"] if r["key"] == "ph-allow-mgmt")["ipprotocol"] == "inet46"
    config_schema.ConfigDoc.model_validate(data)
    await wipe_central_objects()
    await apply(written, prune=True)
    assert await export() == written
    summary = (await plan(written, prune=True)).summary()
    assert summary["create"] == summary["update"] == summary["delete"] == 0


@pytest.mark.asyncio
async def test_config_as_code_refuses_an_address_and_port_forwards():
    await seed_everything()

    def literal(data):
        _make_hybrid(data)
        next(r for r in data["rules"] if r["key"] == "block-all")["source_net"] = "10.0.0.0/8"
    with pytest.raises(ConfigError) as info:
        await plan(edit(await export(), literal))
    assert [(e["code"], e["path"]) for e in info.value.errors] == [("hybrid_literal", "rules[1].source_net")]
    async with SessionLocal() as db:
        assert (await db.scalar(select(FirewallRule.ipprotocol).where(FirewallRule.config_key == "block-all"))) == "inet"

    def forward(data):
        data["port_forwards"][0]["ipprotocol"] = "inet46"
    with pytest.raises(ConfigError):
        await plan(edit(await export(), forward))
