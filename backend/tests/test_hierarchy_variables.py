"""Hierarchy rules fill ``{{VARIABLE}}`` per firewall like ordinary rules (they accepted it and never filled it: the push failed), and their form has the
address and port checks of the rule form."""
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.services import opnsense_client
from app.services.policy_hierarchy_deploy_service import sweep_expired_hierarchy_deployments
from app.services.rule_analysis import context as ctx_mod
from tests.test_policy_hierarchy import _create_group, _create_host_in_group, _hrule_payload, mock_status
from tests.test_rule_analysis_api import FW, _mock_fw


@pytest.fixture(autouse=True)
def _fresh_cache():
    ctx_mod.clear_cache()
    yield
    ctx_mod.clear_cache()


def _mock_reads(respx_mock):
    mock_status(respx_mock)
    respx_mock.get(url__regex=r".*/firewall/filter/getRule").mock(
        return_value=httpx.Response(200, json={"rule": {"interface": {"lan": {"value": "LAN", "selected": 0}}}}))
    respx_mock.get(url__regex=r".*/firewall/alias/searchItem.*").mock(return_value=httpx.Response(200, json={"rows": []}))


def _writes(respx_mock, *names):
    """name -> (addRule, setRule, apply) of that firewall."""
    routes = {}
    for name in names:
        base = f"https://{name}.test/api/firewall/filter"
        routes[name] = (
            respx_mock.post(f"{base}/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": f"u-{name}"})),
            respx_mock.post(f"{base}/setRule/u-{name}").mock(return_value=httpx.Response(200, json={"result": "saved"})),
            respx_mock.post(f"{base}/apply").mock(return_value=httpx.Response(200, json={"status": "ok"})),
        )
    return routes


def _sent(route) -> dict:
    return json.loads(route.calls.last.request.content)["rule"]


async def _values(client, host, **values):
    resp = await client.put(f"/api/hosts/{host['id']}/variables", json={"variables": values})
    assert resp.status_code == 200, resp.text


async def _world(client, respx_mock, names=("fw1", "fw2"), **rule):
    _mock_reads(respx_mock)
    group = await _create_group(client, "Root")
    hosts = [await _create_host_in_group(client, n, f"https://{n}.test", group["id"]) for n in names]
    created = await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"], **rule))
    assert created.status_code == 201, created.text
    return group, hosts, created.json()


async def _preview(client, rule) -> dict:
    resp = await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/preview")
    assert resp.status_code == 200, resp.text
    return resp.json()


def _after(row) -> dict:
    return {c["field"]: c["after"] for c in row["changes"]}


async def _rows() -> list:
    async with SessionLocal() as db:
        return list((await db.scalars(select(PolicyHierarchyRuleDeployment))).all())


@pytest.mark.asyncio
async def test_each_firewall_gets_its_own_values_and_a_rule_without_variables_keeps_its_payload(client, respx_mock):
    group, (h1, h2), rule = await _world(client, respx_mock, description="ssh {{SITE}}", source_net="{{LAN_NET}}", destination_port="{{PORT}}")
    literal = (await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"], description="literal"))).json()
    await _values(client, h1, LAN_NET="192.168.7.0/24", SITE="Nord", PORT="22")
    await _values(client, h2, LAN_NET="10.20.0.0/16", SITE="Sued", PORT="2222")

    assert _after((await _preview(client, literal))["hosts"][0]) == {
        "enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet", "protocol": "tcp",
        "source_net": "any", "source_port": "", "destination_net": "lan", "destination_port": "22", "description": "literal", "log": "0"}
    preview = await _preview(client, rule)
    rows = {r["host_name"]: _after(r) for r in preview["hosts"]}
    assert (rows["fw1"]["source_net"], rows["fw1"]["description"], rows["fw1"]["destination_port"]) == ("192.168.7.0/24", "ssh Nord", "22")
    assert (rows["fw2"]["source_net"], rows["fw2"]["description"], rows["fw2"]["destination_port"]) == ("10.20.0.0/16", "ssh Sued", "2222")

    routes = _writes(respx_mock, "fw1", "fw2")
    resp = await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy", json={"preview_token": preview["token"]})
    assert resp.status_code == 200, resp.text
    assert [d["status"] for d in resp.json()["deployments"]] == ["pending", "pending"]
    assert (_sent(routes["fw1"][0])["source_net"], _sent(routes["fw1"][0])["description"]) == ("192.168.7.0/24", "ssh Nord")
    assert (_sent(routes["fw2"][0])["source_net"], _sent(routes["fw2"][0])["destination_port"]) == ("10.20.0.0/16", "2222")
    assert resp.json()["source_net"] == "{{LAN_NET}}"                     # the central rule keeps the placeholder

    await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/confirm")
    await _values(client, h2, LAN_NET="10.30.0.0/16", SITE="Sued", PORT="2222")
    assert {r["host_name"]: r["action"] for r in (await _preview(client, rule))["hosts"]} == {"fw1": "unchanged", "fw2": "update"}


@pytest.mark.asyncio
async def test_a_missing_value_is_named_refuses_the_deploy_before_any_write_and_the_list_still_loads(client, respx_mock):
    _group, (h1, _h2), rule = await _world(client, respx_mock, source_net="{{LAN_NET}}")
    await _values(client, h1, LAN_NET="192.168.7.0/24")
    routes = _writes(respx_mock, "fw1", "fw2")

    listed = await client.get("/api/policy-hierarchy/rules")
    assert listed.status_code == 200, listed.text
    assert listed.json()[0]["workflow_state"] == "draft" and listed.json()[0]["workflow_counts"]["changes"] == 2
    preview = await _preview(client, rule)
    rows = {r["host_name"]: r for r in preview["hosts"]}
    assert rows["fw2"]["action"] == "missing_variable" and rows["fw2"]["message"] == "Variable fehlt: LAN_NET"
    assert rows["fw1"]["action"] == "create" and any("Variable" in w for w in preview["warnings"])
    assert preview["can_deploy"] is False

    resp = await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy", json={"preview_token": preview["token"]})
    assert resp.status_code == 422, resp.text
    assert resp.json()["detail"] == {"code": "VARIABLES_MISSING", "params": {"details": "fw2: LAN_NET"}}
    assert not any(route.called for trio in routes.values() for route in trio)
    assert await _rows() == []
    assert (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/management-check")).status_code == 200
    assert (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/firewall-twins")).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("rule,values,code", [
    ({"ipprotocol": "inet46", "source_net": "{{NET}}", "destination_net": "any", "destination_port": "22"}, {"NET": "10.1.0.0/24"}, "RULE_HYBRID_LITERAL"),
    ({"protocol": "{{PROTO}}"}, {"PROTO": "IPV6-ICMP"}, "RULE_ICMP6_FAMILY"),
])
async def test_a_value_that_pf_could_not_load_is_refused(client, respx_mock, rule, values, code):
    _group, (host,), created = await _world(client, respx_mock, names=("fw1",), **rule)
    await _values(client, host, **values)
    routes = _writes(respx_mock, "fw1")
    resp = await client.post(f"/api/policy-hierarchy/rules/{created['id']}/deploy")
    assert resp.status_code == 409, resp.text
    assert resp.json()["detail"]["code"] == code
    assert resp.json()["detail"]["params"]["host"] == "fw1"
    assert not any(route.called for route in routes["fw1"])


@pytest.mark.asyncio
async def test_the_revert_writes_the_values_that_were_there_before(client, respx_mock):
    _group, (host,), rule = await _world(client, respx_mock, names=("fw1",), source_net="{{NET}}")
    await _values(client, host, NET="10.1.0.0/24")
    respx_mock.get(url__regex=r".*/firewall/filter/searchRule.*").mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "u-fw1"}]}))
    add, set_, _apply = _writes(respx_mock, "fw1")["fw1"]
    assert (await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy")).status_code == 200
    await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/confirm")
    await _values(client, host, NET="10.2.0.0/24")
    assert (await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy")).status_code == 200
    assert _sent(set_)["source_net"] == "10.2.0.0/24"
    async with SessionLocal() as db:
        row = await db.scalar(select(PolicyHierarchyRuleDeployment))
        row.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()
        await sweep_expired_hierarchy_deployments(db)
    assert _sent(set_)["source_net"] == "10.1.0.0/24" and add.call_count == 1
    assert [(r.status, r.last_payload["source_net"]) for r in await _rows()] == [("reverted", "10.1.0.0/24")]


@pytest.mark.asyncio
async def test_the_management_check_judges_the_value_of_the_firewall(client, respx_mock, monkeypatch):
    admin_pc = "10.20.30.50"          # inside the fixture's LAN

    async def seen_from(_host):
        return admin_pc
    monkeypatch.setattr(opnsense_client, "own_source_address", seen_from)
    _mock_fw(respx_mock)
    group = await _create_group(client, "Root")
    host = await _create_host_in_group(client, "fw-a", FW, group["id"])
    created = await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(
        group["id"], action="block", protocol="any", source_net="{{BLOCKED}}", destination_net="any", destination_port=""))
    assert created.status_code == 201, created.text
    url = f"/api/policy-hierarchy/rules/{created.json()['id']}/management-check"
    await _values(client, host, BLOCKED="198.51.100.7")
    assert (await client.get(url)).json()["risk"] == "none"
    await _values(client, host, BLOCKED=admin_pc)
    assert (await client.get(url)).json()["risk"] == "blocks"


@pytest.mark.asyncio
async def test_a_hand_made_rule_with_the_resolved_description_is_found(client, respx_mock):
    _group, (host,), rule = await _world(client, respx_mock, names=("fw1",), description="ssh {{SITE}}")
    await _values(client, host, SITE="Nord")
    respx_mock.get(url__regex=r".*/firewall/filter/searchRule.*").mock(      # after _world: it replaces mock_status' empty list
        return_value=httpx.Response(200, json={"rows": [{"uuid": "hand", "description": "ssh Nord"}]}))
    hint = (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/firewall-twins")).json()
    assert [(h["host_name"], h["state"], h["params"]) for h in hint] == [("fw1", "conflict", {"name": "ssh Nord"})]


@pytest.mark.asyncio
@pytest.mark.parametrize("field,value,text", [
    ("source_net", "not an address", "Quelle:"),
    ("destination_net", "999.1.1.1", "Ziel:"),
    ("source_port", "70000", "Quellport:"),
    ("destination_port", "80,443", "Zielport:"),
])
async def test_the_form_checks_addresses_and_ports(client, respx_mock, field, value, text):
    group, _hosts, rule = await _world(client, respx_mock, names=("fw1",))
    resp = await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"], **{field: value}))
    assert resp.status_code == 422, resp.text
    assert text in resp.text
    # a rule stored before the check still loads, in the list and in its preview
    async with SessionLocal() as db:
        stored = await db.scalar(select(PolicyHierarchyRule))
        setattr(stored, field, value)
        await db.commit()
    listed = await client.get("/api/policy-hierarchy/rules")
    assert listed.status_code == 200 and listed.json()[0][field] == value
    assert (await _preview(client, rule))["hosts"][0]["action"] == "create"
