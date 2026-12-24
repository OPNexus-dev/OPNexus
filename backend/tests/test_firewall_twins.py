"""RV30 (audit 5): the first deploy of an object to a firewall that already holds the same object by hand. The preview says "will be linked" (or names the conflict),
the deploy links instead of writing a second copy, and a name the firewall would refuse is refused before anything is written.

The live rows are the shapes of tests/test_object_adopt.py (OPNsense 26.7); every address is an example."""
from types import SimpleNamespace

import httpx
import pytest

from app.services import firewall_twin_service as twin
from tests.test_object_adopt import API, BASE, _host, _search, _writes, alias_row, o2o_row, pf_row, snat_row

PF = {"description": "Web", "interface": "wan", "protocol": "tcp", "source_net": "any", "destination_net": "wanip", "destination_port": "8443", "target": "192.168.1.50",
      "local_port": "443"}
ALIAS = {"name": "ok_hosts", "type": "host", "content": "10.9.9.1\n10.9.9.2", "description": "ok_hosts desc"}


async def _pf(client, host_id, **over):
    resp = await client.post("/api/port-forward", json={**PF, **over, "target_host_ids": [host_id]})
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def _mock_push(respx_mock):
    add = respx_mock.post(f"{API}/d_nat/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "pf-new"}))
    respx_mock.post(f"{API}/d_nat/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    return add


@pytest.mark.asyncio
async def test_a_port_forward_that_is_there_exactly_is_linked_not_written_twice(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-t1")
    rule_id = await _pf(client, host_id)
    _search(respx_mock, "d_nat/searchRule", [pf_row()])
    add = _mock_push(respx_mock)
    hint = (await client.get(f"/api/port-forward/{rule_id}/firewall-twins")).json()
    assert [(h["host_name"], h["state"]) for h in hint] == [("fw-t1", "link")]
    done = await client.post(f"/api/port-forward/{rule_id}/deploy")
    assert done.status_code == 200, done.text
    deployment = done.json()["deployments"][0]
    assert deployment["status"] == "success"
    assert not add.called, "no second identical entry was written"
    assert not [c for c in _writes(respx_mock) if "/api/hosts" not in str(c.request.url) and "d_nat" in str(c.request.url)]
    # linked: the hint is gone (the host has a deployment row now) and the preview says it is in sync
    assert (await client.get(f"/api/port-forward/{rule_id}/firewall-twins")).json() == []


@pytest.mark.asyncio
async def test_a_port_forward_with_other_content_is_created_as_before(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-t2")
    rule_id = await _pf(client, host_id)
    _search(respx_mock, "d_nat/searchRule", [pf_row(target="192.168.1.99")])      # same description, other target: descriptions of NAT entries are not unique
    add = _mock_push(respx_mock)
    assert (await client.get(f"/api/port-forward/{rule_id}/firewall-twins")).json() == []
    assert (await client.post(f"/api/port-forward/{rule_id}/deploy")).status_code == 200
    assert add.called


@pytest.mark.asyncio
async def test_a_firewall_that_cannot_be_read_does_not_stop_the_deploy(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-t3")
    rule_id = await _pf(client, host_id)
    respx_mock.get(f"{API}/d_nat/searchRule").mock(return_value=httpx.Response(500, json={"errorMessage": "boom"}))
    add = _mock_push(respx_mock)
    assert (await client.get(f"/api/port-forward/{rule_id}/firewall-twins")).json() == []
    assert (await client.post(f"/api/port-forward/{rule_id}/deploy")).status_code == 200
    assert add.called


@pytest.mark.asyncio
async def test_an_object_with_a_deployment_row_is_deployed_exactly_as_before_without_a_look_at_the_firewall(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-t4")
    rule_id = await _pf(client, host_id)
    add = _mock_push(respx_mock)
    assert (await client.post(f"/api/port-forward/{rule_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/port-forward/{rule_id}/confirm")).status_code == 200
    search = _search(respx_mock, "d_nat/searchRule", [pf_row()])
    assert (await client.get(f"/api/port-forward/{rule_id}/firewall-twins")).json() == []
    assert not search.called, "the host has a deployment row: the firewall is not asked"
    assert add.call_count == 1


@pytest.mark.asyncio
async def test_an_alias_of_the_same_name_with_other_content_is_refused_before_anything_is_written(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-t5")
    resp = await client.post("/api/aliases", json={**ALIAS, "target_host_ids": [host_id]})
    assert resp.status_code == 201, resp.text
    alias_id = resp.json()["id"]
    _search(respx_mock, "alias/searchItem", [alias_row("ok_hosts", content="10.9.9.7")])
    add = respx_mock.post(f"{API}/alias/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "a-new"}))
    hint = (await client.get(f"/api/aliases/{alias_id}/firewall-twins")).json()
    assert [(h["state"], h["code"]) for h in hint] == [("conflict", "differs")] and "content" in hint[0]["params"]["fields"]
    refused = await client.post(f"/api/aliases/{alias_id}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "FIREWALL_TWIN_DIFFERS", refused.text
    assert not add.called


@pytest.mark.asyncio
async def test_an_identical_alias_is_linked(client, respx_mock):
    host_id = await _host(client, respx_mock, "fw-t6")
    alias_id = (await client.post("/api/aliases", json={**ALIAS, "target_host_ids": [host_id]})).json()["id"]
    _search(respx_mock, "alias/searchItem", [alias_row("ok_hosts")])
    add = respx_mock.post(f"{API}/alias/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "a-new"}))
    assert [h["state"] for h in (await client.get(f"/api/aliases/{alias_id}/firewall-twins")).json()] == ["link"]
    done = await client.post(f"/api/aliases/{alias_id}/deploy")
    assert done.status_code == 200, done.text
    assert done.json()["deployments"][0]["status"] == "success" and not add.called


# ── the judgement itself ──────────────────────────────────────────────────────────────────────────────────────────────────────

def test_a_hierarchy_rule_of_the_same_description_is_never_duplicated_and_has_no_link():
    rule = SimpleNamespace(description="Block telnet")
    rows = [{"uuid": "r1", "description": "Block telnet", "is_automatic": False}, {"uuid": "auto", "description": "Block telnet", "is_automatic": True}]
    assert twin.judge("hierarchy_rule", rule, None, rows[1:]) == {"state": "create"}
    verdict = twin.judge("hierarchy_rule", rule, None, rows[:1])
    assert verdict["state"] == "conflict" and verdict["code"] == "exists_live"
    assert twin.judge("policy_hierarchy_rule", rule, None, rows[:1])["state"] == "conflict", "the blueprint's name of the kind"


@pytest.mark.asyncio
async def test_a_hierarchy_conflict_refuses_the_deploy_and_names_the_firewall(monkeypatch):
    from app.errors import ErrorCode
    rule = SimpleNamespace(description="Block telnet", deployments=[], id="x")
    host = SimpleNamespace(id="h", name="fw-h")

    async def rows(host_, kind):
        return [{"uuid": "r1", "description": "Block telnet", "is_automatic": False}]
    monkeypatch.setattr(twin, "read", rows)
    with pytest.raises(Exception) as caught:
        await twin.link_or_refuse(None, "hierarchy_rule", rule, [host])
    assert caught.value.detail["code"] == ErrorCode.FIREWALL_TWIN_EXISTS.value and caught.value.detail["params"]["host"] == "fw-h"
    # a kind the check does not know and a host with a deployment row are left alone
    assert await twin.link_or_refuse(None, "rule", rule, [host]) == [host]
    rule.deployments = [SimpleNamespace(host_id="h")]
    assert await twin.link_or_refuse(None, "hierarchy_rule", rule, [host]) == [host]


def test_nat_with_two_candidates_or_other_content_stays_a_create_but_the_blueprint_calls_it_a_conflict():
    rule = SimpleNamespace(description="LAN out", source_net="192.168.1.0/24")
    host = SimpleNamespace(id="h", name="fw")
    rows = [snat_row(uuid="a"), snat_row(uuid="b")]
    assert twin.judge("outbound_nat", rule, host, rows)["state"] == "create"
    assert twin.judge("outbound_nat", rule, host, rows, strict=True)["code"] == "ambiguous"
