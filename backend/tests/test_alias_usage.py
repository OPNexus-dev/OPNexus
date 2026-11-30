"""R5: "used by" for central aliases (GET /api/aliases/{id}/usage) and the delete protection built on it."""
import httpx
import pytest

from tests.test_aliases import _alias_payload
from tests.test_rules import _create_host


async def _alias(client, host, name, content="10.0.1.10", type_="host"):
    resp = await client.post("/api/aliases", json=_alias_payload([host["id"]], name=name, content=content, type=type_))
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _rule(client, host, description, **over):
    payload = {"description": description, "interface": "lan", "direction": "in", "protocol": "tcp", "action": "pass",
               "source_net": "any", "destination_net": "any", "destination_port": "443", "target_host_ids": [host["id"]]}
    payload.update(over)
    resp = await client.post("/api/rules", json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_usage_lists_rules_nat_and_nested_aliases(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    web = await _alias(client, host, "Web_Backends")
    ports = await _alias(client, host, "Web_Ports", content="80\n443", type_="port")
    await _alias(client, host, "All_Servers", content="Web_Backends\n10.0.9.9", type_="network")
    await _rule(client, host, "allow web", destination_net="Web_Backends", destination_port="Web_Ports")
    await _rule(client, host, "unrelated", destination_net="10.0.1.10")
    body = (await client.get(f"/api/aliases/{web['id']}/usage")).json()
    assert body["total"] == 2 and body["truncated"] is False
    kinds = {(i["kind"], i["name"]): i["fields"] for i in body["items"]}
    assert kinds[("rule", "allow web")] == ["destination_net"]
    assert kinds[("alias", "All_Servers")] == ["content"]
    assert (await client.get(f"/api/aliases/{ports['id']}/usage")).json()["items"][0]["fields"] == ["destination_port"]


@pytest.mark.asyncio
async def test_an_inverted_reference_counts(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    alias = await _alias(client, host, "Blocked_Nets")
    await _rule(client, host, "not from blocked", source_net="!Blocked_Nets")
    assert (await client.get(f"/api/aliases/{alias['id']}/usage")).json()["total"] == 1


@pytest.mark.asyncio
async def test_an_alias_in_use_cannot_be_deleted_until_the_reference_is_gone(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    alias = await _alias(client, host, "Web_Backends")
    rule = await _rule(client, host, "allow web", destination_net="Web_Backends")
    refused = await client.delete(f"/api/aliases/{alias['id']}")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ALIAS_STILL_USED"
    assert refused.json()["detail"]["params"] == {"count": 1, "names": "allow web"}
    assert (await client.delete(f"/api/rules/{rule['id']}")).status_code == 204
    assert (await client.delete(f"/api/aliases/{alias['id']}")).status_code == 204


@pytest.mark.asyncio
async def test_an_unused_alias_reports_nothing(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    alias = await _alias(client, host, "Lonely")
    assert (await client.get(f"/api/aliases/{alias['id']}/usage")).json() == {"total": 0, "items": [], "truncated": False}


# ── R12b-4: a rule OPNexus does not manage still uses the alias ──────────────────────────────────────────────

async def _deployed_alias(client, respx_mock):
    from tests.test_aliases import _mock_alias_push
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    alias = await _alias(client, host, "Web_Backends")
    _mock_alias_push(respx_mock, "https://fw1.test")
    assert (await client.post(f"/api/aliases/{alias['id']}/deploy")).status_code == 200
    assert (await client.post(f"/api/aliases/{alias['id']}/confirm")).status_code == 200
    return alias


@pytest.mark.asyncio
async def test_alias_used_by_a_rule_outside_opnexus_gets_its_own_error_and_stays(client, respx_mock):
    alias = await _deployed_alias(client, respx_mock)
    respx_mock.post(url__regex=r".*/firewall/alias/delItem/.*").mock(return_value=httpx.Response(
        500, json={"errorMessage": "Cannot delete alias Web_Backends. Currently in use by \"filter rule: block web (manual)\"\n",
                   "errorTitle": "Unexpected error", "errorLevel": "error"}))
    resp = await client.delete(f"/api/aliases/{alias['id']}")
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "ALIAS_USED_ON_FIREWALL"
    assert detail["params"]["alias"] == "Web_Backends" and detail["params"]["host"] == "fw1"
    assert "block web (manual)" in detail["params"]["usage"] and "Cannot delete" not in detail["params"]["usage"]
    assert any(a["id"] == alias["id"] for a in (await client.get("/api/aliases")).json())          # OPNexus keeps it, as the firewall does


@pytest.mark.asyncio
async def test_another_firewall_error_on_delete_is_still_the_raw_upstream_reason(client, respx_mock):
    alias = await _deployed_alias(client, respx_mock)
    respx_mock.post(url__regex=r".*/firewall/alias/delItem/.*").mock(return_value=httpx.Response(500, json={"errorMessage": "disk full"}))
    resp = await client.delete(f"/api/aliases/{alias['id']}")
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "UPSTREAM_REJECTED"
    assert "disk full" in resp.json()["detail"]["params"]["reason"]


def test_the_in_use_refusal_is_recognised_in_json_and_in_plain_text():
    from app.services.alias_deploy_service import in_use_refusal
    from app.services.opnsense_client import OpnsenseAmbiguousError
    json_form = OpnsenseAmbiguousError('500 /firewall/alias/delItem/x: {"errorMessage": "Cannot delete alias A_1. Currently in use by rule X\\n"}')
    assert in_use_refusal(json_form) == ("A_1", "rule X")
    assert in_use_refusal(OpnsenseAmbiguousError("500 /x: Cannot delete alias B. Currently in use by NAT entry")) == ("B", "NAT entry")
    assert in_use_refusal(OpnsenseAmbiguousError("500 /x: Unexpected error")) is None


def test_the_in_use_refusal_without_the_alias_name_of_older_opnsense_versions():
    """OPNsense 24.7 to 26.1 answer 'Cannot delete alias. Currently in use by ...' without naming the alias; 26.7 and later name it."""
    from app.services.alias_deploy_service import in_use_refusal
    from app.services.opnsense_client import OpnsenseAmbiguousError
    real = ('500 /api/firewall/alias/delItem/x: {"errorMessage": "Cannot delete alias. Currently in use by \\n'
            '[OPNsense.Firewall.Filter.rules.rule.0/source_net] ", "errorTitle": "Unexpected error"}')
    assert in_use_refusal(OpnsenseAmbiguousError(real)) == (None, "[OPNsense.Firewall.Filter.rules.rule.0/source_net]")
    named = ('500 /api/firewall/alias/delItem/x: {"errorMessage": "Cannot delete alias r12_unmanaged_use. Currently in use by \\n'
             '[OPNsense.Firewall.Filter.rules.rule.0/source_net] ", "errorTitle": "Unexpected error"}')
    assert in_use_refusal(OpnsenseAmbiguousError(named)) == ("r12_unmanaged_use", "[OPNsense.Firewall.Filter.rules.rule.0/source_net]")
    assert in_use_refusal(OpnsenseAmbiguousError("500 /x: Cannot delete alias. Currently in use by NAT entry")) == (None, "NAT entry")


@pytest.mark.asyncio
async def test_alias_name_missing_in_the_firewall_answer_is_taken_from_the_alias(client, respx_mock):
    alias = await _deployed_alias(client, respx_mock)
    respx_mock.post(url__regex=r".*/firewall/alias/delItem/.*").mock(return_value=httpx.Response(
        500, json={"errorMessage": "Cannot delete alias. Currently in use by \n[OPNsense.Firewall.Filter.rules.rule.0/source_net] "}))
    resp = await client.delete(f"/api/aliases/{alias['id']}")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ALIAS_USED_ON_FIREWALL"
    assert resp.json()["detail"]["params"]["alias"] == "Web_Backends"


async def _alias_on_two_firewalls(client, respx_mock):
    from tests.test_aliases import _mock_alias_push
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    fw_a = await _create_host(client, "fw-a", "https://fw-a.test")
    fw_b = await _create_host(client, "fw-b", "https://fw-b.test")
    resp = await client.post("/api/aliases", json=_alias_payload([fw_a["id"], fw_b["id"]], name="Web_Backends"))
    assert resp.status_code == 201, resp.text
    alias = resp.json()
    _mock_alias_push(respx_mock, "https://fw-a.test", "uuid-a")
    _mock_alias_push(respx_mock, "https://fw-b.test", "uuid-b")
    assert (await client.post(f"/api/aliases/{alias['id']}/deploy")).status_code == 200
    assert (await client.post(f"/api/aliases/{alias['id']}/confirm")).status_code == 200
    alias["_hosts"] = {fw_a["id"]: "fw-a", fw_b["id"]: "fw-b"}
    return alias


@pytest.mark.asyncio
async def test_refusal_on_every_firewall_that_failed_is_the_in_use_error_naming_them_all(client, respx_mock):
    alias = await _alias_on_two_firewalls(client, respx_mock)
    respx_mock.post("https://fw-a.test/api/firewall/alias/delItem/uuid-a").mock(return_value=httpx.Response(
        500, json={"errorMessage": "Cannot delete alias. Currently in use by \nrule A "}))
    respx_mock.post("https://fw-b.test/api/firewall/alias/delItem/uuid-b").mock(return_value=httpx.Response(
        500, json={"errorMessage": "Cannot delete alias. Currently in use by \nrule B "}))
    resp = await client.delete(f"/api/aliases/{alias['id']}")
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "ALIAS_USED_ON_FIREWALL"
    assert detail["params"]["host"] == "fw-a, fw-b"
    assert "fw-a: rule A" in detail["params"]["usage"] and "fw-b: rule B" in detail["params"]["usage"]
    # Nothing changed on the refusing firewalls: their deployments are not turned into "error".
    kept = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == alias["id"])
    assert sorted(d["status"] for d in kept["deployments"]) == ["success", "success"]


@pytest.mark.asyncio
async def test_refusal_on_one_firewall_and_a_timeout_on_another_stay_a_502_with_both(client, respx_mock):
    alias = await _alias_on_two_firewalls(client, respx_mock)
    respx_mock.post("https://fw-a.test/api/firewall/alias/delItem/uuid-a").mock(return_value=httpx.Response(
        500, json={"errorMessage": "Cannot delete alias. Currently in use by \nrule A "}))
    respx_mock.post("https://fw-b.test/api/firewall/alias/delItem/uuid-b").mock(side_effect=httpx.ReadTimeout("timed out"))
    resp = await client.delete(f"/api/aliases/{alias['id']}")
    assert resp.status_code == 502, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "UPSTREAM_REJECTED"
    assert "fw-a" in detail["params"]["reason"] and "fw-b" in detail["params"]["reason"]
    kept = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == alias["id"])
    status = {alias["_hosts"][d["host_id"]]: d["status"] for d in kept["deployments"]}
    assert status == {"fw-a": "success", "fw-b": "error"}


@pytest.mark.asyncio
async def test_refusal_on_one_firewall_while_the_other_deleted_it_names_only_the_refusing_one(client, respx_mock):
    alias = await _alias_on_two_firewalls(client, respx_mock)
    respx_mock.post("https://fw-a.test/api/firewall/alias/delItem/uuid-a").mock(return_value=httpx.Response(
        500, json={"errorMessage": "Cannot delete alias. Currently in use by \nrule A "}))
    respx_mock.post("https://fw-b.test/api/firewall/alias/delItem/uuid-b").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    resp = await client.delete(f"/api/aliases/{alias['id']}")
    assert resp.status_code == 409 and resp.json()["detail"]["params"]["host"] == "fw-a"
