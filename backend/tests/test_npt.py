"""NPTv6 (1.47, B-6): create, edit, deploy, confirm, delete, preview, prefix rules, target check. Pattern: tests/test_one_to_one.py."""
import json

import httpx
import pytest
from httpx import AsyncClient

from tests.test_rules import _create_host

INTERNAL = "fd00:1234:5678::/48"
EXTERNAL = "2001:db8:abcd::/48"


def _npt_payload(target_host_ids: list[str], **overrides) -> dict:
    payload = {
        "description": "Prefix translation LAN",
        "interface": "wan",
        "source_net": INTERNAL,
        "destination_net": EXTERNAL,
        "target_host_ids": target_host_ids,
    }
    payload.update(overrides)
    return payload


def _mock_live(respx_mock, base_url: str, rows: list | None = None):
    """What a deploy reads before it writes: the VIP state (management check) and the NPT list (guard, re-linking)."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(f"{base_url}/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": rows or []}))


def _mock_npt_push(respx_mock, base_url: str, uuid_: str = "npt-uuid-1"):
    respx_mock.post(f"{base_url}/api/firewall/npt/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": uuid_}))
    respx_mock.post(f"{base_url}/api/firewall/npt/setRule/{uuid_}").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.post(f"{base_url}/api/firewall/npt/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))


async def _create(client: AsyncClient, respx_mock, **overrides):
    _mock_live(respx_mock, "https://fw1.test")
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/npt", json=_npt_payload([host["id"]], **overrides))
    return host, resp


@pytest.mark.asyncio
async def test_create_npt_rule(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["source_net"] == INTERNAL and body["destination_net"] == EXTERNAL
    assert body["trackif"] == "" and body["log"] is False and body["enabled"] is True
    assert body["target_host_ids"] == [host["id"]]
    assert body["deployments"] == []
    assert body["workflow_state"] == "draft"
    assert body["config_key"].startswith("npt")


@pytest.mark.asyncio
async def test_prefixes_are_stored_in_canonical_form(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock, source_net="FD00:1234:5678:0::/48", destination_net="2001:DB8:ABCD:0:0::/48")
    assert resp.status_code == 201, resp.text
    assert resp.json()["source_net"] == "fd00:1234:5678::/48"
    assert resp.json()["destination_net"] == "2001:db8:abcd::/48"


@pytest.mark.asyncio
@pytest.mark.parametrize("overrides,code", [
    ({"source_net": "192.0.2.0/24"}, "NPT_PREFIX_INVALID"),
    ({"destination_net": "not-a-prefix"}, "NPT_PREFIX_INVALID"),
    ({"source_net": "fd00:1234:5678::/48", "destination_net": "2001:db8:abcd::/56"}, "NPT_PREFIX_LENGTH_MISMATCH"),
    ({"trackif": "lan"}, "NPT_TRACKIF_AND_DESTINATION"),
])
async def test_prefix_rules(client: AsyncClient, respx_mock, overrides, code):
    _, resp = await _create(client, respx_mock, **overrides)
    assert resp.status_code == 422, resp.text
    assert resp.json()["detail"]["code"] == code


@pytest.mark.asyncio
async def test_track_interface_instead_of_external_prefix_is_allowed(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock, destination_net="", trackif="lan")
    assert resp.status_code == 201, resp.text
    assert resp.json()["trackif"] == "lan"


@pytest.mark.asyncio
async def test_variables_are_accepted_and_checked_per_firewall_later(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock, destination_net="{{NPT_EXTERNAL}}")
    assert resp.status_code == 201, resp.text
    assert resp.json()["destination_net"] == "{{NPT_EXTERNAL}}"


@pytest.mark.asyncio
async def test_blank_description_is_refused(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock, description="   ")
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_edit_writes_revisions_and_stale_editor_is_refused(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    rule = resp.json()
    edited = await client.put(f"/api/npt/{rule['id']}", json=_npt_payload([host["id"]], description="Changed", expected_updated_at=rule["updated_at"]))
    assert edited.status_code == 200, edited.text
    assert edited.json()["description"] == "Changed"
    history = (await client.get(f"/api/npt/{rule['id']}/revisions")).json()
    assert len(history) == 2
    assert history[1]["snapshot"]["description"] == "Prefix translation LAN"
    stale = await client.put(f"/api/npt/{rule['id']}", json=_npt_payload([host["id"]], expected_updated_at=rule["updated_at"]))
    assert stale.status_code == 409


@pytest.mark.asyncio
async def test_edit_checks_the_prefix_rules_too(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    rule = resp.json()
    bad = await client.put(f"/api/npt/{rule['id']}", json=_npt_payload([host["id"]], destination_net="2001:db8::/64", expected_updated_at=rule["updated_at"]))
    assert bad.status_code == 422 and bad.json()["detail"]["code"] == "NPT_PREFIX_LENGTH_MISMATCH"


@pytest.mark.asyncio
async def test_unknown_rule_is_404_with_its_own_code(client: AsyncClient):
    resp = await client.get("/api/npt/00000000-0000-0000-0000-000000000001/preview")
    assert resp.status_code == 404 and resp.json()["detail"]["code"] == "NPT_NOT_FOUND"


@pytest.mark.asyncio
async def test_deploy_sends_exactly_the_seven_fields_then_confirm(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock, log=True, enabled=False)
    rule_id = resp.json()["id"]
    _mock_npt_push(respx_mock, "https://fw1.test")

    deployed = await client.post(f"/api/npt/{rule_id}/deploy")
    assert deployed.status_code == 200, deployed.text
    dep = deployed.json()["deployments"][0]
    assert dep["status"] == "pending" and dep["revert_deadline"] is not None

    sent = json.loads(next(c.request.content for c in respx_mock.calls if c.request.url.path.endswith("addRule")))["rule"]
    assert sent == {"description": "Prefix translation LAN", "interface": "wan", "source_net": INTERNAL, "destination_net": EXTERNAL,
                    "trackif": "", "enabled": "0", "log": "1"}

    confirmed = await client.post(f"/api/npt/{rule_id}/confirm")
    assert confirmed.json()["deployments"][0]["status"] == "success"


@pytest.mark.asyncio
async def test_while_a_confirmation_is_open_a_second_push_and_a_delete_are_refused_with_a_reason(client: AsyncClient, respx_mock):
    """1.47 R-C C14: the card offered Review & push and Delete next to the open confirmation; the server refuses both (the pushes stay at one)."""
    host, resp = await _create(client, respx_mock)
    rule_id = resp.json()["id"]
    _mock_npt_push(respx_mock, "https://fw1.test")
    assert (await client.post(f"/api/npt/{rule_id}/deploy")).status_code == 200
    writes = lambda: sum(c.request.method == "POST" and c.request.url.path.endswith(("addRule", "apply")) or "/setRule/" in c.request.url.path for c in respx_mock.calls)  # noqa: E731
    before = writes()
    again = await client.post(f"/api/npt/{rule_id}/deploy")
    assert again.status_code == 409 and again.json()["detail"]["code"] == "OFFENES_DEPLOYMENT_ZUERST_BESTAETIGEN_ODER_ROLLBACK_KLAEREN", again.text
    deleted = await client.delete(f"/api/npt/{rule_id}")
    assert deleted.status_code == 409 and deleted.json()["detail"]["code"] == "OFFENES_DEPLOYMENT_ZUERST_KLAEREN", deleted.text
    assert writes() == before and len((await client.get("/api/npt")).json()) == 1


@pytest.mark.asyncio
async def test_second_deploy_after_an_edit_updates_the_same_firewall_rule(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    rule = resp.json()
    _mock_npt_push(respx_mock, "https://fw1.test")
    assert (await client.post(f"/api/npt/{rule['id']}/deploy")).status_code == 200
    assert (await client.post(f"/api/npt/{rule['id']}/confirm")).status_code == 200
    # the firewall now lists the rule (that is what the re-link check reads)
    _mock_live(respx_mock, "https://fw1.test", rows=[{"uuid": "npt-uuid-1", "interface": "wan", "log": "0"}])
    edited = await client.put(f"/api/npt/{rule['id']}", json=_npt_payload([host["id"]], description="Second", expected_updated_at=rule["updated_at"]))
    assert edited.status_code == 200
    assert (await client.post(f"/api/npt/{rule['id']}/deploy")).status_code == 200
    posts = [c.request.url.path for c in respx_mock.calls if c.request.method == "POST"]
    assert any(p.endswith("/setRule/npt-uuid-1") for p in posts)
    assert sum(p.endswith("addRule") for p in posts) == 1


@pytest.mark.asyncio
async def test_a_rule_without_targets_cannot_be_deployed(client: AsyncClient, respx_mock):
    _mock_live(respx_mock, "https://fw1.test")
    resp = await client.post("/api/npt", json=_npt_payload([]))
    assert resp.status_code == 201
    deployed = await client.post(f"/api/npt/{resp.json()['id']}/deploy")
    assert deployed.status_code in (400, 409, 422), deployed.text


@pytest.mark.asyncio
async def test_mixed_host_failure(client: AsyncClient, respx_mock):
    respx_mock.get(url__regex=r".*/firewall/filter/getRule").mock(return_value=httpx.Response(200, json={"rule": {"interface": {"wan": {"value": "WAN"}}}}))
    respx_mock.get(url__regex=r".*/firewall/alias/searchItem").mock(return_value=httpx.Response(200, json={"rows": []}))
    _mock_live(respx_mock, "https://fw-ok.test")
    _mock_live(respx_mock, "https://fw-down.test")
    ok = await _create_host(client, "fw-ok", "https://fw-ok.test")
    down = await _create_host(client, "fw-down", "https://fw-down.test")
    rule_id = (await client.post("/api/npt", json=_npt_payload([ok["id"], down["id"]]))).json()["id"]
    _mock_npt_push(respx_mock, "https://fw-ok.test")
    respx_mock.post("https://fw-down.test/api/firewall/npt/addRule").mock(side_effect=httpx.ConnectError("connection refused"))
    resp = await client.post(f"/api/npt/{rule_id}/deploy")
    assert resp.status_code == 200, resp.text
    states = {d["host_id"]: d for d in resp.json()["deployments"]}
    assert states[ok["id"]]["status"] == "pending"
    assert states[down["id"]]["status"] == "error" and states[down["id"]]["message"]


@pytest.mark.asyncio
async def test_delete_removes_the_rule_from_the_firewall_too(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    rule_id = resp.json()["id"]
    _mock_npt_push(respx_mock, "https://fw1.test")
    assert (await client.post(f"/api/npt/{rule_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/npt/{rule_id}/confirm")).status_code == 200
    _mock_live(respx_mock, "https://fw1.test", rows=[{"uuid": "npt-uuid-1", "interface": "wan", "log": "0"}])
    respx_mock.post("https://fw1.test/api/firewall/npt/delRule/npt-uuid-1").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    assert (await client.delete(f"/api/npt/{rule_id}")).status_code == 204
    assert (await client.get("/api/npt")).json() == []
    assert any(c.request.url.path.endswith("/delRule/npt-uuid-1") for c in respx_mock.calls)


@pytest.mark.asyncio
async def test_delete_of_a_draft(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock)
    assert (await client.delete(f"/api/npt/{resp.json()['id']}")).status_code == 204


@pytest.mark.asyncio
async def test_preview_has_a_token_hosts_and_the_new_warnings(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock, destination_net="", trackif="lan")
    plan = (await client.get(f"/api/npt/{resp.json()['id']}/preview")).json()
    assert plan["token"] and plan["hosts"][0]["host_id"] == host["id"]
    codes = {w["code"] for w in plan["warnings"]}
    assert "trackif_needs_pd" in codes


@pytest.mark.asyncio
async def test_preview_warns_when_both_prefixes_are_empty(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock, destination_net="", trackif="")
    assert resp.status_code == 201
    plan = (await client.get(f"/api/npt/{resp.json()['id']}/preview")).json()
    assert "destination_from_interface" in {w["code"] for w in plan["warnings"]}


@pytest.mark.asyncio
async def test_the_token_changes_with_the_content(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    rule = resp.json()
    before = (await client.get(f"/api/npt/{rule['id']}/preview")).json()["token"]
    await client.put(f"/api/npt/{rule['id']}", json=_npt_payload([host["id"]], log=True, expected_updated_at=rule["updated_at"]))
    assert (await client.get(f"/api/npt/{rule['id']}/preview")).json()["token"] != before


@pytest.mark.asyncio
async def test_live_list_is_completed_with_the_full_record(client: AsyncClient, respx_mock):
    """Up to 25.7 searchRule has no interface and no log column: the rows are completed through getRule."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get("https://fw1.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [
        {"uuid": "u1", "enabled": "1", "sequence": "1", "source_net": INTERNAL, "destination_net": EXTERNAL, "trackif": "", "description": "x"}]}))
    respx_mock.get("https://fw1.test/api/firewall/npt/getRule/u1").mock(return_value=httpx.Response(200, json={"rule": {
        "enabled": "1", "log": "1", "sequence": "1", "interface": {"wan": {"value": "WAN", "selected": 1}, "lan": {"value": "LAN", "selected": 0}},
        "trackif": {"": {"value": "None", "selected": 1}}, "source_net": INTERNAL, "destination_net": EXTERNAL, "description": "x"}}))
    rows = (await client.get(f"/api/npt/hosts/{host['id']}/live")).json()["rules"]
    assert rows[0]["uuid"] == "u1" and rows[0]["interface"] == "wan" and rows[0]["log"] == "1"


@pytest.mark.asyncio
async def test_a_refusal_with_validations_reads_as_field_and_message_not_as_json(client: AsyncClient, respx_mock):
    """Live finding 2: the firewall refuses `trackif` on an interface without a prefix ID; the deployment shows that sentence, not the raw answer."""
    host, resp = await _create(client, respx_mock, destination_net="", trackif="wan")
    respx_mock.post("https://fw1.test/api/firewall/npt/addRule").mock(return_value=httpx.Response(200, json={
        "result": "failed", "validations": {"rule.trackif": "The rule interface requires a prefix ID for association."}}))
    deployed = await client.post(f"/api/npt/{resp.json()['id']}/deploy")
    assert deployed.status_code == 200, deployed.text
    dep = deployed.json()["deployments"][0]
    assert dep["status"] == "error"
    assert dep["message"] == "NPTv6-Regel anlegen von Firewall nicht bestätigt: trackif: The rule interface requires a prefix ID for association."
    assert "{" not in dep["message"] and '"' not in dep["message"]

