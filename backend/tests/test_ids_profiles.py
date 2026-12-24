"""IDS/IPS profiles (1.47 B-3): create, edit, delete, validation, one profile per firewall, preview, revisions, target check. Pattern: tests/test_npt.py."""
import pytest
from httpx import AsyncClient

from tests.ids_support import FakeIds
from tests.test_rules import _create_host

BASE = "https://fw1.test"


def _profile(target_host_ids: list[str], **overrides) -> dict:
    payload = {
        "name": "Edge IDS", "description": "listens on lan", "enabled": True, "mode": "ids", "interfaces": ["lan"],
        "rulesets": ["abuse.ch.sslbl.rules", "emerging-scan.rules"],
        "policies": [{"key": "scan-alert", "description": "scans", "enabled": True, "prio": 1, "action": ["alert"], "rulesets": ["emerging-scan.rules"], "content": [], "new_action": "alert"}],
        "user_rules": [{"key": "mgmt-pass", "description": "management", "source": "192.0.2.10", "action": "pass", "bypass": True}],
        "overrides": [{"sid": 2000001, "action": "drop"}],
        "target_host_ids": target_host_ids,
    }
    payload.update(overrides)
    return payload


async def _create(client: AsyncClient, respx_mock, **overrides):
    FakeIds(BASE).install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], **overrides))
    return host, resp


@pytest.mark.asyncio
async def test_create_profile(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["name"] == "Edge IDS" and body["mode"] == "ids" and body["ips_engine"] == "netmap"
    assert body["interfaces"] == ["lan"] and body["rulesets"] == ["abuse.ch.sslbl.rules", "emerging-scan.rules"]
    assert body["target_host_ids"] == [host["id"]] and body["deployments"] == [] and body["workflow_state"] == "draft"
    assert body["config_key"].startswith("ids") and body["token_set"] is False
    assert [p["key"] for p in body["policies"]] == ["scan-alert"] and body["overrides"] == [{"sid": 2000001, "action": "drop"}]
    listing = (await client.get("/api/ids/profiles")).json()
    assert [p["id"] for p in listing] == [body["id"]]


@pytest.mark.asyncio
async def test_the_download_token_is_never_part_of_a_profile(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock, token="s3cr3t-token-value")
    assert resp.status_code in (201, 422)
    if resp.status_code == 201:
        assert "s3cr3t-token-value" not in resp.text and "token" not in {k for k in resp.json() if k != "token_set"}


@pytest.mark.asyncio
async def test_the_name_is_unique_without_regard_to_case(client: AsyncClient, respx_mock):
    host, first = await _create(client, respx_mock)
    assert first.status_code == 201
    second = await client.post("/api/ids/profiles", json=_profile([], name="EDGE ids"))
    assert second.status_code == 409 and second.json()["detail"]["code"] == "IDS_PROFILE_NAME_EXISTS"


@pytest.mark.asyncio
@pytest.mark.parametrize("overrides,field", [
    ({"mode": "ips-ish"}, None),
    ({"interfaces": []}, "interfaces"),
    ({"interfaces": ["lan", "bad name!"]}, "interfaces"),
    ({"homenet": ["not-a-net"]}, "homenet"),
    ({"rulesets": ["a,b.rules"]}, "rulesets"),
    ({"observe_seconds": 30}, "observe_seconds"),
    ({"observe_seconds": 901}, "observe_seconds"),
    ({"logging": {"unknown": True}}, "logging"),
    ({"overrides": [{"sid": 1, "action": "drop"}, {"sid": 1, "action": "alert"}]}, "overrides[1].sid"),
    ({"overrides": [{"sid": 0, "action": "drop"}]}, "overrides[0].sid"),
    ({"overrides": [{"sid": 5, "action": "block"}]}, "overrides[0].action"),
    ({"policies": [{"key": "p", "rulesets": ["not-in-profile.rules"]}]}, "policies[0].rulesets"),
    ({"policies": [{"key": "p"}, {"key": "p"}]}, "policies[1].key"),
    ({"policies": [{"key": "Bad Key"}]}, "policies[0].key"),
    ({"policies": [{"key": "p", "action": ["explode"]}]}, "policies[0].action"),
    ({"policies": [{"key": "p", "new_action": "reject"}]}, "policies[0].new_action"),
    ({"user_rules": [{"key": "u", "description": ""}]}, "user_rules[0].description"),
    ({"user_rules": [{"key": "u", "description": "d", "fingerprint": "zz"}]}, "user_rules[0].fingerprint"),
    ({"user_rules": [{"key": "u", "description": "d", "action": "reject"}]}, "user_rules[0].action"),
    ({"probes": [{"type": "tcp", "target": "192.0.2.1"}]}, "probes[0].port"),
])
async def test_invalid_profiles_are_refused_with_the_field(client: AsyncClient, respx_mock, overrides, field):
    _, resp = await _create(client, respx_mock, **overrides)
    assert resp.status_code == 422, resp.text
    if field is not None:
        detail = resp.json()["detail"]
        assert detail["code"] == "IDS_PROFILE_INVALID" and detail["params"]["field"] == field, detail


@pytest.mark.asyncio
async def test_list_limits(client: AsyncClient, respx_mock):
    FakeIds(BASE).install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    many_policies = [{"key": f"p{i}", "description": "x"} for i in range(201)]
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], policies=many_policies))
    assert resp.status_code == 422 and resp.json()["detail"]["params"] == {"field": "policies", "reason": "too_many"}
    many_overrides = [{"sid": i + 1, "action": "alert"} for i in range(101)]
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], name="Other", policies=[], overrides=many_overrides))
    assert resp.status_code == 422 and resp.json()["detail"]["params"] == {"field": "overrides", "reason": "too_many"}
    ok = [{"key": f"p{i}", "description": "x"} for i in range(200)]
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], name="Full", policies=ok, user_rules=[], overrides=[]))
    assert resp.status_code == 201


@pytest.mark.asyncio
async def test_a_role_in_the_interfaces_is_accepted_and_a_mix_is_not(client: AsyncClient, respx_mock):
    FakeIds(BASE).install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    ok = await client.post("/api/ids/profiles", json=_profile([host["id"]], interfaces=["{{IF_GUEST}}", "lan"]))
    assert ok.status_code == 201 and ok.json()["interfaces"] == ["lan", "{{IF_GUEST}}"]
    bad = await client.post("/api/ids/profiles", json=_profile([host["id"]], name="Other", interfaces=["x{{IF_GUEST}}"]))
    assert bad.status_code == 422


@pytest.mark.asyncio
async def test_a_disabled_profile_may_have_no_interfaces(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock, enabled=False, interfaces=[])
    assert resp.status_code == 201 and resp.json()["enabled"] is False


@pytest.mark.asyncio
async def test_a_firewall_follows_one_profile_only(client: AsyncClient, respx_mock):
    host, first = await _create(client, respx_mock)
    assert first.status_code == 201
    second = await client.post("/api/ids/profiles", json=_profile([host["id"]], name="Second"))
    assert second.status_code == 422 and second.json()["detail"]["code"] == "IDS_HOST_HAS_OTHER_PROFILE"
    group = await client.post("/api/groups", json={"name": "g1", "host_ids": [host["id"]]})
    if group.status_code in (200, 201):
        third = await client.post("/api/ids/profiles", json=_profile([], name="Third", target_group_ids=[group.json()["id"]]))
        assert third.status_code == 422 and third.json()["detail"]["code"] == "IDS_HOST_HAS_OTHER_PROFILE"


@pytest.mark.asyncio
async def test_edit_needs_the_current_version_and_keeps_revisions(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    created = resp.json()
    edit = {**_profile([host["id"]], description="changed"), "expected_updated_at": created["updated_at"]}
    done = await client.put(f"/api/ids/profiles/{created['id']}", json=edit)
    assert done.status_code == 200, done.text
    assert done.json()["description"] == "changed" and done.json()["updated_at"] != created["updated_at"]
    stale = await client.put(f"/api/ids/profiles/{created['id']}", json=edit)
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "IDS_PROFILE_CHANGED"
    notes = [r["note"] for r in (await client.get(f"/api/ids/profiles/{created['id']}/revisions")).json()]
    assert len(notes) == 2 and "Entwurf gespeichert" in notes and "Profil angelegt" in notes   # German source text of server prose: the page translates (U-T2 F5)
    assert (await client.put(f"/api/ids/profiles/{created['id']}", json={**edit, "name": "x", "mode": "bad", "expected_updated_at": done.json()["updated_at"]})).status_code == 422


@pytest.mark.asyncio
async def test_delete_only_without_a_deployment(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    pid = resp.json()["id"]
    assert (await client.delete(f"/api/ids/profiles/{pid}")).status_code == 204
    assert (await client.get(f"/api/ids/profiles/{pid}/preview")).status_code == 404


@pytest.mark.asyncio
async def test_preview_is_database_only_and_its_token_follows_the_draft(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock)
    pid = resp.json()["id"]
    calls_before = len(respx_mock.calls)
    first = (await client.get(f"/api/ids/profiles/{pid}/preview")).json()
    assert len(respx_mock.calls) == calls_before                       # nothing asked the firewall
    assert first["can_deploy"] is True and [r["action"] for r in first["hosts"]] == ["create"] and len(first["token"]) == 64
    assert {c["field"] for c in first["hosts"][0]["changes"]} >= {"interfaces", "rulesets", "policies"}
    again = (await client.get(f"/api/ids/profiles/{pid}/preview")).json()
    assert again["token"] == first["token"]
    edit = {**_profile([host["id"]], description="x", interfaces=["wan"]), "expected_updated_at": resp.json()["updated_at"]}
    assert (await client.put(f"/api/ids/profiles/{pid}", json=edit)).status_code == 200
    assert (await client.get(f"/api/ids/profiles/{pid}/preview")).json()["token"] != first["token"]


@pytest.mark.asyncio
async def test_preview_warns_about_ips(client: AsyncClient, respx_mock):
    _, resp = await _create(client, respx_mock, mode="ips")
    codes = [w["code"] for w in (await client.get(f"/api/ids/profiles/{resp.json()['id']}/preview")).json()["warnings"]]
    assert "ips_mode" in codes


@pytest.mark.asyncio
async def test_a_host_without_the_interface_role_takes_no_part(client: AsyncClient, respx_mock):
    host, resp = await _create(client, respx_mock, interfaces=["{{IF_GUEST}}"])
    pid = resp.json()["id"]
    row = (await client.get(f"/api/ids/profiles/{pid}/preview")).json()["hosts"][0]
    assert row["action"] in ("not_applicable", "missing_variable")
    check = (await client.get(f"/api/ids/profiles/{pid}/target-check")).json()
    assert check["hosts"] == []


@pytest.mark.asyncio
async def test_target_check_reports_blocks_risks_and_warnings(client: AsyncClient, respx_mock, monkeypatch):
    from app.services import ids_management_guard

    async def no_findings(db, host, desired, selected):
        return {"host_id": str(host.id), "host_name": host.name, "status": "ok", "risk": "none", "opnexus_address_known": True, "findings": [], "carp_interfaces": []}
    monkeypatch.setattr(ids_management_guard, "check", no_findings)
    fake = FakeIds(BASE, offered=("wan", "lan"))
    fake.add_local_policy(description="local", action="alert", new_action="alert")
    fake.install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    body = _profile([host["id"]], interfaces=["opt9"], rulesets=["abuse.ch.sslbl.rules", "unknown.rules"], policies=[], mode="ips",
                    overrides=[{"sid": 1, "action": "drop"}])
    resp = await client.post("/api/ids/profiles", json=body)
    assert resp.status_code == 201, resp.text
    check = (await client.get(f"/api/ids/profiles/{resp.json()['id']}/target-check")).json()["hosts"][0]
    assert {b["code"] for b in check["blocks"]} >= {"ids_interface_missing", "ids_ruleset_unknown"}
    assert {r["code"] for r in check["risks"]} >= {"ids_mode_to_ips", "ids_new_drop"}
    assert {w["code"] for w in check["warnings"]} >= {"ids_undo_limits", "ids_local_items"}
    assert fake.calls == []                                            # the check wrote nothing


@pytest.mark.asyncio
async def test_target_check_of_a_firewall_without_ids(client: AsyncClient, respx_mock):
    import httpx
    respx_mock.route(url__regex=r".*/api/ids/.*").mock(return_value=httpx.Response(404, json={"message": "nope"}))
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]]))
    check = (await client.get(f"/api/ids/profiles/{resp.json()['id']}/target-check")).json()["hosts"][0]
    assert [b["code"] for b in check["blocks"]] == ["ids_unsupported"]


@pytest.mark.asyncio
async def test_target_check_of_a_forbidden_api_user(client: AsyncClient, respx_mock):
    import httpx
    respx_mock.route(url__regex=r".*/api/ids/.*").mock(return_value=httpx.Response(403, json={"message": "forbidden"}))
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]]))
    check = (await client.get(f"/api/ids/profiles/{resp.json()['id']}/target-check")).json()["hosts"][0]
    assert [b["code"] for b in check["blocks"]] == ["ids_forbidden"]


@pytest.mark.asyncio
async def test_a_form_the_firewall_does_not_have_is_unsupported(client: AsyncClient, respx_mock):
    import httpx
    fake = FakeIds(BASE)
    original = fake.general_answer

    def no_mode():
        answer = original()
        answer["ids"]["general"].pop("mode", None)
        answer["ids"]["general"].pop("ips", None)
        return answer
    fake.general_answer = no_mode
    fake.install(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]]))
    check = (await client.get(f"/api/ids/profiles/{resp.json()['id']}/target-check")).json()["hosts"][0]
    assert "ids_unsupported" in [b["code"] for b in check["blocks"]]
    assert fake.calls == []
