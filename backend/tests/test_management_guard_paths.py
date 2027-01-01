"""R12: taking a rule off a firewall (delete, remove a former target) and moving a rule are checked against the way
OPNexus (or a management source) reaches the firewall, like a deploy. The way back is never checked."""
import copy
import json
import uuid

import httpx
import pytest

from app.database import SessionLocal
from app.models.alias_deployment import AliasDeployment
from app.models.host import OpnsenseHost
from app.models.rule_deployment import RuleDeployment
from app.services import opnsense_client, rule_management_guard_service as guard
from app.services.rule_analysis import context as ctx_mod
from tests.test_rule_analysis import FIXTURE
from tests.test_rule_analysis_api import FW, _mock_fw
from tests.test_rule_usage_overlap import _deploy_row, _rule
from tests.test_rules import _create_host

ADMIN_PC = "10.20.30.50"
LAN_ALLOW = "fccf1b9d-2461-43d6-938f-2c3c39b3ddee"          # "Default allow LAN to any rule": what lets the admin PC in
WAN_ALLOW = "2ec1c6db-61e1-4476-b3f6-0599a28990a2"          # "Allow ALL" on the WAN: nothing to do with the admin PC
BLOCK_ALL = "00000000-0000-0000-0000-00000000b10c"


@pytest.fixture(autouse=True)
def _fresh_cache():
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()
    yield
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()


def _own(monkeypatch, address=ADMIN_PC):
    async def seen_from(host):
        return address
    monkeypatch.setattr(opnsense_client, "own_source_address", seen_from)


def _fw_with_block_at_the_end(respx_mock):
    """The fixture firewall plus a block-everything rule behind the LAN allow rule (so it harms nothing today)."""
    _mock_fw(respx_mock)
    rows = copy.deepcopy(FIXTURE["rules"]["rows"])
    rows.append({**next(r for r in rows if r["uuid"] == LAN_ALLOW), "uuid": BLOCK_ALL, "action": "block", "sort_order": "400000.0000400",
                 "sequence": "400", "source_net": "any", "description": "block all"})
    respx_mock.get(f"{FW}/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={**FIXTURE["rules"], "rows": rows}))


def _removals(respx_mock):
    return [c for c in respx_mock.calls if c.request.method == "POST" and "/delRule/" in c.request.url.path]


def _del_mocks(respx_mock):
    respx_mock.post(url__regex=rf"{FW}/api/firewall/filter/delRule/.*").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    respx_mock.post(f"{FW}/api/firewall/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))


async def _deployed(client, uuid_, name="rule"):
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, [host["id"]], name, action="pass", protocol="any", source_net="lan", destination_port="")
    await _deploy_row(rule["id"], host["id"], uuid_)
    return host, rule


# ── Taking a rule off a firewall ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_deleting_the_rule_that_lets_the_admin_in_is_refused_until_acknowledged(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _del_mocks(respx_mock)
    _own(monkeypatch)
    _, rule = await _deployed(client, LAN_ALLOW)
    hint = (await client.get(f"/api/rules/{rule['id']}/management-check", params={"action": "delete"})).json()
    assert hint["risk"] == "blocks" and hint["hosts"][0]["host_name"] == "fw-a"
    refused = await client.delete(f"/api/rules/{rule['id']}")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert refused.json()["detail"]["params"]["hosts"] == "fw-a"
    assert _removals(respx_mock) == []                                                                                 # nothing was written
    assert any(r["id"] == rule["id"] for r in (await client.get("/api/rules")).json())
    done = await client.delete(f"/api/rules/{rule['id']}", params={"acknowledge_management_risk": "true"})
    assert done.status_code == 204 and len(_removals(respx_mock)) == 1
    assert not any(r["id"] == rule["id"] for r in (await client.get("/api/rules")).json())


@pytest.mark.asyncio
async def test_deleting_a_rule_that_has_nothing_to_do_with_the_way_in_goes_through(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _del_mocks(respx_mock)
    _own(monkeypatch)
    _, rule = await _deployed(client, WAN_ALLOW)
    assert (await client.get(f"/api/rules/{rule['id']}/management-check", params={"action": "delete"})).json()["risk"] == "none"
    assert (await client.delete(f"/api/rules/{rule['id']}")).status_code == 204
    assert len(_removals(respx_mock)) == 1


@pytest.mark.asyncio
async def test_a_rule_that_was_never_deployed_is_deleted_without_a_check(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, [host["id"]], "never pushed", action="pass")
    assert (await client.get(f"/api/rules/{rule['id']}/management-check", params={"action": "delete"})).json() == {"hosts": [], "risk": "none"}
    assert (await client.delete(f"/api/rules/{rule['id']}")).status_code == 204


@pytest.mark.asyncio
async def test_an_unreadable_firewall_does_not_stop_a_delete(client, respx_mock, monkeypatch):
    """A hint must never become a reason that a rule cannot be removed from a firewall that is already in trouble."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.route(url__startswith=FW).mock(side_effect=httpx.ConnectError("down"))
    _own(monkeypatch)
    _, rule = await _deployed(client, LAN_ALLOW)
    # the delete itself cannot reach the firewall either (502), but it is not the check that says no
    resp = await client.delete(f"/api/rules/{rule['id']}")
    assert resp.status_code != 409 or resp.json()["detail"]["code"] != "MANAGEMENT_PATH_AT_RISK"


@pytest.mark.asyncio
async def test_removing_a_former_target_asks_too(client, respx_mock, monkeypatch):
    from tests.test_group_lifecycle import plan
    from tests.test_policy_workflow import group, rule as mkrule, mock_status
    other = "https://198.51.100.210"
    mock_status(respx_mock)
    for base in (FW, other):
        _mock_fw(respx_mock, base)
        respx_mock.post(f"{base}/api/firewall/filter/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": f"rule-on-{base[-3:]}"}))
        respx_mock.post(f"{base}/api/firewall/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        respx_mock.get(f"{base}/api/firewall/filter/getRule").mock(return_value=httpx.Response(200, json={"rule": {"interface": {"lan": {"value": "LAN", "selected": 0}}}}))
    _own(monkeypatch)
    h1 = await _create_host(client, "fw1", FW)
    h2 = await _create_host(client, "fw2", other)
    g = await group(client, [h1["id"], h2["id"]])
    r = await mkrule(client, target_group_ids=[g["id"]])
    await client.post(f"/api/rules/{r['id']}/deploy")
    await client.post(f"/api/rules/{r['id']}/confirm")
    async with SessionLocal() as db:                         # what was deployed on fw1 is the rule that lets the admin PC in
        await db.execute(RuleDeployment.__table__.update().where(RuleDeployment.host_id == uuid.UUID(h1["id"])).values(opnsense_rule_uuid=LAN_ALLOW))
        await db.commit()
    await client.put(f"/api/groups/{g['id']}", json={"name": g["name"], "host_ids": [h2["id"]]})
    preview = await plan(client, r["id"])
    gone = respx_mock.post(url__regex=rf"{FW}/api/firewall/filter/delRule/.*").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    url = f"/api/rules/{r['id']}/deployments/{h1['id']}/remove"
    hint = (await client.get(f"/api/rules/{r['id']}/management-check", params={"action": "remove", "host_id": h1["id"]})).json()
    assert hint["risk"] == "blocks" and [h["host_name"] for h in hint["hosts"]] == ["fw1"]      # only the firewall it is removed from
    refused = await client.post(url, json={"preview_token": preview["token"]})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and gone.call_count == 0
    done = await client.post(url, json={"preview_token": preview["token"], "acknowledge_management_risk": True})
    assert done.status_code == 204 and gone.call_count == 1


# ── Moving a rule ────────────────────────────────────────────────────────────────────────────────────────────

def _rows(*specs):
    return [{"uuid": u, "sort_order": s} for u, s in specs]


def test_a_move_hands_the_same_numbers_to_the_rules_in_their_new_order():
    rows = _rows(("a", "400000.0000100"), ("b", "400000.0000200"), ("c", "400000.0000300"), ("sys", "000001.0000005"))
    moved = {r["uuid"]: r["sort_order"] for r in guard._moved_rows(rows, "c", "a")}
    assert moved == {"c": "400000.0000100", "a": "400000.0000200", "b": "400000.0000300", "sys": "000001.0000005"}
    to_end = {r["uuid"]: r["sort_order"] for r in guard._moved_rows(rows, "a", None)}
    assert to_end == {"b": "400000.0000100", "c": "400000.0000200", "a": "400000.0000300", "sys": "000001.0000005"}
    assert rows[0]["sort_order"] == "400000.0000100"                      # the input is not changed


def test_a_move_inside_a_group_leaves_other_groups_alone_and_refuses_what_it_cannot_place():
    rows = _rows(("a", "400000.0000100"), ("x", "300000.0000100"), ("y", "300000.0000200"))
    assert {r["uuid"]: r["sort_order"] for r in guard._moved_rows(rows, "y", "x")}["x"] == "300000.0000200"
    with pytest.raises(ValueError):
        guard._moved_rows(rows, "a", "x")                                 # x is in another group
    with pytest.raises(ValueError):
        guard._moved_rows(rows, "nope", None)


@pytest.mark.asyncio
async def test_moving_a_block_rule_in_front_of_the_rule_that_lets_the_admin_in_is_reported(client, respx_mock, monkeypatch):
    _fw_with_block_at_the_end(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    bad = (await client.get(f"/api/rule-order/hosts/{host['id']}/management-check", params={"rule_uuid": BLOCK_ALL, "before_uuid": LAN_ALLOW})).json()
    assert bad["risk"] == "blocks" and bad["hosts"][0]["host_name"] == "fw-a"
    harmless = (await client.get(f"/api/rule-order/hosts/{host['id']}/management-check", params={"rule_uuid": BLOCK_ALL})).json()   # to the end: where it is
    assert harmless["risk"] == "none"
    other = (await client.get(f"/api/rule-order/hosts/{host['id']}/management-check", params={"rule_uuid": WAN_ALLOW, "before_uuid": LAN_ALLOW})).json()
    assert other["risk"] == "none"
    assert all(c.request.method == "GET" or c.request.url.path.endswith("findReferences") for c in respx_mock.calls)


@pytest.mark.asyncio
async def test_a_move_cannot_be_placed_is_a_hint_not_an_error(client, respx_mock, monkeypatch):
    _fw_with_block_at_the_end(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    body = (await client.get(f"/api/rule-order/hosts/{host['id']}/management-check", params={"rule_uuid": "no-such-rule"})).json()
    assert body["risk"] == "none" and body["hosts"][0]["status"] == "unavailable"


@pytest.mark.asyncio
async def test_a_move_that_the_check_calls_sure_is_refused_until_acknowledged_and_writes_nothing(client, respx_mock, monkeypatch):
    from tests.test_rule_order import Fw, _host, _move
    fw = Fw(respx_mock)
    host = await _host(client)
    seen = []

    async def sure_block(db, host_, rule_uuid, before_uuid, *, fresh=False):
        seen.append((rule_uuid, before_uuid, fresh))
        return {"host_id": str(host_.id), "host_name": host_.name, "status": "ok", "risk": "blocks", "findings": []}
    monkeypatch.setattr(guard, "check_move", sure_block)
    refused = await _move(client, host, "delta", "bravo")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert refused.json()["detail"]["params"]["hosts"] == "fw1"
    assert seen == [("delta", "bravo", True)]                          # it reads the firewall again, not the copy
    assert fw.calls == [] and (await client.get("/api/rule-order/open")).json() == []     # nothing was moved, nothing is open
    ok = await client.post(f"/api/rule-order/hosts/{host['id']}/move",
                           json={"rule_uuid": "delta", "before_uuid": "bravo", "acknowledge_management_risk": True})
    assert ok.status_code == 200 and fw.order() == ["alpha", "delta", "bravo", "charlie"]
    assert seen == [("delta", "bravo", True)] * 2                       # acknowledged: asked again, to record what was acknowledged (R12b-2)


@pytest.mark.asyncio
async def test_an_unclear_answer_never_stops_a_move_and_taking_a_move_back_is_never_checked(client, respx_mock, monkeypatch):
    from tests.test_rule_order import Fw, _host, _move
    fw = Fw(respx_mock)
    host = await _host(client)
    asked = []

    async def unclear(db, host_, rule_uuid, before_uuid, *, fresh=False):
        asked.append(rule_uuid)
        return {"host_id": str(host_.id), "host_name": host_.name, "status": "ok", "risk": "unknown", "findings": []}
    monkeypatch.setattr(guard, "check_move", unclear)
    assert (await _move(client, host, "delta", "bravo")).status_code == 200
    monkeypatch.setattr(guard, "check_move", lambda *a, **k: (_ for _ in ()).throw(AssertionError("the way back must not be checked")))
    assert (await client.post(f"/api/rule-order/hosts/{host['id']}/revert")).status_code == 200
    assert asked == ["delta"] and fw.order() == ["alpha", "bravo", "charlie", "delta"]      # alone: not asked twice; never for the way back


# ── Hierarchy rules ──────────────────────────────────────────────────────────────────────────────────────────

async def _hierarchy_rule(client, respx_mock, rulebase, **over):
    from tests.test_policy_hierarchy import _create_group, _create_host_in_group, _hrule_payload
    _mock_fw(respx_mock)
    respx_mock.post(f"{FW}/api/firewall/filter/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "h-1"}))
    respx_mock.post(f"{FW}/api/firewall/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    group = await _create_group(client, "Everyone")
    host = await _create_host_in_group(client, "fw-a", FW, group["id"])
    payload = _hrule_payload(group["id"], rulebase=rulebase, action="block", protocol="any", source_net="any", destination_net="any",
                             destination_port="", description="block all")
    payload.update(over)
    created = await client.post("/api/policy-hierarchy/rules", json=payload)
    assert created.status_code == 201, created.text
    return host, created.json()


def _pushed(respx_mock):
    return [c for c in respx_mock.calls if c.request.method == "POST" and c.request.url.path.endswith("/filter/addRule")]


@pytest.mark.asyncio
async def test_a_pre_rulebase_block_rule_that_cuts_the_admin_off_is_refused_until_acknowledged(client, respx_mock, monkeypatch):
    _own(monkeypatch)
    _, rule = await _hierarchy_rule(client, respx_mock, "pre")
    hint = (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/management-check")).json()
    assert hint["risk"] == "blocks" and hint["hosts"][0]["host_name"] == "fw-a"
    refused = await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and _pushed(respx_mock) == []
    token = (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/preview")).json()["token"]
    await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert len(_pushed(respx_mock)) == 1


@pytest.mark.asyncio
async def test_a_post_rulebase_block_rule_lands_behind_the_allow_rule_and_goes_through(client, respx_mock, monkeypatch):
    _own(monkeypatch)
    _, rule = await _hierarchy_rule(client, respx_mock, "post")
    assert (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/management-check")).json()["risk"] == "none"
    await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy")
    assert len(_pushed(respx_mock)) == 1


@pytest.mark.asyncio
async def test_deleting_a_deployed_hierarchy_rule_asks_like_a_rule(client, respx_mock, monkeypatch):
    from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
    _own(monkeypatch)
    host, rule = await _hierarchy_rule(client, respx_mock, "pre", action="pass", protocol="tcp", source_net="lan", destination_port="443")
    async with SessionLocal() as db:
        db.add(PolicyHierarchyRuleDeployment(policy_hierarchy_id=uuid.UUID(rule["id"]), host_id=uuid.UUID(host["id"]), status="success",
                                             opnsense_policy_hierarchy_uuid=LAN_ALLOW, last_payload={}))
        await db.commit()
    _del_mocks(respx_mock)
    assert (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/management-check", params={"action": "delete"})).json()["risk"] == "blocks"
    refused = await client.delete(f"/api/policy-hierarchy/rules/{rule['id']}")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and _removals(respx_mock) == []
    assert (await client.delete(f"/api/policy-hierarchy/rules/{rule['id']}", params={"acknowledge_management_risk": "true"})).status_code == 204
    assert len(_removals(respx_mock)) == 1


# ── Aliases ──────────────────────────────────────────────────────────────────────────────────────────────────

def _fw_whose_lan_rule_names_the_alias(respx_mock, content="10.20.30.50"):
    """The only rule that lets the LAN in names the alias ADMINS, which holds the admin PC; a block-all sits behind it."""
    _mock_fw(respx_mock)
    rows = copy.deepcopy(FIXTURE["rules"]["rows"])
    for r in rows:
        if r["uuid"] == LAN_ALLOW:
            r["source_net"] = "ADMINS"
    rows.append({**next(r for r in rows if r["uuid"] == LAN_ALLOW), "uuid": BLOCK_ALL, "action": "block", "sort_order": "400000.0000400",
                 "sequence": "400", "source_net": "any", "description": "block all"})
    respx_mock.get(f"{FW}/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={**FIXTURE["rules"], "rows": rows}))
    aliases = [*FIXTURE["aliases"]["rows"], {"name": "ADMINS", "type": "host", "content": content, "enabled": "1", "uuid": "alias-1"}]
    respx_mock.get(f"{FW}/api/firewall/alias/searchItem").mock(return_value=httpx.Response(200, json={**FIXTURE["aliases"], "rows": aliases}))


async def _alias(client, host_id, content, name="ADMINS"):
    resp = await client.post("/api/aliases", json={"name": name, "type": "host", "content": content, "description": "", "enabled": True,
                                                   "target_host_ids": [host_id], "target_group_ids": []})
    assert resp.status_code == 201, resp.text
    return resp.json()


def _alias_pushed(respx_mock):
    return [c for c in respx_mock.calls if c.request.method == "POST" and ("/alias/addItem" in c.request.url.path or "/alias/setItem" in c.request.url.path)]


@pytest.mark.asyncio
async def test_an_alias_that_drops_the_admin_pc_from_a_rule_that_lets_it_in_is_refused_until_acknowledged(client, respx_mock, monkeypatch):
    _fw_whose_lan_rule_names_the_alias(respx_mock)
    respx_mock.post(url__regex=rf"{FW}/api/firewall/alias/(addItem|setItem|reconfigure).*").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "a-1", "status": "ok"}))
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    alias = await _alias(client, host["id"], "10.20.30.99")                    # the admin PC (.50) is not in it any more
    async with SessionLocal() as db:      # RV30: the alias is rolled out to this firewall already (the firewall's own ADMINS is this one); a first deploy would meet a same-named alias with other content
        db.add(AliasDeployment(alias_id=uuid.UUID(alias["id"]), host_id=uuid.UUID(host["id"]), status="success", opnsense_alias_uuid="alias-1", last_payload={"name": "ADMINS"}))
        await db.commit()
    hint = (await client.get(f"/api/aliases/{alias['id']}/management-check")).json()
    assert hint["risk"] == "blocks" and hint["hosts"][0]["host_name"] == "fw-a"
    refused = await client.post(f"/api/aliases/{alias['id']}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK" and _alias_pushed(respx_mock) == []
    token = (await client.get(f"/api/aliases/{alias['id']}/preview")).json()["token"]
    await client.post(f"/api/aliases/{alias['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert len(_alias_pushed(respx_mock)) == 1


@pytest.mark.asyncio
async def test_an_alias_that_keeps_the_admin_pc_goes_through(client, respx_mock, monkeypatch):
    _fw_whose_lan_rule_names_the_alias(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    alias = await _alias(client, host["id"], "10.20.30.50\n10.20.30.99")
    assert (await client.get(f"/api/aliases/{alias['id']}/management-check")).json()["risk"] == "none"


@pytest.mark.asyncio
async def test_an_alias_no_rule_names_cannot_matter(client, respx_mock, monkeypatch):
    _fw_whose_lan_rule_names_the_alias(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    alias = await _alias(client, host["id"], "10.20.30.99", name="PRINTERS")
    body = (await client.get(f"/api/aliases/{alias['id']}/management-check")).json()
    assert body["risk"] == "none" and body["hosts"][0]["findings"] == []


@pytest.mark.asyncio
async def test_a_rule_that_names_the_alias_through_another_alias_counts(client, respx_mock, monkeypatch):
    """OUTER holds INNER; the rule names OUTER. Changing INNER changes what the rule lets in."""
    _fw_whose_lan_rule_names_the_alias(respx_mock)
    rows = copy.deepcopy(FIXTURE["rules"]["rows"])
    for r in rows:
        if r["uuid"] == LAN_ALLOW:
            r["source_net"] = "OUTER"
    rows.append({**next(r for r in rows if r["uuid"] == LAN_ALLOW), "uuid": BLOCK_ALL, "action": "block", "sort_order": "400000.0000400",
                 "sequence": "400", "source_net": "any", "description": "block all"})
    respx_mock.get(f"{FW}/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={**FIXTURE["rules"], "rows": rows}))
    aliases = [*FIXTURE["aliases"]["rows"], {"name": "OUTER", "type": "networkgroup", "content": "INNER", "enabled": "1"},
               {"name": "INNER", "type": "host", "content": "10.20.30.50", "enabled": "1"}]
    respx_mock.get(f"{FW}/api/firewall/alias/searchItem").mock(return_value=httpx.Response(200, json={**FIXTURE["aliases"], "rows": aliases}))
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    alias = await _alias(client, host["id"], "10.20.30.99", name="INNER")
    assert (await client.get(f"/api/aliases/{alias['id']}/management-check")).json()["risk"] == "blocks"


@pytest.mark.asyncio
async def test_an_alias_whose_content_cannot_be_resolved_is_a_hint_not_a_stop(client, respx_mock, monkeypatch):
    _fw_whose_lan_rule_names_the_alias(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    alias = await _alias(client, host["id"], "admin.example.org")              # a name: pf resolves it, we cannot
    body = (await client.get(f"/api/aliases/{alias['id']}/management-check")).json()
    assert body["risk"] in ("unknown", "none") and body["risk"] != "blocks"


@pytest.mark.asyncio
async def test_what_pf_said_about_the_old_content_does_not_decide_the_new_one(client, respx_mock, monkeypatch):
    """A cached picture can hold pf's answer "10.20.30.50 is in ADMINS" (it describes the content as it is now)."""
    _fw_whose_lan_rule_names_the_alias(respx_mock)
    _own(monkeypatch)
    created = await _create_host(client, "fw-a", FW)
    alias = await _alias(client, created["id"], "10.20.30.99")
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(created["id"]))
    ctx = await ctx_mod.load_context(host)
    ctx.refs[ADMIN_PC] = ["ADMINS"]
    assert (await client.get(f"/api/aliases/{alias['id']}/management-check")).json()["risk"] == "blocks"


@pytest.mark.asyncio
async def test_both_sides_are_read_the_same_way_whatever_pf_said(client, respx_mock, monkeypatch):
    """If pf's table lags behind (it does not list the admin PC yet), the comparison must still be content against content."""
    _fw_whose_lan_rule_names_the_alias(respx_mock)
    _own(monkeypatch)
    created = await _create_host(client, "fw-a", FW)
    alias = await _alias(client, created["id"], "10.20.30.99")
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(created["id"]))
    ctx = await ctx_mod.load_context(host)
    ctx.refs[ADMIN_PC] = []
    assert (await client.get(f"/api/aliases/{alias['id']}/management-check")).json()["risk"] == "blocks"


@pytest.mark.asyncio
async def test_a_disabled_alias_holds_nothing(client, respx_mock, monkeypatch):
    _fw_whose_lan_rule_names_the_alias(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    resp = await client.post("/api/aliases", json={"name": "ADMINS", "type": "host", "content": "10.20.30.50", "description": "", "enabled": False,
                                                   "target_host_ids": [host["id"]], "target_group_ids": []})
    assert resp.status_code == 201, resp.text
    assert (await client.get(f"/api/aliases/{resp.json()['id']}/management-check")).json()["risk"] == "blocks"   # same content, but switched off


def test_the_aliases_that_hold_an_alias_are_found_through_any_depth():
    aliases = {"A": {"content": "10.0.0.1"}, "B": {"content": "A\n10.0.0.2"}, "C": {"content": "B"}, "D": {"content": "10.9.9.9"}, "E": {"content": "C,D"}}
    assert guard._affected_aliases("A", aliases) == {"A", "B", "C", "E"}
    assert guard._affected_aliases("D", aliases) == {"D", "E"}
    assert guard._affected_aliases("Z", aliases) == {"Z"}
    assert guard._affected_aliases("A", {"A": {"content": "A"}}) == {"A"}              # an alias that names itself does not loop


# ── Reasserting the order of a hierarchy group (R12, G4; review M2) ─────────────────────────────────────────

def test_reasserting_puts_the_group_rules_in_front_and_behind_the_local_rules_and_keeps_the_numbers():
    rows = _rows(("pre1", "400000.0000300"), ("local1", "400000.0000100"), ("local2", "400000.0000200"), ("post1", "400000.0000050"),
                 ("sys", "000001.0000005"), ("other", "300000.0000100"))
    after = {r["uuid"]: r["sort_order"] for r in guard._reordered(rows, [{"pre": ["PRE1"], "post": ["post1"]}])}     # uuids compare without case
    assert after == {"pre1": "400000.0000050", "local1": "400000.0000100", "local2": "400000.0000200", "post1": "400000.0000300",
                     "sys": "000001.0000005", "other": "300000.0000100"}
    assert rows[0]["sort_order"] == "400000.0000300"                       # the input is not changed
    assert guard._reordered(rows, [{"pre": [], "post": []}]) == rows       # nothing deployed: nothing moves


@pytest.mark.asyncio
async def test_reasserting_a_block_rule_in_front_of_the_rule_that_lets_the_admin_in_is_reported(client, respx_mock, monkeypatch):
    from app.services import policy_hierarchy_deploy_service as deploy
    _fw_with_block_at_the_end(respx_mock)
    _own(monkeypatch)
    host_json = await _create_host(client, "fw-a", FW)

    async def desired(db, host, interface):
        return {"pre": [BLOCK_ALL], "post": []}                           # the group's "pre" block rule belongs in front
    monkeypatch.setattr(deploy, "desired_order", desired)
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_json["id"]))
        sure = await guard.check_reassert(db, [(host, ["lan"])])
        nothing_deployed = None

        async def empty(db_, host_, interface):
            return {"pre": [], "post": []}
        monkeypatch.setattr(deploy, "desired_order", empty)
        nothing_deployed = await guard.check_reassert(db, [(host, ["lan"])])
    assert sure["risk"] == "blocks" and sure["hosts"][0]["host_name"] == "fw-a"
    assert nothing_deployed["risk"] == "none" and nothing_deployed["hosts"] == []
    assert all(c.request.method == "GET" or c.request.url.path.endswith("findReferences") for c in respx_mock.calls)


@pytest.mark.asyncio
async def test_the_reassert_button_is_refused_until_acknowledged_and_moves_nothing(client, respx_mock, monkeypatch):
    from app.services import policy_hierarchy_deploy_service as deploy
    from tests.test_policy_hierarchy import _create_group
    group = await _create_group(client, "Root")
    seen, ran = [], []

    async def sure_block(db, targets, *, fresh=False):
        seen.append(fresh)
        return {"hosts": [{"host_name": "fw-a", "risk": "blocks"}], "risk": "blocks"}

    async def reassert(db, group_):
        ran.append(group_.name)
        return []
    monkeypatch.setattr(guard, "check_reassert", sure_block)
    monkeypatch.setattr("app.routers.policy_hierarchy.reassert_group_ordering", reassert)
    refused = await client.post(f"/api/policy-hierarchy/groups/{group['id']}/reassert-ordering")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "MANAGEMENT_PATH_AT_RISK"
    assert refused.json()["detail"]["params"]["hosts"] == "fw-a" and seen == [True] and ran == []
    ok = await client.post(f"/api/policy-hierarchy/groups/{group['id']}/reassert-ordering", params={"acknowledge_management_risk": "true"})
    assert ok.status_code == 200 and ran == ["Root"]
