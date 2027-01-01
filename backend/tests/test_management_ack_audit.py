"""R12b-2: a sure finding that someone acknowledged is written into the audit entry of the change (``details.management_ack``,
the facts only: firewall, who, port, interface, verdict). No finding, no key. Every write path that takes the acknowledgement."""
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.alias_deployment import AliasDeployment
from app.models.audit import AuditEvent
from app.models.host import OpnsenseHost
from app.models.rule_deployment import RuleDeployment
from app.services import opnsense_client, rule_management_guard_service as guard
from app.services.rule_analysis import context as ctx_mod
from tests.test_management_guard_paths import (BLOCK_ALL, LAN_ALLOW, WAN_ALLOW, _alias, _alias_pushed, _del_mocks, _deployed, _fw_whose_lan_rule_names_the_alias,
                                               _hierarchy_rule)
from tests.test_rule_analysis_api import FW, _mock_fw
from tests.test_rules import _create_host

ADMIN_PC = "10.20.30.50"
FINDING = {"host": "fw-a", "who": "opnexus", "port": 443, "interface": "lan", "verdict": "block"}


@pytest.fixture(autouse=True)
def _fresh():
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()
    yield
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()


def _own(monkeypatch, address=ADMIN_PC):
    async def seen_from(host):
        return address
    monkeypatch.setattr(opnsense_client, "own_source_address", seen_from)


async def _events(**where):
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).order_by(AuditEvent.created_at))).all()
    return [e for e in rows if all(getattr(e, k) == v for k, v in where.items())]


def _acks(events):
    return [e.details["management_ack"] for e in events if e.details and "management_ack" in e.details]


def _persist_broken_after_the_request(real):
    async def persist(**values):
        if values.get("status") == "requested":
            return await real(**values)
        raise RuntimeError("database hiccup")
    return persist


def _facts(ack):
    """The facts of one acknowledgement, and nothing that is an address."""
    assert ack, "nothing recorded"
    for item in ack:
        assert item["host"] == "fw-a" and item["who"] in ("opnexus", "admin")
        assert "verdict" in item or "reason" in item
        assert "sure" not in item and "network" not in item and not any(isinstance(v, str) and ADMIN_PC in v for v in item.values())
    return ack


# ── Rules: deploy, delete, remove a former target ────────────────────────────────────────────────────────────

def _push_mocks(respx_mock):
    respx_mock.post(f"{FW}/api/firewall/filter/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "new-uuid"}))
    respx_mock.post(url__regex=r".*/api/firewall/filter/apply.*").mock(return_value=httpx.Response(200, json={"status": "OK"}))
    respx_mock.get(f"{FW}/api/firewall/filter/getRule").mock(return_value=httpx.Response(200, json={"rule": {"interface": {"lan": {"value": "LAN", "selected": 1}}}}))


async def _rule(client, host_id, description, **over):
    from tests.test_rule_usage_overlap import _rule as make
    return await make(client, [host_id], description, **over)


@pytest.mark.asyncio
async def test_an_acknowledged_rule_deploy_that_would_have_cut_the_way_in_is_in_the_audit_entry(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _push_mocks(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, host["id"], "block all", action="block", protocol="any", source_net="any", destination_port="", placement="top")
    token = (await client.get(f"/api/rules/{rule['id']}/preview")).json()["token"]
    ok = await client.post(f"/api/rules/{rule['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert ok.status_code == 200, ok.text
    acks = _acks(await _events(kind="rule", entity_id=rule["id"]))
    assert acks and all(_facts(a) for a in acks)
    assert {f["who"] for a in acks for f in a} <= {"opnexus", "admin"} and any(f["port"] == 443 and f["interface"] == "lan" for a in acks for f in a)


@pytest.mark.asyncio
async def test_an_acknowledgement_that_was_not_needed_leaves_no_key(client, respx_mock, monkeypatch):
    """The flag is set, but the check would not have refused: nothing was acknowledged, nothing is recorded."""
    _mock_fw(respx_mock)
    _push_mocks(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    rule = await _rule(client, host["id"], "allow 8123", action="pass", destination_port="8123")
    token = (await client.get(f"/api/rules/{rule['id']}/preview")).json()["token"]
    ok = await client.post(f"/api/rules/{rule['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert ok.status_code == 200, ok.text
    events = await _events(kind="rule", entity_id=rule["id"])
    assert events and _acks(events) == []


@pytest.mark.asyncio
async def test_in_a_bulk_run_only_the_rule_that_was_acknowledged_carries_it(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _push_mocks(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    risky = await _rule(client, host["id"], "block all", action="block", protocol="any", source_net="any", destination_port="", placement="top")
    harmless = await _rule(client, host["id"], "allow 8123", action="pass", destination_port="8123")
    items = []
    for r in (harmless, risky):
        token = (await client.get(f"/api/rules/{r['id']}/preview")).json()["token"]
        items.append({"rule_id": r["id"], "preview_token": token, "acknowledge_management_risk": True})
    resp = await client.post("/api/rules/bulk/deploy", json={"items": items})
    assert resp.status_code == 200 and {r["status"] for r in resp.json()["results"]} <= {"deployed", "attention"}
    assert _acks(await _events(kind="rule", entity_id=risky["id"])) != []
    assert _acks(await _events(kind="rule", entity_id=harmless["id"])) == []          # not carried over from the rule before
    # The one entry of the whole request names no rule: it must not claim the acknowledgement of the last one for all.
    bulk = await _events(kind="rule", action="deploy", entity_id=None, status="accepted")
    assert bulk and _acks(bulk) == []


@pytest.mark.asyncio
async def test_a_deleted_rule_that_let_the_admin_in_records_the_acknowledgement(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _del_mocks(respx_mock)
    _own(monkeypatch)
    _, rule = await _deployed(client, LAN_ALLOW)
    assert (await client.delete(f"/api/rules/{rule['id']}", params={"acknowledge_management_risk": "true"})).status_code == 204
    acks = _acks(await _events(entity_id=rule["id"]))
    assert acks and all(_facts(a) for a in acks)
    assert any(e.status == "removed" for e in await _events(kind="rule", entity_id=rule["id"]) if e.details.get("management_ack"))


@pytest.mark.asyncio
async def test_a_deleted_harmless_rule_records_nothing_even_with_the_flag(client, respx_mock, monkeypatch):
    _mock_fw(respx_mock)
    _del_mocks(respx_mock)
    _own(monkeypatch)
    _, rule = await _deployed(client, WAN_ALLOW)
    assert (await client.delete(f"/api/rules/{rule['id']}", params={"acknowledge_management_risk": "true"})).status_code == 204
    events = await _events(entity_id=rule["id"])
    assert events and _acks(events) == []


# ── Aliases ──────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_acknowledged_alias_deploy_is_recorded_and_a_harmless_one_is_not(client, respx_mock, monkeypatch):
    _fw_whose_lan_rule_names_the_alias(respx_mock)
    respx_mock.post(url__regex=rf"{FW}/api/firewall/alias/(addItem|setItem|reconfigure).*").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "a-1", "status": "ok"}))
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    risky = await _alias(client, host["id"], "10.20.30.99")                               # drops the admin PC
    async with SessionLocal() as db:      # RV30: rolled out to this firewall already (its own ADMINS is this one); a first deploy would meet a same-named alias with other content
        db.add(AliasDeployment(alias_id=uuid.UUID(risky["id"]), host_id=uuid.UUID(host["id"]), status="success", opnsense_alias_uuid="alias-1", last_payload={"name": "ADMINS"}))
        await db.commit()
    token = (await client.get(f"/api/aliases/{risky['id']}/preview")).json()["token"]
    assert (await client.post(f"/api/aliases/{risky['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})).status_code == 200
    assert len(_alias_pushed(respx_mock)) == 1
    acks = _acks(await _events(kind="alias", entity_id=risky["id"]))
    assert acks and all(_facts(a) for a in acks)
    ctx_mod.clear_cache()
    keeps = await _alias(client, host["id"], "10.20.30.50\n10.20.30.99", name="OTHER")      # no rule names it: cannot matter
    token = (await client.get(f"/api/aliases/{keeps['id']}/preview")).json()["token"]
    assert (await client.post(f"/api/aliases/{keeps['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})).status_code == 200
    events = await _events(kind="alias", entity_id=keeps["id"])
    assert events and _acks(events) == []


# ── Hierarchy rules ──────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_acknowledged_hierarchy_deploy_is_recorded_and_a_harmless_one_is_not(client, respx_mock, monkeypatch):
    _own(monkeypatch)
    _, rule = await _hierarchy_rule(client, respx_mock, "pre")
    token = (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/preview")).json()["token"]
    ok = await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert ok.status_code == 200, ok.text
    acks = _acks(await _events(kind="policy_hierarchy", entity_id=rule["id"]))
    assert acks and all(_facts(a) for a in acks)


@pytest.mark.asyncio
async def test_a_hierarchy_rule_behind_the_local_rules_records_nothing_with_the_flag(client, respx_mock, monkeypatch):
    _own(monkeypatch)
    _, rule = await _hierarchy_rule(client, respx_mock, "post")
    token = (await client.get(f"/api/policy-hierarchy/rules/{rule['id']}/preview")).json()["token"]
    ok = await client.post(f"/api/policy-hierarchy/rules/{rule['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert ok.status_code == 200, ok.text
    events = await _events(kind="policy_hierarchy", entity_id=rule["id"])
    assert events and _acks(events) == []


@pytest.mark.asyncio
async def test_deleting_a_hierarchy_rule_that_let_the_admin_in_records_it(client, respx_mock, monkeypatch):
    from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
    _own(monkeypatch)
    host, rule = await _hierarchy_rule(client, respx_mock, "pre", action="pass", protocol="tcp", source_net="lan", destination_port="443")
    async with SessionLocal() as db:
        db.add(PolicyHierarchyRuleDeployment(policy_hierarchy_id=uuid.UUID(rule["id"]), host_id=uuid.UUID(host["id"]), status="success",
                                             opnsense_policy_hierarchy_uuid=LAN_ALLOW, last_payload={}))
        await db.commit()
    _del_mocks(respx_mock)
    assert (await client.delete(f"/api/policy-hierarchy/rules/{rule['id']}", params={"acknowledge_management_risk": "true"})).status_code == 204
    acks = _acks(await _events(kind="policy_hierarchy", entity_id=rule["id"]))
    assert acks and all(_facts(a) for a in acks)


@pytest.mark.asyncio
async def test_the_reassert_button_records_the_acknowledgement_in_an_entry_of_its_own(client, respx_mock, monkeypatch):
    from tests.test_policy_hierarchy import _create_group
    _mock_fw(respx_mock)
    group = await _create_group(client, "Root")
    host = await _create_host(client, "fw-a", FW)
    asked = {"risk": "blocks"}

    async def targets(db, group_):
        async with SessionLocal() as s:
            return [(await s.get(OpnsenseHost, uuid.UUID(host["id"])), ["lan"])]

    async def check(db, targets_, *, fresh=False):
        return {"risk": asked["risk"], "hosts": [{"host_name": "fw-a", "risk": asked["risk"], "findings": [{"who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "sure": True}]}]}

    async def reassert(db, group_):
        return []
    monkeypatch.setattr("app.routers.policy_hierarchy.reassert_targets", targets)
    monkeypatch.setattr(guard, "check_reassert", check)
    monkeypatch.setattr("app.routers.policy_hierarchy.reassert_group_ordering", reassert)
    ok = await client.post(f"/api/policy-hierarchy/groups/{group['id']}/reassert-ordering", params={"acknowledge_management_risk": "true"})
    assert ok.status_code == 200, ok.text
    async def own():       # the entry per firewall; the request itself has entries too (without a firewall)
        return [e for e in await _events(kind="policy_hierarchy", action="reassert-ordering", entity_id=group["id"]) if e.host_name]

    assert _acks(await own()) == [[FINDING]]
    asked["risk"] = "none"
    assert (await client.post(f"/api/policy-hierarchy/groups/{group['id']}/reassert-ordering", params={"acknowledge_management_risk": "true"})).status_code == 200
    assert len(await own()) == 1       # nothing to acknowledge, no entry of its own


# ── Moving a rule ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_acknowledged_move_gets_an_entry_with_the_finding_and_a_harmless_one_none(client, respx_mock, monkeypatch):
    from tests.test_rule_order import Fw, _host
    Fw(respx_mock)
    host = await _host(client)
    answer = {"risk": "blocks"}

    async def check_move(db, host_, rule_uuid, before_uuid, *, fresh=False):
        findings = [{"who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "sure": True}] if answer["risk"] == "blocks" else []
        return {"host_id": str(host_.id), "host_name": "fw-a", "status": "ok", "risk": answer["risk"], "findings": findings}
    monkeypatch.setattr(guard, "check_move", check_move)
    body = {"rule_uuid": "delta", "before_uuid": "bravo", "acknowledge_management_risk": True}
    assert (await client.post(f"/api/rule-order/hosts/{host['id']}/move", json=body)).status_code == 200
    moves = await _events(kind="rule", action="move")
    assert _acks(moves) == [[FINDING]] and moves[0].entity_id == "delta" and moves[0].host_name == "fw1"
    answer["risk"] = "none"
    assert (await client.post(f"/api/rule-order/hosts/{host['id']}/move", json={**body, "rule_uuid": "charlie", "before_uuid": "bravo"})).status_code == 200
    assert len(await _events(kind="rule", action="move")) == 1                              # the second move needed no acknowledgement


# ── VPN (no deployment rows: the request entry carries it) ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_acknowledged_vpn_change_is_recorded_in_the_request_entry(client, respx_mock, monkeypatch):
    from tests.test_management_guard_vpn import _ipsec_firewall, _ipsec_tunnel, _token
    _mock_fw(respx_mock)
    _ipsec_firewall(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    carries = await _ipsec_tunnel(client, host["id"])
    ok = await client.post(f"/api/ipsec/tunnels/{carries['id']}/deploy", json={"preview_token": await _token(client, "ipsec/tunnels", carries), "acknowledge_management_risk": True})
    assert ok.status_code == 200, ok.text
    entries = await _events(kind="ipsec_tunnel", action="deploy", entity_id=carries["id"], status="accepted")
    acks = _acks(entries)
    assert len(acks) == 1 and acks[0][0]["who"] == "opnexus" and acks[0][0]["host"] == "fw-a"
    assert acks[0][0]["reason"] == "tunnel_carries_path" and "network" not in acks[0][0]          # the far-side network is not for audit.read
    harmless = await _ipsec_tunnel(client, host["id"], remote="192.0.2.0/24")
    ok = await client.post(f"/api/ipsec/tunnels/{harmless['id']}/deploy", json={"preview_token": await _token(client, "ipsec/tunnels", harmless), "acknowledge_management_risk": True})
    assert ok.status_code == 200, ok.text
    entries = await _events(kind="ipsec_tunnel", action="deploy", entity_id=harmless["id"], status="accepted")
    assert entries and _acks(entries) == []


@pytest.mark.asyncio
async def test_an_acknowledged_vpn_delete_is_recorded(client, respx_mock, monkeypatch):
    from app.models.ipsec_tunnel_deployment import IpsecTunnelDeployment
    from tests.test_management_guard_vpn import _ipsec_firewall, _ipsec_tunnel
    _mock_fw(respx_mock)
    _ipsec_firewall(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    tunnel = await _ipsec_tunnel(client, host["id"])
    async with SessionLocal() as db:
        db.add(IpsecTunnelDeployment(tunnel_id=uuid.UUID(tunnel["id"]), host_id=uuid.UUID(host["id"]), status="success", opnsense_connection_uuid="c-1", last_payload={}))
        await db.commit()
    assert (await client.delete(f"/api/ipsec/tunnels/{tunnel['id']}", params={"acknowledge_management_risk": "true"})).status_code == 204
    assert len(_acks(await _events(kind="ipsec_tunnel", action="delete", status="accepted"))) == 1


# ── Port forward and 1:1 ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_acknowledged_nat_deploy_is_recorded_and_a_harmless_one_is_not(client, respx_mock, monkeypatch):
    from tests.test_management_guard_nat import _fw, _o2o, _pf
    _fw(respx_mock)
    _own(monkeypatch)
    host = await _create_host(client, "fw-a", FW)
    for make, base, harmless in ((_pf, "port-forward", {"destination_port": "8443"}), (_o2o, "one-to-one", {"external": "198.51.100.77"})):
        for over, expect in (({}, True), (harmless, False)):
            rule = await make(client, host["id"], **over)
            token = (await client.get(f"/api/{base}/{rule['id']}/preview")).json()["token"]
            ok = await client.post(f"/api/{base}/{rule['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
            assert ok.status_code == 200, ok.text
            events = await _events(entity_id=rule["id"])
            assert events, base
            if expect:
                assert _acks(events) and all(_facts(a) for a in _acks(events)), base
            else:
                assert _acks(events) == [], base
            ctx_mod.clear_cache()


# ── R12b-1: the read-only check in front of "reassert ordering" ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_reassert_check_is_read_only_and_answers_in_the_shape_of_the_other_checks(client, respx_mock, monkeypatch):
    from tests.test_policy_hierarchy import _create_group
    group = await _create_group(client, "Root")
    seen = []

    async def check(db, targets_, *, fresh=False):
        seen.append(fresh)
        return {"risk": "blocks", "hosts": [{"host_id": "h", "host_name": "fw-a", "status": "ok", "risk": "blocks", "findings": []}]}
    monkeypatch.setattr(guard, "check_reassert", check)
    resp = await client.get(f"/api/policy-hierarchy/groups/{group['id']}/reassert-check")
    assert resp.status_code == 200 and resp.json()["risk"] == "blocks" and seen == [False]       # the preview may use the one-minute copy
    assert (await client.get(f"/api/policy-hierarchy/groups/{uuid.uuid4()}/reassert-check")).status_code == 404
    assert all(c.request.method == "GET" for c in respx_mock.calls)


# ── Review fixes: the entry of a host carries only that host's findings; the audit write never turns a live change into an error ──

@pytest.mark.asyncio
async def test_an_acknowledged_deploy_to_two_firewalls_marks_only_the_entry_of_the_one_with_the_finding(client, respx_mock, monkeypatch):
    from tests.test_aliases import _alias_payload, _mock_alias_push
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    fw_a = await _create_host(client, "fw-a", "https://fw-a.test")
    fw_b = await _create_host(client, "fw-b", "https://fw-b.test")
    _mock_alias_push(respx_mock, "https://fw-a.test", "uuid-a")
    _mock_alias_push(respx_mock, "https://fw-b.test", "uuid-b")

    async def check_alias(db, alias, hosts, *, fresh=False):
        rows = [{"host_id": str(h.id), "host_name": h.name, "status": "ok", "risk": "blocks" if h.name == "fw-a" else "none",
                 "findings": [{"who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "sure": True}] if h.name == "fw-a" else []}
                for h in hosts]
        return {"risk": "blocks", "hosts": rows}
    monkeypatch.setattr(guard, "check_alias", check_alias)
    alias = (await client.post("/api/aliases", json=_alias_payload([fw_a["id"], fw_b["id"]], name="Two"))).json()
    token = (await client.get(f"/api/aliases/{alias['id']}/preview")).json()["token"]
    resp = await client.post(f"/api/aliases/{alias['id']}/deploy", json={"preview_token": token, "acknowledge_management_risk": True})
    assert resp.status_code == 200, resp.text
    events = [e for e in await _events(kind="alias", entity_id=alias["id"]) if e.host_name]
    assert {e.host_name for e in events} == {"fw-a", "fw-b"}
    assert all("management_ack" in e.details for e in events if e.host_name == "fw-a") and any(e.host_name == "fw-a" for e in events)
    assert not any("management_ack" in (e.details or {}) for e in events if e.host_name == "fw-b")


@pytest.mark.asyncio
async def test_a_move_stays_a_success_when_its_audit_entry_cannot_be_written(client, respx_mock, monkeypatch):
    from app.services import audit_service
    from tests.test_rule_order import Fw, _host
    Fw(respx_mock)
    host = await _host(client)

    async def check_move(db, host_, rule_uuid, before_uuid, *, fresh=False):
        return {"host_id": str(host_.id), "host_name": "fw-a", "status": "ok", "risk": "blocks",
                "findings": [{"who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "sure": True}]}

    monkeypatch.setattr(guard, "check_move", check_move)
    monkeypatch.setattr(audit_service, "persist", _persist_broken_after_the_request(audit_service.persist))
    resp = await client.post(f"/api/rule-order/hosts/{host['id']}/move", json={"rule_uuid": "delta", "before_uuid": "bravo", "acknowledge_management_risk": True})
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_the_reassert_stays_a_success_when_its_audit_entry_cannot_be_written(client, respx_mock, monkeypatch):
    from app.services import audit_service
    from tests.test_policy_hierarchy import _create_group
    _mock_fw(respx_mock)
    group = await _create_group(client, "Root")
    host = await _create_host(client, "fw-a", FW)

    async def targets(db, group_):
        async with SessionLocal() as s:
            return [(await s.get(OpnsenseHost, uuid.UUID(host["id"])), ["lan"])]

    async def check(db, targets_, *, fresh=False):
        return {"risk": "blocks", "hosts": [{"host_name": "fw-a", "risk": "blocks", "findings": [{"who": "opnexus", "port": 443, "interface": "lan", "verdict": "block", "sure": True}]}]}

    async def reassert(db, group_):
        return []

    monkeypatch.setattr("app.routers.policy_hierarchy.reassert_targets", targets)
    monkeypatch.setattr(guard, "check_reassert", check)
    monkeypatch.setattr("app.routers.policy_hierarchy.reassert_group_ordering", reassert)
    monkeypatch.setattr(audit_service, "persist", _persist_broken_after_the_request(audit_service.persist))
    resp = await client.post(f"/api/policy-hierarchy/groups/{group['id']}/reassert-ordering", params={"acknowledge_management_risk": "true"})
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_a_malformed_check_answer_never_blocks_an_acknowledged_write():
    from app.services import management_guard
    from app.services.audit_service import context
    token = context.set({"actor": "t", "id": "x", "action": "deploy"})
    try:
        for bad in ({"hosts": [{"host_name": "fw-a", "findings": []}]},                 # no "risk"
                    {"hosts": [{"risk": "blocks", "findings": [{"sure": True}]}]},       # no "host_name"
                    {"hosts": None}):
            async def answer(bad=bad):
                return bad
            assert await management_guard.checked(answer, True) == []
            assert "management_ack" not in context.get()
        # Without the acknowledgement the answer is still not swallowed.
        async def answer():
            return {"hosts": [{"host_name": "fw-a", "risk": "blocks", "findings": []}]}
        with pytest.raises(Exception) as caught:
            await management_guard.checked(answer, False)
        assert getattr(caught.value, "status_code", None) == 409
    finally:
        context.reset(token)
