"""The live comparison next to a deploy preview (live_state_service) and the refusal of a guarded ``set`` on a rule that was changed to IPv4+IPv6
by hand on the firewall.

The live rows have the shape read from OPNsense 26.7 (test-fw-4, 2026-12-29): the search answers the protocol in capitals ("TCP", "TCP/UDP"), an
alias keeps the order of its entries, and a ``setItem`` on the identifier of a deleted alias creates it again while a namesake is refused."""
import asyncio
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.alias_deployment import AliasDeployment
from app.models.guarded_change import GuardedChangeOperation
from app.models.host import OpnsenseHost
from app.models.host_variable import HostVariable
from app.models.rule_deployment import RuleDeployment
from app.services import live_state_service, opnsense_client
from app.services.guarded_change import rule_link
from app.services.rule_deploy_service import sweep_expired_deployments
from tests.test_guarded_change import FakePlugin, make_host, make_profile
from tests.test_guarded_change_rule_link import FW_UUID, make_rule
from tests.test_policy_hierarchy import _create_group, _create_host_in_group, _hrule_payload
from tests.test_rules import _create_host, _rule_payload


def _url(name):
    return f"https://{name}.test/api/firewall"


def _quiet(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


def _rows(route, rows):
    return route.mock(return_value=httpx.Response(200, json={"rows": rows, "total": len(rows)}))


def _rule_search(respx_mock, name, rows):
    return _rows(respx_mock.get(url__regex=rf"{_url(name)}/filter/searchRule.*"), rows)


def _alias_search(respx_mock, name, rows):
    return _rows(respx_mock.get(url__regex=rf"{_url(name)}/alias/searchItem.*"), rows)


def _live_rule(uuid_="r-1", **over):
    """What the search of the firewall answers for the rule of ``_rule_payload`` after OPNexus wrote it."""
    row = {"uuid": uuid_, "enabled": "1", "action": "pass", "quick": "1", "interface": "lan", "direction": "in", "ipprotocol": "inet",
           "protocol": "TCP", "source_net": "any", "source_port": "", "source_not": "0", "destination_net": "lan", "destination_port": "22",
           "destination_not": "0", "interfacenot": "0", "description": "Allow SSH", "log": "0", "categories": ""}
    row.update(over)
    return row


async def _deployed_rule(client, respx_mock, names=("fw1",), **payload):
    """A rule rolled out and confirmed on one firewall per name; the firewall gives it the UUID "r-1"."""
    _quiet(respx_mock)
    # a rule for more than one firewall: the deploy first compares interface names and aliases across them
    respx_mock.get(url__regex=r".*/alias/searchItem.*").mock(return_value=httpx.Response(200, json={"rows": [], "total": 0}))
    respx_mock.get(url__regex=r".*/filter/getRule$").mock(
        return_value=httpx.Response(200, json={"rule": {"interface": {"lan": {"value": "LAN", "selected": 0}}}}))
    hosts = [await _create_host(client, n, f"https://{n}.test") for n in names]
    rule_id = (await client.post("/api/rules", json=_rule_payload([h["id"] for h in hosts], **payload))).json()["id"]
    for n in names:
        respx_mock.post(f"{_url(n)}/filter/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "r-1"}))
        respx_mock.post(f"{_url(n)}/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    assert (await client.post(f"/api/rules/{rule_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/rules/{rule_id}/confirm")).status_code == 200
    return rule_id, hosts


def _writes(respx_mock):
    return [c.request.url.path for c in respx_mock.calls if c.request.method != "GET"]


async def _state(client, kind, id_):
    prefix = {"rule": "rules", "alias": "aliases", "hierarchy": "policy-hierarchy/rules"}[kind]
    resp = await client.get(f"/api/{prefix}/{id_}/live-state")
    assert resp.status_code == 200, resp.text
    return {h["host_name"]: h for h in resp.json()}


def _changes(host):
    return {c["field"]: (c["stored"], c["live"]) for c in host["changes"]}


@pytest.mark.asyncio
async def test_the_four_states_of_a_rule_and_nothing_is_written(client, respx_mock):
    rule_id, _ = await _deployed_rule(client, respx_mock, ("fw1", "fw2", "fw3", "fw4"))
    _rule_search(respx_mock, "fw1", [_live_rule()])      # "TCP" for "tcp" is no difference
    _rule_search(respx_mock, "fw2", [_live_rule(destination_port="2222", log="1")])
    _rule_search(respx_mock, "fw3", [_live_rule("another")])
    respx_mock.get(url__regex=rf"{_url('fw4')}/filter/searchRule.*").mock(side_effect=httpx.ConnectError("down"))
    preview = (await client.get(f"/api/rules/{rule_id}/preview")).json()
    before = len(_writes(respx_mock))

    state = await _state(client, "rule", rule_id)

    assert {n: h["state"] for n, h in state.items()} == {"fw1": "same", "fw2": "changed", "fw3": "missing", "fw4": "unreadable"}
    assert _changes(state["fw2"]) == {"destination_port": ("22", "2222"), "log": (False, True)}
    # the definition is what was rolled out: a roll-out would write nowhere, so there is nothing to take back
    assert all(h["writes"] is False and h["revert"] is None for h in state.values())
    assert len(_writes(respx_mock)) == before
    after = (await client.get(f"/api/rules/{rule_id}/preview")).json()
    assert after == preview and after["can_deploy"] is False


@pytest.mark.asyncio
async def test_a_rule_description_changed_by_hand_is_named(client, respx_mock):
    rule_id, _hosts = await _deployed_rule(client, respx_mock)
    _rule_search(respx_mock, "fw1", [_live_rule(description="typed by hand")])
    assert _changes((await _state(client, "rule", rule_id))["fw1"]) == {"description": ("Allow SSH", "typed by hand")}


@pytest.mark.asyncio
async def test_an_alias_description_changed_by_hand_is_named(client, respx_mock):
    alias_id = await _deployed_alias(client, respx_mock)
    _alias_search(respx_mock, "fw1", [_live_alias(description="typed by hand")])
    assert list(_changes((await _state(client, "alias", alias_id))["fw1"])) == ["description"]


@pytest.mark.asyncio
async def test_an_unchanged_definition_is_not_written_so_the_hand_change_stays(client, respx_mock):
    """What the hint says for ``writes`` False, held against the deploy itself."""
    rule_id, _ = await _deployed_rule(client, respx_mock)
    _rule_search(respx_mock, "fw1", [_live_rule(destination_port="2222")])
    assert (await _state(client, "rule", rule_id))["fw1"]["writes"] is False
    before = len(_writes(respx_mock))
    assert (await client.post(f"/api/rules/{rule_id}/deploy")).status_code == 200
    assert [p for p in _writes(respx_mock)[before:] if "setRule" in p or "addRule" in p] == []


@pytest.mark.asyncio
async def test_a_roll_out_overwrites_the_hand_change_and_the_revert_restores_the_opnexus_state(client, respx_mock):
    """What the hint says for ``writes`` True and ``revert`` opnexus, held against the deploy and the sweeper."""
    rule_id, _ = await _deployed_rule(client, respx_mock)
    _rule_search(respx_mock, "fw1", [_live_rule(destination_port="2222")])
    rule = next(r for r in (await client.get("/api/rules")).json() if r["id"] == rule_id)
    edited = _rule_payload(rule["target_host_ids"], destination_port="8022", expected_updated_at=rule["updated_at"])
    assert (await client.put(f"/api/rules/{rule_id}", json=edited)).status_code == 200

    state = (await _state(client, "rule", rule_id))["fw1"]
    assert (state["state"], state["writes"], state["revert"]) == ("changed", True, "opnexus")
    # compared with what was rolled out, not with the edited draft
    assert _changes(state) == {"destination_port": ("22", "2222")}

    set_route = respx_mock.post(f"{_url('fw1')}/filter/setRule/r-1").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    assert (await client.post(f"/api/rules/{rule_id}/deploy")).status_code == 200
    assert json.loads(set_route.calls.last.request.content)["rule"]["destination_port"] == "8022"
    async with SessionLocal() as db:
        dep = await db.scalar(select(RuleDeployment))
        dep.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()
        await sweep_expired_deployments(db)
    assert json.loads(set_route.calls.last.request.content)["rule"]["destination_port"] == "22"      # not the hand-made 2222


@pytest.mark.asyncio
async def test_settings_opnexus_never_sends_are_named_and_marked_as_kept(client, respx_mock):
    rule_id, _ = await _deployed_rule(client, respx_mock)
    _rule_search(respx_mock, "fw1", [_live_rule(source_not="1", quick="0")])
    state = (await _state(client, "rule", rule_id))["fw1"]
    assert state["state"] == "changed"
    assert {c["field"]: c["kept"] for c in state["changes"]} == {"source_not": True, "quick": False}


@pytest.mark.asyncio
async def test_an_open_roll_out_and_an_answer_without_a_list_are_not_reported_as_missing(client, respx_mock):
    rule_id, _ = await _deployed_rule(client, respx_mock)
    respx_mock.get(url__regex=rf"{_url('fw1')}/filter/searchRule.*").mock(return_value=httpx.Response(200, json={"status": "failed"}))
    assert (await _state(client, "rule", rule_id))["fw1"]["state"] == "unreadable"
    async with SessionLocal() as db:
        (await db.scalar(select(RuleDeployment))).status = "pending"
        await db.commit()
    assert (await _state(client, "rule", rule_id))["fw1"]["state"] == "not_compared"


@pytest.mark.asyncio
async def test_a_firewall_that_does_not_answer_in_time_is_unreadable(client, respx_mock, monkeypatch):
    rule_id, _ = await _deployed_rule(client, respx_mock)

    async def slow(host, **_):
        await asyncio.sleep(5)

    monkeypatch.setattr(live_state_service, "READ_TIMEOUT", 0.05)
    monkeypatch.setattr(opnsense_client, "search_rules", slow)
    assert (await _state(client, "rule", rule_id))["fw1"]["state"] == "unreadable"


@pytest.mark.asyncio
async def test_a_hierarchy_rule_is_compared_too(client, respx_mock):
    _quiet(respx_mock)
    respx_mock.get(url__regex=r".*/firewall/filter/searchRule.*").mock(return_value=httpx.Response(200, json={"rows": []}))
    group = await _create_group(client, "Root")
    await _create_host_in_group(client, "fw1", "https://fw1.test", group["id"])
    rule_id = (await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"]))).json()["id"]
    respx_mock.post(f"{_url('fw1')}/filter/addRule").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "r-1"}))
    respx_mock.post(f"{_url('fw1')}/filter/apply").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    assert (await client.post(f"/api/policy-hierarchy/rules/{rule_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/policy-hierarchy/rules/{rule_id}/confirm")).status_code == 200

    respx_mock.get(url__regex=r".*/firewall/filter/searchRule.*").mock(return_value=httpx.Response(200, json={"rows": [_live_rule()]}))
    assert (await _state(client, "hierarchy", rule_id))["fw1"]["state"] == "same"
    respx_mock.get(url__regex=r".*/firewall/filter/searchRule.*").mock(return_value=httpx.Response(200, json={"rows": [_live_rule(action="block")]}))
    state = (await _state(client, "hierarchy", rule_id))["fw1"]
    assert _changes(state) == {"action": ("pass", "block")} and state["writes"] is False


# ── aliases ──────────────────────────────────────────────────────────────────

def _live_alias(name="web", uuid_="a-1", **over):
    row = {"uuid": uuid_, "enabled": "1", "name": name, "type": "host", "content": "10.0.0.1\n10.0.0.2", "description": "web servers",
           "proto": "", "updatefreq": "", "categories": ""}
    row.update(over)
    return row


async def _deployed_alias(client, respx_mock, variables=None, cluster=None, **over):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", "https://fw1.test")
    async with SessionLocal() as db:
        for key, value in (variables or {}).items():
            db.add(HostVariable(host_id=uuid.UUID(host["id"]), name=key, value=value))
        if cluster:
            (await db.get(OpnsenseHost, uuid.UUID(host["id"]))).cluster_name = cluster
        await db.commit()
    payload = {"name": "web", "type": "host", "content": "10.0.0.1\n10.0.0.2", "description": "web servers", "target_host_ids": [host["id"]], **over}
    created = await client.post("/api/aliases", json=payload)
    assert created.status_code == 201, created.text
    alias_id = created.json()["id"]
    _alias_search(respx_mock, "fw1", [])
    respx_mock.post(f"{_url('fw1')}/alias/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "a-1"}))
    respx_mock.post(f"{_url('fw1')}/alias/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/aliases/{alias_id}/confirm")).status_code == 200
    return alias_id


@pytest.mark.asyncio
async def test_alias_states_and_the_order_of_the_entries(client, respx_mock):
    alias_id = await _deployed_alias(client, respx_mock)
    _alias_search(respx_mock, "fw1", [_live_alias(content="10.0.0.2\n10.0.0.1")])
    preview = (await client.get(f"/api/aliases/{alias_id}/preview")).json()
    before = len(_writes(respx_mock))
    assert (await _state(client, "alias", alias_id))["fw1"]["state"] == "same"

    _alias_search(respx_mock, "fw1", [_live_alias(content="10.0.0.1\n10.0.0.9")])
    state = (await _state(client, "alias", alias_id))["fw1"]
    assert (state["state"], state["writes"]) == ("changed", False)
    assert _changes(state) == {"content": ("10.0.0.1\n10.0.0.2", "10.0.0.1\n10.0.0.9")}

    _alias_search(respx_mock, "fw1", [])
    assert (await _state(client, "alias", alias_id))["fw1"]["state"] == "missing"
    _alias_search(respx_mock, "fw1", [_live_alias(uuid_="made-by-hand")])
    assert (await _state(client, "alias", alias_id))["fw1"]["state"] == "replaced"
    respx_mock.get(url__regex=rf"{_url('fw1')}/alias/searchItem.*").mock(return_value=httpx.Response(500, json={"errorMessage": "boom"}))
    assert (await _state(client, "alias", alias_id))["fw1"]["state"] == "unreadable"

    assert len(_writes(respx_mock)) == before
    assert (await client.get(f"/api/aliases/{alias_id}/preview")).json() == preview


@pytest.mark.asyncio
async def test_the_access_data_of_a_url_alias_is_masked(client, respx_mock):
    secret, other = "https://example.org/list?token=SECRET-ONE", "https://example.org/list?token=SECRET-TWO"
    alias_id = await _deployed_alias(client, respx_mock, type="urltable", content=secret)
    _alias_search(respx_mock, "fw1", [_live_alias(type="urltable", content=secret, updatefreq="1")])
    assert (await _state(client, "alias", alias_id))["fw1"]["state"] == "same"
    _alias_search(respx_mock, "fw1", [_live_alias(type="urltable", content=other, updatefreq="1")])
    resp = await client.get(f"/api/aliases/{alias_id}/live-state")
    assert resp.json()[0]["state"] == "changed"      # also when only the masked part differs
    assert "SECRET" not in resp.text


@pytest.mark.asyncio
async def test_a_geoip_alias_reads_as_unchanged(client, respx_mock):
    respx_mock.get(f"{_url('fw1')}/alias/getGeoIP").mock(return_value=httpx.Response(200, json={"alias": {"geoip": {
        "url": "https://example.org/geo", "address_count": "1", "file_count": "1", "timestamp": "2026-12-27T00:00:00"}}}))
    alias_id = await _deployed_alias(client, respx_mock, type="geoip", content="DE\nAT")
    _alias_search(respx_mock, "fw1", [_live_alias(type="geoip", content="DE\nAT", proto="IPv4,IPv6")])
    assert (await _state(client, "alias", alias_id))["fw1"]["state"] == "same"
    _alias_search(respx_mock, "fw1", [_live_alias(type="geoip", content="DE\nAT", proto="IPv4")])
    assert _changes((await _state(client, "alias", alias_id))["fw1"]) == {"proto": ("IPv4,IPv6", "IPv4")}


@pytest.mark.asyncio
async def test_a_variable_alias_is_written_back_and_the_revert_restores_the_firewall(client, respx_mock):
    """The one case where an unchanged definition is written (``_plan_host``), and the way back is the hand-made state."""
    alias_id = await _deployed_alias(client, respx_mock, variables={"SITE_NET": "10.0.0.1"}, content="{{SITE_NET}}\n10.0.0.2")
    _alias_search(respx_mock, "fw1", [_live_alias(content="10.0.0.7")])
    state = (await _state(client, "alias", alias_id))["fw1"]
    assert (state["state"], state["writes"], state["revert"]) == ("changed", True, "firewall")
    _alias_search(respx_mock, "fw1", [])
    state = (await _state(client, "alias", alias_id))["fw1"]
    assert (state["state"], state["writes"], state["revert"]) == ("missing", True, "delete")
    _alias_search(respx_mock, "fw1", [_live_alias()])
    assert (await _state(client, "alias", alias_id))["fw1"]["writes"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("cluster,revert", [(None, "opnexus"), ("pair", "delete")])
async def test_what_the_revert_does_for_a_vanished_alias_depends_on_the_cluster(client, respx_mock, cluster, revert):
    alias_id = await _deployed_alias(client, respx_mock, cluster=cluster)
    alias = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == alias_id)
    edit = {"name": "web", "type": "host", "content": "10.0.0.3", "description": "web servers", "target_host_ids": alias["target_host_ids"],
            "expected_updated_at": alias["updated_at"]}
    assert (await client.put(f"/api/aliases/{alias_id}", json=edit)).status_code == 200
    _alias_search(respx_mock, "fw1", [])
    state = (await _state(client, "alias", alias_id))["fw1"]
    assert (state["state"], state["writes"], state["revert"]) == ("missing", True, revert)
    set_route = respx_mock.post(f"{_url('fw1')}/alias/setItem/a-1").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    async with SessionLocal() as db:
        previous = (await db.scalar(select(AliasDeployment))).previous_payload
    assert (previous is None) == (revert == "delete")
    assert set_route.called == (revert == "opnexus")


# ── guarded start: a rule that is IPv4+IPv6 on the firewall ──────────────────

def _guard_rows(respx_mock, ipprotocol, name="fw1", uuid_=FW_UUID):
    return _rule_search(respx_mock, name, [{"uuid": uuid_, "ipprotocol": ipprotocol}])


async def _guarded_setup(client, respx_mock):
    fw = FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    async with SessionLocal() as db:
        db.add(RuleDeployment(rule_id=rule.id, host_id=host.id, status="success", opnsense_rule_uuid=FW_UUID,
                              last_payload={"action": "block", "ipprotocol": "inet"}))
        await db.commit()
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()["change"]
    assert change["op"] == "set"
    return fw, host, {"profile_id": str(profile.id), "change": change, "source_rule_id": str(rule.id)}


@pytest.mark.asyncio
async def test_a_rule_changed_by_hand_to_both_families_is_refused(client, respx_mock):
    fw, host, body = await _guarded_setup(client, respx_mock)
    _guard_rows(respx_mock, "inet46")
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json=body)
    assert started.status_code == 422 and rule_link.HYBRID_TEXT in started.text
    rollout = await client.post("/api/guarded-change/rollouts", json={"steps": [body]})
    assert rollout.status_code == 422 and rule_link.HYBRID_TEXT in rollout.text
    assert "arm" not in fw.calls and "apply" not in fw.calls


@pytest.mark.asyncio
async def test_an_ipv4_rule_on_the_firewall_starts_and_a_repeated_request_needs_no_read(client, respx_mock):
    fw, host, body = await _guarded_setup(client, respx_mock)
    search = _guard_rows(respx_mock, "inet")
    body["request_key"] = "key-live-1"
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json=body)
    assert started.status_code == 200, started.text
    assert search.called
    respx_mock.get(url__regex=rf"{_url('fw1')}/filter/searchRule.*").mock(side_effect=httpx.ConnectError("down"))
    again = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json=body)
    assert again.status_code == 200 and again.json()["id"] == started.json()["id"]


@pytest.mark.asyncio
async def test_an_unreadable_firewall_refuses_the_guarded_start(client, respx_mock):
    fw, host, body = await _guarded_setup(client, respx_mock)
    respx_mock.get(url__regex=rf"{_url('fw1')}/filter/searchRule.*").mock(side_effect=httpx.ConnectError("down"))
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json=body)
    assert started.status_code == 502 and started.json()["detail"]["code"] == "GUARDED_CHANGE_FIREWALL_ERROR", started.text
    assert "arm" not in fw.calls


@pytest.mark.asyncio
@pytest.mark.parametrize("ipprotocol,status", [("inet46", 422), ("inet", 200)])
async def test_a_direct_set_of_a_rule_reads_it_first(client, respx_mock, ipprotocol, status):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    other = "99999999-2222-3333-4444-555555555555"
    search = _guard_rows(respx_mock, ipprotocol, uuid_=other)
    change = {"op": "set", "uuid": other, "rule": {"destination_port": "443"}}
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations", json={"profile_id": str(profile.id), "change": change})
    assert started.status_code == status, started.text
    assert search.called
    step = await client.post("/api/guarded-change/rollouts", json={"steps": [{"profile_id": str(profile.id), "change": change}]})
    if status == 422:
        assert rule_link.HYBRID_TEXT in started.text and rule_link.HYBRID_TEXT in step.text


# ── more than "changed by hand": HA sync, an open Guarded Change, another object under the name, slow and odd firewalls ──

async def _set_cluster(hosts, name="pair"):
    async with SessionLocal() as db:
        for host in hosts:
            (await db.get(OpnsenseHost, uuid.UUID(host["id"]))).cluster_name = name
        await db.commit()


@pytest.mark.asyncio
async def test_the_copy_of_the_partner_after_an_ha_sync_is_not_reported_as_missing(client, respx_mock):
    rule_id, hosts = await _deployed_rule(client, respx_mock, ("fw1", "fw2"))
    await _set_cluster(hosts)
    async with SessionLocal() as db:
        (await db.scalar(select(RuleDeployment).where(RuleDeployment.host_id == uuid.UUID(hosts[1]["id"])))).opnsense_rule_uuid = "r-2"
        await db.commit()
    _rule_search(respx_mock, "fw1", [_live_rule("r-1")])
    _rule_search(respx_mock, "fw2", [_live_rule("r-1", destination_port="2222")])
    state = await _state(client, "rule", rule_id)
    assert (state["fw1"]["state"], state["fw2"]["state"]) == ("same", "synced")
    assert _changes(state["fw2"]) == {"destination_port": ("22", "2222")}
    _rule_search(respx_mock, "fw2", [_live_rule("unrelated")])
    assert (await _state(client, "rule", rule_id))["fw2"]["state"] == "missing"


@pytest.mark.asyncio
async def test_an_open_guarded_change_is_not_reported_as_a_change_by_hand(client, respx_mock):
    rule_id, hosts = await _deployed_rule(client, respx_mock)
    _rule_search(respx_mock, "fw1", [_live_rule(description="Allow SSH [gc:0123abcd]")])
    state = (await _state(client, "rule", rule_id))["fw1"]
    assert (state["state"], state["changes"], state["locked"]) == ("guarded", [], False)
    async with SessionLocal() as db:
        db.add(GuardedChangeOperation(host_id=uuid.UUID(hosts[0]["id"]), host_name="fw1", profile={}, change={}, holds_lock=True))
        await db.commit()
    for rows in ([_live_rule(destination_port="2222")], []):
        _rule_search(respx_mock, "fw1", rows)
        state = (await _state(client, "rule", rule_id))["fw1"]
        assert (state["state"], state["locked"]) == ("guarded", True)
    _rule_search(respx_mock, "fw1", [_live_rule()])
    assert (await _state(client, "rule", rule_id))["fw1"]["state"] == "same"


@pytest.mark.asyncio
async def test_a_variable_alias_recreated_by_hand_is_replaced_unless_the_roll_out_writes_it_back(client, respx_mock):
    alias_id = await _deployed_alias(client, respx_mock, variables={"NET": "10.0.0.5"}, content="{{NET}}")
    _alias_search(respx_mock, "fw1", [_live_alias(uuid_="made-by-hand", content="10.0.0.7")])
    state = (await _state(client, "alias", alias_id))["fw1"]           # unchanged: written over the namesake, by name
    assert (state["state"], state["writes"], state["revert"]) == ("changed", True, "firewall")
    alias = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == alias_id)
    edit = {"name": "web", "type": "host", "content": "{{NET}}\n10.0.0.9", "description": "web servers", "target_host_ids": alias["target_host_ids"],
            "expected_updated_at": alias["updated_at"]}
    assert (await client.put(f"/api/aliases/{alias_id}", json=edit)).status_code == 200
    state = (await _state(client, "alias", alias_id))["fw1"]           # changed definition: the old identifier is written, the name is taken
    assert (state["state"], state["writes"]) == ("replaced", True)


@pytest.mark.asyncio
async def test_in_a_cluster_only_the_partners_copy_is_no_replacement(client, respx_mock):
    alias_id = await _deployed_alias(client, respx_mock)
    fw1 = next(h for h in (await client.get("/api/hosts")).json() if h["name"] == "fw1")
    fw2 = await _create_host(client, "fw2", "https://fw2.test")
    await _set_cluster([fw1, fw2])
    alias = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == alias_id)
    edit = {"name": "web", "type": "host", "content": "10.0.0.1\n10.0.0.2", "description": "web servers",
            "target_host_ids": [fw1["id"], fw2["id"]], "expected_updated_at": alias["updated_at"]}
    assert (await client.put(f"/api/aliases/{alias_id}", json=edit)).status_code == 200
    _alias_search(respx_mock, "fw1", [_live_alias()])
    _alias_search(respx_mock, "fw2", [])
    respx_mock.post(f"{_url('fw2')}/alias/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "a-2"}))
    respx_mock.post(f"{_url('fw2')}/alias/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/aliases/{alias_id}/confirm")).status_code == 200
    _alias_search(respx_mock, "fw2", [_live_alias(uuid_="a-1")])       # what the HA sync leaves on the second node
    assert (await _state(client, "alias", alias_id))["fw2"]["state"] == "same"
    _alias_search(respx_mock, "fw2", [_live_alias(uuid_="made-by-hand")])
    assert (await _state(client, "alias", alias_id))["fw2"]["state"] == "replaced"


@pytest.mark.asyncio
async def test_the_whole_call_has_a_deadline_and_an_odd_firewall_does_not_break_it(client, respx_mock, monkeypatch):
    rule_id, _ = await _deployed_rule(client, respx_mock, ("fw1", "fw2"))

    async def odd(host, **_):
        if host.name == "fw2":
            raise RuntimeError("unexpected")
        return {"rows": [_live_rule()]}

    monkeypatch.setattr(opnsense_client, "search_rules", odd)
    state = await _state(client, "rule", rule_id)
    assert (state["fw1"]["state"], state["fw2"]["state"]) == ("same", "unreadable")

    async def slow(host, **_):
        if host.name == "fw2":
            await asyncio.sleep(30)
        return {"rows": [_live_rule()]}

    monkeypatch.setattr(opnsense_client, "search_rules", slow)
    monkeypatch.setattr(live_state_service, "READ_TIMEOUT", 60)
    monkeypatch.setattr(live_state_service, "OVERALL_TIMEOUT", 0.2)
    state = await asyncio.wait_for(_state(client, "rule", rule_id), 10)
    assert (state["fw1"]["state"], state["fw2"]["state"]) == ("same", "unreadable")


# ── guarded rollout: repeated request, step limit, one read per firewall ─────

@pytest.mark.asyncio
async def test_a_repeated_rollout_is_answered_while_the_firewall_is_unreadable(client, respx_mock):
    _fw, _host, body = await _guarded_setup(client, respx_mock)
    _guard_rows(respx_mock, "inet")
    request = {"name": "r", "steps": [body], "request_key": "roll-live-1"}
    first = await client.post("/api/guarded-change/rollouts", json=request)
    assert first.status_code == 200, first.text
    respx_mock.get(url__regex=rf"{_url('fw1')}/filter/searchRule.*").mock(side_effect=httpx.ConnectError("down"))
    again = await client.post("/api/guarded-change/rollouts", json=request)
    assert again.status_code == 200, again.text
    assert again.json()["id"] == first.json()["id"]


@pytest.mark.asyncio
async def test_a_rollout_reads_each_firewall_once_and_not_at_all_beyond_the_step_limit(client, respx_mock):
    FakePlugin(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    uuids = ["99999999-2222-3333-4444-555555555555", "99999999-2222-3333-4444-666666666666"]
    search = _rule_search(respx_mock, "fw1", [{"uuid": u, "ipprotocol": "inet"} for u in uuids])
    steps = [{"profile_id": str(profile.id), "change": {"op": "set", "uuid": u, "rule": {"destination_port": "443"}}} for u in uuids]
    too_many = await client.post("/api/guarded-change/rollouts", json={"steps": steps * 11})
    assert too_many.status_code == 422 and "1 bis 20" in too_many.text, too_many.text
    assert search.call_count == 0
    started = await client.post("/api/guarded-change/rollouts", json={"steps": steps})
    assert started.status_code == 200, started.text
    assert search.call_count == 1
