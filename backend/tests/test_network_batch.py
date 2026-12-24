"""Batch change of DNS/DHCP objects of one firewall (1.44 Phase 2, P2-06): validation, preview, execute, taking back, the alarm, the permissions.

The firewall is the small stateful mock of tests/network_batch_support.py. Nothing here talks to a real firewall; every address and name is an
example (192.0.2.x, 198.51.100.x, example.test, 00:00:5e:00:53:xx).
"""
import asyncio
import json

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.schemas.network_batch import NetworkBatchItem, NetworkBatchRequest
from app.services import network_batch_service as svc
from app.services.opnsense_client import NETWORK_ITEM_APIS
from tests.network_batch_support import FakeFirewall, lost_answer, refuse
from tests.test_network import _host, _mock
from tests.test_network_changes import MGMT, _unbound_status, opnexus_seen  # noqa: F401 - the fixture is used implicitly

NAMED_BASE = "https://fw-b17.example.test"


@pytest.fixture(autouse=True)
def no_throttle(monkeypatch):
    monkeypatch.setattr(svc, "PREVIEW_INTERVAL", 0)
    monkeypatch.setattr(svc, "MISMATCH_INTERVAL", 0)
    svc._display_cache.clear()
    svc._mismatch_at.clear()


# ── helpers ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _env(client, respx_mock, name, base=MGMT):
    host_id = await _host(client, respx_mock, base=base, name=name)
    fw = FakeFirewall(respx_mock, base)         # first: its routes win over the fixed answers of `_mock` for the eight kinds
    _mock(respx_mock, base=base)
    _unbound_status(respx_mock, base)
    return host_id, fw


def dns(n: int, **extra) -> dict:
    return {"kind": "dns_host", "action": "add", "fields": {"hostname": f"host-{n}", "domain": "example.test", "rr": "A", "server": f"192.0.2.{n}", **extra}}


def dns_named(n: int) -> dict:
    """A host override that answers the NAME of the firewall NAMED_BASE (a change that hits it asks for `hostname_dns`, P25)."""
    return {"kind": "dns_host", "action": "add", "fields": {"hostname": "fw-b17", "domain": "example.test", "rr": "A", "server": f"192.0.2.{n}"}}


def subnet(net: str = "192.0.2.0/24", pools: str = "192.0.2.100-192.0.2.150", **extra) -> dict:
    return {"kind": "kea_subnet", "action": "add", "fields": {"subnet": net, "pools": pools, **extra}}


def reservation(ref, n: int = 50, mac: str | None = None, **extra) -> dict:
    return {"kind": "kea_reservation", "action": "add",
            "fields": {"subnet": ref if isinstance(ref, str) else f"$ref:{ref}", "ip_address": f"192.0.2.{n}",
                       "hw_address": mac or f"00:00:5e:00:53:{n:02d}", "description": f"printer {n}", **extra}}


def dhcp_host(n: int, **extra) -> dict:
    return {"kind": "dhcp_host", "action": "add", "fields": {"host": f"dh-{n}", "domain": "example.test", "ip": f"192.0.2.{n}", "hwaddr": f"00:00:5e:00:53:{n:02d}", **extra}}


def change(kind: str, action: str, uuid: str, **fields) -> dict:
    return {"kind": kind, "action": action, "uuid": uuid, "fields": fields}


async def _preview(client, host_id, items, **extra):
    return await client.post(f"/api/hosts/{host_id}/network/batches/preview", json={"items": items, **extra})


async def _run(client, host_id, items, token, ack=False, risks=None, **extra):
    body = {"items": items, "preview_token": token, "acknowledge": ack, **extra}
    if risks is not None:
        body["acknowledged_risks"] = risks
    return await client.post(f"/api/hosts/{host_id}/network/batches", json=body)


async def _plan(client, host_id, items, **extra) -> dict:
    resp = await _preview(client, host_id, items, **extra)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _events(host_id, kind="network_batch"):
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.kind == kind).order_by(AuditEvent.created_at))).all())


def _req(*items: dict) -> NetworkBatchRequest:
    return NetworkBatchRequest(items=[NetworkBatchItem(**i) for i in items])


def _reason(call, *items) -> dict:
    with pytest.raises(HTTPException) as caught:
        call(_req(*items))
    assert caught.value.status_code == 422 and caught.value.detail["code"] == "NETWORK_BATCH_INVALID"
    return caught.value.detail["params"]


def _codes(entries) -> list[str]:
    return [e["code"] for e in entries]


# ── validation: what needs no read from the firewall ────────────────────────────────────────────────────────────────────────────

def test_the_request_is_checked_row_by_row_with_the_row_and_the_reason():
    validate = svc.validate_request
    assert _reason(validate)["reason"] == "empty"
    assert _reason(validate, {"kind": "vlan", "action": "add", "fields": {}}) == {"reason": "kind_not_allowed", "index": 0, "kind": "vlan"}
    assert _reason(validate, dns(1), {**dns(2), "uuid": "ffffffff-0000-4000-8000-000000000001"}) == {"reason": "uuid_on_add", "index": 1}
    assert _reason(validate, dns(1), {"kind": "dns_host", "action": "set", "fields": {}}) == {"reason": "uuid_missing", "index": 1}
    assert _reason(validate, change("dns_host", "set", "ffffffff-0000-4000-8000-000000000002", server="192.0.2.9"), change("dns_host", "del", "ffffffff-0000-4000-8000-000000000002")) == {"reason": "duplicate_target", "index": 1, "other": 0}
    # a forward and a DoT row of ONE node are two changes of one object, whatever the kind says
    assert _reason(validate, change("dns_forward", "set", "ffffffff-0000-4000-8000-000000000003", server="192.0.2.9"), change("dns_dot", "set", "ffffffff-0000-4000-8000-000000000003", server="192.0.2.8"))["reason"] == "duplicate_target"


@pytest.mark.parametrize("value,items,expected", [
    ("$ref:1", [reservation(0), subnet()], {"reason": "ref_forward", "index": 0, "field": "subnet", "target": 1}),
    ("$ref:0", [reservation(0)], {"reason": "ref_forward", "index": 0, "field": "subnet", "target": 0}),
    ("$ref:abc", [subnet(), reservation(0)], {"reason": "ref_syntax", "index": 1, "field": "subnet"}),
    ("$ref:00", [subnet(), reservation(0)], {"reason": "ref_syntax", "index": 1, "field": "subnet"}),
    ("$other", [subnet(), reservation(0)], {"reason": "ref_syntax", "index": 1, "field": "subnet"}),
    ("$ref:0", [change("kea_subnet", "set", "ffffffff-0000-4000-8000-000000000005", pools="192.0.2.100-192.0.2.120"), reservation(0)], {"reason": "ref_not_add", "index": 1, "field": "subnet", "target": 0}),
    ("$ref:0", [dns(1), reservation(0)], {"reason": "ref_kind", "index": 1, "field": "subnet", "target": 0}),
])
def test_a_reference_must_point_backwards_to_an_added_subnet(value, items, expected):
    # (the first row of each case is the one that gives the reference its value: `reservation(0)` is built with "$ref:0" and patched here)
    items = [dict(i, fields=dict(i["fields"])) for i in items]
    for item in items:
        if item["kind"] == "kea_reservation" and item["action"] == "add":
            item["fields"]["subnet"] = value
    assert _reason(svc.validate_request, *items) == expected


def test_a_reference_in_a_delete_row_or_to_a_deleted_subnet_is_refused():
    assert _reason(svc.validate_request, subnet(), {"kind": "kea_reservation", "action": "del", "uuid": "bbbbbbbb-0000-4000-8000-000000000001", "fields": {"subnet": "$ref:0"}})["reason"] == "ref_field"
    refused = _reason(svc.validate_request, change("kea_subnet", "del", "ffffffff-0000-4000-8000-000000000004"), reservation("ffffffff-0000-4000-8000-000000000004"))
    assert refused == {"reason": "ref_deleted", "index": 1, "field": "subnet", "target": 0}


def test_the_reference_syntax_is_literal_in_every_other_field():
    # only (kea_reservation, subnet) is resolved; the same text elsewhere is a value like any other (it is the firewall's to judge)
    svc.validate_request(_req({"kind": "dns_host", "action": "add", "fields": {"hostname": "$ref:5", "domain": "example.test"}}, subnet()))
    assert svc.ref_of("dns_host", {"hostname": "$ref:0"}) is None and svc.ref_of("kea_reservation", {"description": "$ref:0"}) is None
    assert svc.ref_of("kea_reservation", {"subnet": "$ref:12"}) == ("subnet", 12)


NOT_BATCHABLE = sorted(set(NETWORK_ITEM_APIS) - svc.BATCH_KINDS)


@pytest.mark.parametrize("kind", NOT_BATCHABLE)
def test_only_the_listed_kinds_may_be_batched(kind):
    assert _reason(svc.validate_request, {"kind": kind, "action": "add", "fields": {}})["reason"] == "kind_not_allowed"


def test_the_batch_kinds_are_an_explicit_list_of_nine_tables_and_four_settings_without_secrets():
    assert svc.BATCH_TABLE_KINDS == {"dns_host", "dns_forward", "dns_dot", "dhcp_host", "dhcp_range", "kea_subnet", "kea_reservation", "kea_option", "kea_peer"}      # P2-20 kea_option, 1.45 K2 kea_peer
    assert svc.BATCH_SETTINGS_KINDS == {"kea_settings", "kea_ctrl_agent", "unbound_settings", "dnsmasq_settings"}                                                       # 1.45 K2, 1.46 K5
    assert svc.BATCH_KINDS == svc.BATCH_TABLE_KINDS | svc.BATCH_SETTINGS_KINDS and len(svc.BATCH_KINDS) == 13
    from app.services import network_change_service as ncs
    assert not any(ncs.SECRET_FIELDS.get(kind) or ncs.SENSITIVE_FIELDS.get(kind) for kind in svc.BATCH_KINDS)


@pytest.mark.asyncio
async def test_the_limit_is_100_rows_and_a_bigger_body_is_refused_with_its_own_reason(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b01")
    ok = [dns(n) for n in range(1, 101)]
    svc.validate_request(_req(*ok))
    resp = await _preview(client, host_id, ok + [dns(101)])
    assert resp.status_code == 422 and resp.json()["detail"]["params"] == {"reason": "too_many", "limit": 100}
    huge = [{"kind": "dns_host", "action": "add", "fields": {"description": "x" * 5000, "hostname": f"h{i}"}} for i in range(40)]
    resp = await _preview(client, host_id, huge)
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["reason"] == "too_large"
    assert fw.log == [], "a request that is wrong costs no read of the firewall"
    assert (await _preview(client, host_id, [dns(1)], source="x")).status_code == 422
    assert (await _preview(client, host_id, [{**dns(1), "unknown": 1}])).status_code == 422


@pytest.mark.asyncio
async def test_a_batch_of_100_rows_is_one_read_of_the_shared_context(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b02")
    plan = await _plan(client, host_id, [dns(n) for n in range(1, 101)])
    assert plan["counts"] == {"rows": 100, "new": 100, "change": 0, "same": 0, "error": 0, "writes": 100} and plan["can_execute"] is True
    reads = [c for c in respx_mock.calls if "interfacesInfo" in str(c.request.url) or "service/status" in str(c.request.url)]
    assert len(reads) <= 2, f"the inventory and the apply right are read once per preview, not once per row ({len(reads)} reads)"
    assert len(respx_mock.calls) < 40


@pytest.mark.asyncio
async def test_a_batch_of_deletes_reads_the_blank_form_of_a_kind_once(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b02b")
    for n in range(1, 9):
        fw.seed("dns_host", f"dddddddd-0000-4000-8000-{n:012d}", hostname=f"host-{n}", domain="example.test", rr="A", server=f"192.0.2.{n}", enabled="1")
    plan = await _plan(client, host_id, [change("dns_host", "del", f"dddddddd-0000-4000-8000-{n:012d}") for n in range(1, 9)])
    assert plan["counts"]["rows"] == 8
    blank = [e for e in fw.log if e[0] == "get" and e[2] in (None, "")]
    assert len(blank) == 1, f"the blank form of a kind is read once per preview, not once per deleted row ({len(blank)} reads)"


# ── preview ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_preview_writes_nothing_and_shows_every_row_in_order(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b03")
    items = [subnet(), reservation(0), dns(7), dhcp_host(9)]
    plan = await _plan(client, host_id, items, source="csv", label="import 1")
    assert [r["verdict"] for r in plan["rows"]] == ["new"] * 4 and plan["can_execute"] is True and len(plan["token"]) == 64
    assert plan["rows"][1]["ref"] == {"field": "subnet", "index": 0}
    assert plan["services"] == ["unbound", "dnsmasq", "kea"] and plan["budget_s"] == 270 and plan["revisions_max"] == 8
    assert fw.writes == [] and fw.backups == 0 and not [c for c in respx_mock.calls if c.request.method == "POST" and "/api/hosts" not in str(c.request.url)]
    assert await _events(host_id) == [] and await _events(host_id, "network") == []


@pytest.mark.asyncio
async def test_a_row_the_firewall_would_refuse_is_an_error_row_and_the_batch_has_no_token(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b04")
    bad = {"kind": "kea_reservation", "action": "add", "fields": {"subnet": "$ref:0", "ip_address": "10.9.9.9", "hw_address": "00:00:5e:00:53:01"}}
    plan = await _plan(client, host_id, [subnet(), bad, dns(3)])
    assert plan["token"] is None and plan["can_execute"] is False
    assert [r["verdict"] for r in plan["rows"]] == ["new", "error", "new"], "the other rows are still judged"
    assert plan["rows"][1]["error"]["code"] == "KEA_IP_OUTSIDE_SUBNET" and plan["counts"]["error"] == 1
    # a row that points to a row with an error is an error too, never a write against a subnet that is not there
    plan = await _plan(client, host_id, [subnet("192.0.2.0/24", "198.51.100.5-198.51.100.9"), reservation(0)])
    assert [r["verdict"] for r in plan["rows"]] == ["error", "error"] and plan["rows"][1]["error"] == {"code": "ref_target_error", "params": {"index": 0}}


@pytest.mark.asyncio
async def test_the_token_is_ordered_and_bound_to_the_uuid_sets_of_the_added_kinds(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b05")
    a, b = dns(1), dns(2)
    first = (await _plan(client, host_id, [a, b]))["token"]
    assert (await _plan(client, host_id, [a, b]))["token"] == first, "the same batch gives the same token"
    assert (await _plan(client, host_id, [b, a]))["token"] != first, "the order is part of it: it is the order of the writes"
    assert (await _plan(client, host_id, [a, b], label="other name", source="csv"))["token"] == first, "label and source decide nothing"
    fw.seed("dns_host", "eeeeeeee-0000-4000-8000-000000000002", hostname="late", domain="example.test", rr="A", server="192.0.2.99")
    assert (await _plan(client, host_id, [a, b]))["token"] != first, "an object that appeared since changes what an add leads to"
    assert (await _plan(client, host_id, [change("dns_host", "set", "eeeeeeee-0000-4000-8000-000000000002", server="192.0.2.98")]))["token"] is not None


@pytest.mark.asyncio
async def test_the_token_does_not_cover_the_risks(client, respx_mock, opnexus_seen):
    host_id, fw = await _env(client, respx_mock, "fw-b06")
    items = [dhcp_host(50)]
    calm = await _plan(client, host_id, items)
    assert calm["risks"] == [] and calm["requires_acknowledgement"] is False
    opnexus_seen["address"] = "192.0.2.50"       # now the reservation is OPNexus's own address
    risky = await _plan(client, host_id, items)
    assert "dhcp_opnexus_address" in _codes(risky["risks"]) and risky["requires_acknowledgement"] is True
    assert risky["token"] == calm["token"], "the same rows give the same token whatever risks the firewall shows"


@pytest.mark.asyncio
async def test_rows_that_hit_each_other_are_blocked_on_the_row(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b07")
    fw.seed("kea_subnet", "cccccccc-0000-4000-8000-000000000099", subnet="198.51.100.0/24", pools="198.51.100.10-198.51.100.20")
    fw.seed("kea_reservation", "bbbbbbbb-0000-4000-8000-000000000099", subnet="cccccccc-0000-4000-8000-000000000099", ip_address="198.51.100.30", hw_address="00:00:5e:00:53:30", description="live")
    plan = await _plan(client, host_id, [subnet(), reservation(0, 50), reservation(0, 50, mac="00:00:5e:00:53:51")])
    assert _codes(plan["blocks"]) == ["batch_duplicate_reservation"] and plan["blocks"][0]["rows"] == [1, 2] and plan["can_execute"] is False
    plan = await _plan(client, host_id, [subnet(), reservation(0, 60, mac="00:00:5e:00:53:61"), reservation(0, 61, mac="00:00:5e:00:53:61")])
    assert _codes(plan["blocks"]) == ["batch_duplicate_reservation"], "the same hardware address twice in one subnet"
    plan = await _plan(client, host_id, [{**reservation("cccccccc-0000-4000-8000-000000000099", 30, mac="00:00:5e:00:53:62"), "fields": {**reservation("cccccccc-0000-4000-8000-000000000099", 30)["fields"], "subnet": "cccccccc-0000-4000-8000-000000000099", "ip_address": "198.51.100.30", "hw_address": "00:00:5e:00:53:62"}}])
    assert _codes(plan["blocks"]) == ["batch_duplicate_reservation"], "an address the firewall already reserves"
    plan = await _plan(client, host_id, [subnet("198.51.100.0/24", "198.51.100.40-198.51.100.50")])
    assert _codes(plan["blocks"]) == ["batch_duplicate_subnet"]
    plan = await _plan(client, host_id, [subnet(), subnet("192.0.2.0/24", "192.0.2.120-192.0.2.130")])
    assert _codes(plan["blocks"]) == ["batch_duplicate_subnet"] and plan["blocks"][0]["rows"] == [0, 1]


@pytest.mark.asyncio
async def test_a_host_override_that_is_there_already_is_blocked_on_the_row_so_a_second_click_adds_no_second_one(client, respx_mock):
    """RV30 (audit 3): the baseline fix offered the same DNS row again after it had been applied, and a second batch wrote a second identical override."""
    host_id, fw = await _env(client, respx_mock, "fw-b30")
    items = [dns(1)]
    done = await _run(client, host_id, items, (await _plan(client, host_id, items))["token"])
    assert done.status_code == 200, done.text
    assert len(fw.state["dns_host"]) == 1
    again = await _plan(client, host_id, items)
    assert _codes(again["blocks"]) == ["batch_entry_exists"] and again["blocks"][0]["rows"] == [0] and again["can_execute"] is False
    assert [w["code"] for w in again["rows"][0]["warnings"]].count("entry_exists_same") == 0, "the block says it; the dialog's tick does not exist in a batch"
    # other values under the same name are a record of their own (several A records for one name are legitimate)
    other = await _plan(client, host_id, [dns(1, server="192.0.2.99")])
    assert other["blocks"] == [] and other["can_execute"] is True


@pytest.mark.asyncio
async def test_an_add_that_takes_the_place_of_a_row_the_batch_deletes_is_no_duplicate(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b31")
    uuid = "aaaaaaaa-0000-4000-8000-0000000000b1"
    fw.seed("dns_host", uuid, hostname="host-1", domain="example.test", rr="A", server="192.0.2.1", enabled="1")
    plan = await _plan(client, host_id, [change("dns_host", "del", uuid), dns(1)])
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert (await _plan(client, host_id, [dns(1)]))["blocks"][0]["code"] == "batch_entry_exists"      # without the delete in front it is the duplicate it looks like


@pytest.mark.asyncio
async def test_the_key_of_a_dnsmasq_host_the_batch_does_not_judge_itself_is_blocked_by_the_row(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b32")
    fw.seed("dhcp_host", "dddddddd-0000-4000-8000-0000000000b2", host="seed", domain="example.test", ip="192.0.2.77", hwaddr="00:00:5e:00:53:77")
    plan = await _plan(client, host_id, [dhcp_host(78, hwaddr="00:00:5e:00:53:77")])
    assert _codes(plan["rows"][0]["blocks"]) == ["entry_key_taken"] and plan["rows"][0]["blocks"][0]["params"]["key"] == "hwaddr"


DH_LIVE = "dddddddd-0000-4000-8000-000000000001"
DH_LIVE2 = "dddddddd-0000-4000-8000-000000000002"


@pytest.mark.asyncio
async def test_dnsmasq_hosts_with_the_same_name_or_address_are_blocked_on_the_row(client, respx_mock):
    """G4 fix (A M-2): the CSV parse refuses `name_taken` / `ip_taken`; a batch that waits for approval, a hand-made batch or an undo never went through it."""
    host_id, fw = await _env(client, respx_mock, "fw-g4m2")
    fw.seed("dhcp_host", DH_LIVE, host="dh-live", domain="example.test", ip="192.0.2.77", hwaddr="00:00:5e:00:53:77")
    plan = await _plan(client, host_id, [dhcp_host(50, host="dh-live")])
    assert _codes(plan["blocks"]) == ["batch_duplicate_dhcp_host"] and plan["blocks"][0]["rows"] == [0] and plan["can_execute"] is False, "a name the firewall holds"
    assert plan["blocks"][0]["params"] == {"name": "dh-live.example.test", "ip": ""}
    plan = await _plan(client, host_id, [dhcp_host(77)])
    assert _codes(plan["blocks"]) == ["batch_duplicate_dhcp_host"] and plan["blocks"][0]["params"]["ip"] == "192.0.2.77", "an address the firewall holds"
    plan = await _plan(client, host_id, [dhcp_host(51), dhcp_host(52, ip="192.0.2.51")])
    assert _codes(plan["blocks"]) == ["batch_duplicate_dhcp_host"] and plan["blocks"][0]["rows"] == [0, 1], "the same address in two rows"
    plan = await _plan(client, host_id, [dhcp_host(53), dhcp_host(54, host="DH-53")])
    assert _codes(plan["blocks"]) == ["batch_duplicate_dhcp_host"] and plan["blocks"][0]["rows"] == [0, 1], "the same name in two rows, without regard to case"
    plan = await _plan(client, host_id, [dhcp_host(55), dhcp_host(56)])
    assert plan["blocks"] == [] and plan["can_execute"] is True, "two different hosts"
    plan = await _plan(client, host_id, [dhcp_host(57, host="", domain="")])
    assert plan["blocks"] == [], "an entry without a name has no name to clash"
    assert _plan_codes_for(await _plan(client, host_id, [dhcp_host(77, ip="2001:db8::7", hwaddr="00:00:5e:00:53:99")])) == [], "another address of the same family is no clash"
    resp = await _run(client, host_id, [dhcp_host(77)], (await _plan(client, host_id, [dhcp_host(77)]))["token"], ack=True)
    assert resp.status_code == 409 and "batch_duplicate_dhcp_host" in resp.json()["detail"]["params"]["reasons"] and fw.writes == [], "execute judges it again"


def _plan_codes_for(plan) -> list[str]:
    return _codes(plan["blocks"])


@pytest.mark.asyncio
async def test_a_dnsmasq_host_change_is_judged_on_the_state_after_all_rows(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-g4m2b")
    fw.seed("dhcp_host", DH_LIVE, host="dh-live", domain="example.test", ip="192.0.2.77", hwaddr="00:00:5e:00:53:77")
    fw.seed("dhcp_host", DH_LIVE2, host="dh-two", domain="example.test", ip="192.0.2.78", hwaddr="00:00:5e:00:53:78")
    plan = await _plan(client, host_id, [change("dhcp_host", "set", DH_LIVE2, ip="192.0.2.77")])
    assert _codes(plan["blocks"]) == ["batch_duplicate_dhcp_host"], "a change onto the address of another host"
    plan = await _plan(client, host_id, [change("dhcp_host", "set", DH_LIVE2, host="dh-live")])
    assert _codes(plan["blocks"]) == ["batch_duplicate_dhcp_host"], "a change onto the name of another host"
    freed = await _plan(client, host_id, [change("dhcp_host", "del", DH_LIVE), change("dhcp_host", "set", DH_LIVE2, ip="192.0.2.77")])
    assert freed["blocks"] == [], "the holder is deleted in the same batch"
    swapped = await _plan(client, host_id, [change("dhcp_host", "set", DH_LIVE, ip="192.0.2.78"), change("dhcp_host", "set", DH_LIVE2, ip="192.0.2.77")])
    assert swapped["blocks"] == [], "two hosts that swap their addresses end with two different ones"
    unchanged = await _plan(client, host_id, [change("dhcp_host", "set", DH_LIVE, descr="lab")])
    assert unchanged["blocks"] == []


@pytest.mark.asyncio
async def test_a_duplicate_that_is_on_the_firewall_already_is_not_blocked_for_an_edit_that_leaves_name_and_address_alone(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-g4m2c")          # both hosts exist before the first read: the batch reads the firewall once per call
    fw.seed("dhcp_host", DH_LIVE, host="dh-live", domain="example.test", ip="192.0.2.77", hwaddr="00:00:5e:00:53:77")
    fw.seed("dhcp_host", "dddddddd-0000-4000-8000-000000000003", host="dh-twin", domain="example.test", ip="192.0.2.77", hwaddr="00:00:5e:00:53:79")
    twin = await _plan(client, host_id, [change("dhcp_host", "set", DH_LIVE, descr="lab")])
    assert twin["blocks"] == [], "a duplicate that is on the firewall already is not blocked for an edit that leaves the name and the address alone"
    repeat = await _plan(client, host_id, [change("dhcp_host", "set", DH_LIVE, host="dh-live", domain="example.test", ip="192.0.2.77", descr="lab")])
    assert repeat["blocks"] == [], "an edit that only repeats the name and the address the host holds (the round trip of a CSV file) is left alone as well"
    moved = await _plan(client, host_id, [change("dhcp_host", "set", DH_LIVE, host="dh-twin")])
    assert _codes(moved["blocks"]) == ["batch_duplicate_dhcp_host"], "but a new name that another host holds is blocked"


@pytest.mark.asyncio
async def test_an_add_that_adds_nothing_is_blocked(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b08")
    plan = await _plan(client, host_id, [{"kind": "dns_forward", "action": "add", "fields": {}}, dns(1)])
    assert _codes(plan["rows"][0]["blocks"]) == ["batch_add_empty"] and plan["can_execute"] is False and plan["blocks"][0]["rows"] == [0]


@pytest.mark.asyncio
async def test_a_delete_that_takes_aliases_along_or_leaves_reservations_behind_is_blocked(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b09")
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000001", hostname="host-a", domain="example.test", rr="A", server="192.0.2.10", enabled="1")
    fw.row_extra["aaaaaaaa-0000-4000-8000-000000000001"] = {"_children": [{"uuid": "al1", "hostname": "host-b"}]}
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000002", hostname="host-c", domain="example.test", rr="A", server="192.0.2.11", enabled="1")
    fw.seed("kea_subnet", "cccccccc-0000-4000-8000-000000000001", subnet="198.51.100.0/24", pools="198.51.100.10-198.51.100.20")
    fw.seed("kea_reservation", "bbbbbbbb-0000-4000-8000-000000000001", subnet="cccccccc-0000-4000-8000-000000000001", ip_address="198.51.100.30", hw_address="00:00:5e:00:53:30")
    plan = await _plan(client, host_id, [change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000001"), change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000002")])
    assert _codes(plan["blocks"]) == ["batch_del_cascades"] and plan["blocks"][0]["rows"] == [0] and plan["blocks"][0]["params"] == {"count": 1}
    plan = await _plan(client, host_id, [change("kea_subnet", "del", "cccccccc-0000-4000-8000-000000000001")])
    assert _codes(plan["blocks"]) == ["batch_del_referenced"]
    plan = await _plan(client, host_id, [change("kea_reservation", "del", "bbbbbbbb-0000-4000-8000-000000000001"), change("kea_subnet", "del", "cccccccc-0000-4000-8000-000000000001")])
    assert plan["blocks"] == [] and plan["can_execute"] is True, "the reservations go first: nothing points to the subnet any more"
    plan = await _plan(client, host_id, [change("kea_subnet", "del", "cccccccc-0000-4000-8000-000000000001"), change("kea_reservation", "del", "bbbbbbbb-0000-4000-8000-000000000001")])
    assert _codes(plan["blocks"]) == ["batch_del_referenced"], "in this order the subnet goes while a reservation still points to it"


@pytest.mark.asyncio
async def test_a_delete_of_an_object_with_values_we_do_not_send_is_a_risk_that_needs_acknowledgement(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b10")
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000003", hostname="host-d", domain="example.test", rr="A", server="192.0.2.12", enabled="1", secret_note="kept by the firewall only")
    plan = await _plan(client, host_id, [change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000003")])
    assert _codes(plan["risks"]) == ["batch_del_not_restorable"] and plan["requires_acknowledgement"] is True
    assert plan["rows"][0]["lossy_fields"] == ["secret_note"]
    assert "kept by the firewall only" not in str(plan), "names only, never values"


@pytest.mark.asyncio
async def test_ha_receivers_and_unknown_roles_are_judged_per_service(client, respx_mock):
    from tests.test_network_changes import PAIR, _pair
    ids = await _pair(client, respx_mock, "b11")       # a is the source of Unbound, b the receiver
    fw_b = FakeFirewall(respx_mock, PAIR["b"])
    plan = await _plan(client, ids["b"], [dns(1), subnet()])
    assert "dns_ha_sync_target" in _codes(plan["blocks"]), "the existing block for Unbound is shown for the batch too"
    assert plan["ha"]["unbound"]["role"] == "receiver" and plan["can_execute"] is False
    assert fw_b.writes == []


# ── execute ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_execute_writes_in_order_with_one_backup_one_apply_per_service_and_reads_every_row_back(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b20")
    items = [subnet(), reservation(0), dns(7), dns(8), dhcp_host(9)]
    plan = await _plan(client, host_id, items, label="import 1", source="csv")
    resp = await _run(client, host_id, items, plan["token"], label="import 1", source="csv")
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert result["status"] == "applied" and result["verified"] is True and result["unverified_rows"] == [] and result["backup_id"].endswith(".xml")
    assert [(a, k) for a, k, _u, _p in fw.writes] == [("add", "kea_subnet"), ("add", "kea_reservation"), ("add", "dns_host"), ("add", "dns_host"), ("add", "dhcp_host")]
    assert fw.backups == 1 and fw.reconfigured == ["unbound", "dnsmasq", "kea"], "one backup, one apply per service in a fixed order"
    subnet_uuid = result["created"]["0"]
    assert fw.writes[1][3]["subnet"] == subnet_uuid and "$ref" not in str(fw.writes), "the reference is the uuid the firewall gave the subnet"
    assert sorted(result["created"]) == ["0", "1", "2", "3", "4"] and result["apply"] == {"unbound": "ok", "dnsmasq": "ok", "kea": "ok"}
    batch = await _events(host_id)
    assert [e.status for e in batch] == ["started", "applied"] and batch[0].entity_id == result["batch_id"] and batch[0].entity_name == "import 1"
    rows = await _events(host_id, "network")
    assert [e.status for e in rows].count("written") == 5 and [e.status for e in rows].count("applied") == 5
    assert {e.details["batch_id"] for e in rows} == {result["batch_id"]} and sorted({e.details["index"] for e in rows}) == [0, 1, 2, 3, 4]


@pytest.mark.asyncio
async def test_sets_and_deletes_are_written_and_verified(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b21")
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000001", hostname="host-a", domain="example.test", rr="A", server="192.0.2.10", enabled="1")
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000002", hostname="host-b", domain="example.test", rr="A", server="192.0.2.11", enabled="1")
    items = [change("dns_host", "set", "aaaaaaaa-0000-4000-8000-000000000001", server="192.0.2.99"), change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000002")]
    plan = await _plan(client, host_id, items)
    assert [r["verdict"] for r in plan["rows"]] == ["change", "change"]
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 200 and resp.json()["verified"] is True, resp.text
    assert fw.state["dns_host"] == {"aaaaaaaa-0000-4000-8000-000000000001": {"hostname": "host-a", "domain": "example.test", "rr": "A", "server": "192.0.2.99", "enabled": "1"}}
    assert fw.reconfigured == ["unbound"]


@pytest.mark.asyncio
async def test_a_stale_token_or_a_changed_batch_writes_nothing(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b22")
    items = [dns(1), dns(2)]
    token = (await _plan(client, host_id, items))["token"]
    assert (await _run(client, host_id, items, "0" * 64)).status_code == 409
    assert (await _run(client, host_id, items[:1], token)).status_code == 409, "the token belongs to these rows"
    assert (await _run(client, host_id, items[::-1], token)).status_code == 409, "and to their order"
    fw.seed("dns_host", "eeeeeeee-0000-4000-8000-000000000001", hostname="x", domain="example.test", rr="A", server="192.0.2.77")
    assert (await _run(client, host_id, items, token)).status_code == 409, "an object that appeared between preview and execute"
    assert fw.writes == [] and fw.backups == 0 and await _events(host_id) == []


@pytest.mark.asyncio
async def test_a_block_or_an_error_row_found_at_execute_writes_nothing(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b23")
    items = [subnet(), reservation(0, 50), reservation(0, 50, mac="00:00:5e:00:53:51")]
    plan = await _plan(client, host_id, items)
    assert plan["token"] is not None and plan["can_execute"] is False
    resp = await _run(client, host_id, items, plan["token"], ack=True)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED"
    assert "batch_duplicate_reservation" in resp.json()["detail"]["params"]["reasons"]
    bad = [dns(1), subnet("192.0.2.0/24", "198.51.100.5-198.51.100.9")]
    plan = await _plan(client, host_id, bad)
    assert plan["token"] is None
    resp = await _run(client, host_id, bad, "a" * 64)
    assert resp.status_code == 409 and resp.json()["detail"]["params"]["reasons"] == "row_error" and resp.json()["detail"]["params"]["rows"] == "1"
    assert fw.writes == [] and fw.backups == 0


@pytest.mark.asyncio
async def test_a_batch_with_nothing_to_change_is_refused(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b24")
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000001", hostname="host-a", domain="example.test", rr="A", server="192.0.2.10", enabled="1")
    items = [change("dns_host", "set", "aaaaaaaa-0000-4000-8000-000000000001", server="192.0.2.10")]
    plan = await _plan(client, host_id, items)
    assert plan["rows"][0]["verdict"] == "same" and plan["can_execute"] is False and plan["counts"]["writes"] == 0
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 409 and resp.json()["detail"]["params"]["reasons"] == "nothing_to_change"


@pytest.mark.asyncio
async def test_acknowledged_risks_must_be_the_union_of_the_risks_of_all_rows(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b25", base=NAMED_BASE)
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000003", hostname="host-d", domain="example.test", rr="A", server="192.0.2.12", enabled="1", secret_note="x")
    items = [dns_named(1), change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000003")]
    plan = await _plan(client, host_id, items)
    assert sorted(_codes(plan["risks"])) == ["batch_del_not_restorable", "hostname_dns"] and plan["requires_acknowledgement"] is True
    token = plan["token"]
    refused = await _run(client, host_id, items, token)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"
    stale = await _run(client, host_id, items, token, ack=True, risks=["hostname_dns"])
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "NETWORK_ACK_STALE", "one code of two is not what the firewall shows now"
    too_many = await _run(client, host_id, items, token, ack=True, risks=["batch_del_not_restorable", "hostname_dns", "made_up"])
    assert too_many.status_code == 409 and too_many.json()["detail"]["code"] == "NETWORK_ACK_STALE"
    assert fw.writes == [] and fw.backups == 0
    done = await _run(client, host_id, items, token, ack=True, risks=["hostname_dns", "batch_del_not_restorable"])
    assert done.status_code == 200, done.text
    started = (await _events(host_id))[0]
    assert started.details["acknowledged_risks"] == ["batch_del_not_restorable", "hostname_dns"] and started.details["acknowledged"] is True


@pytest.mark.asyncio
async def test_a_batch_without_risks_needs_no_acknowledgement_and_with_risks_a_bare_flag_is_not_enough(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b26", base=NAMED_BASE)
    items = [dns_named(1)]
    plan = await _plan(client, host_id, items)
    assert plan["requires_acknowledgement"] is True
    assert (await _run(client, host_id, items, plan["token"], ack=False)).status_code == 409
    assert (await _run(client, host_id, items, plan["token"], ack=True)).status_code == 409, "the flag without the list says nothing about what was seen"
    done = await _run(client, host_id, items, plan["token"], ack=True, risks=[g["code"] for g in plan["risks"]])
    assert done.status_code == 200, done.text
    plain_host, plain_fw = await _env(client, respx_mock, "fw-b26b", base="https://10.20.30.60")
    plain = await _plan(client, plain_host, items)
    assert plain["requires_acknowledgement"] is False
    assert (await _run(client, plain_host, items, plain["token"])).status_code == 200
    assert (await _events(plain_host))[0].details["acknowledged_risks"] is None


# ── a write fails: taking back ──────────────────────────────────────────────────────────────────────────────────────────────────

async def _seeded(client, respx_mock, name):
    host_id, fw = await _env(client, respx_mock, name)
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000001", hostname="host-a", domain="example.test", rr="A", server="192.0.2.10", enabled="1")
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000002", hostname="host-b", domain="example.test", rr="A", server="192.0.2.11", enabled="1", description="keep me")
    fw.seed("kea_subnet", "cccccccc-0000-4000-8000-000000000001", subnet="198.51.100.0/24", pools="198.51.100.10-198.51.100.20", description="old")
    return host_id, fw


@pytest.mark.asyncio
async def test_a_refused_write_takes_back_what_was_written_in_reverse_order_and_applies_nothing(client, respx_mock):
    host_id, fw = await _seeded(client, respx_mock, "fw-b30")
    items = [dns(1), change("dns_host", "set", "aaaaaaaa-0000-4000-8000-000000000001", server="192.0.2.99"), change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000002"), dns(4), dns(5)]
    plan = await _plan(client, host_id, items)
    fw.hooks.append(refuse("dns_host", "add", field="hostname", value="host-5"))
    before = {k: dict(v) for k, v in fw.state["dns_host"].items()}
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK", resp.text
    detail = resp.json()["detail"]["params"]
    assert detail["failed_index"] == 4 and detail["result"]["status"] == "rolled_back"
    # forward: add, set, del, add, add(refused); back: del of row 3, re-add of row 2, set back of row 1, del of row 0
    forward = [(a, p.get("hostname") or u) for a, k, u, p in fw.writes[:5]]
    assert [a for a, _ in forward] == ["add", "set", "del", "add", "add"]
    back = [(a, u, p) for a, k, u, p in fw.writes[5:]]
    assert [a for a, _u, _p in back] == ["del", "add", "set", "del"], "reverse order, each step the opposite of what was written"
    assert back[2][2] == {"server": "192.0.2.10"}, "a set is set back with the old value of the field it changed only"
    assert back[1][2]["hostname"] == "host-b" and back[1][2]["description"] == "keep me", "a delete is added again with everything we know"
    assert fw.reconfigured == [], "taking back never applies: the running configuration was never changed"
    assert sorted(v["hostname"] for v in fw.state["dns_host"].values()) == ["host-a", "host-b"]
    assert {u: v["server"] for u, v in fw.state["dns_host"].items() if v["hostname"] == "host-a"} == {"aaaaaaaa-0000-4000-8000-000000000001": "192.0.2.10"} and before["aaaaaaaa-0000-4000-8000-000000000001"]["server"] == "192.0.2.10"
    assert [e.status for e in await _events(host_id)] == ["started", "rolled_back"]
    statuses = [e.status for e in await _events(host_id, "network")]
    assert statuses.count("written") == 4 and statuses.count("compensated") == 4


@pytest.mark.asyncio
async def test_a_reservation_that_is_brought_back_lists_the_new_uuid_of_the_option_that_was_brought_back_with_it(client, respx_mock):
    """P2-20 review M-3: the options of a reservation are rewritten part by part when compensation re-creates an option under a new uuid."""
    host_id, fw = await _env(client, respx_mock, "fw-b30m")
    o, keep, sub, res = "eeeeeeee-0000-4000-8000-000000000011", "eeeeeeee-0000-4000-8000-000000000012", "cccccccc-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000001"
    fw.seed("kea_option", o, code="201", encoding="string", data="x", description="goes")
    fw.seed("kea_option", keep, code="202", encoding="string", data="y", description="stays")
    fw.seed("kea_subnet", sub, subnet="198.51.100.0/24", pools="198.51.100.10-198.51.100.20")
    fw.seed("kea_reservation", res, subnet=sub, ip_address="198.51.100.77", hw_address="00:00:5e:00:53:77", option=f"{keep},{o}")
    items = [change("kea_reservation", "del", res), change("kea_option", "del", o), dns(7)]
    plan = await _plan(client, host_id, items)
    risks = sorted({g["code"] for g in plan["risks"]})
    fw.hooks.append(refuse("dns_host", "add", field="hostname", value="host-7"))
    resp = await _run(client, host_id, items, plan["token"], ack=bool(risks), risks=risks or None)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK", resp.text
    (new_option,) = [u for u in fw.state["kea_option"] if u not in (keep,)]
    assert new_option != o, "the option came back under a new uuid"
    (restored,) = fw.state["kea_reservation"].values()
    assert restored["option"] == f"{keep},{new_option}", "the reservation lists the new uuid, the other id stays"


@pytest.mark.asyncio
async def test_a_deleted_subnet_that_is_brought_back_gets_a_new_uuid_that_later_steps_use(client, respx_mock):
    host_id, fw = await _seeded(client, respx_mock, "fw-b31")
    fw.seed("kea_subnet", "cccccccc-0000-4000-8000-000000000002", subnet="203.0.113.0/24", pools="203.0.113.10-203.0.113.20")
    fw.seed("kea_reservation", "bbbbbbbb-0000-4000-8000-000000000002", subnet="cccccccc-0000-4000-8000-000000000002", ip_address="203.0.113.30", hw_address="00:00:5e:00:53:30")
    items = [change("kea_reservation", "del", "bbbbbbbb-0000-4000-8000-000000000002"), change("kea_subnet", "del", "cccccccc-0000-4000-8000-000000000002"), dns(1)]
    plan = await _plan(client, host_id, items)
    assert plan["blocks"] == [], plan
    fw.hooks.append(refuse("dns_host", "add"))
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK"
    back = [(a, k, p) for a, k, u, p in fw.writes[3:]]
    assert [(a, k) for a, k, _p in back] == [("add", "kea_subnet"), ("add", "kea_reservation")]
    (new_subnet,) = fw.uuids("kea_subnet")[1:] or [None]
    assert new_subnet and new_subnet != "cccccccc-0000-4000-8000-000000000002" and back[1][2]["subnet"] == new_subnet, "the reservation is brought back to the NEW subnet, not to the old uuid"


@pytest.mark.asyncio
async def test_a_failed_take_back_step_makes_the_batch_partial_and_the_rest_still_runs(client, respx_mock):
    host_id, fw = await _seeded(client, respx_mock, "fw-b32")
    items = [dns(1), dns(2), dns(3)]
    plan = await _plan(client, host_id, items)
    fw.hooks.append(refuse("dns_host", "add", field="hostname", value="host-3"))
    first_added = {}

    def stubborn(fw, action, kind, uuid, payload):         # the firewall will not delete the object of row 1
        if action == "del" and uuid in first_added.values():
            return httpx.Response(200, json={"result": "failed", "validations": {"x": "still used"}})

    def watch(fw, action, kind, uuid, payload):
        if action == "add" and payload.get("hostname") == "host-2":
            response = fw.do(action, kind, uuid, payload)
            first_added["row1"] = response.json()["uuid"]
            return response
    fw.hooks[:0] = [watch, stubborn]
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_PARTIAL", resp.text
    remaining = resp.json()["detail"]["params"]["remaining"]
    assert [r["index"] for r in remaining] == [1] and remaining[0]["kind"] == "dns_host"
    assert remaining[0]["what"] == "add" and remaining[0]["error"], "the step that failed names itself, not only the look afterwards"
    assert fw.uuids("dns_host") == ["aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002", first_added["row1"]], "row 0 was taken back although row 1 could not be"
    assert fw.reconfigured == []
    assert [e.status for e in await _events(host_id)] == ["started", "partial"]
    assert "compensation_failed" in [e.status for e in await _events(host_id, "network")]


@pytest.mark.asyncio
async def test_a_lost_answer_is_settled_by_looking_what_the_firewall_holds(client, respx_mock):
    host_id, fw = await _seeded(client, respx_mock, "fw-b33")
    items = [dns(1), dns(2), dns(3)]
    plan = await _plan(client, host_id, items)
    fw.hooks.append(lost_answer("dns_host", "add", written=True, nth=2))
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK" and resp.json()["detail"]["params"]["result"]["reason"] == "ambiguous"
    assert sorted(fw.uuids("dns_host")) == ["aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"], "the object whose answer was lost was found and taken back as well"
    assert fw.reconfigured == []


@pytest.mark.asyncio
async def test_a_lost_answer_of_a_write_that_never_happened_leaves_nothing_to_take_back(client, respx_mock):
    host_id, fw = await _seeded(client, respx_mock, "fw-b34")
    items = [dns(1), dns(2)]
    plan = await _plan(client, host_id, items)
    fw.hooks.append(lost_answer("dns_host", "add", written=False, nth=2))
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK"
    assert sorted(fw.uuids("dns_host")) == ["aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"] and [w[0] for w in fw.writes] == ["add", "add", "del"]


@pytest.mark.asyncio
async def test_a_lost_answer_that_cannot_be_matched_to_one_object_is_partial_and_names_the_candidates(client, respx_mock):
    host_id, fw = await _seeded(client, respx_mock, "fw-b35")
    items = [dns(1), dns(2)]
    plan = await _plan(client, host_id, items)

    def two_appear(fw_, action, kind, uuid, payload):
        if action == "add" and payload.get("hostname") == "host-2":
            made = fw_.do(action, kind, uuid, payload).json()["uuid"]
            fw_.state["dns_host"]["eeeeeeee-0000-4000-8000-000000000003"] = dict(fw_.state["dns_host"][made])       # a second new object that looks exactly like the one sent
            return httpx.Response(500, json={"status": "error"})
    fw.hooks.append(two_appear)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_PARTIAL"
    remaining = resp.json()["detail"]["params"]["remaining"]
    assert remaining[0]["what"] == "unknown" and remaining[0]["index"] == 1 and len(remaining[0]["candidates"]) == 2
    assert "eeeeeeee-0000-4000-8000-000000000003" in fw.state["dns_host"], "an object that may belong to somebody else is never deleted on a guess"


@pytest.mark.asyncio
async def test_the_time_for_writing_is_limited_and_what_was_written_is_taken_back(client, respx_mock, monkeypatch):
    host_id, fw = await _seeded(client, respx_mock, "fw-b36")
    items = [dns(1), dns(2), dns(3)]
    plan = await _plan(client, host_id, items)
    now = {"t": 1000.0}
    monkeypatch.setattr(svc, "_clock", lambda: now["t"])

    def slow(fw_, action, kind, uuid, payload):
        if action == "add" and payload.get("hostname") == "host-2":
            now["t"] += svc.WRITE_DEADLINE + 1
    fw.hooks.append(slow)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK"
    assert resp.json()["detail"]["params"]["result"]["reason"] == "deadline" and resp.json()["detail"]["params"]["failed_index"] == 2
    assert len(fw.posts("add")) == 2 and sorted(fw.uuids("dns_host")) == ["aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"]


@pytest.mark.asyncio
async def test_taking_back_stops_when_its_own_time_is_up_and_says_what_is_left(client, respx_mock, monkeypatch):
    host_id, fw = await _seeded(client, respx_mock, "fw-b37")
    items = [dns(1), dns(2), dns(3)]
    plan = await _plan(client, host_id, items)
    now = {"t": 1000.0}
    monkeypatch.setattr(svc, "_clock", lambda: now["t"])
    fw.hooks.append(refuse("dns_host", "add", field="hostname", value="host-3"))

    def late(fw_, action, kind, uuid, payload):
        if action == "del":
            now["t"] += svc.COMPENSATION_DEADLINE + 1       # the first take-back step uses up all the time
    fw.hooks.append(late)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_PARTIAL"
    assert [r["index"] for r in resp.json()["detail"]["params"]["remaining"]] == [0]


@pytest.mark.asyncio
async def test_an_apply_that_fails_is_uncertain_every_service_is_tried_and_nothing_is_taken_back(client, respx_mock):
    host_id, fw = await _seeded(client, respx_mock, "fw-b38")
    items = [dns(1), subnet()]
    plan = await _plan(client, host_id, items)
    fw.reconfigure_answer["unbound"] = httpx.Response(200, json={"status": "failed"})
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN", resp.text
    assert fw.reconfigured == ["unbound", "kea"], "the failure of one service does not stop the other"
    assert [w[0] for w in fw.writes] == ["add", "add"], "no take-back: what the firewall holds may be live in part"
    result = resp.json()["detail"]["params"]["result"]
    assert result["apply"] == {"unbound": "failed", "kea": "ok"} and result["status"] == "apply_uncertain"
    assert [e.status for e in await _events(host_id)] == ["started", "apply_uncertain"]


@pytest.mark.asyncio
async def test_a_service_that_does_not_run_after_the_apply_is_uncertain(client, respx_mock, monkeypatch):
    from app.schemas.dhcp import DhcpServices, DhcpServiceState
    from app.services import dhcp_service, network_kinds_dhcp
    host_id, fw = await _seeded(client, respx_mock, "fw-b39")
    fw.status["kea"] = "stopped"
    state = DhcpServiceState(installed=True, enabled=True, running=False)       # Kea is switched ON and does not run: a failure (a switched-off Kea is none, P2-20)
    off = DhcpServiceState(installed=False, enabled=False, running=False)

    async def detect(host, fresh=False):
        return DhcpServices(backend="kea", kea=state, isc=off, dnsmasq=off)

    monkeypatch.setattr(dhcp_service, "detect", detect)
    monkeypatch.setattr(network_kinds_dhcp, "RECHECK_SECONDS", 0)
    items = [subnet()]
    plan = await _plan(client, host_id, items)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN"
    assert resp.json()["detail"]["params"]["result"]["apply"] == {"kea": "not_running"}


@pytest.mark.asyncio
async def test_a_row_that_does_not_read_back_as_written_is_unverified_not_rolled_back(client, respx_mock):
    host_id, fw = await _seeded(client, respx_mock, "fw-b40")
    items = [dns(1), dns(2)]
    plan = await _plan(client, host_id, items)

    def changes_it(fw_, action, kind, uuid, payload):
        if action == "add" and payload.get("hostname") == "host-2":
            response = fw_.do(action, kind, uuid, {**payload, "server": "192.0.2.250"})      # the firewall stores something else
            return response
    fw.hooks.append(changes_it)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 200 and resp.json()["status"] == "unverified" and resp.json()["unverified_rows"] == [1]
    assert resp.json()["rows"][1]["mismatches"] == ["server"] and fw.reconfigured == ["unbound"]
    assert [e.status for e in await _events(host_id)] == ["started", "unverified"]


@pytest.mark.asyncio
async def test_a_missing_backup_stops_before_the_first_write(client, respx_mock):
    host_id, fw = await _seeded(client, respx_mock, "fw-b41")
    items = [dns(1)]
    plan = await _plan(client, host_id, items)
    respx_mock.get(f"{MGMT}/api/core/backup/download/this").mock(return_value=httpx.Response(500, json={}))
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BACKUP_FAILED"
    assert fw.writes == [] and [e.status for e in await _events(host_id)] == ["aborted"]


# ── no end, the alarm, the next preview ─────────────────────────────────────────────────────────────────────────────────────────

async def _old_start(host_id, host_name, age_s, batch_id="b-old", status="started"):
    from datetime import datetime, timedelta, timezone
    from app.services import audit_service
    await audit_service.persist(kind="network_batch", action="batch.execute", entity_id=batch_id, entity_name="old", host_id=host_id, host_name=host_name,
                                status=status, details={"batch_id": batch_id, "backup_id": "b.xml", "services": ["unbound", "kea"]},
                                created_at=datetime.now(timezone.utc) - timedelta(seconds=age_s))


@pytest.mark.asyncio
async def test_a_batch_that_never_ended_is_flagged_alarmed_and_shown_as_a_risk_in_the_next_preview(client, respx_mock):
    from app.services import notification_checks
    host_id, fw = await _env(client, respx_mock, "fw-b50")
    await _old_start(host_id, "fw-b50", svc.INTERRUPTED_AFTER + 60)
    async with SessionLocal() as db:
        found = await notification_checks.check_network_batch_problems(db)
    assert list(found) == ["b-old"] and found["b-old"]["reason"] == "interrupted" and found["b-old"]["backup_id"] == "b.xml"
    assert "values" not in str(found) and found["b-old"]["host_name"] == "fw-b50"
    plan = await _plan(client, host_id, [dns(1)])
    risk = next(g for g in plan["risks"] if g["code"] == "network_batch_unfinished")
    assert risk["rows"] == [] and risk["params"]["batch_id"] == "b-old" and "unbound" in risk["params"]["services"]
    items = [dns(1)]
    resp = await _run(client, host_id, items, plan["token"], ack=True, risks=["network_batch_unfinished"])
    assert resp.status_code == 200, "the risk needs the acknowledgement it was given; the batch itself runs"
    ended = [e.status for e in await _events(host_id) if e.entity_id == "b-old"]
    assert ended == ["started", "interrupted"], "the next execute writes the end the dead process could not"


@pytest.mark.asyncio
async def test_a_running_batch_and_a_clean_end_are_no_alarm(client, respx_mock):
    from app.services import notification_checks
    host_id, fw = await _env(client, respx_mock, "fw-b51")
    await _old_start(host_id, "fw-b51", 30, "b-young")
    await _old_start(host_id, "fw-b51", 4000, "b-ok")
    await _old_start(host_id, "fw-b51", 3990, "b-ok", status="applied")
    await _old_start(host_id, "fw-b51", 3000, "b-rb")
    await _old_start(host_id, "fw-b51", 2990, "b-rb", status="rolled_back")
    async with SessionLocal() as db:
        assert await notification_checks.check_network_batch_problems(db) == {}
    await _old_start(host_id, "fw-b51", 2000, "b-part")
    await _old_start(host_id, "fw-b51", 1990, "b-part", status="partial")
    await _old_start(host_id, "fw-b51", 1000, "b-unc")
    await _old_start(host_id, "fw-b51", 990, "b-unc", status="apply_uncertain")
    async with SessionLocal() as db:
        found = await notification_checks.check_network_batch_problems(db)
    assert {k: v["reason"] for k, v in found.items()} == {"b-part": "partial", "b-unc": "apply_uncertain"}


def test_the_alarm_is_wired_to_the_existing_switch_and_never_says_resolved():
    from app.services import notification_service as ns
    entry = next(c for c in ns._CHECKS if c[0] == "network_batch_partial")
    assert entry[1] == "revert_failed_enabled" and "network_batch_partial" in ns._NO_RESOLVED_NOTICE


# ── permissions, throttle, the shield ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_preview_needs_hosts_read_in_the_code_though_the_table_says_hosts_prepare(client, respx_mock):
    from tests.test_diagnostics import _role_client
    host_id, fw = await _env(client, respx_mock, "fw-b60")
    prepare_only = await _role_client(client, "prep-b60", ["hosts.prepare"])
    both = await _role_client(client, "both-b60", ["hosts.read", "hosts.prepare"])
    reader = await _role_client(client, "read-b60", ["hosts.read"])
    url = f"/api/hosts/{host_id}/network/batches/preview"
    body = {"items": [dns(1)]}
    resp = await prepare_only.post(url, json=body)
    assert resp.status_code == 403 and resp.json()["detail"]["code"] == "PERMISSION_MISSING" and resp.json()["detail"]["params"] == {"permission": "hosts.read"}
    assert (await reader.post(url, json=body)).status_code == 403, "the route itself needs hosts.prepare"
    assert (await both.post(url, json=body)).status_code == 200
    assert (await both.post(f"/api/hosts/{host_id}/network/batches", json={**body, "preview_token": "a" * 64})).status_code == 403, "executing needs hosts.operate"
    assert fw.writes == []
    for c in (prepare_only, both, reader):
        await c.aclose()


def test_the_batch_routes_are_in_the_permission_table_and_are_the_only_new_ones():
    from app.route_permissions import ROUTES
    table = {(m, p): (perm, sub) for m, p, perm, sub in ROUTES}
    assert table[("POST", "/api/hosts/{host_id}/network/batches")] == ("hosts.operate", "")
    assert table[("POST", "/api/hosts/{host_id}/network/batches/preview")] == ("hosts.prepare", "")
    # 1.45 K2: the apply of a batch that was saved with `defer_apply` (hosts.operate, no approval row of its own: the save was the approved step)
    assert table[("POST", "/api/hosts/{host_id}/network/batches/{batch_id}/apply")] == ("hosts.operate", "")
    assert [k for k in table if "/network/batch" in k[1]] == [("POST", "/api/hosts/{host_id}/network/batches"), ("POST", "/api/hosts/{host_id}/network/batches/preview"),
                                                              ("POST", "/api/hosts/{host_id}/network/batches/{batch_id}/apply")]


@pytest.mark.asyncio
async def test_a_second_preview_within_the_interval_is_throttled_per_firewall(client, respx_mock, monkeypatch):
    monkeypatch.setattr(svc, "PREVIEW_INTERVAL", 5)
    host_id, fw = await _env(client, respx_mock, "fw-b61")
    other, fw2 = await _env(client, respx_mock, "fw-b61b", base="https://10.20.30.58")
    assert (await _preview(client, host_id, [dns(1)])).status_code == 200
    resp = await _preview(client, host_id, [dns(1)])
    assert resp.status_code == 429 and resp.json()["detail"]["code"] == "NETWORK_BATCH_THROTTLED" and 1 <= resp.json()["detail"]["params"]["wait"] <= 5
    assert (await _preview(client, other, [dns(1)])).status_code == 200, "the other firewall has its own interval"
    assert (await _preview(client, host_id, [])).status_code == 422, "a request that is wrong is refused before it takes a slot"


@pytest.mark.asyncio
async def test_two_previews_at_a_time_are_the_most_this_process_does(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b62")
    monkeypatch.setattr(svc, "_previews", asyncio.Semaphore(0))
    resp = await asyncio.wait_for(_preview(client, host_id, [dns(1)]), 10)      # a preview that waits for a slot would wait for ever: that is the failure
    assert resp.status_code == 429 and resp.json()["detail"]["code"] == "NETWORK_BATCH_THROTTLED"


@pytest.mark.asyncio
async def test_a_cancelled_caller_does_not_stop_the_batch_between_two_writes():
    from app.routers.network_batch import run_to_the_end
    done = []

    async def batch():
        for step in range(3):
            await asyncio.sleep(0.02)
            done.append(step)
        return "ended"
    task = asyncio.ensure_future(batch())
    caller = asyncio.ensure_future(run_to_the_end(task))
    await asyncio.sleep(0.03)
    caller.cancel()
    with pytest.raises(asyncio.CancelledError):
        await caller
    assert done == [0, 1, 2] and task.result() == "ended", "the caller was cancelled after the work was finished, not in the middle of it"


@pytest.mark.asyncio
async def test_the_request_scoped_memo_is_gone_after_a_preview(client, respx_mock):
    from app.services import network_kinds_core as core
    host_id, fw = await _env(client, respx_mock, "fw-b63")
    await _plan(client, host_id, [dns(1)])
    assert core._read_memo.get() is None, "outside a batch every read is made as before"


# ── HA: the receiver of a synced section, an unreadable role ────────────────────────────────────────────────────────────────────

def _sync_answers(respx_mock, items: set[str], *, source="a", receiver="b", source_status=None):
    """The HA settings of the pair: ``source`` syncs ``items`` to its partner, ``receiver`` syncs nothing (a status int = the firewall refuses)."""
    import copy
    from tests import opnsense_fixtures as fx
    from tests.test_network_changes import PAIR
    answer = copy.deepcopy(fx.load("core_hasync_get_source"))
    for name, option in answer["hasync"]["syncitems"].items():
        option["selected"] = 1 if name in items else 0
    answer["hasync"]["synchronizetoip"] = PAIR[receiver].removeprefix("https://")      # P2-02/S-2: the target is compared with the node's addresses
    respx_mock.get(f"{PAIR[source]}/api/core/hasync/get").mock(return_value=httpx.Response(source_status or 200, json=answer))
    respx_mock.get(f"{PAIR[receiver]}/api/core/hasync/get").mock(return_value=httpx.Response(200, json=fx.load("core_hasync_get_receiver")))


@pytest.mark.asyncio
async def test_a_kea_batch_on_the_receiver_of_the_kea_sync_is_blocked_and_writes_nothing(client, respx_mock):
    from tests.test_network_changes import _pair
    ids = await _pair(client, respx_mock, "b70")
    _sync_answers(respx_mock, {"kea"})
    plan = await _plan(client, ids["b"], [subnet()])
    assert "kea_ha_sync_target" in _codes(plan["blocks"]) and plan["can_execute"] is False
    assert plan["ha"]["kea"] == {"role": "receiver", "source_host": "fw-b701"}
    assert [g["code"] for g in plan["blocks"]].count("kea_ha_sync_target") == 1, "one block, not one per row"
    source_plan = await _plan(client, ids["a"], [subnet()])
    assert "kea_ha_sync_target" not in _codes(source_plan["blocks"]) and source_plan["ha"]["kea"]["role"] == "source"
    resp = await _run(client, ids["b"], [subnet()], plan["token"], ack=True)
    assert resp.status_code == 409 and "kea_ha_sync_target" in resp.json()["detail"]["params"]["reasons"]
    assert not [c for c in respx_mock.calls if c.request.method == "POST" and "/api/hosts" not in str(c.request.url)]


@pytest.mark.asyncio
async def test_a_dnsmasq_batch_on_the_receiver_is_a_risk_not_a_block(client, respx_mock):
    from tests.test_network_changes import _pair
    ids = await _pair(client, respx_mock, "b71")
    _sync_answers(respx_mock, {"dnsforwarder"})
    plan = await _plan(client, ids["b"], [dhcp_host(50)])
    assert "batch_ha_sync_target" in _codes(plan["risks"]) and plan["requires_acknowledgement"] is True and plan["can_execute"] is True
    assert plan["ha"]["dnsmasq"]["role"] == "receiver"


@pytest.mark.asyncio
async def test_an_unreadable_ha_role_is_a_risk_for_unbound_and_kea(client, respx_mock):
    from tests.test_network_changes import _pair
    ids = await _pair(client, respx_mock, "b72", a_answer=403, b_answer=403)
    plan = await _plan(client, ids["a"], [subnet(), dns(1)])
    codes = [(g["code"], g["rows"]) for g in plan["risks"]]
    assert ("batch_ha_role_unknown", [0, 1]) in codes, "both rows: the roles of Kea and of Unbound are unknown"
    assert plan["can_execute"] is True and plan["requires_acknowledgement"] is True


@pytest.mark.asyncio
async def test_an_unclear_sync_target_is_the_rows_warning_not_a_batch_risk_without_hosts(client, respx_mock, monkeypatch):
    from app.services import ha_sync_service
    async def unclear(db, host, item):
        return ha_sync_service.SyncRole("unknown", source_host="host-a.example.test", reason="sync_target_not_a_peer")
    monkeypatch.setattr(ha_sync_service, "sync_role", unclear)
    host_id, fw = await _env(client, respx_mock, "fw-b73")
    plan = await _plan(client, host_id, [dns(1)])
    assert "batch_ha_role_unknown" not in _codes(plan["risks"]), "nothing is unreadable: no risk that names no host"
    assert plan["ha"]["unbound"]["role"] == "unknown"


# ── approval duty ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture
async def op(client):
    from tests.approval_flow_support import PW, login, make_user  # noqa: F401
    await make_user(client, "op-b80", "operator")
    return await login("op-b80")


@pytest.fixture
async def duty():
    from tests.approval_support import set_mode
    await set_mode("all")
    yield
    await set_mode("off")


def _call(host_id, items):
    return {"method": "POST", "path": f"/api/hosts/{host_id}/network/batches", "body": {"items": items, "source": "csv", "label": "import"}}


@pytest.mark.asyncio
async def test_with_the_duty_on_a_batch_is_refused_directly_and_runs_when_an_approver_approves_it(client, respx_mock, op, duty):
    from tests.approval_flow_support import ask_ok, code_of, row_of
    host_id, fw = await _env(client, respx_mock, "fw-b80")
    items = [subnet(), reservation(0), dns(1)]
    token = (await _plan(client, host_id, items))["token"]
    direct = await _run(op, host_id, items, token)
    assert direct.status_code == 409 and code_of(direct) == "APPROVAL_REQUIRED" and direct.json()["detail"]["params"]["route_key"] == "network.batch_execute"
    assert fw.writes == [] and fw.backups == 0

    made = await ask_ok(op, _call(host_id, items))
    assert made["route_key"] == "network.batch_execute" and made["summary"]["code"] == "approvals.summary.network.batch_execute"
    assert made["summary"]["params"]["count"] == 3 and made["summary"]["params"]["source"] == "csv"
    row = await row_of(made["id"])
    assert "preview_token" not in row.call_body and "acknowledge" not in row.call_body and len(row.call_body["items"]) == 3
    detail = (await client.get(f"/api/approvals/{made['id']}")).json()
    assert [r["kind"] for r in detail["preview"]["rows"]] == ["kea_subnet", "kea_reservation", "dns_host"], "the approver sees every row"

    done = await client.post(f"/api/approvals/{made['id']}/approve", json={})
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed", done.text
    assert [(a, k) for a, k, _u, _p in fw.writes] == [("add", "kea_subnet"), ("add", "kea_reservation"), ("add", "dns_host")]
    assert done.json()["result"]["summary"]["batch_id"] == (await _events(host_id))[0].entity_id


@pytest.mark.asyncio
async def test_the_approver_confirms_the_union_of_the_risks_of_all_rows_or_nothing_is_written(client, respx_mock, op, duty):
    from tests.approval_flow_support import ask_ok, code_of
    host_id, fw = await _env(client, respx_mock, "fw-b81", base=NAMED_BASE)
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000003", hostname="host-d", domain="example.test", rr="A", server="192.0.2.12", enabled="1", secret_note="x")
    items = [dns_named(1), change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000003")]
    made = await ask_ok(op, _call(host_id, items))
    plain = await client.post(f"/api/approvals/{made['id']}/approve", json={})
    assert plain.status_code == 409 and code_of(plain) == "NETWORK_ACK_REQUIRED" and fw.writes == [] and fw.backups == 0
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"acknowledge_network_risk": True})
    assert done.status_code == 200, done.text
    started = (await _events(host_id))[0]
    assert started.details["acknowledged_risks"] == ["batch_del_not_restorable", "hostname_dns"] and started.details["acknowledged"] is True


@pytest.mark.asyncio
async def test_a_batch_request_goes_stale_when_the_firewall_changed_after_it_was_asked(client, respx_mock, op, duty):
    from tests.approval_flow_support import ask_ok, code_of
    host_id, fw = await _env(client, respx_mock, "fw-b82")
    made = await ask_ok(op, _call(host_id, [dns(1), dns(2)]))
    fw.seed("dns_host", "eeeeeeee-0000-4000-8000-000000000001", hostname="x", domain="example.test", rr="A", server="192.0.2.77")
    resp = await client.post(f"/api/approvals/{made['id']}/approve", json={})
    assert resp.status_code == 409 and code_of(resp) == "APPROVAL_STALE" and fw.writes == []


@pytest.mark.asyncio
async def test_a_batch_request_is_checked_like_the_endpoint_checks_it(client, respx_mock, op, duty):
    from tests.approval_flow_support import ask, code_of
    host_id, fw = await _env(client, respx_mock, "fw-b83")
    # the batch's own rules answer with the structured 422 of the endpoint; a body that is no batch at all is an invalid call
    for body, expected in (({"items": []}, "NETWORK_BATCH_INVALID"), ({"items": [{"kind": "vlan", "action": "add", "fields": {}}]}, "NETWORK_BATCH_INVALID"),
                           ({"items": [dns(1)] * 101}, "NETWORK_BATCH_INVALID"),
                           ({"items": [subnet(), {**reservation(0), "fields": {**reservation(0)["fields"], "subnet": "$ref:7"}}]}, "NETWORK_BATCH_INVALID"),
                           ({"items": "x"}, "APPROVAL_CALL_INVALID")):
        resp = await ask(op, {"method": "POST", "path": f"/api/hosts/{host_id}/network/batches", "body": body})
        assert resp.status_code == 422 and code_of(resp) == expected, (body, resp.text)
    assert fw.log == [] or all(entry[0] in ("search", "get") for entry in fw.log)


@pytest.mark.asyncio
async def test_a_batch_with_a_row_error_or_a_block_cannot_be_asked_for(client, respx_mock, op, duty):
    from tests.approval_flow_support import ask, code_of
    host_id, fw = await _env(client, respx_mock, "fw-b85")
    bad = [dns(1), subnet("192.0.2.0/24", "198.51.100.5-198.51.100.9")]
    resp = await ask(op, _call(host_id, bad))
    assert resp.status_code == 409 and code_of(resp) == "NETWORK_CHANGE_BLOCKED" and resp.json()["detail"]["params"]["reasons"] == "row_error"
    blocked = [subnet(), reservation(0, 50), reservation(0, 50, mac="00:00:5e:00:53:51")]
    resp = await ask(op, _call(host_id, blocked))
    assert resp.status_code == 409 and code_of(resp) == "NETWORK_CHANGE_BLOCKED" and resp.json()["detail"]["params"]["reasons"] == "batch_duplicate_reservation"
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000001", hostname="host-a", domain="example.test", rr="A", server="192.0.2.10", enabled="1")
    resp = await ask(op, _call(host_id, [change("dns_host", "set", "aaaaaaaa-0000-4000-8000-000000000001", server="192.0.2.10")]))
    assert resp.status_code == 409 and resp.json()["detail"]["params"]["reasons"] == "nothing_to_change"


def test_the_approver_gives_the_risk_list_to_a_batch_call_like_to_a_single_change():
    from types import SimpleNamespace

    from app.services import approval_executor as executor, approval_registry as registry
    row = SimpleNamespace(call_body={"items": [], "source": "api", "label": ""}, call_query={}, call_method="POST", call_path="/x")
    route = registry.BY_KEY["network.batch_execute"]
    asked = dict(acknowledge_management=False, tokens={0: "t" * 64}, secrets=None, risks={0: ["b_risk", "a_risk"]})
    body = executor.build_call(route, row, acknowledge_network=True, **asked).body
    assert body["acknowledged_risks"] == ["b_risk", "a_risk"] and body["preview_token"] == "t" * 64 and body["acknowledge"] is True
    assert "acknowledged_risks" not in executor.build_call(route, row, acknowledge_network=False, **asked).body


def test_the_register_knows_the_batch_route_and_how_it_is_asked_for():
    from app.services import approval_registry as registry
    route = registry.BY_KEY["network.batch_execute"]
    assert (route.method, route.path, route.kind, route.action) == ("POST", "/api/hosts/{host_id}/network/batches", "network_batch", "execute")
    assert route.request_permission == "hosts.prepare" and registry.route_permission(route) == "hosts.operate"
    assert {"acknowledge", "acknowledged_risks"} == route.ack and registry.HOST_KINDS >= {"network", "network_batch"}


@pytest.mark.asyncio
async def test_the_sweeper_does_not_read_the_firewall_for_a_batch_request(client, respx_mock, op, duty):
    """A batch preview costs about 130 reads; the sweeper only re-checks requests of kinds that need no firewall read, so it leaves this one to the approver."""
    from app.services import approval_service
    from tests.approval_flow_support import ask_ok, row_of
    host_id, fw = await _env(client, respx_mock, "fw-b84")
    made = await ask_ok(op, _call(host_id, [dns(1)]))
    fw.seed("dns_host", "eeeeeeee-0000-4000-8000-000000000001", hostname="x", domain="example.test", rr="A", server="192.0.2.77")      # would make it stale, if anybody looked
    reads = len(respx_mock.calls)
    async with SessionLocal() as db:
        counts = await approval_service.sweep(db, force=True)
    assert counts["stale"] == 0 and (await row_of(made["id"])).status == "open" and len(respx_mock.calls) == reads


@pytest.mark.asyncio
async def test_the_fingerprint_of_a_batch_binds_the_rows_their_order_the_live_state_and_the_firewall_record(client, respx_mock):
    import uuid as uuid_mod

    from app.models.host import OpnsenseHost
    from tests.test_approval_fingerprints import _fingerprint
    host_id, fw = await _env(client, respx_mock, "fw-b90")
    body = {"items": [dns(1), dns(2)], "source": "csv", "label": "one"}
    first = await _fingerprint("network.batch_execute", host_id, payload=body)
    assert len(first) == 64
    assert first == await _fingerprint("network.batch_execute", host_id, payload={**body, "preview_token": "t" * 64, "acknowledge": True, "acknowledged_risks": ["x"]}), \
        "token, acknowledgement and risk list are not part of what was approved"
    assert first == await _fingerprint("network.batch_execute", host_id, payload={**body, "label": "two", "source": "api"}), "label and source decide nothing"
    assert first != await _fingerprint("network.batch_execute", host_id, payload={**body, "items": body["items"][::-1]}), "the order is part of it"
    assert first != await _fingerprint("network.batch_execute", host_id, payload={**body, "items": [dns(1), dns(3)]})
    assert first != await _fingerprint("network.batch_execute", host_id, payload={**body, "items": [dns(1)]})
    fw.seed("dns_host", "eeeeeeee-0000-4000-8000-000000000001", hostname="x", domain="example.test", rr="A", server="192.0.2.77")
    assert first != await _fingerprint("network.batch_execute", host_id, payload=body), "the firewall changed since"
    fw.state["dns_host"].clear()
    assert first == await _fingerprint("network.batch_execute", host_id, payload=body)
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid_mod.UUID(host_id))
        host.verify_tls = not host.verify_tls
        await db.commit()
    assert first != await _fingerprint("network.batch_execute", host_id, payload=body), "how OPNexus talks to the firewall is part of what was approved"


@pytest.mark.asyncio
async def test_the_picture_of_a_request_and_its_fingerprint_read_the_firewall_once_per_call(client, respx_mock):
    """A batch preview is about 130 reads: asking for the picture and the fingerprint of the same call inside one memo must not double them."""
    from app.models.host import OpnsenseHost
    from app.services import approval_registry as registry
    import uuid as uuid_mod
    host_id, fw = await _env(client, respx_mock, "fw-b91")
    route = registry.BY_KEY["network.batch_execute"]
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid_mod.UUID(host_id))
        body = {"items": [dns(1)], "source": "api", "label": ""}
        with registry.batch_preview_memo():
            first = await registry.preview_of(route, db, host, payload=body)
            reads = len(respx_mock.calls)
            second = await registry.preview_of(route, db, host, payload=dict(body))
            assert second is first and len(respx_mock.calls) == reads
        again = await registry.preview_of(route, db, host, payload=body)
        assert again is not first and len(respx_mock.calls) > reads, "outside the block every ask reads the firewall again"


# ── review round (Opus correctness + Q7): robust ends, budget, throttles, approval reads ─────────────────────────────────────────────

def _failing_audit(monkeypatch, kinds=("network",)):
    """The audit log cannot write the rows of these kinds any more (the batch's own start and end rows still go through)."""
    from app.services import audit_service
    real = audit_service.persist

    async def persist(**kwargs):
        if kwargs.get("kind") in kinds:
            raise RuntimeError("audit down for 192.0.2.77")
        return await real(**kwargs)
    monkeypatch.setattr(audit_service, "persist", persist)


@pytest.mark.asyncio
async def test_an_audit_row_that_cannot_be_written_stops_neither_the_writing_nor_the_taking_back(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b90")
    items = [dns(1), dns(2), dns(3)]
    plan = await _plan(client, host_id, items)
    fw.hooks.append(refuse("dns_host", "add", field="hostname", value="host-3"))
    _failing_audit(monkeypatch)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK", resp.text
    assert fw.uuids("dns_host") == [], "both written objects were taken back although no sub-row could be written"
    assert [e.status for e in await _events(host_id)] == ["started", "rolled_back"], "the end row of the batch itself is written"
    assert "192.0.2.77" not in resp.text


@pytest.mark.asyncio
async def test_an_unexpected_error_while_writing_takes_back_and_leaves_the_row_in_flight_as_unknown(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b91")
    items = [dns(1), dns(2), dns(3)]
    plan = await _plan(client, host_id, items)
    real = svc.opnsense_client.write_network_item

    async def write(host, kind, action, uuid, fields):
        if action == "add" and fields.get("hostname") == "host-3":
            raise RuntimeError("boom: secret value 198.51.100.77")
        return await real(host, kind, action, uuid, fields)
    monkeypatch.setattr(svc.opnsense_client, "write_network_item", write)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_PARTIAL", resp.text
    params = resp.json()["detail"]["params"]
    assert params["count"] == 1 and params["remaining"][0]["index"] == 2 and params["remaining"][0]["what"] == "unknown", "a write that was in flight is unknown, not 'not written'"
    assert fw.uuids("dns_host") == [], "what was written before it is taken back"
    assert "boom" not in resp.text and "198.51.100.77" not in resp.text
    ended = (await _events(host_id))[-1]
    assert ended.status == "partial" and ended.details["failure"] == {"code": "internal"}


@pytest.mark.asyncio
async def test_an_unexpected_error_in_taking_back_is_reported_as_partial_with_everything_written(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b92")
    items = [dns(1), dns(2), dns(3)]
    plan = await _plan(client, host_id, items)
    fw.hooks.append(refuse("dns_host", "add", field="hostname", value="host-3"))

    async def broken(*_a, **_k):
        raise RuntimeError("take-back broke")
    monkeypatch.setattr(svc, "_compensate", broken)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_PARTIAL"
    assert [r["index"] for r in resp.json()["detail"]["params"]["remaining"]] == [1, 0], "every written row, last first"
    assert [e.status for e in await _events(host_id)] == ["started", "partial"]


@pytest.mark.asyncio
async def test_an_unexpected_error_while_applying_is_uncertain_and_nothing_is_taken_back(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b93")
    items = [dns(1), dns(2)]
    plan = await _plan(client, host_id, items)

    async def broken(*_a, **_k):
        raise RuntimeError("apply broke")
    monkeypatch.setattr(svc, "_apply", broken)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN"
    assert len(fw.uuids("dns_host")) == 2 and [w[0] for w in fw.writes] == ["add", "add"], "the apply may have happened: nothing is deleted on a guess"
    assert (await _events(host_id))[-1].status == "apply_uncertain"


@pytest.mark.asyncio
async def test_a_uuid_the_firewall_gives_that_does_not_fit_the_audit_log_is_an_unclear_answer(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b94")
    items = [dns(1), dns(2)]
    plan = await _plan(client, host_id, items)

    def long_uuid(fw_, action, kind, uuid, payload):
        if action == "add" and payload.get("hostname") == "host-2":
            fw_.do(action, kind, uuid, payload)
            return httpx.Response(200, json={"result": "saved", "uuid": "z" * 40})
    fw.hooks.append(long_uuid)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK", resp.text
    assert resp.json()["detail"]["params"]["reason"] == "ambiguous"
    assert fw.uuids("dns_host") == [], "the object under its real uuid was found by looking and taken back as well"


@pytest.mark.asyncio
async def test_an_object_that_appears_under_an_unusable_uuid_is_named_by_nobody_and_left_alone(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b95")
    items = [dns(1), dns(2)]
    plan = await _plan(client, host_id, items)

    def odd(fw_, action, kind, uuid, payload):
        if action == "add" and payload.get("hostname") == "host-2":
            fw_.state["dns_host"]["z" * 40] = dict(payload)
            return httpx.Response(200, json={"result": "saved"})
    fw.hooks.append(odd)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_PARTIAL"
    remaining = resp.json()["detail"]["params"]["remaining"]
    assert remaining[0]["what"] == "unknown" and remaining[0]["candidates"] == [], "an id that cannot be stored is not offered as a candidate"
    assert "z" * 40 in fw.state["dns_host"]


@pytest.mark.asyncio
async def test_a_stale_acknowledgement_gives_the_guard_throttle_back_like_the_single_change(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b96", base=NAMED_BASE)
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000003", hostname="host-d", domain="example.test", rr="A", server="192.0.2.12", enabled="1", secret_note="x")
    items = [dns_named(1), change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000003")]
    token = (await _plan(client, host_id, items))["token"]
    released = []
    monkeypatch.setattr(svc.ncs, "release_guard_throttle", lambda host: released.append(host.name))
    required = await _run(client, host_id, items, token, ack=True)
    assert required.status_code == 409 and required.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and released == [], "only a stale list gives it back"
    stale = await _run(client, host_id, items, token, ack=True, risks=["hostname_dns"])
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "NETWORK_ACK_STALE"
    assert released == ["fw-b96"]


@pytest.mark.asyncio
async def test_risks_without_the_list_of_confirmed_risks_are_not_confirmed_by_a_bare_flag(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b97", base=NAMED_BASE)
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000003", hostname="host-d", domain="example.test", rr="A", server="192.0.2.12", enabled="1", secret_note="x")
    items = [dns_named(1), change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000003")]
    plan = await _plan(client, host_id, items)
    assert plan["requires_acknowledgement"] is True
    resp = await _run(client, host_id, items, plan["token"], ack=True)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"
    assert "batch_del_not_restorable" in resp.json()["detail"]["params"]["reasons"] and fw.writes == [] and fw.backups == 0


@pytest.mark.asyncio
async def test_a_reservation_added_before_the_delete_of_its_subnet_blocks_the_delete(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b98")
    subnet_uuid = fw.seed("kea_subnet", "cccccccc-0000-4000-8000-000000000001", subnet="192.0.2.0/24", pools="192.0.2.100-192.0.2.150")
    plan = await _plan(client, host_id, [reservation(subnet_uuid, 30), change("kea_subnet", "del", subnet_uuid)])
    blocks = {g["code"]: g["rows"] for g in plan["blocks"]}
    assert blocks.get("batch_del_referenced") == [1] and plan["can_execute"] is False, "the reservation of row 0 would be left without its subnet"
    alone = await _plan(client, host_id, [change("kea_subnet", "del", subnet_uuid)])
    assert "batch_del_referenced" not in [g["code"] for g in alone["blocks"]]


@pytest.mark.asyncio
async def test_a_firewall_too_slow_to_plan_ends_the_batch_before_it_starts_and_frees_the_lock(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b99")
    items = [dns(1), dns(2)]
    plan = await _plan(client, host_id, items)
    real = svc.build_plan

    async def slow(*args, **kwargs):
        await asyncio.sleep(30)
        return await real(*args, **kwargs)
    monkeypatch.setattr(svc, "build_plan", slow)
    monkeypatch.setattr(svc, "PLAN_DEADLINE", 0.05)
    resp = await asyncio.wait_for(_run(client, host_id, items, plan["token"]), 10)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_PLAN_TIMEOUT", resp.text
    assert fw.writes == [] and fw.backups == 0 and await _events(host_id) == []
    monkeypatch.setattr(svc, "build_plan", real)
    monkeypatch.setattr(svc, "PLAN_DEADLINE", 60)
    again = await _run(client, host_id, items, plan["token"])
    assert again.status_code == 200, (again.text, "the global lock was let go with the failed request")


@pytest.mark.asyncio
async def test_the_time_budget_runs_from_the_start_of_the_execute_and_not_from_the_first_write(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b100")
    items = [dns(1), dns(2)]
    plan = await _plan(client, host_id, items)
    now = {"t": 1000.0}
    monkeypatch.setattr(svc, "_clock", lambda: now["t"])
    real = svc.build_plan

    async def slow(*args, **kwargs):
        now["t"] += svc.WRITE_DEADLINE + 1          # the fresh planning used up the time for writing
        return await real(*args, **kwargs)
    monkeypatch.setattr(svc, "build_plan", slow)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK" and resp.json()["detail"]["params"]["reason"] == "deadline"
    assert fw.writes == [] and [e.status for e in await _events(host_id)] == ["started", "rolled_back"]


@pytest.mark.asyncio
async def test_a_wrong_token_costs_one_fresh_plan_per_firewall_in_the_interval(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b101")
    other, _fw2 = await _env(client, respx_mock, "fw-b101b", base="https://10.20.30.59")
    items = [dns(1)]
    token = (await _plan(client, host_id, items))["token"]
    monkeypatch.setattr(svc, "MISMATCH_INTERVAL", 5)
    clock = {"t": 100.0}
    monkeypatch.setattr(svc, "_wall_clock", lambda: clock["t"])
    first = await _run(client, host_id, items, "0" * 64)
    assert first.status_code == 409
    calls = len(respx_mock.calls)
    second = await _run(client, host_id, items, token)
    assert second.status_code == 429 and second.json()["detail"]["code"] == "NETWORK_BATCH_THROTTLED" and len(respx_mock.calls) == calls, "refused before anything was read"
    assert (await _run(client, other, items, "0" * 64)).status_code == 409, "the other firewall has its own interval"
    clock["t"] += 6
    assert (await _run(client, host_id, items, token)).status_code == 200


@pytest.mark.asyncio
async def test_a_status_call_that_fails_is_not_taken_for_a_running_service(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b102")
    fw.status["kea"] = None
    items = [subnet()]
    plan = await _plan(client, host_id, items)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN", resp.text
    assert resp.json()["detail"]["params"]["result"]["apply"] == {"kea": "unknown"}


@pytest.mark.asyncio
async def test_what_the_firewall_says_about_a_refusal_is_not_kept_in_the_audit_row_or_the_answer(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-b103")
    items = [dns(1), dns(2)]
    plan = await _plan(client, host_id, items)
    fw.hooks.append(lambda fw_, a, k, u, p: httpx.Response(200, json={"result": "failed", "validations": {"x": "address 192.0.2.250 is in use"}})
                    if (a, p.get("hostname")) == ("add", "host-2") else None)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["params"]["reason"] == "refused"
    assert "192.0.2.250" not in resp.text and "in use" not in resp.text
    end = (await _events(host_id))[-1]
    assert end.details["failure"] == {"code": "refused"} and "192.0.2.250" not in json.dumps(end.details)
    assert all("192.0.2.250" not in json.dumps(e.details) and "192.0.2.250" not in (e.message or "") for e in await _events(host_id, "network"))


def test_a_label_a_comment_or_a_value_with_an_invisible_character_is_refused():
    from pydantic import ValidationError
    from app.schemas.network_batch import NetworkBatchExecute
    for label in ("a‮b", "a​b", "a b", "a\x00b"):
        with pytest.raises(ValidationError):
            NetworkBatchRequest(items=[], label=label)
    with pytest.raises(ValidationError):
        NetworkBatchExecute(items=[], preview_token="0" * 64, comment="fine\n‮text")
    assert NetworkBatchExecute(items=[], preview_token="0" * 64, comment="two\nlines").comment == "two\nlines"
    bad = dict(dns(1), fields={**dns(1)["fields"], "hostname": "host​-1"})
    assert _reason(svc.validate_request, dns(2), bad) == {"reason": "bad_characters", "index": 1, "field": "hostname"}


def test_a_uuid_must_be_a_real_uuid_and_nothing_that_walks_a_path():
    from pydantic import ValidationError
    for bad in ("..", ".", "../x", "a/b", "o1", "aaaaaaaa-0000-4000-8000-00000000000", "aaaaaaaa-0000-4000-8000-0000000000011"):
        with pytest.raises(ValidationError):
            NetworkBatchItem(kind="dns_host", action="del", uuid=bad)
    assert NetworkBatchItem(kind="dns_host", action="del", uuid="AAAAAAAA-0000-4000-8000-000000000001").uuid


@pytest.mark.asyncio
async def test_the_risks_of_a_service_the_batch_does_not_write_to_are_not_shown(client, respx_mock, monkeypatch):
    from types import SimpleNamespace
    host_id, fw = await _env(client, respx_mock, "fw-b104")
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000001", hostname="host-a", domain="example.test", rr="A", server="192.0.2.10", enabled="1")

    async def role(db, host, item):
        return SimpleNamespace(role="unknown", source_host=None, unreadable=["fw-x"], reason=None)
    monkeypatch.setattr(svc.ha_sync_service, "sync_role", role)
    plan = await _plan(client, host_id, [change("dns_host", "set", "aaaaaaaa-0000-4000-8000-000000000001", server="192.0.2.10"), subnet()])
    assert [(g["code"], g["rows"]) for g in plan["risks"]] == [("batch_ha_role_unknown", [1])], "row 0 stays as it is: nothing of Unbound is written"


@pytest.mark.asyncio
async def test_the_cancelled_request_of_the_real_app_does_not_stop_the_batch(client, respx_mock, monkeypatch):
    """A closed browser ends the request in a cancel scope of anyio (Starlette's middleware): such a cancellation is delivered again at every await
    of the handler. The wait for the batch must neither give up nor spin on it: it sits in a shielded scope and is cancelled (asked) once at most."""
    import anyio
    from app.routers import network_batch as router
    host_id, fw = await _env(client, respx_mock, "fw-b105")
    items = [dns(1), dns(2), dns(3)]
    plan = await _plan(client, host_id, items)
    real = svc.opnsense_client.write_network_item

    async def slow_write(host, kind, action, uuid, fields):
        await asyncio.sleep(0.3)
        return await real(host, kind, action, uuid, fields)
    monkeypatch.setattr(svc.opnsense_client, "write_network_item", slow_write)
    waits = {"n": 0}
    real_shield = asyncio.shield

    def counting(task, **kwargs):
        if router.asyncio.current_task() is not None and getattr(task, "get_coro", None) and "execute" in repr(task.get_coro()):
            waits["n"] += 1
        return real_shield(task, **kwargs)
    monkeypatch.setattr(router.asyncio, "shield", counting)
    with anyio.move_on_after(0.4):                  # in the middle of the writing
        await _run(client, host_id, items, plan["token"])
    for _ in range(200):
        if any(e.status in svc.TERMINAL for e in await _events(host_id)):
            break
        await asyncio.sleep(0.1)
    assert [e.status for e in await _events(host_id)] == ["started", "applied"] and len(fw.uuids("dns_host")) == 3, "all three rows were written and applied"
    assert waits["n"] <= 5, f"the wait was cancelled again and again ({waits['n']} times) instead of once"


@pytest.mark.asyncio
async def test_the_approval_reads_a_batch_through_the_gate_of_the_preview_route(client, respx_mock, op, duty, monkeypatch):
    from tests.approval_flow_support import ask, ask_ok, code_of
    host_id, fw = await _env(client, respx_mock, "fw-b106")
    items = [dns(1), dns(2)]
    reads = []
    real = svc.preview

    async def counted(db, host, request):
        reads.append(1)
        return await real(db, host, request)
    monkeypatch.setattr(svc, "preview", counted)
    await _plan(client, host_id, items, source="csv", label="import")
    assert len(reads) == 1
    made = await ask_ok(op, {"method": "POST", "path": f"/api/hosts/{host_id}/network/batches", "body": {"items": items, "source": "csv", "label": "import"}})
    assert len(reads) == 1, "the request made right after the screen shows the same read"
    assert (await client.get(f"/api/approvals/{made['id']}")).status_code == 200 and len(reads) == 1, "and so does looking at it"
    clock = {"t": 0.0}
    monkeypatch.setattr(svc, "_wall_clock", lambda: clock["t"])
    svc._display_cache.clear()
    clock["t"] = 500.0
    await _plan(client, host_id, [dns(3)])
    assert len(reads) == 2
    clock["t"] += svc.DISPLAY_CACHE_S + 1
    assert svc.cached_preview(type("H", (), {"id": host_id})(), _req(dns(3))) is None, "after 30 seconds the read is made anew"
    # a second request for the same firewall is found before anything is read
    monkeypatch.setattr(svc, "_previews", asyncio.Semaphore(0))
    again = await ask(op, {"method": "POST", "path": f"/api/hosts/{host_id}/network/batches", "body": {"items": [dns(9)], "source": "csv", "label": "other"}})
    assert again.status_code == 409 and code_of(again) == "APPROVAL_ALREADY_OPEN", "the open request is found first, the busy gate is not even asked"


@pytest.mark.asyncio
async def test_asking_for_and_approving_a_batch_wait_for_a_free_read_slot_and_say_429(client, respx_mock, op, duty, monkeypatch):
    from tests.approval_flow_support import ask, ask_ok, code_of
    host_id, fw = await _env(client, respx_mock, "fw-b107")
    items = [dns(1)]
    call = {"method": "POST", "path": f"/api/hosts/{host_id}/network/batches", "body": {"items": items}}
    monkeypatch.setattr(svc, "_previews", asyncio.Semaphore(0))
    busy = await ask(op, call)
    assert busy.status_code == 429 and code_of(busy) == "NETWORK_BATCH_THROTTLED"
    monkeypatch.setattr(svc, "_previews", asyncio.Semaphore(svc.PREVIEW_PARALLEL))
    made = await ask_ok(op, call)
    assert made["summary"]["params"]["risks"] == 0 and made["summary"]["params"]["count"] == 1
    monkeypatch.setattr(svc, "_previews", asyncio.Semaphore(0))
    stuck = await client.post(f"/api/approvals/{made['id']}/approve", json={})
    assert stuck.status_code == 429, "the approver's read also waits for a free slot (the sweeper of the gate is one reader among others)"


@pytest.mark.asyncio
async def test_the_summary_of_an_approval_request_counts_the_risks_to_confirm(client, respx_mock, op, duty):
    from tests.approval_flow_support import ask_ok
    host_id, fw = await _env(client, respx_mock, "fw-b108", base=NAMED_BASE)
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000003", hostname="host-d", domain="example.test", rr="A", server="192.0.2.12", enabled="1", secret_note="x")
    made = await ask_ok(op, _call(host_id, [dns_named(1), change("dns_host", "del", "aaaaaaaa-0000-4000-8000-000000000003")]))
    assert made["summary"]["params"]["risks"] == 2


@pytest.mark.asyncio
async def test_a_preview_the_busy_gate_refuses_does_not_use_up_the_slot_of_the_firewall(client, respx_mock, monkeypatch):
    monkeypatch.setattr(svc, "PREVIEW_INTERVAL", 5)
    host_id, fw = await _env(client, respx_mock, "fw-b109")
    free = svc._previews
    monkeypatch.setattr(svc, "_previews", asyncio.Semaphore(0))
    assert (await _preview(client, host_id, [dns(1)])).status_code == 429
    monkeypatch.setattr(svc, "_previews", free)
    assert (await _preview(client, host_id, [dns(1)])).status_code == 200, "the refusal of the gate took no 5-second slot"


# ── re-review: a busy read gate or a wrong-token pause must not end an approved request ────────────────────────────────────────────

def test_a_429_not_now_sends_an_approved_call_back_to_open_and_nothing_else_with_429_does():
    from app.services import approval_executor as executor
    busy = httpx.Response(429, json={"detail": {"code": "NETWORK_BATCH_THROTTLED", "params": {"wait": 3}}})
    assert executor.classify(busy).status == "open"
    other = httpx.Response(429, json={"detail": {"code": "SOMETHING_ELSE", "params": {}}})
    assert executor.classify(other).status == "failed"


@pytest.mark.asyncio
async def test_the_replay_check_of_the_gate_is_not_turned_away_by_a_busy_read_gate(client, respx_mock, op, duty, monkeypatch):
    from app.services import approval_executor as executor
    from tests.approval_flow_support import ask_ok
    host_id, fw = await _env(client, respx_mock, "fw-b110")
    made = await ask_ok(op, _call(host_id, [dns(1)]))
    real_run = executor.run

    async def busy_run(app, call, *, cookie, claim):
        monkeypatch.setattr(svc, "_previews", asyncio.Semaphore(0))      # both read slots are taken while the approved call is replayed
        return await real_run(app, call, cookie=cookie, claim=claim)
    monkeypatch.setattr(executor, "run", busy_run)
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={})
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed", done.text
    assert len(fw.uuids("dns_host")) == 1


@pytest.mark.asyncio
async def test_a_not_now_answer_of_the_execute_leaves_the_request_open_and_it_can_be_approved_again(client, respx_mock, op, duty, monkeypatch):
    from tests.approval_flow_support import ask_ok
    host_id, fw = await _env(client, respx_mock, "fw-b111")
    made = await ask_ok(op, _call(host_id, [dns(1)]))
    monkeypatch.setattr(svc, "_mismatch_wait", lambda host: 3)
    first = await client.post(f"/api/approvals/{made['id']}/approve", json={})
    assert first.status_code == 429 and first.json()["detail"]["code"] == "NETWORK_BATCH_THROTTLED", first.text
    assert (await client.get(f"/api/approvals/{made['id']}")).json()["status"] == "open" and fw.writes == []
    monkeypatch.setattr(svc, "_mismatch_wait", lambda host: 0)
    again = await client.post(f"/api/approvals/{made['id']}/approve", json={})
    assert again.status_code == 200 and again.json()["request"]["status"] == "executed", again.text


def _lease_of(host_id):
    import uuid as uuid_mod
    from types import SimpleNamespace
    from app.services.network_change_service import network_lease
    return network_lease(SimpleNamespace(id=uuid_mod.UUID(host_id)))


@pytest.mark.asyncio
async def test_a_batch_of_a_firewall_with_a_running_apply_is_refused_by_the_lease_and_writes_nothing(client, respx_mock):
    """P2-18 review L-8: a batch that is valid in shape and token (the old check used empty rows, which fail validation first)."""
    host_id, fw = await _env(client, respx_mock, "fw-b114")
    items = [dns(1)]
    plan = await _plan(client, host_id, items)
    async with _lease_of(host_id):
        refused = await _run(client, host_id, items, plan["token"])
        assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_CHANGE_RUNNING", refused.text
        assert fw.writes == []
    assert (await _run(client, host_id, items, plan["token"])).status_code == 200, "the lease is free again"


@pytest.mark.asyncio
async def test_an_approved_batch_that_meets_a_running_apply_leaves_the_request_open_and_runs_afterwards(client, respx_mock, op, duty):
    """P2-18 review M-A: NETWORK_CHANGE_RUNNING is raised before anything is written, so the request is open again (not failed)."""
    from tests.approval_flow_support import ask_ok
    host_id, fw = await _env(client, respx_mock, "fw-b115")
    made = await ask_ok(op, _call(host_id, [dns(1)]))
    async with _lease_of(host_id):
        first = await client.post(f"/api/approvals/{made['id']}/approve", json={})
        assert first.status_code == 409 and first.json()["detail"]["code"] == "NETWORK_CHANGE_RUNNING", first.text
        assert (await client.get(f"/api/approvals/{made['id']}")).json()["status"] == "open" and fw.writes == []
    again = await client.post(f"/api/approvals/{made['id']}/approve", json={})
    assert again.status_code == 200 and again.json()["request"]["status"] == "executed", again.text


@pytest.mark.asyncio
async def test_a_wrong_token_of_one_account_does_not_pause_the_others_on_the_same_firewall(client, respx_mock, op, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b112")
    items = [dns(1)]
    token = (await _plan(client, host_id, items))["token"]
    monkeypatch.setattr(svc, "MISMATCH_INTERVAL", 5)
    monkeypatch.setattr(svc, "_wall_clock", lambda: 100.0)
    assert (await _run(client, host_id, items, "0" * 64)).status_code == 409
    assert (await _run(client, host_id, items, token)).status_code == 429, "the same account is paused"
    other = await op.post(f"/api/hosts/{host_id}/network/batches", json={"items": items, "preview_token": token, "acknowledge": False})
    assert other.status_code == 200, other.text


@pytest.mark.asyncio
async def test_an_unexpected_error_before_the_write_names_the_row_it_happened_in(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-b113")
    items = [dns(1), dns(2), dns(3)]
    plan = await _plan(client, host_id, items)
    real = svc._resolve_send

    def resolve(row, created):
        if row["index"] == 2:
            raise RuntimeError("no way")
        return real(row, created)
    monkeypatch.setattr(svc, "_resolve_send", resolve)
    resp = await _run(client, host_id, items, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK", resp.text
    assert resp.json()["detail"]["params"]["failed_index"] == 2 and fw.uuids("dns_host") == []
