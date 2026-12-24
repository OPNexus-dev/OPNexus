"""Undo from the change history (1.44 Phase 2, P2-21): the counter-change of a stored change, the check that nobody changed the object since,
and that nothing here writes. The firewall is the small stateful mock of tests/network_batch_support.py; every address and name is an example.
"""
import uuid as uuid_mod

from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import dhcp_leases, network_undo_service as svc
from tests.network_batch_support import FakeFirewall
from tests.test_network import _host, _mock
from tests.test_network_batch import change, dhcp_host, dns, reservation, subnet, _events, _plan, _preview, _run
from tests.test_network_changes import MGMT, _unbound_status, opnexus_seen  # noqa: F401 - the fixture is used implicitly

A = "aaaaaaaa-0000-4000-8000-000000000001"
B = "aaaaaaaa-0000-4000-8000-000000000002"
S = "bbbbbbbb-0000-4000-8000-000000000001"
R = "cccccccc-0000-4000-8000-000000000001"


@pytest.fixture(autouse=True)
def no_throttle(monkeypatch):
    from app.services import network_batch_service as batch
    monkeypatch.setattr(batch, "PREVIEW_INTERVAL", 0)
    monkeypatch.setattr(batch, "MISMATCH_INTERVAL", 0)
    monkeypatch.setattr(svc, "CHECK_INTERVAL", 0)
    batch._display_cache.clear()
    batch._mismatch_at.clear()


async def _env(client, respx_mock, name):
    host_id = await _host(client, respx_mock, base=MGMT, name=name)
    fw = FakeFirewall(respx_mock, MGMT)
    _mock(respx_mock, base=MGMT)
    _unbound_status(respx_mock, MGMT)
    return host_id, fw


def _seed_a(fw, **extra):
    fw.seed("dns_host", A, hostname="host-a", domain="example.test", rr="A", server="192.0.2.10", enabled="1", **extra)


async def _single(client, host_id, body, ack=True, undo_of=None, expect=200):
    plan = await client.post(f"/api/hosts/{host_id}/network/changes/preview", json=body)
    assert plan.status_code == 200, plan.text
    extra = {"undo_of": str(undo_of)} if undo_of else {}
    resp = await client.post(f"/api/hosts/{host_id}/network/changes", json={**body, **extra, "preview_token": plan.json()["token"], "acknowledge": ack})
    assert resp.status_code == expect, resp.text
    return resp.json()


async def _final(host_id, kind="network", index=None):
    """The newest applied/unverified entry of the history (a single change, or the batch entry)."""
    events = [e for e in await _events(host_id, kind) if e.status in ("applied", "unverified")]
    assert events, "no finished entry in the history"
    return events[-1] if index is None else [e for e in events if (e.details or {}).get("index") == index][-1]


async def _plan_of(client, host_id, event, expect=200):
    resp = await client.get(f"/api/hosts/{host_id}/network/undo/{event.id}")
    assert resp.status_code == expect, resp.text
    return resp.json()


def _reason(resp_json: dict) -> dict:
    assert resp_json["detail"]["code"] == "NETWORK_UNDO_REFUSED"
    return resp_json["detail"]["params"]


async def _put(host_id, **kw) -> AuditEvent:  # noqa: C901
    """A history entry written by hand, for the shapes the code under test must refuse."""
    event = AuditEvent(correlation_id=kw.pop("correlation_id", str(uuid_mod.uuid4())), actor="tester", host_id=host_id, host_name="fw", status=kw.pop("status", "applied"),
                       kind=kw.pop("kind", "network"), action=kw.pop("action", "dns_host.set"), entity_id=kw.pop("entity_id", A), entity_name="x",
                       details=kw.pop("details", {}))
    async with SessionLocal() as db:
        db.add(event)
        await db.commit()
        await db.refresh(event)
    return event


async def _count() -> int:
    async with SessionLocal() as db:
        return await db.scalar(select(func.count()).select_from(AuditEvent))


# ── a single change ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_set_is_taken_back_by_setting_the_changed_fields_to_their_old_values_and_goes_through_the_normal_route(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u01")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99", "enabled": "1"}})
    plan = await _plan_of(client, host_id, await _final(host_id))
    assert plan["source"] == "single" and plan["lossy"] is False and plan["host_name"] == "fw-u01"
    # `enabled` was sent but did not change: only the field that really changed comes back
    assert plan["items"] == [{"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.10"}}]
    await _single(client, host_id, plan["items"][0])
    assert fw.state["dns_host"][A]["server"] == "192.0.2.10"
    # the counter-change left an entry of its own: two finished entries now, the second one is the counter-change
    finished = [e for e in await _events(host_id, "network") if e.status == "applied"]
    assert len(finished) == 2 and finished[1].details["after"] == {"server": "192.0.2.10"}


@pytest.mark.asyncio
async def test_an_add_is_taken_back_by_deleting_the_object_the_history_names(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u02")
    made = await _single(client, host_id, {"kind": "dns_host", "action": "add", "fields": dns(5)["fields"]})
    entry = await _final(host_id)
    assert entry.details["result_uuid"] == made["uuid"], "the history keeps which object the add made"
    plan = await _plan_of(client, host_id, entry)
    assert plan["items"] == [{"kind": "dns_host", "action": "del", "uuid": made["uuid"], "fields": {}}]
    await _single(client, host_id, plan["items"][0])
    assert fw.state["dns_host"] == {}


@pytest.mark.asyncio
async def test_a_delete_is_taken_back_by_adding_the_object_with_its_old_values(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u03")
    _seed_a(fw, description="")
    fw.row_extra[A] = {"_children": [{"uuid": "x"}]}              # one alias name hangs under the override: the history records the warning
    await _single(client, host_id, {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}})
    assert fw.state["dns_host"] == {}
    plan = await _plan_of(client, host_id, await _final(host_id))
    item = plan["items"][0]
    assert item["action"] == "add" and item["uuid"] is None and plan["lossy"] is True, "the alias names of a host override do not come back (recorded warning)"
    assert item["fields"] == {"hostname": "host-a", "domain": "example.test", "rr": "A", "server": "192.0.2.10", "enabled": "1"}, "an empty field is not sent"
    await _single(client, host_id, item)
    assert [n["hostname"] for n in fw.state["dns_host"].values()] == ["host-a"]


@pytest.mark.asyncio
async def test_only_a_finished_change_can_be_taken_back_and_an_unverified_one_too(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u04")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    started = [e for e in await _events(host_id, "network") if e.status == "started"][0]
    assert _reason(await _plan_of(client, host_id, started, 409))["reason"] == "not_applied"
    applied = await _final(host_id)
    unverified = await _put(host_id, status="unverified", details=applied.details)
    assert (await _plan_of(client, host_id, unverified))["items"][0]["fields"] == {"server": "192.0.2.10"}
    for status in ("rejected", "aborted", "apply_uncertain", "written", "rolled_back"):
        entry = await _put(host_id, status=status, details=applied.details)
        assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "not_applied", status


# ── somebody changed it since ───────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_set_is_refused_when_a_changed_field_was_changed_again_and_the_answer_names_the_field_not_the_value(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u05")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99", "domain": "other.example.test"}})
    fw.state["dns_host"][A]["server"] = "192.0.2.77"           # somebody else, later
    before, writes = await _count(), len(fw.writes)
    resp = await client.get(f"/api/hosts/{host_id}/network/undo/{(await _final(host_id)).id}")
    assert resp.status_code == 409
    assert _reason(resp.json()) == {"reason": "changed_since", "fields": "server"}
    assert "192.0.2" not in resp.text, "no value in the refusal"
    assert len(fw.writes) == writes
    assert await _count() == before, "asking writes nothing to the history"


@pytest.mark.asyncio
async def test_a_field_the_change_did_not_touch_may_have_been_edited_since_without_blocking_the_undo(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u06")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    fw.state["dns_host"][A]["domain"] = "later.example.test"
    plan = await _plan_of(client, host_id, await _final(host_id))
    assert plan["items"][0]["fields"] == {"server": "192.0.2.10"}, "the counter-change writes the changed field only"


@pytest.mark.asyncio
async def test_a_set_that_was_already_taken_back_says_so(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u07")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    entry = await _final(host_id)
    fw.state["dns_host"][A]["server"] = "192.0.2.10"
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "already_undone"


@pytest.mark.asyncio
async def test_an_add_is_refused_when_the_object_is_gone_or_was_edited(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u08")
    made = await _single(client, host_id, {"kind": "dns_host", "action": "add", "fields": dns(5)["fields"]})
    entry = await _final(host_id)
    fw.state["dns_host"][made["uuid"]]["server"] = "192.0.2.123"
    assert _reason(await _plan_of(client, host_id, entry, 409)) == {"reason": "changed_since", "fields": "server"}
    del fw.state["dns_host"][made["uuid"]]
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "gone"


@pytest.mark.asyncio
async def test_a_delete_is_refused_when_the_object_is_there_again(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u09")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}})
    entry = await _final(host_id)
    _seed_a(fw)
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "exists"


# ── what is not offered ─────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_entries_that_cannot_be_taken_back_are_refused_with_a_reason(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u10")
    _seed_a(fw)
    good = {"before": {"server": "192.0.2.10"}, "after": {"server": "192.0.2.99"}}
    cases = [
        ("wrong_kind", dict(action="vlan.set", details=good)),                                   # a kind that wires the network
        ("wrong_kind", dict(action="gateway_item.set", details=good)),
        ("wrong_kind", dict(kind="rules", action="dns_host.set", details=good)),                  # not a network entry
        ("wrong_kind", dict(action="dns_host.zap", details=good)),
        ("no_data", dict(details={})),
        ("no_data", dict(details={"before": {"server": "192.0.2.10"}})),
        ("no_data", dict(details={"before": "x", "after": {}})),
        ("no_data", dict(details={"before": {"server": "192.0.2.10"}, "after": {"server": "192.0.2.10"}})),     # nothing changed
        ("secret", dict(details={"before": {"server": "192.0.2.10"}, "after": {"server": "(gesetzt)"}})),
        ("secret", dict(details={"before": {"server": "(gesetzt)"}, "after": {"server": "192.0.2.99"}})),
        ("no_object", dict(entity_id=None, details=good)),
        ("no_object", dict(entity_id="../x", details=good)),
        ("part_of_batch", dict(details={**good, "batch_id": "b", "index": 0})),
    ]
    for reason, kw in cases:
        entry = await _put(host_id, **kw)
        assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == reason, (reason, kw)
    # an add whose history entry never recorded the object (written before this release)
    old_add = await _put(host_id, action="dns_host.add", entity_id=None, details={"before": {}, "after": {"hostname": "x"}})
    assert _reason(await _plan_of(client, host_id, old_add, 409))["reason"] == "no_object"
    assert fw.writes == []


@pytest.mark.asyncio
async def test_an_entry_of_another_firewall_or_an_unknown_entry_is_not_found(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u11")
    other = await _put("00000000-0000-4000-8000-0000000000ff", details={"before": {"server": "a"}, "after": {"server": "b"}})
    for event_id in (other.id, uuid_mod.uuid4()):
        resp = await client.get(f"/api/hosts/{host_id}/network/undo/{event_id}")
        assert resp.status_code == 404 and resp.json()["detail"]["code"] == "NETWORK_UNDO_ENTRY_NOT_FOUND"
    assert (await client.get(f"/api/hosts/{uuid_mod.uuid4()}/network/undo/{other.id}")).status_code == 404


# ── a batch ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_batch_is_taken_back_in_reverse_order_by_a_new_batch_that_leaves_its_own_entry(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u20")
    _seed_a(fw)
    fw.seed("dns_host", B, hostname="host-b", domain="example.test", rr="A", server="192.0.2.11", enabled="1")
    items = [dns(7), change("dns_host", "set", A, server="192.0.2.99"), change("dns_host", "del", B)]
    plan = await _plan(client, host_id, items, label="import 1", source="csv")
    done = (await _run(client, host_id, items, plan["token"], label="import 1", source="csv")).json()
    entry = await _final(host_id, "network_batch")
    assert entry.entity_id == done["batch_id"]
    undo = await _plan_of(client, host_id, entry)
    assert undo["source"] == "batch" and undo["label"] == "import 1"
    created = done["created"]["0"]
    assert undo["items"] == [
        {"kind": "dns_host", "action": "add", "uuid": None, "fields": {"hostname": "host-b", "domain": "example.test", "rr": "A", "server": "192.0.2.11", "enabled": "1"}},
        {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.10"}},
        {"kind": "dns_host", "action": "del", "uuid": created, "fields": {}},
    ], "the last row of the batch comes back first"
    assert undo["lossy"] is False, "nothing recorded about lost values: nothing claimed"
    plan2 = await _plan(client, host_id, undo["items"], source="undo", label="undo")
    assert [r["verdict"] for r in plan2["rows"]] == ["new", "change", "change"]
    assert (await _run(client, host_id, undo["items"], plan2["token"], source="undo", label="undo")).status_code == 200
    assert [n["hostname"] for n in fw.state["dns_host"].values()].count("host-b") == 1 and fw.state["dns_host"][A]["server"] == "192.0.2.10"
    assert created not in fw.state["dns_host"]
    ends = [e for e in await _events(host_id) if e.status == "applied"]
    assert len(ends) == 2 and ends[1].entity_name == "undo" and ends[1].entity_id != entry.entity_id, "the undo is a batch of its own in the history"


@pytest.mark.asyncio
async def test_one_object_changed_since_refuses_the_whole_batch_and_names_the_row(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u21")
    _seed_a(fw)
    items = [dns(7), change("dns_host", "set", A, server="192.0.2.99")]
    plan = await _plan(client, host_id, items)
    await _run(client, host_id, items, plan["token"])
    entry = await _final(host_id, "network_batch")
    fw.state["dns_host"][A]["server"] = "192.0.2.77"
    writes_before = len(fw.writes)
    refused = _reason(await _plan_of(client, host_id, entry, 409))
    assert refused == {"reason": "changed_since", "fields": "server", "row": 1}
    assert len(fw.writes) == writes_before


@pytest.mark.asyncio
async def test_a_deleted_subnet_with_its_reservation_comes_back_subnet_first_and_the_reservation_points_at_its_row(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u22")
    fw.seed("kea_subnet", S, subnet="192.0.2.0/24", pools="192.0.2.100-192.0.2.150")
    fw.seed("kea_reservation", R, subnet=S, ip_address="192.0.2.50", hw_address="00:00:5e:00:53:50", description="printer 50")
    items = [{"kind": "kea_reservation", "action": "del", "uuid": R, "fields": {}}, {"kind": "kea_subnet", "action": "del", "uuid": S, "fields": {}}]
    plan = await _plan(client, host_id, items)
    assert (await _run(client, host_id, items, plan["token"])).status_code == 200
    undo = await _plan_of(client, host_id, await _final(host_id, "network_batch"))
    assert [i["kind"] for i in undo["items"]] == ["kea_subnet", "kea_reservation"]
    assert undo["items"][1]["fields"]["subnet"] == "$ref:0" and undo["items"][0]["fields"]["subnet"] == "192.0.2.0/24"
    plan2 = await _plan(client, host_id, undo["items"], source="undo")
    assert plan2["can_execute"] is True, plan2
    assert (await _run(client, host_id, undo["items"], plan2["token"], source="undo")).status_code == 200
    (new_subnet,) = fw.state["kea_subnet"]
    assert [r["subnet"] for r in fw.state["kea_reservation"].values()] == [new_subnet]


@pytest.mark.asyncio
async def test_a_batch_that_added_a_subnet_and_its_reservation_is_taken_back_reservation_first(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u23")
    items = [subnet(), reservation(0)]
    plan = await _plan(client, host_id, items)
    assert (await _run(client, host_id, items, plan["token"])).status_code == 200
    undo = await _plan_of(client, host_id, await _final(host_id, "network_batch"))
    assert [(i["kind"], i["action"]) for i in undo["items"]] == [("kea_reservation", "del"), ("kea_subnet", "del")]
    plan2 = await _plan(client, host_id, undo["items"], source="undo")
    assert plan2["can_execute"] is True
    assert (await _run(client, host_id, undo["items"], plan2["token"], source="undo")).status_code == 200
    assert fw.state["kea_subnet"] == {} and fw.state["kea_reservation"] == {}


def _kea_option(n: int = 0) -> dict:
    return {"kind": "kea_option", "action": "add", "fields": {"code": str(200 + n), "encoding": "string", "data": "x", "description": f"mig-opt-{n}"}}


OPT_OLD = "eeeeeeee-0000-4000-8000-000000000009"


async def _migration_shaped_batch(client, host_id, fw):
    """What a migration batch writes: an own option, the subnet that lists it (`$ref:0`), a reservation that names the subnet (`$ref:1`) and an older option."""
    fw.seed("kea_option", OPT_OLD, code="201", encoding="string", data="old", description="older option")
    items = [_kea_option(), subnet(option="$ref:0"), reservation(1, option=OPT_OLD)]
    plan = await _plan(client, host_id, items)
    assert plan["can_execute"] is True, plan["blocks"]
    done = (await _run(client, host_id, items, plan["token"])).json()
    return items, done


@pytest.mark.asyncio
async def test_a_batch_with_an_option_a_subnet_that_lists_it_and_a_reservation_is_taken_back_reservation_subnet_option_in_one_batch(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u47")
    items, done = await _migration_shaped_batch(client, host_id, fw)
    option, new_subnet, new_reservation = done["created"]["0"], done["created"]["1"], done["created"]["2"]
    assert fw.state["kea_subnet"][new_subnet]["option"] == option, "the subnet lists the option the batch made (the reference was resolved)"
    entry = await _final(host_id, "network_batch")
    undo = await _plan_of(client, host_id, entry)
    assert [(i["kind"], i["action"], i["uuid"]) for i in undo["items"]] == [
        ("kea_reservation", "del", new_reservation), ("kea_subnet", "del", new_subnet), ("kea_option", "del", option)], "what depends on another object goes first"
    assert all(i["fields"] == {} for i in undo["items"]), "a delete carries no field, so no `$ref:` is left in it"
    plan = await _plan(client, host_id, undo["items"], source="undo", label="undo")
    assert plan["can_execute"] is True and plan["blocks"] == [], "the option is not 'in use' by the subnet this same batch deletes first"
    assert (await _run(client, host_id, undo["items"], plan["token"], source="undo", label="undo", undo_of=str(entry.id))).status_code == 200
    assert fw.state["kea_subnet"] == {} and fw.state["kea_reservation"] == {}
    assert list(fw.state["kea_option"]) == [OPT_OLD], "only the option the batch made is gone"
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "already_undone"


@pytest.mark.asyncio
async def test_an_option_that_something_else_uses_now_stops_the_undo_but_a_user_the_undo_deletes_does_not(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u48")
    _items, done = await _migration_shaped_batch(client, host_id, fw)
    option, new_subnet = done["created"]["0"], done["created"]["1"]
    entry = await _final(host_id, "network_batch")
    other = "bbbbbbbb-0000-4000-8000-000000000002"
    fw.seed("kea_subnet", other, subnet="198.51.100.0/24", pools="198.51.100.10-198.51.100.20")
    fw.seed("kea_reservation", R, subnet=other, ip_address="198.51.100.77", hw_address="00:00:5e:00:53:77", option=option)
    assert _reason(await _plan_of(client, host_id, entry, 409)) == {"reason": "referenced", "row": 0}, "a reservation of a later change lists the option: the option row is named"
    del fw.state["kea_reservation"][R]
    fw.state["kea_subnet"][other]["option"] = option
    assert _reason(await _plan_of(client, host_id, entry, 409)) == {"reason": "referenced", "row": 0}, "so does another subnet"
    fw.state["kea_subnet"][other]["option"] = ""
    assert [i["kind"] for i in (await _plan_of(client, host_id, entry))["items"]] == ["kea_reservation", "kea_subnet", "kea_option"], "the subnet and reservation of the batch itself do not stand in the way"


@pytest.mark.asyncio
async def test_the_batch_guard_lets_an_option_go_only_after_the_users_the_same_batch_deletes_before_it(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u49")
    _items, done = await _migration_shaped_batch(client, host_id, fw)
    option, new_subnet, new_reservation = done["created"]["0"], done["created"]["1"], done["created"]["2"]
    gone_subnet, gone_option = change("kea_subnet", "del", new_subnet), change("kea_option", "del", option)
    gone_reservation = change("kea_reservation", "del", new_reservation)
    for items in ([gone_option, gone_reservation, gone_subnet], [gone_reservation, gone_option, gone_subnet], [gone_option]):
        plan = await _plan(client, host_id, items, source="undo")
        assert plan["can_execute"] is False and [b["code"] for b in plan["blocks"]] == ["dhcp_option_in_use"], "the option goes before its user: blocked"
    ok = await _plan(client, host_id, [gone_reservation, gone_subnet, gone_option], source="undo")
    assert ok["can_execute"] is True and ok["blocks"] == []


async def _shaped_with_two_users(client, host_id, fw):
    """The migration-shaped batch, and the reservation lists the batch's option as well (so the option has TWO live users: reservation and subnet)."""
    _items, done = await _migration_shaped_batch(client, host_id, fw)
    option, new_subnet, new_reservation = done["created"]["0"], done["created"]["1"], done["created"]["2"]
    fw.state["kea_reservation"][new_reservation]["option"] = f"{OPT_OLD},{option}"
    return option, new_subnet, new_reservation


@pytest.mark.asyncio
async def test_a_batch_that_names_an_option_in_one_row_and_deletes_it_in_another_is_refused_whatever_the_order(client, respx_mock):
    """P2-20 review M-1: the lift of the option guard must never let through a batch that leaves a subnet or reservation listing a deleted option."""
    host_id, fw = await _env(client, respx_mock, "fw-u50")
    option, new_subnet, new_reservation = await _shaped_with_two_users(client, host_id, fw)
    del_res, del_option = change("kea_reservation", "del", new_reservation), change("kea_option", "del", option)
    set_subnet = change("kea_subnet", "set", new_subnet, option=option)
    set_res = change("kea_reservation", "set", new_reservation, option=option)
    cases = [([del_res, set_subnet, del_option], 1, 2), ([set_subnet, del_option], 0, 1), ([del_option, set_subnet], 1, 0),
             ([set_res, del_option], 0, 1), ([subnet(option=option), del_option], 0, 1), ([del_option, reservation(new_subnet, option=option)], 1, 0)]
    for items, at, target in cases:
        resp = await _preview(client, host_id, items, source="undo")
        assert resp.status_code == 422, resp.text
        assert resp.json()["detail"]["params"] == {"reason": "ref_deleted", "field": "option", "index": at, "target": target}, items
    fine = await _plan(client, host_id, [del_res, change("kea_subnet", "set", new_subnet, description="renamed"), del_option], source="undo")
    assert [b["code"] for b in fine["blocks"]] == ["dhcp_option_in_use"], "a row that does not name the option is no reference (the block stays: the subnet still lists it)"


@pytest.mark.asyncio
async def test_the_lift_keeps_the_block_when_the_users_could_not_all_be_read(client, respx_mock):
    """L-1: users that are all deleted earlier are not enough when another object of the same kind could not be read (it might list the option)."""
    host_id, fw = await _env(client, respx_mock, "fw-u51")
    option, new_subnet, new_reservation = await _shaped_with_two_users(client, host_id, fw)
    items = [change("kea_reservation", "del", new_reservation), change("kea_subnet", "del", new_subnet), change("kea_option", "del", option)]
    ok = await _plan(client, host_id, items, source="undo")
    assert ok["can_execute"] is True and ok["blocks"] == []
    unread = "dddddddd-0000-4000-8000-000000000004"
    fw.seed("kea_subnet", unread, subnet="198.51.100.0/24", pools="198.51.100.10-198.51.100.20")      # a search row without the field `option`: the object itself is read
    import httpx

    def broken(_fw, action, kind, uuid, _payload):
        return httpx.Response(500, json={"status": "error"}) if (action, kind, uuid) == ("get", "kea_subnet", unread) else None
    fw.hooks.append(broken)
    blocked = await _plan(client, host_id, items, source="undo")
    assert blocked["can_execute"] is False and [b["code"] for b in blocked["blocks"]] == ["dhcp_option_in_use"]


@pytest.mark.asyncio
async def test_a_user_that_the_batch_only_changes_keeps_the_option_block(client, respx_mock):
    """L-1: the subnet that lists the option is CHANGED (not deleted) by an earlier row: the option is still in use for the firewall until the write, and the
    plan says so (a set row that removes the reference is a known limit, see BACKLOG)."""
    host_id, fw = await _env(client, respx_mock, "fw-u52")
    option, new_subnet, new_reservation = await _shaped_with_two_users(client, host_id, fw)
    items = [change("kea_reservation", "del", new_reservation), change("kea_subnet", "set", new_subnet, option=""), change("kea_option", "del", option)]
    plan = await _plan(client, host_id, items, source="undo")
    assert plan["can_execute"] is False and [b["code"] for b in plan["blocks"]] == ["dhcp_option_in_use"]


@pytest.mark.asyncio
async def test_the_undo_of_a_batch_that_added_an_option_and_pointed_a_subnet_at_it_is_refused_as_referenced(client, respx_mock):
    """L-1/L-2: the counter-batch is [set subnet back, delete option]; the subnet is only CHANGED before the option row, so it still counts as a user."""
    host_id, fw = await _env(client, respx_mock, "fw-u53")
    fw.seed("kea_subnet", S, subnet="198.51.100.0/24", pools="198.51.100.10-198.51.100.20")
    items = [_kea_option(), change("kea_subnet", "set", S, option="$ref:0")]
    plan = await _plan(client, host_id, items)
    assert (await _run(client, host_id, items, plan["token"])).status_code == 200
    option = next(iter(fw.state["kea_option"]))
    assert fw.state["kea_subnet"][S]["option"] == option
    entry = await _final(host_id, "network_batch")
    assert _reason(await _plan_of(client, host_id, entry, 409)) == {"reason": "referenced", "row": 0}


def _readd(kind: str, old: str, **fields) -> dict:
    return {"kind": kind, "action": "add", "uuid": None, "fields": dict(fields), "old_uuid": old}


def test_the_order_of_an_undo_handles_a_list_field_part_by_part():
    """M-2: a subnet that comes back with two own options is placed after both and names them as the rows they are, the literal id stays."""
    o1, o2, s_old = "eeeeeeee-0000-4000-8000-000000000001", "eeeeeeee-0000-4000-8000-000000000002", "bbbbbbbb-0000-4000-8000-000000000009"
    rows = [_readd("kea_reservation", R, subnet=s_old, ip_address="192.0.2.50"), _readd("kea_subnet", s_old, subnet="192.0.2.0/24", option=f"{o1}, {OPT_OLD},{o2}"),
            _readd("kea_option", o2, code="202"), _readd("kea_option", o1, code="201")]
    ordered = svc._order(rows)
    assert [(i["kind"], i["old_uuid"]) for i in ordered] == [("kea_option", o1), ("kea_option", o2), ("kea_subnet", s_old), ("kea_reservation", R)]
    assert ordered[2]["fields"]["option"] == f"$ref:0,{OPT_OLD},$ref:1"
    assert ordered[3]["fields"]["subnet"] == "$ref:2", "the row numbers are written after the last move"


def test_a_set_that_points_a_subnet_back_at_options_that_come_back_names_them_by_row():
    o1, o2 = "eeeeeeee-0000-4000-8000-000000000001", "eeeeeeee-0000-4000-8000-000000000002"
    rows = [{"kind": "kea_subnet", "action": "set", "uuid": S, "fields": {"option": f"{o2},{o1}"}, "old_uuid": None}, _readd("kea_option", o1, code="201"), _readd("kea_option", o2, code="202")]
    ordered = svc._order(rows)
    assert [i["kind"] for i in ordered] == ["kea_option", "kea_option", "kea_subnet"]
    assert ordered[2]["fields"]["option"] == "$ref:0,$ref:1", "the list is rewritten in its own order: o2 is row 0, o1 is row 1"


@pytest.mark.asyncio
async def test_the_undo_of_the_undo_of_a_batch_with_two_own_options_makes_the_references_again(client, respx_mock):
    """M-2: undo of the undo of a migration shaped batch (TWO options on the subnet): the subnet is added after both options and lists the NEW uuids."""
    host_id, fw = await _env(client, respx_mock, "fw-u54")
    fw.seed("kea_option", OPT_OLD, code="201", encoding="string", data="old", description="older option")
    items = [_kea_option(0), _kea_option(1), subnet(option="$ref:0,$ref:1"), reservation(2, option=OPT_OLD)]
    plan = await _plan(client, host_id, items)
    done = (await _run(client, host_id, items, plan["token"])).json()
    o1, o2 = done["created"]["0"], done["created"]["1"]
    assert fw.state["kea_subnet"][done["created"]["2"]]["option"] == f"{o1},{o2}"
    first = await _final(host_id, "network_batch")
    undo = await _plan_of(client, host_id, first)
    assert [(i["kind"], i["action"]) for i in undo["items"]] == [("kea_reservation", "del"), ("kea_subnet", "del"), ("kea_option", "del"), ("kea_option", "del")]
    plan = await _plan(client, host_id, undo["items"], source="undo", label="undo")
    assert plan["can_execute"] is True and plan["blocks"] == [], plan["blocks"]
    assert (await _run(client, host_id, undo["items"], plan["token"], source="undo", label="undo", undo_of=str(first.id))).status_code == 200
    assert fw.state["kea_subnet"] == {} and list(fw.state["kea_option"]) == [OPT_OLD]
    second = await _final(host_id, "network_batch")
    again = await _plan_of(client, host_id, second)
    kinds = [i["kind"] for i in again["items"]]
    assert kinds == ["kea_option", "kea_option", "kea_subnet", "kea_reservation"] and all(i["action"] == "add" for i in again["items"])
    assert again["items"][2]["fields"]["option"] == "$ref:0,$ref:1" and again["items"][3]["fields"]["subnet"] == "$ref:2"
    plan = await _plan(client, host_id, again["items"], source="undo", label="undo")
    assert plan["can_execute"] is True, plan["blocks"]
    result = (await _run(client, host_id, again["items"], plan["token"], source="undo", label="undo", undo_of=str(second.id))).json()
    new_o1, new_o2, new_subnet = result["created"]["0"], result["created"]["1"], result["created"]["2"]
    assert fw.state["kea_subnet"][new_subnet]["option"] == f"{new_o1},{new_o2}", "both references point at the options that were just created, not the old ids"
    assert {o1, o2}.isdisjoint(fw.state["kea_option"])


@pytest.mark.asyncio
async def test_a_batch_that_deleted_a_reservation_with_an_option_and_the_option_is_not_taken_back_blind(client, respx_mock):
    """The option would come back under a new uuid, and a reservation cannot name a row: refused as ``parent_gone`` (the id would dangle), never guessed."""
    host_id, fw = await _env(client, respx_mock, "fw-u55")
    o = "eeeeeeee-0000-4000-8000-000000000011"
    fw.seed("kea_option", o, code="201", encoding="string", data="x", description="the option")
    fw.seed("kea_subnet", S, subnet="198.51.100.0/24", pools="198.51.100.10-198.51.100.20")
    fw.seed("kea_reservation", R, subnet=S, ip_address="198.51.100.77", hw_address="00:00:5e:00:53:77", option=o)
    items = [change("kea_reservation", "del", R), change("kea_option", "del", o)]
    plan = await _plan(client, host_id, items)
    risks = sorted({g["code"] for g in plan["risks"]})
    assert (await _run(client, host_id, items, plan["token"], ack=bool(risks), risks=risks or None)).status_code == 200
    entry = await _final(host_id, "network_batch")
    refused = _reason(await _plan_of(client, host_id, entry, 409))
    assert refused["reason"] == "parent_gone" and refused["fields"] == "option"


@pytest.mark.asyncio
async def test_a_batch_entry_that_did_not_end_applied_and_a_row_that_did_not_are_refused(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u24")
    items = [dns(7), dns(8)]
    plan = await _plan(client, host_id, items)
    await _run(client, host_id, items, plan["token"])
    batch = await _events(host_id)
    started = [e for e in batch if e.status == "started"][0]
    assert _reason(await _plan_of(client, host_id, started, 409))["reason"] == "not_applied"
    # a row whose newest step is not a finished one
    rows = [e for e in await _events(host_id, "network") if e.status == "applied"]
    await _put(host_id, status="compensation_failed", action=rows[1].action, entity_id=rows[1].entity_id, details=rows[1].details)
    assert _reason(await _plan_of(client, host_id, await _final(host_id, "network_batch"), 409)) == {"reason": "not_applied", "row": 1}


@pytest.mark.asyncio
async def test_a_batch_with_no_rows_in_the_history_and_a_too_big_one_are_refused(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-u25")
    empty = await _put(host_id, kind="network_batch", action="batch.execute", entity_id=str(uuid_mod.uuid4()), details={})
    assert _reason(await _plan_of(client, host_id, empty, 409))["reason"] == "no_data"
    items = [dns(7), dns(8)]
    plan = await _plan(client, host_id, items)
    await _run(client, host_id, items, plan["token"])
    monkeypatch.setattr(svc, "MAX_ROWS", 1)
    assert _reason(await _plan_of(client, host_id, await _final(host_id, "network_batch"), 409))["reason"] == "too_many"


@pytest.mark.asyncio
async def test_the_check_of_a_batch_reads_the_firewall_at_most_once_per_interval(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-u26")
    items = [dns(7)]
    plan = await _plan(client, host_id, items)
    await _run(client, host_id, items, plan["token"])
    entry = await _final(host_id, "network_batch")
    monkeypatch.setattr(svc, "CHECK_INTERVAL", 60)
    dhcp_leases._last_read.clear()
    assert (await client.get(f"/api/hosts/{host_id}/network/undo/{entry.id}")).status_code == 200
    resp = await client.get(f"/api/hosts/{host_id}/network/undo/{entry.id}")
    assert resp.status_code == 429 and resp.json()["detail"]["code"] == "NETWORK_BATCH_THROTTLED"


# ── the order of a batch, on its own ─────────────────────────────────────────────────────────────────────────────────────────────

def _add(kind, old, **fields):
    return {"kind": kind, "action": "add", "uuid": None, "fields": dict(fields), "old_uuid": old}


def test_a_subnet_that_comes_back_is_moved_before_the_reservation_that_names_it_and_only_that_reference_becomes_a_row_reference():
    reservation_1 = _add("kea_reservation", "r1", subnet="s1", ip_address="192.0.2.50")
    reservation_2 = _add("kea_reservation", "r2", subnet="s-live", ip_address="192.0.2.51")
    subnet_1 = _add("kea_subnet", "s1", subnet="192.0.2.0/24")
    out = svc._order([reservation_1, reservation_2, subnet_1])
    assert out == [subnet_1, reservation_1, reservation_2]
    assert reservation_1["fields"]["subnet"] == "$ref:0", "the row the subnet has now"
    assert reservation_2["fields"]["subnet"] == "s-live", "a subnet that was not deleted stays as it is"


def test_nothing_is_reordered_when_there_is_nothing_to_refer_to():
    items = [{"kind": "dns_host", "action": "del", "uuid": A, "fields": {}, "old_uuid": None}, _add("dns_host", "x", hostname="h")]
    assert svc._order(items) == items


# ── it writes nothing, and the way the screen uses it ────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_asking_for_the_plan_writes_nothing_to_the_firewall_or_the_history(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u30")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    entry = await _final(host_id)
    writes, events, backups = len(fw.writes), await _count(), fw.backups
    for _ in range(2):
        await _plan_of(client, host_id, entry)
    assert (len(fw.writes), await _count(), fw.backups, fw.reconfigured.count("unbound")) == (writes, events, backups, 1)


@pytest.mark.asyncio
async def test_the_plan_needs_audit_read_and_hosts_read_and_prepare(client, respx_mock):
    from tests.test_diagnostics import _role_client
    host_id, fw = await _env(client, respx_mock, "fw-u31")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    entry = await _final(host_id)
    url = f"/api/hosts/{host_id}/network/undo/{entry.id}"
    both = await _role_client(client, "both-u31", ["hosts.read", "hosts.prepare", "audit.read"])
    hosts_only = await _role_client(client, "hosts-u31", ["hosts.read"])
    audit_only = await _role_client(client, "audit-u31", ["audit.read"])
    assert (await both.get(url)).status_code == 200
    assert (await hosts_only.get(url)).status_code == 403, "the stored history needs audit.read"
    refused = await audit_only.get(url)
    assert refused.status_code == 403 and refused.json()["detail"]["params"] == {"permission": "hosts.read"}, "the live comparison needs hosts.read"
    for c in (both, hosts_only, audit_only):
        await c.aclose()


def test_the_route_is_one_audit_read_row_in_the_table_and_the_write_register_is_unchanged():
    from app.route_permissions import ROUTES
    table = {(m, p): perm for m, p, perm, _f in ROUTES}
    assert table[("GET", "/api/hosts/{host_id}/network/undo/{event_id}")] == "audit.read"
    # the history's undo adds no write route of its own (a fleet job's "undo" drafts a new job: its own routes, with their own rights and approval entry)
    assert not [k for k in table if "undo" in k[1] and k[0] != "GET" and not k[1].startswith(("/api/plugin-jobs/", "/api/setting-rollouts/", "/api/ids/profiles/"))], "undo adds no write route"


def test_the_mcp_reader_refuses_the_route():
    from app.routers.mcp import refused
    assert refused(f"/api/hosts/{A}/network/undo/{A}") and refused(f"/api/hosts/{A}/network/un%64o/{A}")
    assert not refused(f"/api/hosts/{A}/network/objects/dns_host")


@pytest.mark.asyncio
async def test_no_secret_reaches_the_plan_and_an_add_records_its_object_only_for_adds(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u32")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    assert "result_uuid" not in (await _final(host_id)).details
    assert set(svc.BATCH_KINDS) - {"kea_settings", "kea_ctrl_agent", "unbound_settings", "dnsmasq_settings"} == {"dns_host", "dns_forward", "dns_dot", "dhcp_host", "dhcp_range", "kea_subnet", "kea_reservation", "kea_option", "kea_peer"}      # P2-20 added kea_option, 1.45 K2 kea_peer


# ── H1: the same entry is not taken back twice, and a re-created object is not duplicated ────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_delete_cannot_be_taken_back_twice_and_taking_back_the_undo_makes_it_possible_again(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u40")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}})
    original = await _final(host_id)
    first = await _plan_of(client, host_id, original)
    await _single(client, host_id, first["items"][0], undo_of=original.id)
    undo_entry = await _final(host_id)
    assert undo_entry.details["undo_of"] == str(original.id), "the counter-change's entry says which entry it took back"
    assert [n["hostname"] for n in fw.state["dns_host"].values()] == ["host-a"]
    # a second plan, and a second execute from a second tab, are refused: the re-added object has a new uuid, so "the old uuid is gone" stays true
    assert _reason(await _plan_of(client, host_id, original, 409))["reason"] == "already_undone"
    again = await _single(client, host_id, first["items"][0], undo_of=original.id, expect=409)
    assert again["detail"]["params"]["reason"] == "already_undone"
    assert len(fw.state["dns_host"]) == 1, "no duplicate was made"
    # RV33: the history marks the original as taken back (so the page shows a badge and no Undo button)
    listed = {i["id"]: i for i in (await client.get("/api/audit", params={"host_id": host_id, "limit": 200})).json()["items"]}
    assert listed[str(original.id)]["undone_at"] and "undone_at" not in listed[str(undo_entry.id)]
    # RV35: the list of operations says it on the row too: the original's operation, not the undo's own
    ops = {o["correlation_id"]: o for o in (await client.get("/api/audit", params={"group": "operation", "host_id": host_id, "limit": 200})).json()["items"]}
    assert ops[original.correlation_id]["undone_at"] and "undone_at" not in ops[undo_entry.correlation_id]
    # the undo itself is taken back (its object deleted again): the original change is in effect again and can be taken back once more
    back = await _plan_of(client, host_id, undo_entry)
    await _single(client, host_id, back["items"][0], undo_of=undo_entry.id)
    assert fw.state["dns_host"] == {}
    assert (await _plan_of(client, host_id, original))["items"][0]["action"] == "add"
    listed = {i["id"]: i for i in (await client.get("/api/audit", params={"host_id": host_id, "limit": 200})).json()["items"]}
    assert "undone_at" not in listed[str(original.id)] and listed[str(undo_entry.id)]["undone_at"]      # the undo was taken back: the original is in effect again
    ops = {o["correlation_id"]: o for o in (await client.get("/api/audit", params={"group": "operation", "host_id": host_id, "limit": 200})).json()["items"]}
    assert "undone_at" not in ops[original.correlation_id] and ops[undo_entry.correlation_id]["undone_at"]


@pytest.mark.asyncio
async def test_a_batch_cannot_be_taken_back_twice(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u41")
    _seed_a(fw)
    items = [dns(7), change("dns_host", "set", A, server="192.0.2.99")]
    await _run(client, host_id, items, (await _plan(client, host_id, items))["token"])
    entry = await _final(host_id, "network_batch")
    undo = await _plan_of(client, host_id, entry)
    plan2 = await _plan(client, host_id, undo["items"], source="undo")
    plan3 = await _plan(client, host_id, undo["items"], source="undo")        # a second tab, opened before the first one wrote
    done = await _run(client, host_id, undo["items"], plan2["token"], source="undo", undo_of=str(entry.id))
    assert done.status_code == 200, done.text
    ends = [e for e in await _events(host_id) if e.status == "applied"]
    assert ends[-1].details["undo_of"] == str(entry.id)
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "already_undone"
    second = await _run(client, host_id, undo["items"], plan3["token"], source="undo", undo_of=str(entry.id))
    assert second.status_code == 409 and second.json()["detail"]["params"]["reason"] == "already_undone"


@pytest.mark.asyncio
async def test_the_marker_of_an_execute_must_name_a_finished_entry_of_this_firewall(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u42")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    started = [e for e in await _events(host_id, "network") if e.status == "started"][0]
    other = await _put("00000000-0000-4000-8000-0000000000fe", details={})
    body = {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.50"}}
    not_a_change = await _put(host_id, kind="rules", action="rule.set", details={})
    for marker in (uuid_mod.uuid4(), started.id, other.id, not_a_change.id):
        resp = await _single(client, host_id, body, undo_of=marker, expect=422)
        assert resp["detail"]["code"] == "NETWORK_UNDO_REFUSED" and resp["detail"]["params"] == {"reason": "bad_marker"}, marker
    assert fw.state["dns_host"][A]["server"] == "192.0.2.99", "nothing was written"
    bad = await client.post(f"/api/hosts/{host_id}/network/changes", json={**body, "preview_token": "a" * 64, "undo_of": "not-a-uuid"})
    assert bad.status_code == 422


@pytest.mark.asyncio
async def test_an_object_that_was_made_again_in_the_meantime_is_not_added_a_second_time(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u43")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}})
    entry = await _final(host_id)
    fw.seed("dns_host", B, hostname="Host-A", domain="example.test", rr="A", server="192.0.2.55", enabled="1")      # the same name by hand, case aside
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "exists"


@pytest.mark.parametrize("kind,wanted,row,duplicate", [
    ("dns_host", {"hostname": "h", "domain": "e.test", "rr": "A"}, {"hostname": "H", "domain": "e.test", "rr": "A"}, True),
    ("dns_host", {"hostname": "h", "domain": "e.test", "rr": "A"}, {"hostname": "h", "domain": "e.test", "rr": "AAAA"}, False),
    ("dns_forward", {"domain": "", "server": "192.0.2.1", "port": ""}, {"domain": "", "server": "192.0.2.1", "port": ""}, True),
    ("dns_forward", {"domain": "a.test", "server": "192.0.2.1", "port": "53"}, {"domain": "a.test", "server": "192.0.2.2", "port": "53"}, False),
    ("dhcp_host", {"hwaddr": "00:00:5e:00:53:01", "host": "x"}, {"hwaddr": "00:00:5E:00:53:02,00:00:5e:00:53:01", "host": "y"}, True),
    ("dhcp_host", {"hwaddr": "", "host": "x", "domain": "", "ip": "192.0.2.5"}, {"hwaddr": "", "host": "y", "domain": "", "ip": "192.0.2.5"}, False),
    ("dhcp_host", {"hwaddr": "", "host": "x", "domain": "d.test", "ip": "192.0.2.5"}, {"hwaddr": "", "host": "x", "domain": "d.test", "ip": "192.0.2.5"}, True),
    ("dhcp_range", {"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20"}, {"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20"}, True),
    ("kea_subnet", {"subnet": "192.0.2.0/24"}, {"subnet": "192.0.2.0/24"}, True),
    ("kea_subnet", {"subnet": "192.0.2.0/24"}, {"subnet": "198.51.100.0/24"}, False),
    ("kea_reservation", {"subnet": "s1", "hw_address": "00:00:5e:00:53:01", "ip_address": "192.0.2.5"}, {"subnet": "s1", "hw_address": "00:00:5e:00:53:01", "ip_address": "192.0.2.6"}, True),
    ("kea_reservation", {"subnet": "s1", "hw_address": "00:00:5e:00:53:01", "ip_address": "192.0.2.5"}, {"subnet": "s2", "hw_address": "00:00:5e:00:53:09", "ip_address": "192.0.2.5"}, False),
    ("kea_reservation", {"subnet": "s1", "hw_address": "00:00:5e:00:53:01", "ip_address": "192.0.2.5"}, {"subnet": "s1", "hw_address": "00:00:5e:00:53:09", "ip_address": "192.0.2.5"}, True),
    # RV30: an own DHCP option and a boot entry are the same twice when type, code, interface and tag agree
    ("dnsmasq_option", {"type": "set", "option": "6", "option6": "", "interface": "lan", "tag": "", "value": "192.0.2.53"}, {"type": "set", "option": "6", "option6": "", "interface": "lan", "tag": "", "value": "192.0.2.54"}, True),
    ("dnsmasq_option", {"type": "set", "option": "6", "interface": "lan"}, {"type": "set", "option": "6", "interface": "opt1"}, False),
    ("dnsmasq_option", {"type": "match", "option": "6", "interface": "lan"}, {"type": "set", "option": "6", "interface": "lan"}, False),
    ("dnsmasq_boot", {"interface": "lan", "tag": "", "filename": "pxelinux.0", "address": "192.0.2.69"}, {"interface": "lan", "tag": "", "filename": "pxelinux.0", "address": "192.0.2.70"}, True),
    ("dnsmasq_boot", {"interface": "lan", "filename": "pxelinux.0"}, {"interface": "lan", "filename": "other.0"}, False),
])
def test_the_natural_key_of_each_kind_decides_what_a_duplicate_is(kind, wanted, row, duplicate):
    assert svc._duplicate(kind, wanted, [{"uuid": "other", **row}], None, None) is duplicate
    assert svc._duplicate(kind, wanted, [{"uuid": "me", **row}], "me", None) is False, "the object itself is no duplicate"


def test_only_a_key_that_contains_a_changed_field_counts_for_a_set():
    row = {"uuid": "other", "hostname": "h", "domain": "e.test", "rr": "A"}
    wanted = {"hostname": "h", "domain": "e.test", "rr": "A", "server": "192.0.2.1"}
    assert svc._duplicate("dns_host", wanted, [row], "me", {"server"}) is False, "the key was already a duplicate before: not this undo's doing"
    assert svc._duplicate("dns_host", wanted, [row], "me", {"hostname"}) is True


@pytest.mark.asyncio
async def test_a_set_is_not_taken_back_to_a_name_that_another_object_holds_now(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u44")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"hostname": "host-z"}})
    entry = await _final(host_id)
    fw.seed("dns_host", B, hostname="host-a", domain="example.test", rr="A", server="192.0.2.77", enabled="1")      # somebody took the old name
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "value_taken"
    del fw.state["dns_host"][B]
    assert (await _plan_of(client, host_id, entry))["items"][0]["fields"] == {"hostname": "host-a"}


@pytest.mark.asyncio
async def test_an_added_subnet_is_not_deleted_while_a_reservation_still_uses_it_but_is_with_its_own_reservations(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u45")
    plan = await _plan(client, host_id, [subnet()])
    done = (await _run(client, host_id, [subnet()], plan["token"])).json()
    entry = await _final(host_id, "network_batch")
    new_subnet = done["created"]["0"]
    fw.seed("kea_reservation", R, subnet=new_subnet, ip_address="192.0.2.50", hw_address="00:00:5e:00:53:50", description="added later")
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "referenced"
    del fw.state["kea_reservation"][R]
    assert (await _plan_of(client, host_id, entry))["items"][0]["action"] == "del"


@pytest.mark.asyncio
async def test_a_single_added_subnet_is_not_deleted_while_a_reservation_uses_it(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u46")
    made = await _single(client, host_id, {"kind": "kea_subnet", "action": "add", "fields": subnet()["fields"]})
    entry = await _final(host_id)
    fw.seed("kea_reservation", R, subnet=made["uuid"], ip_address="192.0.2.50", hw_address="00:00:5e:00:53:50")
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "referenced"


# ── M3: every row of the batch must be in the history ────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_batch_whose_rows_are_not_all_in_the_history_is_refused(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u47")
    items = [dns(7), dns(8)]
    await _run(client, host_id, items, (await _plan(client, host_id, items))["token"])
    real = await _final(host_id, "network_batch")
    assert real.details["writes"] == 2
    for writes in (3, 1, None, "2", True):
        fake = await _put(host_id, kind="network_batch", action="batch.execute", entity_id=real.entity_id, details={**real.details, "writes": writes})
        assert _reason(await _plan_of(client, host_id, fake, 409))["reason"] == "no_data", writes
    one = [dns(9)]                                      # a batch of ONE row: True == 1 in Python, a flag is not a count
    await _run(client, host_id, one, (await _plan(client, host_id, one))["token"])
    real_one = await _final(host_id, "network_batch")
    assert real_one.details["writes"] == 1
    fake = await _put(host_id, kind="network_batch", action="batch.execute", entity_id=real_one.entity_id, details={**real_one.details, "writes": True})
    assert _reason(await _plan_of(client, host_id, fake, 409))["reason"] == "no_data"


# ── M4: a value that went away and came back ─────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_field_that_was_changed_and_changed_back_since_is_not_taken_back_blindly(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u48")
    _seed_a(fw)
    for value in ("192.0.2.99", "192.0.2.10", "192.0.2.99"):          # A, then B, then A again
        await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": value}})
    finished = [e for e in await _events(host_id, "network") if e.status == "applied"]
    assert fw.state["dns_host"][A]["server"] == "192.0.2.99"
    assert _reason(await _plan_of(client, host_id, finished[0], 409)) == {"reason": "changed_since", "fields": "server"}
    assert (await _plan_of(client, host_id, finished[2]))["items"][0]["fields"] == {"server": "192.0.2.10"}, "the newest change has nothing after it"


@pytest.mark.asyncio
async def test_a_later_entry_of_another_firewall_with_the_same_object_id_is_not_a_later_change(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u55")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    first = [e for e in await _events(host_id, "network") if e.status == "applied"][0]
    await _put(str(uuid_mod.uuid4()), action="dns_host.set", entity_id=A, details={"before": {"server": "192.0.2.99"}, "after": {"server": "192.0.2.77"}})
    assert (await _plan_of(client, host_id, first))["items"][0]["fields"] == {"server": "192.0.2.10"}


@pytest.mark.asyncio
async def test_a_later_change_of_another_field_does_not_stand_in_the_way(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u49")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"domain": "later.example.test"}})
    first = [e for e in await _events(host_id, "network") if e.status == "applied"][0]
    assert (await _plan_of(client, host_id, first))["items"][0]["fields"] == {"server": "192.0.2.10"}


@pytest.mark.asyncio
async def test_a_later_delete_of_the_object_blocks_the_undo_of_an_add(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u50")
    made = await _single(client, host_id, {"kind": "dns_host", "action": "add", "fields": dns(5)["fields"]})
    add_entry = await _final(host_id)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": made["uuid"], "fields": {"server": "192.0.2.99"}})
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": made["uuid"], "fields": {"server": "192.0.2.5"}})
    fw.state["dns_host"][made["uuid"]]["server"] = dns(5)["fields"]["server"]
    assert _reason(await _plan_of(client, host_id, add_entry, 409))["reason"] == "changed_since", "the object was edited twice since: it only looks untouched"


# ── L2 / L3 / L4 ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_reservation_moved_to_another_subnet_and_its_old_subnet_deleted_comes_back_pointing_at_the_new_subnet(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u51")
    s2 = "bbbbbbbb-0000-4000-8000-000000000002"
    fw.seed("kea_subnet", S, subnet="192.0.2.0/24", pools="192.0.2.100-192.0.2.150")
    fw.seed("kea_subnet", s2, subnet="198.51.100.0/24", pools="198.51.100.100-198.51.100.150")
    fw.seed("kea_reservation", R, subnet=S, ip_address="192.0.2.50", hw_address="00:00:5e:00:53:50")
    items = [{"kind": "kea_reservation", "action": "set", "uuid": R, "fields": {"subnet": s2, "ip_address": "198.51.100.50"}}, {"kind": "kea_subnet", "action": "del", "uuid": S, "fields": {}}]
    plan = await _plan(client, host_id, items)
    assert (await _run(client, host_id, items, plan["token"])).status_code == 200
    undo = await _plan_of(client, host_id, await _final(host_id, "network_batch"))
    assert [(i["kind"], i["action"]) for i in undo["items"]] == [("kea_subnet", "add"), ("kea_reservation", "set")]
    assert undo["items"][1]["fields"] == {"subnet": "$ref:0", "ip_address": "192.0.2.50"}
    plan2 = await _plan(client, host_id, undo["items"], source="undo")
    assert plan2["can_execute"] is True, [(r["index"], r["error"], r["blocks"]) for r in plan2["rows"]]
    assert (await _run(client, host_id, undo["items"], plan2["token"], source="undo")).status_code == 200
    (back,) = [u for u in fw.state["kea_subnet"] if u != s2]
    assert fw.state["kea_reservation"][R]["subnet"] == back


def _sub_row(host_id, batch_id, index, action, uuid, before, after):
    return _put(host_id, action=f"dns_host.{action}", entity_id=uuid, details={"batch_id": batch_id, "index": index, "before": before, "after": after})


@pytest.mark.asyncio
async def test_a_row_that_changed_nothing_is_skipped_and_a_batch_of_such_rows_has_nothing_to_take_back(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u52")
    _seed_a(fw)
    fw.seed("dns_host", B, hostname="host-b", domain="example.test", rr="A", server="192.0.2.11", enabled="1")
    fw.state["dns_host"][A]["server"] = "192.0.2.99"
    bid = str(uuid_mod.uuid4())
    await _sub_row(host_id, bid, 0, "set", A, {"server": "192.0.2.10"}, {"server": "192.0.2.99"})
    await _sub_row(host_id, bid, 1, "set", B, {"server": "192.0.2.11"}, {"server": "192.0.2.11"})
    batch = await _put(host_id, kind="network_batch", action="batch.execute", entity_id=bid, details={"batch_id": bid, "writes": 2})
    assert (await _plan_of(client, host_id, batch))["items"] == [{"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.10"}}]
    bid2 = str(uuid_mod.uuid4())
    await _sub_row(host_id, bid2, 0, "set", B, {"server": "192.0.2.11"}, {"server": "192.0.2.11"})
    only_noop = await _put(host_id, kind="network_batch", action="batch.execute", entity_id=bid2, details={"batch_id": bid2, "writes": 1})
    assert _reason(await _plan_of(client, host_id, only_noop, 409))["reason"] == "no_data"


@pytest.mark.asyncio
async def test_lossy_is_only_claimed_for_what_the_history_recorded(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u53")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}})
    entry = await _final(host_id)
    assert entry.details["warnings"] == [] and (await _plan_of(client, host_id, entry))["lossy"] is False, "a host override without alias names loses nothing"
    row = await _put(host_id, status="applied", action="dns_host.del", entity_id=A, details={**entry.details, "risks": ["batch_del_not_restorable"]})
    assert (await _plan_of(client, host_id, row))["lossy"] is True, "a recorded risk of a delete that cannot be brought back completely"


def test_decide_refuses_a_delete_when_an_object_with_that_uuid_is_live_whatever_its_values():
    spec = {"kind": "dns_host", "action": "del", "uuid": A, "before": {"hostname": "host-a"}, "after": {}}
    with pytest.raises(HTTPException) as exc:
        svc._decide(spec, {"hostname": "something-else"}, 3)
    assert exc.value.detail["params"] == {"reason": "exists", "row": 3}


def _entry(action, **details):
    return (None, SimpleNamespace(details=details), {"action": action})


def test_lossy_is_only_claimed_for_a_delete_and_for_exactly_the_two_recorded_signs():
    alias = {"warnings": ["dns_host_aliases_deleted"]}
    risk = {"risks": ["batch_del_not_restorable"]}
    assert svc._lossy([_entry("del", **alias)]) is True, "the recorded warning of a single delete"
    assert svc._lossy([_entry("del", **risk)]) is True, "the recorded risk of a batch row"
    assert svc._lossy([_entry("del")]) is False and svc._lossy([_entry("del", warnings=["other"], risks=["other"])]) is False
    assert svc._lossy([_entry("set", **alias), _entry("add", **risk)]) is False, "only a delete loses something"
    assert svc._lossy([_entry("set"), _entry("del", **alias)]) is True, "one row is enough"


# ── the secret conditions one by one ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_each_way_a_secret_can_show_up_in_an_entry_is_refused(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-u54")
    _seed_a(fw)
    masked_before = await _put(host_id, details={"before": {"server": "(gesetzt)"}, "after": {"server": "192.0.2.99"}})
    masked_after = await _put(host_id, details={"before": {"server": "192.0.2.10"}, "after": {"server": "(gesetzt)"}})
    plain = await _put(host_id, details={"before": {"server": "192.0.2.10"}, "after": {"server": "192.0.2.99"}})
    for entry in (masked_before, masked_after):
        assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "secret"
    fw.state["dns_host"][A]["server"] = "192.0.2.99"
    assert (await _plan_of(client, host_id, plain))["items"][0]["fields"] == {"server": "192.0.2.10"}
    monkeypatch.setitem(svc.SECRET_FIELDS, "dns_host", {"server"})          # a field the kind declares secret is refused even with a plain-looking value
    assert _reason(await _plan_of(client, host_id, plain, 409))["reason"] == "secret"


# ── RV30: the result of a change names its history entry, so an undo from the result dialog marks it ────────────────────────────

@pytest.mark.asyncio
async def test_the_result_of_a_single_change_names_its_history_entry_and_the_undo_marks_it(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u60")
    made = await _single(client, host_id, {"kind": "dns_host", "action": "add", "fields": dns(5)["fields"]})
    entry = await _final(host_id)
    assert made["event_id"] == str(entry.id), "the id of the entry the history shows, not of the 'started' row"
    # what the result dialog does: the counter-change it worked out itself (a delete of the new object), with the entry id of the result
    await _single(client, host_id, {"kind": "dns_host", "action": "del", "uuid": made["uuid"], "fields": {}}, undo_of=made["event_id"])
    assert fw.state["dns_host"] == {}
    assert (await _final(host_id)).details["undo_of"] == made["event_id"]
    # the history knows: not offered again, a second undo (from a second tab) is refused as already taken back
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "already_undone"


@pytest.mark.asyncio
async def test_the_result_of_a_batch_names_its_end_entry_and_the_counter_batch_marks_it(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-u62")
    _seed_a(fw)
    items = [dns(7), change("dns_host", "set", A, server="192.0.2.99")]
    done = (await _run(client, host_id, items, (await _plan(client, host_id, items))["token"])).json()
    entry = await _final(host_id, "network_batch")
    assert done["event_id"] == str(entry.id)
    undo = await _plan_of(client, host_id, entry)
    plan = await _plan(client, host_id, undo["items"], source="undo")
    back = await _run(client, host_id, undo["items"], plan["token"], source="undo", undo_of=done["event_id"])
    assert back.status_code == 200, back.text
    assert back.json()["event_id"] != done["event_id"]
    assert [e for e in await _events(host_id) if e.status == "applied"][-1].details["undo_of"] == done["event_id"]
    assert _reason(await _plan_of(client, host_id, entry, 409))["reason"] == "already_undone"
