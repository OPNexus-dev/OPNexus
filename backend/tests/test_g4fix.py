"""1.44 G4 fix round (two Opus reviews of the second round): what was found there and these tests pin.

* B M-1: the marker `undo_of` of an execute (single and batch) must carry the COUNTER-CHANGE of the entry it names, not just any change.
* B L-2: the plan route needs `hosts.prepare` and a single plan is throttled too.
* B L-6: `undone_by` asks only the entries of the kinds a change writes.
* B L-7: a marker is validated when an approval is asked for, not only when it is used.

The firewall is the small stateful mock of tests/network_batch_support.py; every address and name is an example.
"""
import uuid as uuid_mod

import pytest

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import approval_secret_store, dhcp_inventory, dhcp_leases, dhcp_service, dns_inventory, network_undo_service as svc
from tests.approval_flow_support import ask, demote_other_admins, login, make_user
from tests.approval_support import set_mode
from tests.test_network_batch import _plan, _preview, _run, change, dhcp_host, dns
from tests.test_network_changes import opnexus_seen  # noqa: F401 - the fixture is used implicitly
from tests.test_network_undo import A, B, _env, _final, _plan_of, _put, _seed_a, _single, no_throttle  # noqa: F401 - no_throttle is an autouse fixture there


async def _two_field_set(client, host_id, fw):
    """An entry that changed TWO fields: the way back must write both."""
    _seed_a(fw, description="old text")
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99", "description": "new text"}})
    entry = await _final(host_id)
    plan = await _plan_of(client, host_id, entry)
    assert plan["items"][0]["fields"] == {"server": "192.0.2.10", "description": "old text"}
    return entry, plan["items"][0]


def _mismatch(resp_json: dict) -> bool:
    return resp_json["detail"]["code"] == "NETWORK_UNDO_REFUSED" and resp_json["detail"]["params"] == {"reason": "marker_mismatch"}


# ── B M-1: a single change ─────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_partial_counter_change_cannot_carry_the_marker(client, respx_mock):
    """The history dialog lets the form be edited: the person resets only one of the two fields. That is no take-back of the entry."""
    host_id, fw = await _env(client, respx_mock, "fw-g41")
    entry, counter = await _two_field_set(client, host_id, fw)
    partial = {**counter, "fields": {"server": "192.0.2.10"}}
    assert _mismatch(await _single(client, host_id, partial, undo_of=entry.id, expect=422))
    assert fw.state["dns_host"][A]["server"] == "192.0.2.99" and fw.state["dns_host"][A]["description"] == "new text", "nothing was written"
    assert (await _plan_of(client, host_id, entry))["items"][0] == counter, "the entry is not marked: it can still be taken back"
    await _single(client, host_id, counter, undo_of=entry.id)                    # the whole counter-change is fine
    assert fw.state["dns_host"][A]["description"] == "old text"
    assert (await _final(host_id)).details["undo_of"] == str(entry.id)


@pytest.mark.asyncio
async def test_a_changed_value_another_field_or_another_object_cannot_carry_the_marker(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-g42")
    entry, counter = await _two_field_set(client, host_id, fw)
    fw.seed("dns_host", B, hostname="host-b", domain="example.test", rr="A", server="192.0.2.11", enabled="1")
    fw.seed("dns_forward", A, domain="", server="192.0.2.10", port="", enabled="1")
    for body in ({**counter, "fields": {**counter["fields"], "server": "192.0.2.77"}},                         # an edited value
                 {**counter, "fields": {**counter["fields"], "ttl": "60"}},                                    # a field more than the entry changed
                 {**counter, "fields": {"server": "192.0.2.10", "description": "old text", "enabled": "0"}},
                 {**counter, "uuid": B},                                    # another object
                 {"kind": "dns_forward", "action": "set", "uuid": A, "fields": {"server": "192.0.2.10"}},               # another kind
                 {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}}):                                 # another action
        assert _mismatch(await _single(client, host_id, body, undo_of=entry.id, expect=422)), body
    assert fw.state["dns_host"][A]["server"] == "192.0.2.99"


@pytest.mark.asyncio
async def test_the_marker_refuses_an_entry_of_another_firewall_or_of_another_kind_even_when_the_counter_change_fits(client, respx_mock):
    """The exact counter-change of a real entry, but the entry is no entry of THIS firewall's network changes: bad_marker, not a free pass."""
    host_id, fw = await _env(client, respx_mock, "fw-g48")
    entry, counter = await _two_field_set(client, host_id, fw)
    for other in (_put(str(uuid_mod.uuid4()), action=entry.action, entity_id=entry.entity_id, details=entry.details),      # a copy of the entry that belongs to another firewall
                  _put(host_id, kind="rules", action=entry.action, entity_id=entry.entity_id, details=entry.details)):          # and one of another kind
        copy = await other
        refused = await _single(client, host_id, counter, undo_of=copy.id, expect=422)
        assert refused["detail"]["code"] == "NETWORK_UNDO_REFUSED" and refused["detail"]["params"] == {"reason": "bad_marker"}, copy.kind
    assert fw.state["dns_host"][A]["server"] == "192.0.2.99", "nothing was written"
    await _single(client, host_id, counter, undo_of=entry.id)           # the real entry takes the same request


@pytest.mark.asyncio
async def test_any_change_cannot_use_the_marker_to_make_an_entry_un_undoable(client, respx_mock):
    """B M-1 scenario 3: a hand-made request with the marker of any finished entry of the firewall."""
    host_id, fw = await _env(client, respx_mock, "fw-g43")
    entry, counter = await _two_field_set(client, host_id, fw)
    assert _mismatch(await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"ttl": "60"}}, undo_of=entry.id, expect=422))
    host = await _host_row(host_id)
    async with SessionLocal() as db:
        assert await svc.undone_by(db, host, entry.id) is False


async def _host_row(host_id):
    from app.models.host import OpnsenseHost
    async with SessionLocal() as db:
        return await db.get(OpnsenseHost, uuid_mod.UUID(host_id))


@pytest.mark.asyncio
async def test_a_re_created_object_with_an_edited_identity_cannot_carry_the_marker(client, respx_mock):
    """B M-1 scenario 2: a delete is undone and the name is edited in the add form: another object, the deleted one is not restored."""
    host_id, fw = await _env(client, respx_mock, "fw-g44")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}})
    entry = await _final(host_id)
    counter = (await _plan_of(client, host_id, entry))["items"][0]
    assert counter["action"] == "add" and counter["fields"]["hostname"] == "host-a"
    edited = {**counter, "fields": {**counter["fields"], "hostname": "host-other"}}
    assert _mismatch(await _single(client, host_id, edited, undo_of=entry.id, expect=422))
    assert fw.state["dns_host"] == {}, "nothing was created"
    # the form's defaults on top of what the history held are fine: the dialog sends every field it shows
    richer = {**counter, "fields": {**counter["fields"], "ttl": "3600", "addptr": "0"}}
    await _single(client, host_id, richer, undo_of=entry.id)
    assert [n["hostname"] for n in fw.state["dns_host"].values()] == ["host-a"]
    assert (await _final(host_id)).details["undo_of"] == str(entry.id)


@pytest.mark.asyncio
async def test_the_undo_of_an_add_must_be_the_delete_of_that_object(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-g45")
    created = await _single(client, host_id, {"kind": "dns_host", "action": "add", "fields": dns(5)["fields"]})
    entry = await _final(host_id)
    counter = (await _plan_of(client, host_id, entry))["items"][0]
    assert counter["action"] == "del" and counter["uuid"] == created["uuid"]
    fw.seed("dns_host", "aaaaaaaa-0000-4000-8000-000000000008", hostname="bystander", domain="example.test", rr="A", server="192.0.2.8", enabled="1")
    assert _mismatch(await _single(client, host_id, {**counter, "uuid": "aaaaaaaa-0000-4000-8000-000000000008"}, undo_of=entry.id, expect=422))
    assert "aaaaaaaa-0000-4000-8000-000000000008" in fw.state["dns_host"]
    await _single(client, host_id, counter, undo_of=entry.id)
    assert created["uuid"] not in fw.state["dns_host"]


@pytest.mark.asyncio
async def test_a_settings_entry_is_taken_back_with_the_marker_whatever_uuid_the_request_carries(client, respx_mock):
    """A settings object has no uuid: the history names none and the dialog sends none."""
    assert svc._is_the_counter_change("kea_settings", {"kind": "kea_settings", "action": "set", "uuid": None, "fields": {"general.valid_lifetime": "4000"}},
                                      {"kind": "kea_settings", "action": "set", "fields": {"general.valid_lifetime": "4000"}}, extras=False)
    assert svc._is_the_counter_change("kea_settings", {"kind": "kea_settings", "action": "set", "uuid": None, "fields": {"general.valid_lifetime": "4000"}},
                                      {"kind": "kea_settings", "action": "set", "uuid": "settings", "fields": {"general.valid_lifetime": "4000"}}, extras=False)
    assert not svc._is_the_counter_change("kea_settings", {"kind": "kea_settings", "action": "set", "uuid": None, "fields": {"general.valid_lifetime": "4000"}},
                                          {"kind": "kea_settings", "action": "set", "fields": {"general.valid_lifetime": "7200"}}, extras=False)


def test_a_list_field_is_the_same_in_any_order_and_a_missing_field_is_no_match():
    want = {"kind": "dns_acl", "action": "set", "uuid": A, "fields": {"networks": "192.0.2.0/24,198.51.100.0/24"}}
    assert svc._is_the_counter_change("dns_acl", want, {"kind": "dns_acl", "action": "set", "uuid": A, "fields": {"networks": "198.51.100.0/24, 192.0.2.0/24"}}, extras=False)
    assert not svc._is_the_counter_change("dns_acl", want, {"kind": "dns_acl", "action": "set", "uuid": A, "fields": {}}, extras=True)
    assert svc._is_the_counter_change("dns_acl", {**want, "action": "del", "fields": {}}, {"kind": "dns_acl", "action": "del", "uuid": A, "fields": {"x": "1"}}, extras=False), \
        "a delete has no fields to compare"


# ── B M-1: a batch ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_kind_and_the_action_are_compared_before_anything_else():
    want = {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.10"}}
    assert svc._is_the_counter_change("dns_host", want, dict(want), extras=False)
    assert not svc._is_the_counter_change("dns_host", want, {**want, "kind": "dns_forward"}, extras=False), "the same object id and fields in another kind"
    assert not svc._is_the_counter_change("dns_host", want, {**want, "action": "add"}, extras=False), "an add with the same fields"
    gone = {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}}
    assert svc._is_the_counter_change("dns_host", gone, {**gone, "fields": {"server": "x"}}, extras=False), "a delete has no fields to compare"
    assert not svc._is_the_counter_change("dns_host", gone, {**want}, extras=True), "a set is no delete, whatever it carries"


@pytest.mark.asyncio
async def test_a_batch_marker_needs_every_row_in_order_with_its_values(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-g46")
    _seed_a(fw)
    items = [dns(7), change("dns_host", "set", A, server="192.0.2.99")]
    await _run(client, host_id, items, (await _plan(client, host_id, items))["token"])
    entry = await _final(host_id, "network_batch")
    counter = (await _plan_of(client, host_id, entry))["items"]
    assert len(counter) == 2
    wrong = [counter[:1], counter[::-1], [{**counter[0], "fields": {"server": "192.0.2.55"}}, counter[1]], [counter[0], {**counter[1], "uuid": None, "action": "add"}],
             counter + [counter[0]], [{**counter[0], "kind": "dns_dot"}, counter[1]]]
    reached = 0
    for variant in wrong:
        preview = await _preview(client, host_id, variant, source="undo")
        if preview.status_code != 200 or not preview.json().get("token"):
            continue                                     # a set of rows the preview itself refuses (or blocks) never gets to the marker
        reached += 1
        resp = await _run(client, host_id, variant, preview.json()["token"], source="undo", undo_of=str(entry.id))
        assert resp.status_code == 422 and _mismatch(resp.json()), variant
    assert reached >= 3, "the variants that matter reached the marker check"
    assert fw.state["dns_host"][A]["server"] == "192.0.2.99", "nothing was written for a wrong set of rows"
    assert (await _plan_of(client, host_id, entry))["items"] == counter, "the entry is still not taken back"
    plan = await _plan(client, host_id, counter, source="undo")
    done = await _run(client, host_id, counter, plan["token"], source="undo", undo_of=str(entry.id))
    assert done.status_code == 200, done.text
    assert fw.state["dns_host"][A]["server"] == "192.0.2.10"


@pytest.mark.asyncio
async def test_a_single_change_cannot_mark_a_batch_and_a_batch_cannot_mark_a_single_change(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-g47")
    _seed_a(fw)
    items = [dns(7), change("dns_host", "set", A, server="192.0.2.99")]
    await _run(client, host_id, items, (await _plan(client, host_id, items))["token"])
    batch_entry = await _final(host_id, "network_batch")
    assert _mismatch(await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.10"}}, undo_of=batch_entry.id, expect=422))
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"ttl": "60"}})
    single_entry = await _final(host_id)
    plan = await _plan(client, host_id, [dns(9)], source="undo")
    resp = await _run(client, host_id, [dns(9)], plan["token"], source="undo", undo_of=str(single_entry.id))
    assert resp.status_code == 422 and _mismatch(resp.json())


@pytest.mark.asyncio
async def test_the_expected_counter_change_is_the_plan_of_the_route(client, respx_mock):
    """`_counter_of` repeats what `_decide` returns for an untouched object: the two must not drift apart (the marker is checked from the history alone)."""
    host_id, fw = await _env(client, respx_mock, "fw-g48")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99", "ttl": "60"}})
    set_entry = await _final(host_id)
    await _single(client, host_id, {"kind": "dns_host", "action": "add", "fields": dns(3)["fields"]})
    add_entry = await _final(host_id)
    items = [dns(7), change("dns_host", "set", A, enabled="0")]
    await _run(client, host_id, items, (await _plan(client, host_id, items))["token"])
    batch_entry = await _final(host_id, "network_batch")
    async with SessionLocal() as db:
        host = await _host_row(host_id)
        for entry in (set_entry, add_entry, batch_entry):
            assert await svc.expected_counter(db, host, await db.get(AuditEvent, entry.id)) == (await _plan_of(client, host_id, entry))["items"], entry.action
    await _single(client, host_id, {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}})
    del_entry = await _final(host_id)
    async with SessionLocal() as db:
        assert await svc.expected_counter(db, await _host_row(host_id), await db.get(AuditEvent, del_entry.id)) == (await _plan_of(client, host_id, del_entry))["items"]


# ── B L-6: the second query of `undone_by` asks only the entries of the kinds a change writes ──────────────────────────────────────

@pytest.mark.asyncio
async def test_a_foreign_entry_that_carries_the_same_marker_does_not_count_as_a_take_back_of_the_take_back(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-g49")
    entry, counter = await _two_field_set(client, host_id, fw)
    await _single(client, host_id, counter, undo_of=entry.id)
    undo_entry = await _final(host_id)
    host = await _host_row(host_id)
    async with SessionLocal() as db:
        assert await svc.undone_by(db, host, entry.id) is True
    # an entry of ANOTHER kind (a rule deploy of this firewall) that happens to carry the id of the undo entry in `undo_of` is no take-back of that undo
    await _put(host_id, kind="rules", action="rule.deploy", details={"undo_of": str(undo_entry.id)})
    async with SessionLocal() as db:
        assert await svc.undone_by(db, host, entry.id) is True
    from sqlalchemy import event as sa_event
    from app.database import engine
    queries = []

    def grab(conn, cursor, statement, *rest):
        queries.append(statement)
    sa_event.listen(engine.sync_engine, "before_cursor_execute", grab)
    try:
        async with SessionLocal() as db:
            await svc.undone_by(db, host, entry.id)
    finally:
        sa_event.remove(engine.sync_engine, "before_cursor_execute", grab)
    assert len(queries) == 2 and all("audit_events.kind IN" in q for q in queries), queries


# ── B L-2: the plan route ──────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_plan_needs_hosts_prepare_as_well(client, respx_mock):
    from tests.test_diagnostics import _role_client
    host_id, fw = await _env(client, respx_mock, "fw-g410")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    entry = await _final(host_id)
    url = f"/api/hosts/{host_id}/network/undo/{entry.id}"
    full = await _role_client(client, "full-g410", ["hosts.read", "hosts.prepare", "audit.read"])
    no_prepare = await _role_client(client, "noprep-g410", ["hosts.read", "audit.read"])
    assert (await full.get(url)).status_code == 200
    refused = await no_prepare.get(url)
    assert refused.status_code == 403 and refused.json()["detail"]["params"] == {"permission": "hosts.prepare"}
    for c in (full, no_prepare):
        await c.aclose()


@pytest.mark.asyncio
async def test_a_single_plan_is_throttled_per_account(client, respx_mock, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-g411")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    entry = await _final(host_id)
    monkeypatch.setattr(svc, "CHECK_INTERVAL", 60)
    dhcp_leases._last_read.clear()
    url = f"/api/hosts/{host_id}/network/undo/{entry.id}"
    assert (await client.get(url)).status_code == 200
    resp = await client.get(url)
    assert resp.status_code == 429 and resp.json()["detail"]["code"] == "NETWORK_BATCH_THROTTLED"
    assert dhcp_leases.claim(host_id, "undo_check", 0) == 0, "a batch plan has its own allowance"


# ── B L-7: a marker is judged when an approval is asked for ───────────────────────────────────────────────────────────────────

@pytest.fixture
async def asking(client, respx_mock):
    await demote_other_admins(client)
    await make_user(client, "g4-op", "operator")
    op = await login("g4-op")
    host_id, fw = await _env(client, respx_mock, "fw-g412")
    entry, counter = await _two_field_set(client, host_id, fw)
    yield {"op": op, "host_id": host_id, "fw": fw, "entry": entry, "counter": counter}
    await set_mode("off")
    approval_secret_store.purge_except([])      # a request closed by the switch leaves its secret file: the first sweep of a later test would count it


async def _ask_single(w, body, undo_of):
    preview = await w["op"].post(f"/api/hosts/{w['host_id']}/network/changes/preview", json=body)
    assert preview.status_code == 200, preview.text
    call = {"method": "POST", "path": f"/api/hosts/{w['host_id']}/network/changes",
            "body": {**body, "preview_token": preview.json()["token"], "acknowledge": True, **({"undo_of": undo_of} if undo_of is not None else {})}}
    return await ask(w["op"], call)


@pytest.mark.asyncio
async def test_an_approval_with_a_wrong_marker_fails_when_it_is_asked_for_not_when_it_is_used(client, asking):
    w = asking
    await set_mode("all")
    for marker in (str(uuid_mod.uuid4()), "not-a-uuid", 5):
        resp = await _ask_single(w, w["counter"], marker)
        assert resp.status_code == 422, (marker, resp.text)
    unknown = await _ask_single(w, w["counter"], str(uuid_mod.uuid4()))
    assert unknown.json()["detail"]["params"] == {"reason": "bad_marker"}
    garbage = await _ask_single(w, w["counter"], "not-a-uuid")
    assert garbage.json()["detail"]["code"] == "APPROVAL_CALL_INVALID" and garbage.json()["detail"]["params"] == {"field": "body"}
    partial = await _ask_single(w, {**w["counter"], "fields": {"server": "192.0.2.10"}}, str(w["entry"].id))
    assert partial.status_code == 422 and _mismatch(partial.json()), partial.text
    good = await _ask_single(w, w["counter"], str(w["entry"].id))
    assert good.status_code == 201, good.text


@pytest.mark.asyncio
async def test_an_approval_for_an_entry_that_was_taken_back_is_refused_when_it_is_asked_for(client, asking):
    w = asking
    await _single(client, w["host_id"], w["counter"], undo_of=w["entry"].id)          # the duty is still off: the first take-back goes through
    await set_mode("all")
    again = await _ask_single(w, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.10", "description": "old text"}}, str(w["entry"].id))
    assert again.status_code == 409 and again.json()["detail"]["params"] == {"reason": "already_undone"}, again.text


@pytest.mark.asyncio
async def test_the_batch_approval_checks_the_marker_too(client, asking):
    w = asking
    items = [dns(7), change("dns_host", "set", A, server="192.0.2.77")]
    await _run(client, w["host_id"], items, (await _plan(client, w["host_id"], items))["token"])
    batch_entry = await _final(w["host_id"], "network_batch")
    counter = (await _plan_of(client, w["host_id"], batch_entry))["items"]
    await set_mode("all")

    async def ask_batch(rows, marker):
        token = (await _plan(w["op"], w["host_id"], rows, source="undo"))["token"]
        body = {"items": rows, "source": "undo", "preview_token": token, "acknowledge": False, "undo_of": marker}
        return await ask(w["op"], {"method": "POST", "path": f"/api/hosts/{w['host_id']}/network/batches", "body": body})
    wrong = await ask_batch(counter[:1], str(batch_entry.id))
    assert wrong.status_code == 422 and _mismatch(wrong.json()), wrong.text
    assert (await ask_batch(counter, str(uuid_mod.uuid4()))).json()["detail"]["params"] == {"reason": "bad_marker"}
    assert (await ask_batch(counter, str(batch_entry.id))).status_code == 201


def test_the_stored_call_of_a_network_change_keeps_only_a_marker_in_uuid_form():
    from app.services import approval_registry as registry, approval_service
    route = registry.BY_KEY["network.execute"]
    base = {"kind": "dns_host", "action": "del", "uuid": A, "fields": {}, "preview_token": "a" * 64}
    kept = approval_service._clean_call(route, None, {**base, "undo_of": "AAAAAAAA-0000-4000-8000-000000000001"}, "")[1]
    assert kept["undo_of"] == "AAAAAAAA-0000-4000-8000-000000000001"
    for bad in ("x", "", None, 1, ["a"], "aaaaaaaa-0000-4000-8000-000000000001 "):
        with pytest.raises(Exception) as caught:
            approval_service._clean_call(route, None, {**base, "undo_of": bad}, "")
        assert caught.value.status_code == 422 and caught.value.detail["code"] == "APPROVAL_CALL_INVALID", bad
    assert "undo_of" not in approval_service._clean_call(route, None, base, "")[1]


# ── A nit: the port of an infra row is an ASCII number ─────────────────────────────────────────────────────────────────────────

def test_an_infra_port_with_a_unicode_digit_is_no_port_and_does_not_raise():
    from app.services import dns_e8_service as e8
    assert e8._infra_key("9.9.9.9@853") == ("9.9.9.9", 853) and e8._infra_key("9.9.9.9") == ("9.9.9.9", 53)
    for port in ("²", "٣", "８53", "0", "65536", "-1", "5 3"):
        assert e8._infra_key(f"9.9.9.9@{port}") is None, port


# ── live LE-2 / LE-5: after an OPNexus DHCP write the cached DHCP state is dropped and the DHCP copy is read again ───────────────

@pytest.fixture
def after_write(monkeypatch):
    seen = {"forgotten": [], "inventory": [], "dns": []}

    async def inventory(host_id):
        seen["inventory"].append(host_id)

    async def dns_refresh(host_id):
        seen["dns"].append(host_id)

    monkeypatch.setattr(dhcp_service, "forget", lambda host_id: seen["forgotten"].append(host_id))
    monkeypatch.setattr(dhcp_inventory, "refresh_after_change", inventory)
    monkeypatch.setattr(dns_inventory, "refresh_after_change", dns_refresh)
    return seen


@pytest.mark.asyncio
async def test_a_dhcp_change_drops_the_cached_service_state_and_reads_the_dhcp_copy_again(client, respx_mock, after_write):
    host_id, fw = await _env(client, respx_mock, "fw-g4le1")
    await _single(client, host_id, dhcp_host(11))
    assert after_write["forgotten"] == [uuid_mod.UUID(host_id)] and after_write["inventory"] == [uuid_mod.UUID(host_id)]
    assert after_write["dns"] == []


@pytest.mark.asyncio
async def test_a_dns_change_leaves_the_dhcp_state_alone(client, respx_mock, after_write):
    host_id, fw = await _env(client, respx_mock, "fw-g4le2")
    _seed_a(fw)
    await _single(client, host_id, {"kind": "dns_host", "action": "set", "uuid": A, "fields": {"server": "192.0.2.99"}})
    assert after_write["forgotten"] == [] and after_write["inventory"] == [] and len(after_write["dns"]) == 1


@pytest.mark.asyncio
async def test_a_batch_with_a_dhcp_row_does_the_same_and_one_without_does_not(client, respx_mock, after_write):
    host_id, fw = await _env(client, respx_mock, "fw-g4le3")
    plain = [dns(5), dns(6)]
    await _run(client, host_id, plain, (await _plan(client, host_id, plain))["token"])
    assert after_write["forgotten"] == [] and after_write["inventory"] == []
    mixed = [dns(7), dhcp_host(12)]
    done = await _run(client, host_id, mixed, (await _plan(client, host_id, mixed))["token"])
    assert done.status_code == 200, done.text
    assert after_write["forgotten"] == [uuid_mod.UUID(host_id)] and after_write["inventory"] == [uuid_mod.UUID(host_id)]


@pytest.mark.asyncio
async def test_the_refresh_after_a_dhcp_change_forgets_the_service_state_first_and_never_raises(monkeypatch):
    forgotten = []
    monkeypatch.setattr(dhcp_service, "forget", lambda host_id: forgotten.append(host_id))

    class Broken:
        async def __aenter__(self):
            raise RuntimeError("database gone")

        async def __aexit__(self, *a):
            return False

    monkeypatch.setattr(dhcp_inventory, "SessionLocal", lambda: Broken())
    host_id = uuid_mod.uuid4()
    await dhcp_inventory.refresh_after_change(host_id)
    assert forgotten == [host_id]
