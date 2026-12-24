"""1.46 V3a: the DHCP relay (kinds `dhcrelay_relay` and `dhcrelay_dest`) in the change flow, preview -> confirm -> apply -> undo, and the protection around it.

The calls the firewall must see are the ones of opnsense/core 26.7.10 (`DHCRelay/Api/SettingsController`: `add_relay|set_relay|del_relay|get_relay|search_relay`
with body key `relay`, `add_dest|...` with body key `destination`; `DHCRelay/Api/ServiceController::reconfigureAction`). The firewall is the stateful mock of
tests/network_batch_support.py; the lab has no relay yet, so every answer is derived from the model (UNCHECKED live, see the list "to check live" of the package).
Nothing is written to a real firewall; every name and address is an example.
"""
import asyncio
import ipaddress
from types import SimpleNamespace

import httpx
import pytest

from app.schemas.dhcp import DhcpServices, DhcpServiceState
from app.services import approval_registry, dhcp_service, dhcrelay_guard, isc_source, network_batch_service, opnsense_client
from app.services import network_change_service as svc
from app.services import network_kinds_dhcp as kinds
from app.services import network_undo_service as undo
from tests.network_batch_support import FakeFirewall
from tests.test_network import _host, _mock, load
from tests.test_network_changes import (  # noqa: F401  (opnexus_seen is an autouse fixture of that module: the DHCP guard asks for it)
    MGMT, PAIR, _audit, _execute, _pair, _preview, _setup, _syncs, _unbound_status, opnexus_seen,
)
from tests.test_network_undo import _final, _plan_of, _put, _reason, _single, no_throttle  # noqa: F401 - autouse fixture

D1 = "00000000-0000-4000-8000-000000000612"        # the destination of the fixtures (central-dhcp, 192.0.2.10,192.0.2.11)
D2 = "00000000-0000-4000-8000-000000000613"
D6 = "00000000-0000-4000-8000-000000000616"        # an IPv6 destination
R1 = "00000000-0000-4000-8000-000000000611"
R2 = "00000000-0000-4000-8000-000000000614"
VIP = "00000000-0000-4000-8000-000000000621"
RELAYS = ("dhcrelay_relay", "dhcrelay_dest")
RELAY_ADD = {"interface": "lan", "destination": D1, "enabled": "1"}


def _codes(items) -> list[str]:
    return [i["code"] for i in items]


def _off(**extra):
    return {"installed": False, "enabled": False, "running": False, "interfaces": [], **extra}


@pytest.fixture(autouse=True)
def world(monkeypatch):
    """What the firewall says about its DHCP services (dhcp_service.detect) and the set-up of ISC (isc_source.live): by default no DHCP server at all."""
    state = {"kea": _off(installed=True), "dnsmasq": _off(installed=True), "isc": _off(), "isc_config": None}

    async def detect(host, *, fresh=False):
        return DhcpServices(backend="none", dnsmasq=DhcpServiceState(**state["dnsmasq"]), kea=DhcpServiceState(**state["kea"]), isc=DhcpServiceState(**state["isc"]))

    async def live(host, **kw):
        return state["isc_config"], ("ok" if state["isc_config"] is not None else "unavailable")

    monkeypatch.setattr(dhcp_service, "detect", detect)
    monkeypatch.setattr(isc_source, "live", live)
    return state


def isc_on(interface="lan", *, enabled=True, off=False):
    """The set-up of ISC for one interface (isc_source.live) as the guard reads it."""
    return SimpleNamespace(interfaces=[SimpleNamespace(enabled=enabled, if_=interface, iface_off=off)])


async def _env(client, respx_mock, name, *, relays=True, base=MGMT, **overrides):
    """A host with the relay tables of the mock firewall: the destination D1 and (``relays``) the relay R1 on `lan` that uses it."""
    host_id = await _setup(client, respx_mock, name, base=base, **overrides)
    fw = FakeFirewall(respx_mock, base, extra_kinds=RELAYS)
    respx_mock.post(f"{base}/api/dhcrelay/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fw.seed("dhcrelay_dest", D1, name="central-dhcp", server="192.0.2.10,192.0.2.11")
    if relays:
        fw.seed("dhcrelay_relay", R1, enabled="1", interface="lan", destination=D1, agent_info="0", circuit_id="", remote_id="", carp_depend_on="")
    return host_id, fw


async def _plan(client, host_id, kind="dhcrelay_relay", action="add", fields=None, uuid=None):
    body = {"kind": kind, "action": action, "fields": RELAY_ADD if fields is None else fields}
    if uuid:
        body["uuid"] = uuid
    resp = await _preview(client, host_id, **body)
    assert resp.status_code == 200, resp.text
    return resp.json()


# ── the tables ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_two_kinds_are_registered_with_the_calls_of_the_models_controller():
    for kind, body, suffix in (("dhcrelay_relay", "relay", "relay"), ("dhcrelay_dest", "destination", "dest")):
        api = opnsense_client.NETWORK_ITEM_APIS[kind]
        assert api["base"] == "/dhcrelay/settings" and api["body_key"] == body and api["reconfigure"] == "/dhcrelay/service/reconfigure"
        assert [api[a] for a in ("add", "set", "del", "get", "search")] == [f"{a}_{suffix}" for a in ("add", "set", "del", "get", "search")]
        assert [api["alt_names"][a] for a in ("add", "set", "del", "get", "search")] == [f"{a}{suffix.title()}" for a in ("add", "set", "del", "get", "search")], "the camelCase fallback"
        assert not api.get("singleton") and kinds.DHCP_KINDS[kind] == "dhcrelay"
        assert svc.FIELDS[kind] and svc.OBJECT_COLUMNS[kind] and kind in kinds.RUNNING_AFTER_APPLY
    assert svc.FIELDS["dhcrelay_relay"] == {"enabled", "interface", "destination", "agent_info", "circuit_id", "remote_id", "carp_depend_on"}
    assert svc.FIELDS["dhcrelay_dest"] == {"name", "server"}
    assert kinds.DHCP_SYNC_ITEMS["dhcrelay"] == "dhcrelay" and "dhcrelay" in kinds.SYNC_BLOCK_SERVICES and "kea" in kinds.SYNC_BLOCK_SERVICES
    assert "dnsmasq" not in kinds.SYNC_BLOCK_SERVICES, "dnsmasq has `nosync` on its objects: a notice only"


def test_the_relay_kinds_are_not_part_of_a_batch_and_the_register_needs_no_new_entry():
    """D6: new kinds are not added to the batch change. The generic network routes are in the register already (42 since 1.46 p6, 45 with the three NPTv6 routes of 1.47, 48 with the three category routes)."""
    assert not set(RELAYS) & set(network_batch_service.BATCH_KINDS)
    assert len(approval_registry.ROUTES) >= 48      # the register grows with other packages; no route of THIS feature is in it (per-key checks)


def test_the_destination_is_deleted_only_when_no_relay_uses_it_and_undo_knows_both_kinds():
    from app.services import dhcp_option_refs
    assert dhcp_option_refs.USERS["dhcrelay_dest"] == (("dhcrelay_relay", ("destination",), ("interface",)),)
    assert set(RELAYS) <= undo.OBJECT_ONLY_KINDS and undo.NATURAL_KEYS["dhcrelay_dest"] == [(("name",), frozenset())]
    assert undo.REFERENCES[("dhcrelay_relay", "destination")] == "dhcrelay_dest" and undo.REFERENCES[("dhcrelay_relay", "carp_depend_on")] == "vip"
    assert "dhcrelay_dest" in undo.USED_BY_OTHERS


# ── the fields (422 before anything is read or written) ─────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("kind,fields,field", [
    ("dhcrelay_dest", {"name": "x", "server": "not-an-address"}, "server"),
    ("dhcrelay_dest", {"name": "x", "server": "192.0.2.0/24"}, "server"),
    ("dhcrelay_dest", {"name": "x", "server": "fe80::1%em0"}, "server"),
    ("dhcrelay_dest", {"name": "x", "server": ","}, "server"),
    ("dhcrelay_dest", {"name": "x", "server": ",".join(f"192.0.2.{n}" for n in range(1, 10))}, "server"),
    ("dhcrelay_relay", {**RELAY_ADD, "circuit_id": "has blank"}, "circuit_id"),
    ("dhcrelay_relay", {**RELAY_ADD, "remote_id": "a\nb"}, "remote_id"),
    ("dhcrelay_relay", {**RELAY_ADD, "interface": "lan; reboot"}, "interface"),
    ("dhcrelay_relay", {**RELAY_ADD, "destination": "../x"}, "destination"),
    ("dhcrelay_relay", {**RELAY_ADD, "carp_depend_on": "not-a-uuid"}, "carp_depend_on"),
    ("dhcrelay_relay", {**RELAY_ADD, "enabled": "yes"}, "enabled"),
    ("dhcrelay_relay", {**RELAY_ADD, "agent_info": "2"}, "agent_info"),
    ("dhcrelay_relay", {**RELAY_ADD, "carp": "x"}, "carp"),
])
async def test_a_field_the_firewall_would_refuse_or_that_would_reach_a_command_line_is_422(client, respx_mock, kind, fields, field):
    host_id, fw = await _env(client, respx_mock, f"fw-dr-f{abs(hash((kind, field, str(fields)))) % 10**6}")
    resp = await _preview(client, host_id, kind=kind, action="add", fields=fields)
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID", resp.text
    assert fw.log == [] or not fw.writes


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,fields", [("dhcrelay_relay", {"interface": "lan"}), ("dhcrelay_relay", {"destination": D1}), ("dhcrelay_dest", {"name": "only-a-name"}),
                                          ("dhcrelay_dest", {"server": "192.0.2.10"})])
async def test_an_add_without_a_required_field_is_422(client, respx_mock, kind, fields):
    host_id, _fw = await _env(client, respx_mock, f"fw-dr-r{kind[-4:]}{len(fields)}{next(iter(fields))}")
    resp = await _preview(client, host_id, kind=kind, action="add", fields=fields)
    assert resp.status_code == 422, resp.text


# ── add, edit, delete: the write path ────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_relay_is_added_applied_and_verified_with_the_models_body_key(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-add", relays=False)
    plan = await _plan(client, host_id)
    assert plan["can_execute"] is True and plan["blocks"] == [] and plan["risks"] == [] and plan["requires_acknowledgement"] is False
    assert {"code": "dhcp_service_restart", "params": {"service": "dhcrelay"}} in plan["warnings"]
    assert [c["field"] for c in plan["changes"]] == ["destination", "enabled", "interface"]
    assert fw.writes == [] and fw.backups == 0, "a preview writes nothing and takes no backup"
    done = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="add", fields=RELAY_ADD)
    assert done.status_code == 200, done.text
    out = done.json()
    assert out["status"] == "applied" and out["verified"] is True and out["uuid"]
    assert fw.posts("add", "dhcrelay_relay") == [("add", "dhcrelay_relay", None, RELAY_ADD)]
    assert fw.backups == 1
    assert [r for r in respx_mock.calls if r.request.url.path.endswith("/dhcrelay/service/reconfigure")], "the relay is applied with its own reconfigure"
    assert [e.status for e in await _audit(host_id)] == ["started", "applied"]
    assert (await _audit(host_id))[-1].details["result_uuid"] == out["uuid"]


@pytest.mark.asyncio
async def test_a_destination_is_added_edited_and_deleted(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-dest", relays=False)
    add = {"name": "second", "server": "192.0.2.20"}
    made = await _single(client, host_id, {"kind": "dhcrelay_dest", "action": "add", "fields": add})
    assert fw.state["dhcrelay_dest"][made["uuid"]] == add
    await _single(client, host_id, {"kind": "dhcrelay_dest", "action": "set", "uuid": made["uuid"], "fields": {"server": "192.0.2.21, 192.0.2.22"}})
    assert fw.state["dhcrelay_dest"][made["uuid"]]["server"] == "192.0.2.21, 192.0.2.22"
    await _single(client, host_id, {"kind": "dhcrelay_dest", "action": "del", "uuid": made["uuid"], "fields": {}})
    assert made["uuid"] not in fw.state["dhcrelay_dest"]
    assert [w[0] for w in fw.writes] == ["add", "set", "del"] and fw.backups == 3
    assert {w[1] for w in fw.writes} == {"dhcrelay_dest"}


@pytest.mark.asyncio
async def test_a_relay_is_edited_and_deleted_and_an_edit_without_a_change_cannot_be_executed(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-set")
    nothing = await _plan(client, host_id, action="set", uuid=R1, fields={"agent_info": "0"})
    assert nothing["changes"] == [] and nothing["can_execute"] is False
    await _single(client, host_id, {"kind": "dhcrelay_relay", "action": "set", "uuid": R1, "fields": {"agent_info": "1", "circuit_id": "uplink1"}})
    assert fw.state["dhcrelay_relay"][R1]["agent_info"] == "1" and fw.state["dhcrelay_relay"][R1]["circuit_id"] == "uplink1"
    assert fw.posts("set")[0][3] == {"agent_info": "1", "circuit_id": "uplink1"}, "only what changed is sent"
    plan = await _plan(client, host_id, action="del", uuid=R1, fields={})
    assert plan["blocks"] == [] and plan["can_execute"] is True
    await _single(client, host_id, {"kind": "dhcrelay_relay", "action": "del", "uuid": R1, "fields": {}})
    assert fw.state["dhcrelay_relay"] == {}


def _sequence(respx_mock) -> list[str]:
    """The writes and applies the firewall saw, in order: ("set", "del", "reconfigure")."""
    out = []
    for call in respx_mock.calls:
        path = call.request.url.path
        if call.request.method != "POST":
            continue
        if path.endswith("/dhcrelay/service/reconfigure"):
            out.append("reconfigure")
        elif "/dhcrelay/settings/" in path:
            action = path.split("/dhcrelay/settings/")[1].split("/")[0].lower().replace("_", "")
            if action in ("setrelay", "delrelay"):
                out.append(action[:3])
    return out


@pytest.mark.asyncio
async def test_a_relay_that_is_on_is_switched_off_and_applied_before_it_is_deleted(client, respx_mock):
    """F-C1 (live 1.46 C): OPNsense stops the dhcrelay daemon only for relays that are still configured, so a relay deleted while it is on kept relaying
    and the read-back (row gone) said verified. The delete now goes through a switch-off with its own apply, and the preview says so."""
    host_id, fw = await _env(client, respx_mock, "fw-dr-off-first")
    plan = await _plan(client, host_id, action="del", uuid=R1, fields={})
    assert {"code": "dhcrelay_delete_off_first", "params": {}} in plan["warnings"] and plan["requires_acknowledgement"] is False and plan["blocks"] == []
    done = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="del", uuid=R1, fields={})
    assert done.status_code == 200, done.text
    out = done.json()
    assert out["status"] == "applied" and out["verified"] is True and out["mismatches"] == []
    assert _sequence(respx_mock) == ["set", "reconfigure", "del", "reconfigure"], "switched off and applied FIRST, then deleted and applied"
    assert fw.posts("set", "dhcrelay_relay")[0][3] == {"enabled": "0"}, "nothing else is touched by the switch-off"
    assert fw.state["dhcrelay_relay"] == {} and fw.backups == 1, "one backup for the whole change"
    assert [e.status for e in await _audit(host_id)] == ["started", "applied"], "one history entry"


@pytest.mark.asyncio
async def test_a_relay_that_is_off_is_deleted_as_before_without_the_extra_step_or_the_hint(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-off-already")
    fw.seed("dhcrelay_relay", R2, enabled="0", interface="opt1", destination=D1, agent_info="0", circuit_id="", remote_id="", carp_depend_on="")
    plan = await _plan(client, host_id, action="del", uuid=R2, fields={})
    assert "dhcrelay_delete_off_first" not in _codes(plan["warnings"])
    assert (await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="del", uuid=R2, fields={})).status_code == 200
    assert _sequence(respx_mock) == ["del", "reconfigure"] and not fw.posts("set")


@pytest.mark.asyncio
async def test_a_destination_delete_gets_no_switch_off_step(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-off-other", relays=False)
    plan = await _plan(client, host_id, kind="dhcrelay_dest", action="del", uuid=D1, fields={})
    assert "dhcrelay_delete_off_first" not in _codes(plan["warnings"])
    assert (await _execute(client, host_id, plan["token"], kind="dhcrelay_dest", action="del", uuid=D1, fields={})).status_code == 200
    assert _sequence(respx_mock) == ["reconfigure"] and not fw.posts("set")      # the destination is no relay: the helper counts only relay rows


@pytest.mark.asyncio
async def test_a_relay_edit_gets_no_switch_off_hint(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-off-edit")
    edit = await _plan(client, host_id, action="set", uuid=R1, fields={"agent_info": "1"})
    assert "dhcrelay_delete_off_first" not in _codes(edit["warnings"])
    off = await _plan(client, host_id, action="set", uuid=R1, fields={"enabled": "0"})
    assert "dhcrelay_delete_off_first" not in _codes(off["warnings"])


@pytest.mark.asyncio
async def test_when_the_switch_off_is_refused_nothing_is_deleted_and_nothing_is_applied(client, respx_mock):
    from tests.network_batch_support import refuse
    host_id, fw = await _env(client, respx_mock, "fw-dr-off-refused")
    fw.hooks.append(refuse("dhcrelay_relay", "set", field="enabled", value="0"))
    plan = await _plan(client, host_id, action="del", uuid=R1, fields={})
    done = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="del", uuid=R1, fields={})
    assert done.status_code >= 400 and "applied" not in done.text
    assert not fw.posts("del") and R1 in fw.state["dhcrelay_relay"], "the relay stays, as it was"
    assert "reconfigure" not in _sequence(respx_mock)
    assert [e.status for e in await _audit(host_id)] == ["started", "rejected"]


@pytest.mark.asyncio
async def test_when_the_apply_of_the_switch_off_fails_the_relay_is_not_deleted_and_the_result_is_uncertain(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-off-uncertain")
    respx_mock.post(f"{MGMT}/api/dhcrelay/service/reconfigure").mock(return_value=httpx.Response(500, text="boom"))
    plan = await _plan(client, host_id, action="del", uuid=R1, fields={})
    done = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="del", uuid=R1, fields={})
    assert done.status_code == 502 and done.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN", done.text
    assert not fw.posts("del"), "a relay whose switch-off is not proven is not deleted behind its back"
    assert [e.status for e in await _audit(host_id)] == ["started", "apply_uncertain"]


@pytest.mark.asyncio
async def test_when_the_deletion_is_refused_after_the_switch_off_the_answer_says_the_relay_is_off_and_still_there(client, respx_mock):
    """Review 1.46 W3: the switch-off went through (the relay is stopped), then the firewall refused the deletion. "rejected" would read as "nothing changed"."""
    from tests.network_batch_support import refuse
    host_id, fw = await _env(client, respx_mock, "fw-dr-off-del-refused")
    fw.hooks.append(refuse("dhcrelay_relay", "del"))
    plan = await _plan(client, host_id, action="del", uuid=R1, fields={})
    done = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="del", uuid=R1, fields={})
    assert done.status_code == 502, done.text
    detail = done.json()["detail"]
    assert detail["code"] == "NETWORK_RELAY_OFF_NOT_DELETED" and detail["params"]["host"] == "fw-dr-off-del-refused" and detail["params"]["backup_id"]
    assert fw.state["dhcrelay_relay"][R1]["enabled"] == "0", "the relay is off and still there"
    assert _sequence(respx_mock) == ["set", "reconfigure", "del"], "the switch-off was applied; the deletion was refused and nothing was applied after it"
    events = await _audit(host_id)
    assert [e.status for e in events] == ["started", "partial"], "not `rejected` (nothing changed) and not an undoable status"
    assert events[-1].details["switched_off"] is True and events[-1].details["reason"] and "ausgeschaltet" in events[-1].message and "besteht noch" in events[-1].message
    assert events[-1].status not in undo.UNDOABLE_STATUS, "an undo would add the relay a second time while it still exists"
    # the second try needs no switch-off step: the relay is off now
    again = await _plan(client, host_id, action="del", uuid=R1, fields={})
    assert "dhcrelay_delete_off_first" not in _codes(again["warnings"])


@pytest.mark.asyncio
async def test_when_the_apply_after_the_deletion_is_unclear_the_answer_still_says_the_relay_was_switched_off(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-off-del-uncertain")
    respx_mock.post(f"{MGMT}/api/dhcrelay/service/reconfigure").mock(side_effect=[httpx.Response(200, json={"status": "ok"}), httpx.Response(500, text="boom")])
    plan = await _plan(client, host_id, action="del", uuid=R1, fields={})
    done = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="del", uuid=R1, fields={})
    assert done.status_code == 502 and done.json()["detail"]["code"] == "NETWORK_RELAY_OFF_APPLY_UNCERTAIN", done.text
    assert len(fw.posts("del")) == 1
    events = await _audit(host_id)
    assert [e.status for e in events] == ["started", "apply_uncertain"] and events[-1].details["switched_off"] is True
    assert events[-1].status not in undo.UNDOABLE_STATUS


@pytest.mark.asyncio
async def test_a_relay_that_was_switched_off_first_and_deleted_says_so_in_its_history_entry(client, respx_mock):
    host_id, _fw = await _env(client, respx_mock, "fw-dr-off-note")
    plan = await _plan(client, host_id, action="del", uuid=R1, fields={})
    assert (await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="del", uuid=R1, fields={})).status_code == 200
    events = await _audit(host_id)
    assert events[-1].status == "applied" and events[-1].details["switched_off"] is True



@pytest.mark.asyncio
async def test_an_unknown_relay_is_404_and_a_set_without_a_uuid_too(client, respx_mock):
    host_id, _fw = await _env(client, respx_mock, "fw-dr-404")
    assert (await _preview(client, host_id, kind="dhcrelay_relay", action="set", uuid=R2, fields={"agent_info": "1"})).status_code == 404
    assert (await _preview(client, host_id, kind="dhcrelay_relay", action="set", fields={"agent_info": "1"})).status_code == 404


@pytest.mark.asyncio
async def test_the_firewall_refusing_the_relay_is_reported_and_nothing_is_called_applied(client, respx_mock):
    from tests.network_batch_support import refuse
    host_id, fw = await _env(client, respx_mock, "fw-dr-refuse", relays=False)
    fw.hooks.append(refuse("dhcrelay_relay", "add", field="interface", value="lan"))
    plan = await _plan(client, host_id)
    done = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="add", fields=RELAY_ADD)
    assert done.status_code >= 400 and "applied" not in done.text
    assert not [r for r in respx_mock.calls if r.request.url.path.endswith("/dhcrelay/service/reconfigure")]
    assert [e.status for e in await _audit(host_id)][-1] != "applied"


@pytest.mark.asyncio
async def test_a_relay_that_does_not_run_after_the_apply_is_unverified_and_says_so(client, respx_mock, opnexus_seen):
    opnexus_seen["service_down"] = "dhcrelay"
    host_id, fw = await _env(client, respx_mock, "fw-dr-down", relays=False)
    plan = await _plan(client, host_id)
    done = (await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="add", fields=RELAY_ADD)).json()
    assert fw.writes and done["verified"] is False and done["mismatches"] == ["dhcrelay_not_running"]
    assert [e.status for e in await _audit(host_id)] == ["started", "unverified"]


@pytest.mark.asyncio
async def test_the_stale_token_of_another_field_is_refused_and_nothing_is_written(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-token", relays=False)
    plan = await _plan(client, host_id)
    refused = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="add", fields={**RELAY_ADD, "circuit_id": "other"})
    assert refused.status_code == 409 and fw.writes == []


@pytest.mark.asyncio
async def test_an_add_that_names_an_existing_destination_name_is_blocked_before_the_write(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-dup")
    plan = await _plan(client, host_id, kind="dhcrelay_dest", fields={"name": "central-dhcp", "server": "192.0.2.77"})
    assert _codes(plan["blocks"]) == ["dhcp_option_duplicate"] and plan["blocks"][0]["params"] == {"field": "name", "value": "central-dhcp"} and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], kind="dhcrelay_dest", action="add", fields={"name": "central-dhcp", "server": "192.0.2.77"})
    assert refused.status_code == 409 and fw.writes == []
    own = await _plan(client, host_id, kind="dhcrelay_dest", action="set", uuid=D1, fields={"name": "central-dhcp", "server": "192.0.2.10"})
    assert own["blocks"] == [], "an edit is not a duplicate of itself"


@pytest.mark.asyncio
async def test_the_camel_case_spelling_is_the_fallback_for_a_firewall_that_knows_only_that(client, respx_mock):
    """The relay read of 1.44 used `searchRelay`; a narrow API user may know only that spelling (the ACL lists both): snake_case answers 403, the camelCase call goes through."""
    host_id = await _host(client, respx_mock, base=MGMT, name="fw-dr-camel")
    from app.database import SessionLocal
    from app.models.host import OpnsenseHost
    from sqlalchemy import select
    async with SessionLocal() as db:
        host = await db.scalar(select(OpnsenseHost).where(OpnsenseHost.id == host_id))
    seen: list[str] = []

    def answer(request):
        seen.append(request.url.path.rsplit("/", 1)[-1])
        return httpx.Response(403 if "_" in seen[-1] else 200, json={"rows": [{"uuid": R1}]} if "_" not in seen[-1] else {"status": 403})

    respx_mock.get(url__regex=r".*/dhcrelay/settings/search.*").mock(side_effect=answer)
    rows = await opnsense_client.search_network_objects(host, "dhcrelay_relay")
    assert rows == [{"uuid": R1}] and seen == ["search_relay", "searchRelay"]


# ── D9, the local DHCP server on the relay's interface ───────────────────────────────────────────────────────────────────────

ANY_RANGE = {**load("dnsmasq_search_range")["rows"][1], "interface": "", "%interface": "", "start_addr": "192.168.1.50", "end_addr": "192.168.1.99"}


def _ranges(*rows):
    return {"/dnsmasq/settings/search_range": httpx.Response(200, json={"rows": list(rows), "rowCount": len(rows), "total": len(rows), "current": 1})}


@pytest.mark.asyncio
@pytest.mark.parametrize("server,setup,overrides,named", [
    ("Kea", {"kea": {"enabled": True, "running": True, "interfaces": ["lan"]}}, {}, "Kea"),
    ("dnsmasq on the interface", {"dnsmasq": {"enabled": True, "running": True, "interfaces": ["lan"]}}, {}, "dnsmasq"),
    ("dnsmasq range without an interface in its network", {"dnsmasq": {"enabled": True, "running": True, "interfaces": []}}, _ranges(ANY_RANGE), "dnsmasq"),
    ("ISC", {"isc": {"installed": True, "enabled": True, "running": True}, "isc_config": isc_on()}, {}, "ISC"),
    ("two at once", {"kea": {"enabled": True, "interfaces": ["lan"]}, "isc": {"installed": True, "enabled": True, "running": True}, "isc_config": isc_on()}, {}, "Kea, ISC"),
])
async def test_a_relay_on_an_interface_a_local_dhcp_server_serves_is_blocked(client, respx_mock, world, server, setup, overrides, named):
    for key, value in setup.items():
        world[key] = {**world[key], **value} if isinstance(value, dict) else value
    host_id, fw = await _env(client, respx_mock, f"fw-dr-d9{abs(hash(server)) % 10**6}", relays=False, **overrides)
    plan = await _plan(client, host_id)
    assert [(b["code"], b["params"]) for b in plan["blocks"]] == [("dhcrelay_local_server", {"interface": "lan", "servers": named})], server
    assert plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="add", fields=RELAY_ADD)
    assert refused.status_code == 409 and "dhcrelay_local_server" in refused.json()["detail"]["params"]["reasons"] and fw.writes == []


@pytest.mark.asyncio
async def test_the_local_server_of_another_interface_blocks_nothing(client, respx_mock, world):
    world["kea"] = _off(installed=True, enabled=True, running=True, interfaces=["opt1"])
    world["dnsmasq"] = _off(installed=True, enabled=True, running=True, interfaces=["opt1"])
    world["isc"] = _off(installed=True, enabled=True, running=True)
    world["isc_config"] = isc_on("opt1")
    host_id, _fw = await _env(client, respx_mock, "fw-dr-d9x", relays=False, **_ranges())
    respx_mock.get(f"{MGMT}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json={"dnsmasq": {"strictbind": "1"}}))
    plan = await _plan(client, host_id)
    assert plan["blocks"] == [] and plan["risks"] == [], plan


@pytest.mark.asyncio
async def test_a_dnsmasq_range_for_another_network_is_no_local_server_of_this_interface(client, respx_mock, world):
    world["dnsmasq"] = _off(installed=True, enabled=True, running=True, interfaces=[])
    other = {**ANY_RANGE, "start_addr": "198.51.100.50", "end_addr": "198.51.100.90"}
    host_id, _fw = await _env(client, respx_mock, "fw-dr-d9net", relays=False, **_ranges(other))
    respx_mock.get(f"{MGMT}/api/dnsmasq/settings/get").mock(return_value=httpx.Response(200, json={"dnsmasq": {"strictbind": "1"}}))
    assert (await _plan(client, host_id))["blocks"] == []


@pytest.mark.asyncio
async def test_isc_that_is_set_up_for_the_interface_but_stopped_is_a_risk_not_a_block(client, respx_mock, world):
    world["isc"] = _off(installed=True, enabled=False, running=False)
    world["isc_config"] = isc_on()
    host_id, _fw = await _env(client, respx_mock, "fw-dr-iscidle", relays=False)
    plan = await _plan(client, host_id)
    assert plan["blocks"] == [] and [(r["code"], r["params"]) for r in plan["risks"]] == [("dhcrelay_local_server_idle", {"interface": "lan", "servers": "ISC"})]
    assert plan["requires_acknowledgement"] is True and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_a_dhcp_server_that_cannot_be_read_is_a_risk_never_a_no(client, respx_mock, world):
    world["kea"] = _off(installed=None, enabled=None, running=None)
    world["isc"] = _off(installed=True, enabled=None, running=None)       # installed, its set-up cannot be read (isc_config None)
    host_id, fw = await _env(client, respx_mock, "fw-dr-unknown", relays=False)
    plan = await _plan(client, host_id)
    assert plan["blocks"] == [] and [(r["code"], r["params"]["servers"]) for r in plan["risks"]] == [("dhcrelay_local_server_unknown", "Kea, ISC")]
    refused = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="add", fields=RELAY_ADD)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and fw.writes == []
    done = await _execute(client, host_id, plan["token"], True, ["dhcrelay_local_server_unknown"], kind="dhcrelay_relay", action="add", fields=RELAY_ADD)
    assert done.status_code == 200 and fw.writes


@pytest.mark.asyncio
@pytest.mark.parametrize("strict,expected", [("0", ["dhcrelay_port_conflict_dnsmasq"]), ("1", []), (None, [])])
async def test_dnsmasq_dhcp_elsewhere_without_strict_bind_holds_port_67_and_is_a_risk(client, respx_mock, world, strict, expected):
    world["dnsmasq"] = _off(installed=True, enabled=True, running=True, interfaces=["opt1"])
    host_id, _fw = await _env(client, respx_mock, f"fw-dr-sb{strict}", relays=False, **_ranges())
    reply = httpx.Response(200, json={"dnsmasq": {"strictbind": strict}} if strict is not None else {"dnsmasq": {}})
    respx_mock.get(f"{MGMT}/api/dnsmasq/settings/get").mock(return_value=reply)
    plan = await _plan(client, host_id)
    assert _codes(plan["risks"]) == expected and plan["blocks"] == []


@pytest.mark.asyncio
async def test_a_relay_on_the_network_opnexus_reaches_the_firewall_through_is_a_risk(client, respx_mock, opnexus_seen):
    opnexus_seen["address"] = "192.168.1.77"
    host_id, _fw = await _env(client, respx_mock, "fw-dr-own", relays=False)
    plan = await _plan(client, host_id)
    assert [(r["code"], r["params"]) for r in plan["risks"]] == [("dhcrelay_opnexus_network", {"interface": "lan"})] and plan["blocks"] == []
    opnexus_seen["address"] = "203.0.113.200"
    assert (await _plan(client, host_id))["risks"] == []
    opnexus_seen["address"] = None          # cannot be told: no verdict
    assert (await _plan(client, host_id))["risks"] == []


@pytest.mark.asyncio
async def test_the_surroundings_are_judged_for_an_active_relay_only(client, respx_mock, world):
    """An edit that does not touch enabled/interface/destination, a switched-off relay and a delete read and say nothing about the local servers."""
    world["kea"] = _off(installed=True, enabled=True, running=True, interfaces=["lan"])
    host_id, fw = await _env(client, respx_mock, "fw-dr-quiet", relays=False)
    fw.seed("dhcrelay_relay", R1, enabled="1", interface="opt1", destination=D1, agent_info="0", circuit_id="", remote_id="", carp_depend_on="")
    assert (await _plan(client, host_id, action="set", uuid=R1, fields={"circuit_id": "x"}))["blocks"] == [], "an edit of a text of a relay that already exists"
    assert (await _plan(client, host_id, action="del", uuid=R1, fields={}))["blocks"] == []
    off = await _plan(client, host_id, action="add", fields={**RELAY_ADD, "enabled": "0"})
    assert off["blocks"] == [] and off["risks"] == []
    on = await _plan(client, host_id, action="set", uuid=R1, fields={"interface": "lan"})
    assert _codes(on["blocks"]) == ["dhcrelay_local_server"], "moving it onto the served interface is judged"
    fw.state["dhcrelay_relay"][R1].update(interface="lan", enabled="0")
    again = await _plan(client, host_id, action="set", uuid=R1, fields={"enabled": "1"})
    assert _codes(again["blocks"]) == ["dhcrelay_local_server"], "switching it on is judged"


# ── the model's own rules, said before the write ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_second_ipv4_destination_on_one_interface_is_blocked_whether_the_first_relay_is_on_or_off(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-one")
    fw.seed("dhcrelay_dest", D2, name="second", server="192.0.2.20")
    plan = await _plan(client, host_id, fields={"interface": "lan", "destination": D2, "enabled": "1"})
    assert [(b["code"], b["params"]) for b in plan["blocks"]] == [("dhcrelay_one_dest_per_family", {"interface": "lan"})]
    fw.state["dhcrelay_relay"][R1]["enabled"] = "0"          # the model counts the relays of an interface whether they are on or not
    assert _codes((await _plan(client, host_id, fields={"interface": "lan", "destination": D2, "enabled": "1"}))["blocks"]) == ["dhcrelay_one_dest_per_family"]
    other = await _plan(client, host_id, fields={"interface": "opt1", "destination": D2, "enabled": "1"})
    assert "dhcrelay_one_dest_per_family" not in _codes(other["blocks"]), "another interface"


@pytest.mark.asyncio
async def test_a_destination_that_does_not_exist_is_blocked_before_the_write(client, respx_mock):
    """Live test A, F5: the preview said `can_execute` and the firewall refused when it was applied ("Option [] not in list.", with raw JSON in the error)."""
    host_id, fw = await _env(client, respx_mock, "fw-dr-nodest", relays=False)
    ghost = "00000000-0000-0000-0000-000000000000"
    add = {**RELAY_ADD, "destination": ghost}
    plan = await _plan(client, host_id, fields=add)
    assert [b["code"] for b in plan["blocks"]] == ["dhcrelay_dest_missing"] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], kind="dhcrelay_relay", action="add", fields=add)
    assert refused.status_code == 409 and "dhcrelay_dest_missing" in refused.json()["detail"]["params"]["reasons"] and fw.writes == []
    assert [b["code"] for b in (await _plan(client, host_id, fields=RELAY_ADD))["blocks"]] == [], "an existing destination"
    # an edit is judged when it names the destination, not for an old relay whose other fields change
    fw.seed("dhcrelay_relay", R1, enabled="1", interface="lan", destination=ghost, agent_info="0", circuit_id="", remote_id="", carp_depend_on="")
    assert "dhcrelay_dest_missing" not in _codes((await _plan(client, host_id, action="set", uuid=R1, fields={"agent_info": "1"}))["blocks"])
    assert _codes((await _plan(client, host_id, action="set", uuid=R1, fields={"destination": "00000000-0000-0000-0000-00000000dead"}))["blocks"]).count("dhcrelay_dest_missing") == 1


def test_a_missing_destination_gives_no_verdict_when_the_list_cannot_be_read():
    risks, warnings, blocks = [], [], []
    dhcrelay_guard.assess("dhcrelay_relay", "add", {}, {"interface": "lan", "destination": "x", "enabled": "1"}, {"dests": None, "relays": None, "uuid": None}, {"destination"}, risks, warnings, blocks)
    assert blocks == []
    dhcrelay_guard.assess("dhcrelay_relay", "add", {}, {"interface": "lan", "destination": "x", "enabled": "1"}, {"dests": {}, "relays": [], "uuid": None}, {"destination"}, risks, warnings, blocks)
    assert [b["code"] for b in blocks] == ["dhcrelay_dest_missing"]


@pytest.mark.asyncio
async def test_editing_the_only_relay_of_an_interface_is_not_its_own_second_one(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-self")
    fw.seed("dhcrelay_dest", D2, name="second", server="192.0.2.20")
    assert (await _plan(client, host_id, action="set", uuid=R1, fields={"destination": D2}))["blocks"] == []
    fw.seed("dhcrelay_relay", R2, enabled="1", interface="opt1", destination=D2, agent_info="0", circuit_id="", remote_id="", carp_depend_on="")
    moved = await _plan(client, host_id, action="set", uuid=R2, fields={"interface": "lan"})
    assert _codes(moved["blocks"]) == ["dhcrelay_one_dest_per_family"], "moved onto an interface that has a relay"
    quiet = await _plan(client, host_id, action="set", uuid=R2, fields={"agent_info": "1"})
    assert quiet["blocks"] == []


@pytest.mark.asyncio
async def test_a_destination_that_relays_still_use_cannot_be_deleted_and_the_message_names_them(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-inuse")
    plan = await _plan(client, host_id, kind="dhcrelay_dest", action="del", uuid=D1, fields={})
    assert [(b["code"], b["params"]) for b in plan["blocks"]] == [("dhcp_option_in_use", {"count": 1, "names": "lan"})] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], kind="dhcrelay_dest", action="del", uuid=D1, fields={})
    assert refused.status_code == 409 and D1 in fw.state["dhcrelay_dest"]
    del fw.state["dhcrelay_relay"][R1]
    free = await _plan(client, host_id, kind="dhcrelay_dest", action="del", uuid=D1, fields={})
    assert free["blocks"] == [] and free["can_execute"] is True


@pytest.mark.asyncio
async def test_changing_the_addresses_of_a_destination_in_use_warns_with_the_number_of_relays(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-used")
    fw.seed("dhcrelay_relay", R2, enabled="0", interface="opt1", destination=D1, agent_info="0", circuit_id="", remote_id="", carp_depend_on="")
    plan = await _plan(client, host_id, kind="dhcrelay_dest", action="set", uuid=D1, fields={"server": "192.0.2.30"})
    assert {"code": "dhcrelay_dest_used_by", "params": {"count": 2}} in plan["warnings"] and plan["blocks"] == []
    renamed = await _plan(client, host_id, kind="dhcrelay_dest", action="set", uuid=D1, fields={"name": "renamed"})
    assert "dhcrelay_dest_used_by" not in _codes(renamed["warnings"]), "a name is not what the relays use"
    unused = await _plan(client, host_id, kind="dhcrelay_dest", action="add", fields={"name": "new", "server": "192.0.2.31"})
    assert "dhcrelay_dest_used_by" not in _codes(unused["warnings"])


# ── IPv6: written only as delete or switch-off (decision: 1.47) ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("server", ["2001:db8::10", "192.0.2.10,2001:db8::10", "2001:db8::10,2001:db8::11"])
async def test_an_ipv6_or_mixed_destination_is_blocked_and_says_it_is_not_built_yet(client, respx_mock, server):
    host_id, fw = await _env(client, respx_mock, f"fw-dr-v6{len(server)}")
    plan = await _plan(client, host_id, kind="dhcrelay_dest", fields={"name": "v6", "server": server})
    assert [(b["code"], b["params"]) for b in plan["blocks"]] == [("dhcrelay_v6_not_yet", {})] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], kind="dhcrelay_dest", action="add", fields={"name": "v6", "server": server})
    assert refused.status_code == 409 and fw.writes == []


@pytest.mark.asyncio
async def test_a_destination_that_is_ipv6_already_can_be_renamed_and_deleted_but_not_given_other_v6_addresses(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-v6old", relays=False)
    fw.seed("dhcrelay_dest", D6, name="old-v6", server="2001:db8::10")
    assert (await _plan(client, host_id, kind="dhcrelay_dest", action="set", uuid=D6, fields={"name": "renamed"}))["blocks"] == []
    assert (await _plan(client, host_id, kind="dhcrelay_dest", action="del", uuid=D6, fields={}))["blocks"] == []
    assert _codes((await _plan(client, host_id, kind="dhcrelay_dest", action="set", uuid=D6, fields={"server": "2001:db8::11"}))["blocks"]) == ["dhcrelay_v6_not_yet"]
    assert (await _plan(client, host_id, kind="dhcrelay_dest", action="set", uuid=D6, fields={"server": "192.0.2.40"}))["blocks"] == [], "taking it over to IPv4"


@pytest.mark.asyncio
async def test_a_relay_to_an_ipv6_destination_may_be_switched_off_or_deleted_and_nothing_else(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-v6rel", relays=False)
    fw.seed("dhcrelay_dest", D6, name="old-v6", server="2001:db8::10")
    fw.seed("dhcrelay_relay", R2, enabled="1", interface="opt1", destination=D6, agent_info="0", circuit_id="", remote_id="", carp_depend_on="")
    assert _codes((await _plan(client, host_id, fields={"interface": "lan", "destination": D6, "enabled": "1"}))["blocks"]) == ["dhcrelay_v6_not_yet"]
    assert (await _plan(client, host_id, action="set", uuid=R2, fields={"enabled": "0"}))["blocks"] == []
    assert _codes((await _plan(client, host_id, action="set", uuid=R2, fields={"enabled": "0", "circuit_id": "x"}))["blocks"]) == ["dhcrelay_v6_not_yet"]
    assert _codes((await _plan(client, host_id, action="set", uuid=R2, fields={"circuit_id": "x"}))["blocks"]) == ["dhcrelay_v6_not_yet"]
    assert (await _plan(client, host_id, action="del", uuid=R2, fields={}))["blocks"] == []


# ── the cluster ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_relay_without_a_carp_address_in_a_cluster_warns_that_both_nodes_relay(client, respx_mock):
    ids = await _pair(client, respx_mock, "dr1")
    for key in ("a", "b"):
        respx_mock.post(f"{PAIR[key]}/api/dhcrelay/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fw = FakeFirewall(respx_mock, PAIR["a"], extra_kinds=RELAYS)
    fw.seed("dhcrelay_dest", D1, name="central-dhcp", server="192.0.2.10")
    plan = await _plan(client, ids["a"])
    assert "dhcrelay_cluster_no_carp" in _codes(plan["warnings"]) and plan["blocks"] == []
    tied = await _plan(client, ids["a"], fields={**RELAY_ADD, "carp_depend_on": VIP})
    assert "dhcrelay_cluster_no_carp" not in _codes(tied["warnings"])


@pytest.mark.asyncio
async def test_a_single_firewall_gets_no_cluster_warning(client, respx_mock):
    host_id, _fw = await _env(client, respx_mock, "fw-dr-solo", relays=False)
    assert "dhcrelay_cluster_no_carp" not in _codes((await _plan(client, host_id))["warnings"])


@pytest.mark.asyncio
async def test_the_sync_receiver_is_blocked_because_the_next_sync_overwrites_the_relay(client, respx_mock):
    """The section `dhcrelay,dhcrelay6,OPNsense.DHCRelay` is copied whole (no `nosync`): like Kea, a change on the receiver is lost, so it is a block with its own text."""
    ids = await _pair(client, respx_mock, "dr2")
    _syncs(respx_mock, PAIR["a"], "dhcrelay")
    fw = FakeFirewall(respx_mock, PAIR["b"], extra_kinds=RELAYS)
    fw.seed("dhcrelay_dest", D1, name="central-dhcp", server="192.0.2.10")
    for kind, fields in (("dhcrelay_relay", RELAY_ADD), ("dhcrelay_dest", {"name": "n", "server": "192.0.2.5"})):
        plan = await _plan(client, ids["b"], kind=kind, fields=fields)
        assert [(b["code"], b["params"]) for b in plan["blocks"]] == [("dhcrelay_ha_sync_target", {"source": "fw-dr21"})] and plan["can_execute"] is False, kind
        refused = await _execute(client, ids["b"], plan["token"], kind=kind, action="add", fields=fields)
        assert refused.status_code == 409 and "dhcrelay_ha_sync_target" in refused.json()["detail"]["params"]["reasons"], kind
    assert fw.writes == [] and fw.backups == 0


@pytest.mark.asyncio
async def test_the_sync_source_itself_is_not_blocked(client, respx_mock):
    ids = await _pair(client, respx_mock, "dr2s")
    _syncs(respx_mock, PAIR["a"], "dhcrelay")
    fw = FakeFirewall(respx_mock, PAIR["a"], extra_kinds=RELAYS)
    fw.seed("dhcrelay_dest", D1, name="central-dhcp", server="192.0.2.10")
    source = await _plan(client, ids["a"], fields=RELAY_ADD)
    assert "dhcrelay_ha_sync_target" not in _codes(source["blocks"]) and source["blocks"] == []


@pytest.mark.asyncio
async def test_a_node_that_syncs_something_else_or_to_nobody_is_not_blocked_for_the_relay(client, respx_mock):
    ids = await _pair(client, respx_mock, "dr3")
    fw = FakeFirewall(respx_mock, PAIR["b"], extra_kinds=RELAYS)
    fw.seed("dhcrelay_dest", D1, name="central-dhcp", server="192.0.2.10")
    _syncs(respx_mock, PAIR["a"], "kea", "dnsforwarder")
    assert "dhcrelay_ha_sync_target" not in _codes((await _plan(client, ids["b"]))["blocks"]), "Kea and dnsmasq are other items"
    _syncs(respx_mock, PAIR["a"], "dhcrelay", target="")
    assert "dhcrelay_ha_sync_target" not in _codes((await _plan(client, ids["b"]))["blocks"]), "an item without a target"


@pytest.mark.asyncio
async def test_a_partner_that_cannot_be_read_warns_but_does_not_block(client, respx_mock):
    ids = await _pair(client, respx_mock, "dr4", a_answer=500)
    fw = FakeFirewall(respx_mock, PAIR["b"], extra_kinds=RELAYS)
    fw.seed("dhcrelay_dest", D1, name="central-dhcp", server="192.0.2.10")
    plan = await _plan(client, ids["b"])
    assert "dhcrelay_ha_sync_unknown" in _codes(plan["warnings"]) and plan["blocks"] == [] and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_a_sync_target_that_is_no_node_of_the_cluster_warns_but_does_not_block(client, respx_mock):
    ids = await _pair(client, respx_mock, "dr5", a_target="192.0.2.250")
    _syncs(respx_mock, PAIR["a"], "dhcrelay", target="192.0.2.250")
    fw = FakeFirewall(respx_mock, PAIR["b"], extra_kinds=RELAYS)
    fw.seed("dhcrelay_dest", D1, name="central-dhcp", server="192.0.2.10")
    plan = await _plan(client, ids["b"])
    assert {"code": "dhcp_ha_sync_target_unclear", "params": {"service": "dhcrelay", "source": "fw-dr51"}} in plan["warnings"] and plan["blocks"] == []


@pytest.mark.asyncio
async def test_kea_keeps_its_own_codes_for_the_same_cases(client, respx_mock):
    """The generalised block must not change what Kea says."""
    ids = await _pair(client, respx_mock, "dr6")
    _syncs(respx_mock, PAIR["a"], "kea")
    plan = await _plan(client, ids["b"], kind="kea_subnet", fields={"subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.150"})
    assert _codes(plan["blocks"]) == ["kea_ha_sync_target"]


@pytest.mark.asyncio
async def test_a_destination_that_is_a_managed_firewall_without_a_subnet_for_the_relay_interface_warns(client, respx_mock):
    """Kea of the destination picks a subnet by the relay's interface address (giaddr): the lab's Kea has 192.168.77.0/24 only, the relay's `lan` is 192.168.1.2/24."""
    other = await _host(client, respx_mock, base=PAIR["b"], name="fw-dr-central")
    assert other
    _mock(respx_mock, base=PAIR["b"])
    host_id, fw = await _env(client, respx_mock, "fw-dr-nosub", relays=False)
    fw.seed("dhcrelay_dest", D2, name="central-fw", server=PAIR["b"].removeprefix("https://"))
    plan = await _plan(client, host_id, fields={"interface": "lan", "destination": D2, "enabled": "1"})
    assert {"code": "dhcrelay_dest_no_subnet", "params": {"host": "fw-dr-central", "interface": "lan"}} in plan["warnings"] and plan["blocks"] == []
    unrelated = await _plan(client, host_id)      # D1 is not a firewall OPNexus manages: no verdict
    assert "dhcrelay_dest_no_subnet" not in _codes(unrelated["warnings"])
    _mock(respx_mock, base=PAIR["b"], **{"/kea/dhcpv4/searchSubnet": httpx.Response(200, json={"rows": [{"uuid": "s9", "subnet": "192.168.1.0/24"}]})})
    fits = await _plan(client, host_id, fields={"interface": "lan", "destination": D2, "enabled": "1"})
    assert "dhcrelay_dest_no_subnet" not in _codes(fits["warnings"])
    _mock(respx_mock, base=PAIR["b"], **{"/kea/dhcpv4/searchSubnet": httpx.Response(200, json={"rows": []})})
    empty = await _plan(client, host_id, fields={"interface": "lan", "destination": D2, "enabled": "1"})
    assert "dhcrelay_dest_no_subnet" not in _codes(empty["warnings"]), "a Kea without any subnet says nothing"


# ── the labels, the state after an apply, the guard on its own ─────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_review_names_the_interface_and_the_destination_from_the_firewalls_own_form(monkeypatch, client, respx_mock):
    host_id, _fw = await _env(client, respx_mock, "fw-dr-label", relays=False)

    async def form(host, kind, uuid):
        return {"interface": {"": {"value": "None", "selected": 1}, "lan": {"value": "LAN", "selected": 0}},
                "destination": {D1: {"value": "central-dhcp", "selected": 0}}, "carp_depend_on": {VIP: {"value": "CARP LAN", "selected": 0}}}

    monkeypatch.setattr(opnsense_client, "get_network_item", form)
    plan = await _plan(client, host_id, fields={**RELAY_ADD, "carp_depend_on": VIP})
    assert plan["labels"] == {"interface": {"lan": "LAN"}, "destination": {D1: "central-dhcp"}, "carp_depend_on": {VIP: "CARP LAN"}}


@pytest.mark.asyncio
async def test_the_review_of_a_relay_delete_takes_the_names_from_the_firewalls_own_form(monkeypatch, client, respx_mock):
    """H-fixes F-H6 (live test H): the delete showed the uuid of the destination and the lower-case `wan`; the add showed the name and `WAN`."""
    host_id, _fw = await _env(client, respx_mock, "fw-dr-dellabel2")
    real = opnsense_client.get_network_item

    async def form(host, kind, uuid):
        if uuid is None:      # the blank form: the choices carry the names
            return {"interface": {"": {"value": "None", "selected": 1}, "lan": {"value": "LAN", "selected": 0}}, "destination": {D1: {"value": "central-dhcp", "selected": 0}},
                    "carp_depend_on": {}}
        return await real(host, kind, uuid)

    monkeypatch.setattr(opnsense_client, "get_network_item", form)
    plan = await _plan(client, host_id, action="del", uuid=R1, fields={})
    assert plan["labels"] == {"interface": {"lan": "LAN"}, "destination": {D1: "central-dhcp"}}


@pytest.mark.asyncio
async def test_the_delete_of_a_destination_reads_no_form_for_names(monkeypatch, client, respx_mock):
    """Only the relay's delete needs the names: a destination has none of its own to resolve (no extra read of the form)."""
    host_id, _fw = await _env(client, respx_mock, "fw-dr-dellabel3", relays=False)
    asked = []
    real = opnsense_client.get_network_item

    async def watch(host, kind, uuid):
        asked.append((kind, uuid))
        return await real(host, kind, uuid)

    monkeypatch.setattr(opnsense_client, "get_network_item", watch)
    plan = await _plan(client, host_id, kind="dhcrelay_dest", action="del", uuid=D1, fields={})
    assert ("dhcrelay_dest", None) not in asked and "labels" in plan and plan["labels"] == {}


def _rows(monkeypatch, rows, items=None):
    async def search(host, kind):
        if isinstance(rows, Exception):
            raise rows
        return rows

    async def get(host, kind, uuid):
        return (items or {}).get(uuid, {"carp_depend_on": ""})

    monkeypatch.setattr(opnsense_client, "search_network_objects", search)
    monkeypatch.setattr(opnsense_client, "get_network_item", get)


@pytest.mark.asyncio
@pytest.mark.parametrize("rows,items,expected", [
    ([], None, "disabled"),
    ([{"uuid": R1, "enabled": "0", "status": "red"}], None, "disabled"),
    ([{"uuid": R1, "enabled": "1", "status": "green"}], None, "running"),
    ([{"uuid": R1, "enabled": "1", "status": "grey"}], None, "running"),                       # grey: not a verdict
    ([{"uuid": R1, "enabled": "1", "status": "red"}], None, "stopped"),
    ([{"uuid": R1, "enabled": "1", "status": "red"}, {"uuid": R2, "enabled": "1", "status": "green"}], None, "stopped"),
    ([{"uuid": R1, "enabled": "1", "status": "red"}], {R1: {"carp_depend_on": VIP}}, "running"),   # runs on the MASTER only: red on the BACKUP is right
    ([{"uuid": R1, "enabled": "1", "status": "red"}, {"uuid": R2, "enabled": "1", "status": "red"}], {R1: {"carp_depend_on": VIP}}, "stopped"),
    (opnsense_client.OpnsenseAPIError("no"), None, "unknown"),
])
async def test_the_state_of_the_relays_is_told_from_the_status_column(monkeypatch, rows, items, expected):
    _rows(monkeypatch, rows, items)
    assert await dhcrelay_guard.state(SimpleNamespace(id="x")) == expected
    assert await dhcrelay_guard.stopped(SimpleNamespace(id="x")) is (None if expected == "unknown" else expected == "stopped")


@pytest.mark.asyncio
async def test_a_relay_the_object_read_cannot_judge_is_unknown(monkeypatch):
    async def search(host, kind):
        return [{"uuid": R1, "enabled": "1", "status": "red"}]

    async def get(host, kind, uuid):
        raise opnsense_client.OpnsenseAPIError("403")

    monkeypatch.setattr(opnsense_client, "search_network_objects", search)
    monkeypatch.setattr(opnsense_client, "get_network_item", get)
    assert await dhcrelay_guard.state(SimpleNamespace(id="x")) == "unknown"


@pytest.mark.asyncio
async def test_the_real_check_after_an_apply_looks_at_the_relays_not_at_the_dhcp_services(monkeypatch):
    """`service_down` of the relay kinds goes through the status column (the DHCP detection has no row for the relay)."""
    monkeypatch.setattr(kinds, "RECHECK_SECONDS", 0)
    looks = iter(["stopped", "stopped", "running"])

    async def state(host):
        return next(looks)

    monkeypatch.setattr(dhcrelay_guard, "state", state)
    assert await kinds._service_stopped(SimpleNamespace(id="x"), "dhcrelay") is False, "it came back at the third look"
    monkeypatch.setattr(dhcrelay_guard, "state", lambda host: asyncio.sleep(0, "stopped"))
    assert await kinds._service_stopped(SimpleNamespace(id="x"), "dhcrelay") is True


@pytest.mark.parametrize("text,expected", [("192.0.2.1", "inet"), ("192.0.2.1,192.0.2.2", "inet"), ("2001:db8::1", "inet6"), ("192.0.2.1,2001:db8::1", "mixed"), ("", None),
                                           (" 192.0.2.1 , 192.0.2.2 ", "inet")])
def test_the_family_of_a_destination_is_told_like_the_firewall_does_it(text, expected):
    assert dhcrelay_guard.family(text) == expected
    assert dhcrelay_guard.servers(" 192.0.2.1 , ,192.0.2.2") == ["192.0.2.1", "192.0.2.2"]


def test_assess_is_pure_and_judges_nothing_for_another_kind_or_without_a_read():
    risks, warnings, blocks = [], [], []
    dhcrelay_guard.assess("kea_subnet", "add", {}, {"server": "2001:db8::1"}, {"dests": {}}, set(), risks, warnings, blocks)
    dhcrelay_guard.assess("dhcrelay_dest", "add", {}, {"server": "2001:db8::1"}, None, {"server"}, risks, warnings, blocks)
    assert risks == warnings == blocks == []


# ── undo ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_added_relay_is_taken_back_by_deleting_it_and_a_deleted_one_comes_back_with_its_values(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-undo", relays=False)
    made = await _single(client, host_id, {"kind": "dhcrelay_relay", "action": "add", "fields": {**RELAY_ADD, "circuit_id": "uplink1"}})
    entry = await _final(host_id)
    assert entry.details["result_uuid"] == made["uuid"]
    plan = await _plan_of(client, host_id, entry)
    assert plan["items"] == [{"kind": "dhcrelay_relay", "action": "del", "uuid": made["uuid"], "fields": {}}]
    await _single(client, host_id, plan["items"][0], undo_of=entry.id)
    assert fw.state["dhcrelay_relay"] == {}
    gone = await _put(host_id, action="dhcrelay_relay.del", entity_id=R1, details={
        "before": {"interface": "lan", "destination": D1, "enabled": "1", "agent_info": "0", "circuit_id": "uplink1"}, "after": {}})
    back = await _plan_of(client, host_id, gone)
    assert back["items"][0]["action"] == "add" and back["items"][0]["fields"] == {"interface": "lan", "destination": D1, "enabled": "1", "agent_info": "0", "circuit_id": "uplink1"}


@pytest.mark.asyncio
async def test_a_deleted_relay_is_not_brought_back_when_its_destination_is_gone_or_the_interface_has_one_again(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-undo2", relays=False)
    gone = await _put(host_id, action="dhcrelay_relay.del", entity_id=R1, details={"before": {"interface": "lan", "destination": D2, "enabled": "1"}, "after": {}})
    assert _reason(await _plan_of(client, host_id, gone, 409)) == {"reason": "parent_gone", "fields": "destination"}
    fw.seed("dhcrelay_dest", D2, name="second", server="192.0.2.20")
    assert (await _plan_of(client, host_id, gone))["items"][0]["action"] == "add"
    fw.seed("dhcrelay_relay", R2, enabled="1", interface="lan", destination=D2, agent_info="0", circuit_id="", remote_id="", carp_depend_on="")
    assert _reason(await _plan_of(client, host_id, gone, 409))["reason"] == "exists", "the same interface and destination"


@pytest.mark.asyncio
async def test_a_destination_is_taken_back_and_not_deleted_while_a_relay_uses_it(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-undo3")
    added = await _put(host_id, action="dhcrelay_dest.add", entity_id=None, details={"before": {}, "after": {"name": "central-dhcp", "server": "192.0.2.10,192.0.2.11"}, "result_uuid": D1})
    assert _reason(await _plan_of(client, host_id, added, 409))["reason"] == "referenced"
    del fw.state["dhcrelay_relay"][R1]
    assert (await _plan_of(client, host_id, added))["items"] == [{"kind": "dhcrelay_dest", "action": "del", "uuid": D1, "fields": {}}]
    deleted = await _put(host_id, action="dhcrelay_dest.del", entity_id=D2, details={"before": {"name": "central-dhcp", "server": "192.0.2.10"}, "after": {}})
    assert _reason(await _plan_of(client, host_id, deleted, 409))["reason"] == "exists", "the name is the key of a destination"


@pytest.mark.asyncio
async def test_a_deleted_relay_that_hung_on_a_carp_address_is_not_brought_back_when_that_address_is_gone(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-dr-undo4", relays=False)
    gone = await _put(host_id, action="dhcrelay_relay.del", entity_id=R1, details={
        "before": {"interface": "lan", "destination": D1, "enabled": "1", "carp_depend_on": VIP}, "after": {}})
    assert _reason(await _plan_of(client, host_id, gone, 409)) == {"reason": "parent_gone", "fields": "carp_depend_on"}, "the lab's VIP list has `vip1` only"
    gone = await _put(host_id, action="dhcrelay_relay.del", entity_id=R1, details={
        "before": {"interface": "lan", "destination": D1, "enabled": "1", "carp_depend_on": "vip1"}, "after": {}})
    assert (await _plan_of(client, host_id, gone))["items"][0]["fields"]["carp_depend_on"] == "vip1"
