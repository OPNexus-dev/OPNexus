"""1.44 Phase 2, P2-14: own DHCP options and network boot in the change flow (kinds `kea_option`, `dnsmasq_option`, `dnsmasq_boot`, `dnsmasq_tag`
and the new fields of `kea_subnet` / `kea_reservation`), the checks `dhcp.option_unused` and `dhcp.boot_without_tftp`.

The calls the firewall must see are the ones of the OPNsense 26.7.10 controllers (snake_case spellings, plan B10); the answers are the fixtures of
tests/fixtures/opnsense_26_7 (live envelopes, derived rows) and the blank forms of tests/test_network.py. Nothing is written to a firewall: the
mock firewall of each test answers what the real one would, and a test that must not write asserts that the write route was never called.
"""
import ipaddress
import json
from types import SimpleNamespace

import httpx
import pytest

from app.errors import ErrorCode
from app.services import dhcp_checks, dhcp_leases, dhcp_option_checks, dhcp_option_refs, dhcp_service, opnsense_client
from app.services import network_change_service as svc
from app.services import network_kinds_dhcp as kinds
from tests import opnsense_fixtures as fx
from tests.test_network_changes import (  # noqa: F401  (opnexus_seen is an autouse fixture of that module)
    PAIR, _audit, _backup, _body, _execute, _item, _pair, _preview, _setup, _syncs, _url, opnexus_seen,
)

REAL_LEASE_ADDRESSES = kinds._lease_addresses          # the autouse fixture replaces both in every test; these are the real ones
REAL_LEASE_READ = kinds._lease_read
REAL_SERVICE_DOWN = kinds.service_down                 # the autouse fixture replaces it too (state["service_down"])

U = "00000000-0000-4000-8000-0000000009a1"
TAG_USED = "00000000-0000-4000-8000-000000000611"      # the tag of the fixtures that an option and a boot entry point at
OPTION_USED = "00000000-0000-4000-8000-000000000661"   # the Kea option of the fixture

# One row per kind: the controller (`base`, suffix of its actions), the key of the body, what an add sends, the object as the firewall holds it, one edit.
KINDS = {
    "kea_option": dict(base="/kea/dhcpv4", sfx="option", body="option", reconf="/kea/service/reconfigure",
                       add={"code": "60", "encoding": "string", "data": "PXEClient", "description": "vendor class test"},
                       node={"code": "60", "encoding": "string", "data": "PXEClient", "force": "", "match_code": "", "match_encoding": "", "match_data": "",
                             "description": "vendor class test"},
                       edit={"data": "iPXE"}),
    "dnsmasq_option": dict(base="/dnsmasq/settings", sfx="option", body="option", reconf="/dnsmasq/service/reconfigure",
                           add={"type": "set", "option": "6", "value": "192.0.2.53", "description": "dns test"},
                           node={"type": "set", "option": "6", "option6": "", "interface": "", "tag": "", "set_tag": "", "value": "192.0.2.53", "force": "",
                                 "description": "dns test"},
                           edit={"value": "192.0.2.54"}),
    "dnsmasq_boot": dict(base="/dnsmasq/settings", sfx="boot", body="boot", reconf="/dnsmasq/service/reconfigure",
                         add={"interface": "lan", "filename": "pxelinux.0", "address": "192.0.2.69"},
                         node={"interface": "lan", "tag": "", "filename": "pxelinux.0", "servername": "", "address": "192.0.2.69", "description": ""},
                         edit={"filename": "undionly.kpxe"}),
    "dnsmasq_tag": dict(base="/dnsmasq/settings", sfx="tag", body="tag", reconf="/dnsmasq/service/reconfigure",
                        add={"tag": "newtag"}, node={"tag": "newtag"}, edit={"tag": "renamed"}),
}


class Object:
    """One object of the mock firewall: `get_*` answers what it holds, `add_*`/`set_*` take what is posted, `del_*` removes it. `posts` keeps
    (action, body) of every write; `written` says whether the firewall was written at all."""

    def __init__(self, respx_mock, kind, *, held=True):
        spec = KINDS[kind]
        self.spec, self.kind = spec, kind
        self.node = dict(spec["node"]) if held else None
        self.posts: list[tuple[str, dict]] = []
        prefix = spec["base"]

        def get(request):
            return httpx.Response(200, json={spec["body"]: self.node if self.node is not None else {}})

        def post(request):
            parts = request.url.path.split("/")
            action = parts[-2] if parts[-1] == U else parts[-1]
            body = json.loads(request.content) if request.content else {}
            self.posts.append((action, body))
            if action.startswith(("add", "set")):
                self.node = {**(self.node or {}), **body[spec["body"]]}
                return httpx.Response(200, json={"result": "saved", "uuid": U})
            self.node = None
            return httpx.Response(200, json={"result": "deleted"})

        for action in ("add", "set", "del"):
            setattr(self, action, respx_mock.post(url__regex=rf".*{prefix}/{action}_{spec['sfx']}(/{U})?$").mock(side_effect=post))
        self.get = respx_mock.get(url__regex=rf".*{prefix}/get_{spec['sfx']}/{U}$").mock(side_effect=get)
        self.reconf = respx_mock.post(url__regex=rf".*{spec['reconf']}$").mock(return_value=httpx.Response(200, json={"status": "ok"}))

    @property
    def written(self) -> bool:
        return bool(self.posts)


def _no_users(respx_mock):
    """The objects that could refer to an option or tag, as the firewall holds them when nothing does (the search rows of the fixtures carry no
    reference field for subnets, reservations and hosts, so the flow reads each object)."""
    _item(respx_mock, "/kea/dhcpv4/getSubnet/s1", "subnet4", {"subnet": "192.168.77.0/24", "option": {OPTION_USED: {"value": "x", "selected": 0}}})
    _item(respx_mock, "/kea/dhcpv4/getReservation/k1", "reservation", {"option": {OPTION_USED: {"value": "x", "selected": 0}}})
    _item(respx_mock, "/dnsmasq/settings/getHost/h1", "host", {"set_tag": {TAG_USED: {"value": "pxe", "selected": 0}}})
    respx_mock.get(_url("/dnsmasq/settings/searchRange")).mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "r1", "set_tag": "", "start_addr": "192.0.2.5"}]}))


def _codes(items) -> list[str]:
    return [i["code"] for i in items]


# ── the tables ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_four_kinds_are_registered_for_the_firewalls_own_calls():
    for kind, spec in KINDS.items():
        api = opnsense_client.NETWORK_ITEM_APIS[kind]
        assert api["base"] == spec["base"] and api["body_key"] == spec["body"] and api["reconfigure"] == spec["reconf"]
        assert [api[a] for a in ("add", "set", "del", "get", "search")] == [f"{a}_{spec['sfx']}" for a in ("add", "set", "del", "get", "search")], kind
        assert not api.get("singleton")
        assert svc.FIELDS[kind] == kinds.FIELDS[kind] and svc.OBJECT_COLUMNS[kind] == kinds.OBJECT_COLUMNS[kind]
        assert kinds.DHCP_KINDS[kind] == ("kea" if kind == "kea_option" else "dnsmasq")
        assert set(spec["add"]) <= svc.FIELDS[kind] and set(spec["edit"]) <= svc.FIELDS[kind]


def test_the_new_fields_of_subnets_and_reservations_are_named_and_the_ddns_fields_are_not_writable():
    boot = {"option_data.tftp_server_name", "option_data.boot_file_name", "next_server"}
    assert boot <= svc.FIELDS["kea_subnet"] and boot <= svc.FIELDS["kea_reservation"]
    assert {"option_data.domain_search", "option_data.time_servers", "option_data.classless_static_route", "option_data.static_routes", "match-client-id",
            "ping_check", "option"} <= svc.FIELDS["kea_subnet"]
    assert "option" in svc.FIELDS["kea_reservation"]
    assert not {"v6_only_preferred", "v4_dnr"} & {f.removeprefix("option_data.") for f in svc.FIELDS["kea_reservation"]}      # the model has no such field there
    for kind in ("kea_subnet", "kea_reservation", "kea_option"):
        assert not [f for f in svc.FIELDS[kind] if "ddns" in f.lower() or "secret" in f.lower() or "key" in f.lower()], kind


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["ddns_domain_key_secret", "ddns_enabled", "ddns_domain_key_name", "ddns_send_updates"])
async def test_ddns_fields_are_not_writable(client, respx_mock, field):
    host_id = await _setup(client, respx_mock, f"fw-14ddns-{field}")
    for kind in ("kea_subnet", "kea_reservation"):
        resp = await _preview(client, host_id, kind=kind, action="add", fields={"description": "x", field: "1"})
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID", (kind, field)
    assert not [c for c in respx_mock.calls if c.request.method == "POST"]


# ── add / edit / delete: what the firewall is sent, in which order, and the way back ─────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("kind", sorted(KINDS))
async def test_add_backs_up_writes_the_nested_body_applies_and_verifies(client, respx_mock, kind):
    spec = KINDS[kind]
    host_id = await _setup(client, respx_mock, f"fw-14a-{kind}")
    backup = _backup(respx_mock)
    obj = Object(respx_mock, kind, held=False)
    change = {"kind": kind, "action": "add", "fields": spec["add"]}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["can_execute"] is True and plan["blocks"] == [] and not obj.written and not backup.called
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    result = done.json()
    assert result["uuid"] == U and result["verified"] is True and result["backup_id"].endswith(".xml")
    assert obj.posts == [(f"add_{spec['sfx']}", {spec["body"]: spec["add"]})], "exactly the named fields, under the body key of the kind"
    assert backup.called and obj.reconf.called
    assert [e.status for e in await _audit(host_id)] == ["started", "applied"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", sorted(KINDS))
async def test_edit_sends_only_what_changed_and_verifies_the_whole_object(client, respx_mock, kind):
    spec = KINDS[kind]
    host_id = await _setup(client, respx_mock, f"fw-14s-{kind}")
    _backup(respx_mock)
    obj = Object(respx_mock, kind)
    change = {"kind": kind, "action": "set", "uuid": U, "fields": spec["edit"]}
    plan = (await _preview(client, host_id, **change)).json()
    assert {c["field"] for c in plan["changes"]} == set(spec["edit"]) and plan["can_execute"] is True
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert obj.posts == [(f"set_{spec['sfx']}", {spec["body"]: spec["edit"]})]
    assert (await _audit(host_id))[0].details["before"] == {k: v for k, v in spec["node"].items() if k in svc.FIELDS[kind]}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", sorted(KINDS))
async def test_delete_removes_the_object_and_checks_that_it_is_gone(client, respx_mock, kind):
    spec = KINDS[kind]
    host_id = await _setup(client, respx_mock, f"fw-14d-{kind}")
    _no_users(respx_mock)
    _backup(respx_mock)
    obj = Object(respx_mock, kind)
    change = {"kind": kind, "action": "del", "uuid": U, "fields": {}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True, plan
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert obj.posts == [(f"del_{spec['sfx']}", {})] and obj.node is None


# ── 422 before anything is read or written ────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("kind,field", [("kea_subnet", "option_data.tftp_server_name"), ("kea_subnet", "option_data.boot_file_name"),
                                         ("kea_subnet", "option_data.domain_search"), ("kea_reservation", "option_data.boot_file_name"),
                                         ("kea_option", "data"), ("kea_option", "match_data")])
@pytest.mark.parametrize("text", ['pxe"x', "a\\b", "line\nbreak"])
async def test_a_quote_backslash_or_line_break_in_a_text_field_of_kea_is_a_422(client, respx_mock, kind, field, text):
    host_id = await _setup(client, respx_mock, "fw-14q")
    fields = {field: text, **({"code": "60", "description": "d"} if kind == "kea_option" else {})}
    resp = await _preview(client, host_id, kind=kind, action="add", fields=fields)
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == field
    assert not [c for c in respx_mock.calls if c.request.method == "POST"]


@pytest.mark.asyncio
async def test_a_quote_is_fine_in_a_field_that_never_reaches_a_quoted_string(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14q2")
    resp = await _preview(client, host_id, kind="kea_subnet", action="add", fields={"subnet": "192.0.2.0/24", "description": 'the "lab"'})
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,action,fields,missing", [
    ("kea_option", "add", {"code": "60", "data": "x"}, "description"),
    ("kea_option", "add", {"description": "d", "data": "x"}, "code"),
    ("kea_option", "add", {"code": "60", "description": "  "}, "description"),
    ("kea_option", "set", {"description": ""}, "description"),
    ("dnsmasq_boot", "add", {"interface": "lan"}, "filename"),
    ("dnsmasq_boot", "set", {"filename": ""}, "filename"),
    ("dnsmasq_tag", "add", {}, "tag"),
    ("dnsmasq_tag", "set", {"tag": " "}, "tag"),
])
async def test_a_required_field_is_given_on_add_and_never_emptied_by_an_edit(client, respx_mock, kind, action, fields, missing):
    host_id = await _setup(client, respx_mock, f"fw-14r-{kind}-{action}")
    resp = await _preview(client, host_id, kind=kind, action=action, uuid=U if action == "set" else None, fields=fields)
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == missing
    assert not [c for c in respx_mock.calls if c.request.method == "POST"]


@pytest.mark.asyncio
async def test_an_edit_that_does_not_touch_the_required_field_is_not_asked_for_it(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14r2")
    Object(respx_mock, "kea_option")
    resp = await _preview(client, host_id, kind="kea_option", action="set", uuid=U, fields={"data": "iPXE"})
    assert resp.status_code == 200 and resp.json()["can_execute"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["kea_option", "dnsmasq_option", "dnsmasq_boot", "dnsmasq_tag"])
async def test_an_unknown_field_is_refused_for_the_new_kinds(client, respx_mock, kind):
    host_id = await _setup(client, respx_mock, f"fw-14u-{kind}")
    resp = await _preview(client, host_id, kind=kind, action="add", fields={**KINDS[kind]["add"], "evil": "x"})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID"


# ── deleting what something still uses ────────────────────────────────────────────────────────────────────────────────────────

def _subnet_using(respx_mock, option_uuid):
    _item(respx_mock, "/kea/dhcpv4/getSubnet/s1", "subnet4", {"subnet": "192.168.77.0/24", "option": {option_uuid: {"value": "x", "selected": 1}, "other": {"value": "y", "selected": 0}}})


@pytest.mark.asyncio
async def test_deleting_a_kea_option_that_a_subnet_lists_is_blocked_and_names_the_user(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14b1")
    _no_users(respx_mock)
    _subnet_using(respx_mock, U)
    obj = Object(respx_mock, "kea_option")
    backup = _backup(respx_mock)
    change = {"kind": "kea_option", "action": "del", "uuid": U, "fields": {}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["can_execute"] is False
    assert plan["blocks"] == [{"code": "dhcp_option_in_use", "params": {"count": 1, "names": "192.168.77.0/24"}}]
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 409 and done.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED" and "dhcp_option_in_use" in done.json()["detail"]["params"]["reasons"]
    assert not obj.written and not backup.called, "nothing is written, not even a backup"


@pytest.mark.asyncio
async def test_a_reservation_that_lists_the_option_blocks_the_delete_too(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14b2")
    _no_users(respx_mock)
    _item(respx_mock, "/kea/dhcpv4/getReservation/k1", "reservation", {"option": {U: {"value": "x", "selected": 1}}})
    Object(respx_mock, "kea_option")
    plan = (await _preview(client, host_id, kind="kea_option", action="del", uuid=U, fields={})).json()
    assert plan["blocks"] == [{"code": "dhcp_option_in_use", "params": {"count": 1, "names": "192.168.77.120"}}]


@pytest.mark.asyncio
async def test_deleting_a_tag_that_an_option_or_a_boot_entry_names_is_blocked(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14b3")
    _no_users(respx_mock)
    respx_mock.get(_url("/dnsmasq/settings/get_tag/" + TAG_USED)).mock(return_value=httpx.Response(200, json={"tag": {"tag": "pxe"}}))
    plan = (await _preview(client, host_id, kind="dnsmasq_tag", action="del", uuid=TAG_USED, fields={})).json()
    assert plan["can_execute"] is False and [b["code"] for b in plan["blocks"]] == ["dhcp_option_in_use"]
    names = plan["blocks"][0]["params"]["names"]
    assert "tag PXE clients" in names and "pxelinux.0" in names, "the option that sets the tag and the boot entry that matches it"
    assert plan["blocks"][0]["params"]["count"] == 2


@pytest.mark.asyncio
async def test_a_host_or_range_that_sets_the_tag_blocks_the_delete(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14b4")
    _no_users(respx_mock)
    _item(respx_mock, "/dnsmasq/settings/getHost/h1", "host", {"set_tag": {U: {"value": "t", "selected": 1}}})
    respx_mock.get(_url("/dnsmasq/settings/searchRange")).mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "r1", "set_tag": U, "start_addr": "192.0.2.5"}]}))
    Object(respx_mock, "dnsmasq_tag")
    plan = (await _preview(client, host_id, kind="dnsmasq_tag", action="del", uuid=U, fields={})).json()
    assert plan["blocks"][0]["params"]["count"] == 2
    assert set(plan["blocks"][0]["params"]["names"].split(", ")) == {"printer", "192.0.2.5"}


@pytest.mark.asyncio
async def test_an_option_nobody_lists_can_be_deleted_without_any_risk(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14b5")
    _no_users(respx_mock)
    Object(respx_mock, "kea_option")
    plan = (await _preview(client, host_id, kind="kea_option", action="del", uuid=U, fields={})).json()
    assert plan["blocks"] == [] and plan["risks"] == [] and plan["requires_acknowledgement"] is False and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_when_the_users_cannot_all_be_read_the_delete_needs_an_acknowledgement(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14b6")
    _no_users(respx_mock)
    respx_mock.get(_url("/kea/dhcpv4/getSubnet/s1")).mock(return_value=httpx.Response(500, text="boom"))      # the subnet cannot be read
    obj = Object(respx_mock, "kea_option")
    _backup(respx_mock)
    change = {"kind": "kea_option", "action": "del", "uuid": U, "fields": {}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["blocks"] == [] and _codes(plan["risks"]) == ["dhcp_option_refs_unknown"] and plan["requires_acknowledgement"] is True
    refused = await _execute(client, host_id, plan["token"], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not obj.written
    done = await _execute(client, host_id, plan["token"], ack=True, risks=["dhcp_option_refs_unknown"], **change)
    assert done.status_code == 200, done.text


@pytest.mark.asyncio
async def test_an_unreadable_list_of_users_is_unknown_not_unused(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14b7")
    _no_users(respx_mock)
    respx_mock.get(_url("/kea/dhcpv4/searchReservation")).mock(return_value=httpx.Response(500, text="boom"))
    Object(respx_mock, "kea_option")
    plan = (await _preview(client, host_id, kind="kea_option", action="del", uuid=U, fields={})).json()
    assert _codes(plan["risks"]) == ["dhcp_option_refs_unknown"]


@pytest.mark.asyncio
async def test_a_user_that_was_found_blocks_even_when_another_could_not_be_read(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14b8")
    _no_users(respx_mock)
    _subnet_using(respx_mock, U)
    respx_mock.get(_url("/kea/dhcpv4/searchReservation")).mock(return_value=httpx.Response(500, text="boom"))
    Object(respx_mock, "kea_option")
    plan = (await _preview(client, host_id, kind="kea_option", action="del", uuid=U, fields={})).json()
    assert _codes(plan["blocks"]) == ["dhcp_option_in_use"] and plan["risks"] == []


# ── unique values ────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_second_kea_option_with_the_same_description_is_blocked_before_the_firewall_refuses_it(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14e1")
    _backup(respx_mock)
    obj = Object(respx_mock, "kea_option", held=False)
    taken = fx.load("kea_search_option")["rows"][0]["description"]
    change = {"kind": "kea_option", "action": "add", "fields": {**KINDS["kea_option"]["add"], "description": taken}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["can_execute"] is False and plan["blocks"] == [{"code": "dhcp_option_duplicate", "params": {"field": "description", "value": taken}}]
    assert (await _execute(client, host_id, plan["token"], **change)).status_code == 409 and not obj.written


@pytest.mark.asyncio
async def test_an_edit_may_keep_its_own_value_and_another_tag_name_is_blocked(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14e2")
    respx_mock.get(_url("/dnsmasq/settings/get_tag/" + TAG_USED)).mock(return_value=httpx.Response(200, json={"tag": {"tag": "pxe"}}))
    same = (await _preview(client, host_id, kind="dnsmasq_tag", action="set", uuid=TAG_USED, fields={"tag": "pxe"})).json()
    assert same["blocks"] == [], "the value of the object itself is no duplicate (nothing to change, but not blocked as one)"
    other = await _preview(client, host_id, kind="dnsmasq_tag", action="add", fields={"tag": "pxe"})
    assert _codes(other.json()["blocks"]) == ["dhcp_option_duplicate"]


@pytest.mark.asyncio
async def test_a_list_that_cannot_be_read_gives_no_duplicate_verdict(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14e3")
    respx_mock.get(_url("/dnsmasq/settings/search_tag")).mock(return_value=httpx.Response(500, text="boom"))
    plan = (await _preview(client, host_id, kind="dnsmasq_tag", action="add", fields={"tag": "pxe"})).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True


# ── network boot with clients ────────────────────────────────────────────────────────────────────────────────────────────────

def _subnet_node(respx_mock, **values):
    _item(respx_mock, "/kea/dhcpv4/getSubnet/s1", "subnet4", {"subnet": "192.168.77.0/24", "pools": "192.168.77.100-192.168.77.150", "option_data_autocollect": "0", **values})


BOOT_EDIT = {"kind": "kea_subnet", "action": "set", "uuid": "s1", "fields": {"option_data.boot_file_name": "undionly.kpxe"}}


@pytest.mark.asyncio
async def test_a_boot_change_with_active_leases_in_the_subnet_warns(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-14c1")
    _subnet_node(respx_mock)
    opnexus_seen["leases"]["kea"] = ["192.168.77.120"]
    plan = (await _preview(client, host_id, **BOOT_EDIT)).json()
    assert {"code": "dhcp_boot_change_affects_clients", "params": {"known": True}} in plan["warnings"]
    assert plan["requires_acknowledgement"] is False and plan["blocks"] == [], "a notice, never a reason for an acknowledgement"


@pytest.mark.asyncio
async def test_a_boot_change_without_clients_in_the_subnet_has_no_such_warning(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-14c2")
    _subnet_node(respx_mock)
    opnexus_seen["leases"]["kea"] = ["192.168.88.7"]               # a lease of another network
    plan = (await _preview(client, host_id, **BOOT_EDIT)).json()
    assert "dhcp_boot_change_affects_clients" not in _codes(plan["warnings"])
    opnexus_seen["leases"]["kea"] = []
    plan = (await _preview(client, host_id, **BOOT_EDIT)).json()
    assert "dhcp_boot_change_affects_clients" not in _codes(plan["warnings"])


@pytest.mark.asyncio
async def test_a_boot_change_with_unknown_leases_warns_on_the_strict_side(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-14c3")
    _subnet_node(respx_mock)
    opnexus_seen["leases"]["kea"] = None
    plan = (await _preview(client, host_id, **BOOT_EDIT)).json()
    assert {"code": "dhcp_boot_change_affects_clients", "params": {"known": False}} in plan["warnings"]


@pytest.mark.asyncio
async def test_a_change_of_another_field_of_the_subnet_is_not_a_boot_change(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-14c4")
    _subnet_node(respx_mock, description="lab")
    opnexus_seen["leases"]["kea"] = ["192.168.77.120"]
    plan = (await _preview(client, host_id, kind="kea_subnet", action="set", uuid="s1", fields={"description": "lab 2"})).json()
    assert "dhcp_boot_change_affects_clients" not in _codes(plan["warnings"])
    same = (await _preview(client, host_id, kind="kea_subnet", action="set", uuid="s1", fields={"option_data.boot_file_name": ""})).json()
    assert "dhcp_boot_change_affects_clients" not in _codes(same["warnings"]), "an empty value over an empty value changes nothing"


@pytest.mark.asyncio
async def test_a_boot_change_of_a_reservation_looks_at_the_leases_of_its_subnet(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-14c5")
    _item(respx_mock, "/kea/dhcpv4/getReservation/k1", "reservation", {"subnet": {"s1": {"value": "192.168.77.0/24", "selected": 1}}, "ip_address": "192.168.77.120"})
    opnexus_seen["leases"]["kea"] = ["192.168.77.50"]
    plan = (await _preview(client, host_id, kind="kea_reservation", action="set", uuid="k1", fields={"next_server": "192.0.2.69"})).json()
    assert {"code": "dhcp_boot_change_affects_clients", "params": {"known": True}} in plan["warnings"]
    opnexus_seen["leases"]["kea"] = ["192.168.5.5"]
    plan = (await _preview(client, host_id, kind="kea_reservation", action="set", uuid="k1", fields={"next_server": "192.0.2.70"})).json()
    assert "dhcp_boot_change_affects_clients" not in _codes(plan["warnings"])


@pytest.mark.asyncio
async def test_every_change_of_a_dnsmasq_boot_entry_warns_while_clients_hold_leases(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-14c6")
    obj = Object(respx_mock, "dnsmasq_boot")
    opnexus_seen["leases"]["dnsmasq"] = ["192.0.2.77"]
    for action, fields in (("add", KINDS["dnsmasq_boot"]["add"]), ("set", {"filename": "other.0"}), ("del", {})):
        _no_users(respx_mock)
        plan = (await _preview(client, host_id, kind="dnsmasq_boot", action=action, uuid=None if action == "add" else U, fields=fields)).json()
        assert {"code": "dhcp_boot_change_affects_clients", "params": {"known": True}} in plan["warnings"], action
    opnexus_seen["leases"]["dnsmasq"] = []
    plan = (await _preview(client, host_id, kind="dnsmasq_boot", action="add", fields=KINDS["dnsmasq_boot"]["add"])).json()
    assert "dhcp_boot_change_affects_clients" not in _codes(plan["warnings"]) and not obj.written


@pytest.mark.asyncio
async def test_the_option_kinds_do_not_ask_for_the_lock_out_guard(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-14g")
    for kind in KINDS:
        plan = (await _preview(client, host_id, kind=kind, action="add", fields=KINDS[kind]["add"])).json()
        assert plan["can_execute"] is True, (kind, plan)
        assert not [c for c in _codes(plan["risks"]) if "opnexus" in c or "managed" in c]
    assert opnexus_seen["asked"] == 0, "no read of the own address for a change that cannot cut the connection"
    await _preview(client, host_id, kind="kea_reservation", action="add", fields={"subnet": "s1", "ip_address": "192.168.77.121", "hw_address": "00:00:5e:00:53:09"})
    assert opnexus_seen["asked"] == 1, "a reservation still does"


# ── the names in the review table ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ids_of_tags_in_a_change_are_named_by_the_firewalls_own_form(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14l1")
    plan = (await _preview(client, host_id, kind="dnsmasq_option", action="add", fields={**KINDS["dnsmasq_option"]["add"], "set_tag": TAG_USED, "tag": TAG_USED})).json()
    assert plan["labels"] == {"tag": {TAG_USED: "pxe"}, "set_tag": {TAG_USED: "pxe"}}
    assert {c["field"]: c["after"] for c in plan["changes"]}["set_tag"] == TAG_USED, "the change itself still carries the id"


@pytest.mark.asyncio
async def test_a_form_that_cannot_be_read_leaves_the_ids_unnamed(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14l2")
    respx_mock.get(_url("/dnsmasq/settings/get_option")).mock(return_value=httpx.Response(500, text="boom"))
    plan = (await _preview(client, host_id, kind="dnsmasq_option", action="add", fields={**KINDS["dnsmasq_option"]["add"], "set_tag": TAG_USED})).json()
    assert plan["labels"] == {} and plan["can_execute"] is True


def test_change_labels_names_each_id_of_a_list_and_the_subnet_of_a_reservation():
    net = SimpleNamespace(kea_subnets=[SimpleNamespace(uuid="s1", subnet="192.0.2.0/24")])
    changes = [{"field": "option", "before": "a,b", "after": "b,c"}, {"field": "subnet", "before": "s1", "after": "s9"}]
    context = {"dhcp_labels": {"option": {"a": "A", "b": "B", "z": "Z"}}}
    assert kinds.change_labels("kea_reservation", changes, net, context) == {"subnet": {"s1": "192.0.2.0/24"}, "option": {"a": "A", "b": "B"}}
    assert kinds.change_labels("kea_subnet", changes, net, context) == {"option": {"a": "A", "b": "B"}}
    assert kinds.change_labels("kea_subnet", changes, net, None) == {}


# ── the list shows the firewall's labels ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_list_of_options_shows_the_label_of_a_tag_not_its_id(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14o1")
    data = (await client.get(f"/api/hosts/{host_id}/network/objects/dnsmasq_option")).json()
    assert data["available"] is True and data["columns"] == kinds.OBJECT_COLUMNS["dnsmasq_option"]
    rows = {r["uuid"]: r for r in data["rows"]}
    assert rows["00000000-0000-4000-8000-000000000602"]["set_tag"] == "pxe" and rows["00000000-0000-4000-8000-000000000601"]["interface"] == "LAN"
    boot = (await client.get(f"/api/hosts/{host_id}/network/objects/dnsmasq_boot")).json()["rows"][0]
    assert boot["tag"] == "pxe" and boot["filename"] == "pxelinux.0"
    kea = (await client.get(f"/api/hosts/{host_id}/network/objects/kea_option")).json()["rows"][0]
    assert kea["code"] == "60" and kea["description"] == "vendor class for PXE"
    assert (await client.get(f"/api/hosts/{host_id}/network/objects/dnsmasq_tag")).json()["rows"] == [{"uuid": TAG_USED, "tag": "pxe"}]


# ── Kea on the receiver of an HA pair ───────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_kea_option_on_the_sync_receiver_is_blocked_and_dnsmasq_options_only_warn(client, respx_mock):
    ids = await _pair(client, respx_mock, "14h1")
    _syncs(respx_mock, PAIR["a"], "kea", "dnsforwarder")
    plan = (await _preview(client, ids["b"], kind="kea_option", action="add", fields=KINDS["kea_option"]["add"])).json()
    assert _codes(plan["blocks"]) == ["kea_ha_sync_target"] and plan["can_execute"] is False
    for kind in ("dnsmasq_option", "dnsmasq_boot", "dnsmasq_tag"):
        plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=KINDS[kind]["add"])).json()
        assert plan["blocks"] == [] and "dhcp_ha_sync_target" in _codes(plan["warnings"]), kind


# ── the permission side: nothing new, the writes use the one execute route ─────────────────────────────────────────────────

def test_the_new_kinds_are_accepted_by_the_one_execute_route():
    from app.schemas.network import NetworkChangeExecute, NetworkChangeRequest
    for kind in KINDS:
        NetworkChangeRequest(kind=kind, action="add", fields={})
        NetworkChangeExecute(kind=kind, action="add", fields={}, preview_token="0" * 64)


# ── what asks the leases ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _listed(rows, *, truncated=0, unavailable=()):
    from app.schemas.dhcp import LeaseList, NetLease
    leases = [NetLease(backend=b, interface="LAN", address=a, mac="00:00:5e:00:53:01", vendor="", hostname="", expires_at=None, kind="dynamic", online=None) for b, a in rows]
    return LeaseList(rows=leases, stats={"total": len(leases), "shown": len(leases), "truncated": truncated, "skipped": 0, "inactive": 0}, unavailable=list(unavailable))


@pytest.fixture
def lease_world(monkeypatch):
    dhcp_leases._last_read.clear()
    state = {"listed": _listed([]), "calls": 0, "error": False}

    async def fake_leases(host, services, limit=0):
        state["calls"] += 1
        if state["error"]:
            raise opnsense_client.OpnsenseAPIError("boom")
        return state["listed"]

    async def fake_detect(host, **kw):
        return SimpleNamespace()

    monkeypatch.setattr(dhcp_leases, "leases", fake_leases)
    monkeypatch.setattr(dhcp_service, "detect", fake_detect)
    monkeypatch.setattr(kinds, "_lease_read", REAL_LEASE_READ)      # the wrapper under test calls it
    return state


HOST = SimpleNamespace(id="11111111-1111-4111-8111-111111111111")


@pytest.mark.asyncio
async def test_only_the_addresses_of_the_asked_service_come_back(lease_world):
    lease_world["listed"] = _listed([("kea", "192.0.2.5"), ("dnsmasq", "192.0.2.6"), ("kea", "198.51.100.7")])
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") == [ipaddress.ip_address("192.0.2.5"), ipaddress.ip_address("198.51.100.7")]
    dhcp_leases._last_read.clear()
    assert await REAL_LEASE_ADDRESSES(HOST, "dnsmasq") == [ipaddress.ip_address("192.0.2.6")]


@pytest.mark.asyncio
async def test_the_read_is_throttled_and_only_a_fresh_one_forces_it(lease_world):
    lease_world["listed"] = _listed([("kea", "192.0.2.5")])
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") is not None
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") is None, "a second read inside the interval is refused: unknown, never 'no lease'"
    assert lease_world["calls"] == 1
    assert await REAL_LEASE_ADDRESSES(HOST, "kea", fresh=True) == [ipaddress.ip_address("192.0.2.5")] and lease_world["calls"] == 2


@pytest.mark.asyncio
async def test_a_finished_change_gives_the_throttle_of_the_option_read_back(lease_world):
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") == []
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") is None
    kinds.release_guard_throttle(HOST)
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") == []


@pytest.mark.asyncio
async def test_an_empty_answer_is_none_only_when_it_may_be_incomplete(lease_world):
    lease_world["listed"] = _listed([], truncated=1)
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") is None
    dhcp_leases._last_read.clear()
    lease_world["listed"] = _listed([], unavailable=["kea"])
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") is None
    dhcp_leases._last_read.clear()
    lease_world["listed"] = _listed([("kea", "192.0.2.5")], truncated=1)
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") == [ipaddress.ip_address("192.0.2.5")], "a lease found in a cut table is still a lease"
    dhcp_leases._last_read.clear()
    lease_world["error"] = True
    assert await REAL_LEASE_ADDRESSES(HOST, "kea") is None


# ── who refers to what (unit) ────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def firewall_objects(monkeypatch):
    state = {"rows": {}, "nodes": {}, "gets": [], "searches": [], "search_fails": set(), "get_fails": set()}

    async def search(host, kind):
        state["searches"].append(kind)
        if kind in state["search_fails"]:
            raise opnsense_client.OpnsenseAPIError("boom")
        return state["rows"].get(kind, [])

    async def get(host, kind, uuid):
        state["gets"].append((kind, uuid))
        if uuid in state["get_fails"]:
            raise opnsense_client.OpnsenseAPIError("boom")
        return state["nodes"].get(uuid, {})

    monkeypatch.setattr(opnsense_client, "search_network_objects", search)
    monkeypatch.setattr(opnsense_client, "get_network_item", get)
    return state


@pytest.mark.asyncio
async def test_a_row_that_carries_the_field_is_not_read_again(firewall_objects):
    firewall_objects["rows"] = {"kea_subnet": [{"uuid": "s1", "subnet": "192.0.2.0/24", "option": f"{U},other"}], "kea_reservation": [{"uuid": "k1", "option": ""}]}
    refs, complete = await dhcp_option_refs.collect(HOST, "kea_option")
    assert refs == {U: ["192.0.2.0/24"], "other": ["192.0.2.0/24"]} and complete is True and firewall_objects["gets"] == []


@pytest.mark.asyncio
async def test_a_row_without_the_field_is_read_on_its_own(firewall_objects):
    firewall_objects["rows"] = {"kea_subnet": [{"uuid": "s1", "subnet": "192.0.2.0/24"}], "kea_reservation": [{"uuid": "k1", "ip_address": "192.0.2.9"}]}
    firewall_objects["nodes"] = {"s1": {"option": {U: {"value": "v", "selected": 1}, "b": {"value": "w", "selected": 0}}}, "k1": {"option": {}}}
    refs, complete = await dhcp_option_refs.collect(HOST, "kea_option")
    assert refs == {U: ["192.0.2.0/24"]} and complete is True and sorted(firewall_objects["gets"]) == [("kea_reservation", "k1"), ("kea_subnet", "s1")]


@pytest.mark.asyncio
async def test_more_objects_than_the_cap_are_not_all_read_and_the_answer_says_so(firewall_objects, monkeypatch):
    monkeypatch.setattr(dhcp_option_refs, "CAP", 3)
    firewall_objects["rows"] = {"kea_subnet": [{"uuid": f"s{i}", "subnet": f"192.0.2.{i}/32"} for i in range(5)]}
    refs, complete = await dhcp_option_refs.collect(HOST, "kea_option")
    assert complete is False and len(firewall_objects["gets"]) == 3, "never more than the cap"


@pytest.mark.asyncio
async def test_a_failed_read_or_search_makes_the_answer_incomplete_but_keeps_what_was_found(firewall_objects):
    firewall_objects["rows"] = {"kea_subnet": [{"uuid": "s1", "subnet": "a", "option": U}, {"uuid": "s2", "subnet": "b"}], "kea_reservation": [{"uuid": "k1", "option": ""}]}
    firewall_objects["get_fails"] = {"s2"}
    refs, complete = await dhcp_option_refs.collect(HOST, "kea_option")
    assert refs == {U: ["a"]} and complete is False
    firewall_objects["get_fails"] = set()
    firewall_objects["search_fails"] = {"kea_reservation"}
    refs, complete = await dhcp_option_refs.collect(HOST, "kea_option")
    assert complete is False and U in refs


@pytest.mark.asyncio
async def test_tags_are_looked_for_in_options_boot_entries_ranges_and_hosts(firewall_objects):
    firewall_objects["rows"] = {"dnsmasq_option": [{"uuid": "o1", "tag": U, "set_tag": "", "description": "opt"}], "dnsmasq_boot": [{"uuid": "b1", "tag": U, "filename": "f.0"}],
                                "dhcp_range": [{"uuid": "r1", "set_tag": U, "start_addr": "192.0.2.5"}], "dhcp_host": [{"uuid": "h1", "set_tag": "", "host": "h"}]}
    refs, complete = await dhcp_option_refs.collect(HOST, "dnsmasq_tag")
    assert refs == {U: ["opt", "f.0", "192.0.2.5"]} and complete is True


# ── the two checks of the catalogue ────────────────────────────────────────────────────────────────────────────────────────

def _checks(**over):
    from app.schemas.dhcp import DhcpInventory
    from tests.test_dhcp_checks import _inv, _services_of
    inventory = _inv(services=_services_of(dnsmasq=False, kea=over.pop("kea", True)))
    assert isinstance(inventory, DhcpInventory)
    found = {f.id: f for f in dhcp_checks.evaluate(inventory, [], options=over.pop("options", None))}
    return found["dhcp.option_unused"], found["dhcp.boot_without_tftp"]


def test_the_two_checks_are_in_the_catalogue_and_undecided_without_facts():
    assert dhcp_checks.IDS[-4:-2] == ("dhcp.option_unused", "dhcp.boot_without_tftp")
    unused, boot = _checks()
    assert (unused.passed, unused.params) == (None, {"reason": "not_read"}) and (boot.passed, boot.params) == (None, {"reason": "not_read"})


def test_findings_come_from_the_facts_with_their_items_and_a_note_severity():
    item = {"service": "kea", "kind": "kea_option", "uuid": U, "text": "unused one"}
    boot_item = {"service": "kea", "kind": "kea_subnet", "uuid": "s1", "text": "192.0.2.0/24"}
    unused, boot = _checks(options=dhcp_option_checks.OptionChecks(unused=[item], boot=[boot_item]))
    assert (unused.passed, unused.severity, unused.params["items"]) == (False, "info", [item])
    assert (boot.passed, boot.severity, boot.params["items"]) == (False, "info", [boot_item])
    unused, boot = _checks(options=dhcp_option_checks.OptionChecks(unused=[], boot=[]))
    assert unused.passed is True and boot.passed is True


def test_facts_that_could_not_be_read_are_undecided_with_the_reason():
    unused, boot = _checks(options=dhcp_option_checks.OptionChecks(unused=None, unused_reason="refs_incomplete", boot=None, boot_reason="section_unavailable"))
    assert (unused.passed, unused.params) == (None, {"reason": "refs_incomplete"}) and (boot.passed, boot.params) == (None, {"reason": "section_unavailable"})


def test_a_switched_off_kea_has_nothing_to_check():
    unused, boot = _checks(kea=False, options=dhcp_option_checks.OptionChecks(unused=[{"service": "kea", "kind": "kea_option", "uuid": "x", "text": ""}], boot=None))
    assert unused.passed is True and boot.passed is True


@pytest.mark.asyncio
async def test_an_option_that_a_subnet_lists_is_used_and_one_that_nobody_lists_is_not(firewall_objects):
    other = "00000000-0000-4000-8000-0000000009b2"
    firewall_objects["rows"] = {"kea_option": [{"uuid": U, "description": "used"}, {"uuid": other, "description": "lonely", "code": "66"}],
                                "kea_subnet": [{"uuid": "s1", "subnet": "192.0.2.0/24", "option": U, **{k: "" for k in dhcp_option_checks.BOOT}}], "kea_reservation": []}
    facts = await dhcp_option_checks.read(HOST)
    assert facts.unused == [{"service": "kea", "kind": "kea_option", "uuid": other, "text": "lonely"}] and facts.unused_reason == ""


@pytest.mark.asyncio
async def test_an_unused_option_is_not_claimed_when_the_users_could_not_all_be_read(firewall_objects):
    firewall_objects["rows"] = {"kea_option": [{"uuid": U, "description": "maybe used"}], "kea_subnet": [{"uuid": "s1", "subnet": "192.0.2.0/24", "option": ""}]}
    firewall_objects["search_fails"] = {"kea_reservation"}
    facts = await dhcp_option_checks.read(HOST)
    assert facts.unused is None and facts.unused_reason == "refs_incomplete"


@pytest.mark.asyncio
async def test_a_boot_file_needs_a_server_either_of_its_own_or_of_its_subnet(firewall_objects):
    boot = lambda **v: {"option_data.boot_file_name": "", "option_data.tftp_server_name": "", "next_server": "", **v}  # noqa: E731
    firewall_objects["rows"] = {
        "kea_option": [],
        "kea_subnet": [{"uuid": "s-bad", "subnet": "192.0.2.0/24", **boot(**{"option_data.boot_file_name": "pxe.0"})},
                       {"uuid": "s-tftp", "subnet": "198.51.100.0/24", **boot(**{"option_data.boot_file_name": "pxe.0", "option_data.tftp_server_name": "tftp.example.test"})},
                       {"uuid": "s-next", "subnet": "203.0.113.0/24", **boot(**{"option_data.boot_file_name": "pxe.0", "next_server": "192.0.2.69"})},
                       {"uuid": "s-none", "subnet": "192.0.2.128/25", **boot()}],
        "kea_reservation": [{"uuid": "k-bad", "subnet": "s-none", "ip_address": "192.0.2.140", **boot(**{"option_data.boot_file_name": "x.0"})},
                            {"uuid": "k-inherits", "subnet": "s-tftp", "ip_address": "198.51.100.9", **boot(**{"option_data.boot_file_name": "x.0"})},
                            {"uuid": "k-own", "subnet": "s-none", "ip_address": "192.0.2.141", **boot(**{"option_data.boot_file_name": "x.0", "next_server": "192.0.2.69"})},
                            {"uuid": "k-plain", "subnet": "s-none", "ip_address": "192.0.2.142", **boot()}]}
    facts = await dhcp_option_checks.read(HOST)
    assert facts.boot == [{"service": "kea", "kind": "kea_subnet", "uuid": "s-bad", "text": "192.0.2.0/24"},
                          {"service": "kea", "kind": "kea_reservation", "uuid": "k-bad", "text": "192.0.2.140"}]
    assert "kea_option" not in str(facts.boot)


@pytest.fixture
def checks_world(respx_mock):
    """The state the route tests of test_dhcp_checks start from (that module clears it with an autouse fixture)."""
    import httpx
    from app.services import dhcp_leases, dhcp_service, isc_source
    for cache in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared):
        cache.clear()
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    yield
    for cache in (dhcp_service._cache, dhcp_leases._last_read, isc_source._isc_shared):
        cache.clear()


@pytest.mark.asyncio
async def test_the_route_has_nothing_to_judge_without_kea(client, respx_mock, checks_world):
    from tests.test_dhcp_checks import _setup as checks_setup
    from tests.test_dhcp_checks import _get
    host_id, _ = await checks_setup(client, respx_mock, name="fw-14k")
    ids = {f["id"]: f for f in (await _get(client, host_id)).json()["findings"]}
    for name in ("dhcp.option_unused", "dhcp.boot_without_tftp"):
        assert ids[name]["passed"] is True and ids[name]["params"] == {"count": 0}, "Kea is off in the default world"


@pytest.mark.asyncio
async def test_the_route_reads_the_options_of_a_firewall_with_kea_on(client, respx_mock, checks_world):
    import httpx
    from tests import test_dhcp_service as svc
    from tests.test_dhcp_checks import BASE, _answers, _get, _setup as checks_setup
    answers = _answers(**{svc.KEA: svc._kea("1"), svc.SERVICES: svc._services(kea_running=True)})
    host_id, _ = await checks_setup(client, respx_mock, answers=answers, name="fw-14on")
    respx_mock.get(f"{BASE}/api/kea/leases4/search").mock(return_value=httpx.Response(200, json={"rows": [], "total": 0}))
    options = respx_mock.get(f"{BASE}/api/kea/dhcpv4/search_option").mock(return_value=httpx.Response(200, json={"rows": [{"uuid": U, "code": "66", "description": "tftp name"}]}))
    ids = {f["id"]: f for f in (await _get(client, host_id)).json()["findings"]}
    assert options.called
    unused = ids["dhcp.option_unused"]
    assert unused["passed"] is False and unused["params"]["items"] == [{"service": "kea", "kind": "kea_option", "uuid": U, "text": "tftp name"}]
    assert ids["dhcp.boot_without_tftp"]["passed"] is True      # no subnet, no reservation: nothing boots from anywhere


# ── what the first version of these tests let through (found by the mutation run of the package) ──────────────────────────────

def test_a_reservation_has_the_option_block_of_a_subnet_without_the_fields_that_only_a_subnet_has():
    block = {f for f in svc.FIELDS["kea_reservation"] if f.startswith("option_data.")}
    assert block == {"option_data.routers", "option_data.domain_name_servers", "option_data.domain_name", "option_data.ntp_servers", "option_data.domain_search",
                     "option_data.time_servers", "option_data.tftp_server_name", "option_data.boot_file_name", "option_data.classless_static_route",
                     "option_data.static_routes"}
    assert not {"ping_check", "match-client-id"} & svc.FIELDS["kea_reservation"], "those two exist on a subnet only"
    assert {"ping_check", "match-client-id"} <= svc.FIELDS["kea_subnet"]


@pytest.mark.asyncio
async def test_a_value_that_nobody_holds_is_no_duplicate_even_when_other_objects_exist(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14e4")
    respx_mock.get(_url("/dnsmasq/settings/search_tag")).mock(return_value=httpx.Response(200, json={"rows": [{"uuid": TAG_USED, "tag": "pxe"}]}))
    plan = (await _preview(client, host_id, kind="dnsmasq_tag", action="add", fields={"tag": "brand-new"})).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True
    plan = (await _preview(client, host_id, kind="dnsmasq_tag", action="add", fields={"tag": "pxe"})).json()
    assert _codes(plan["blocks"]) == ["dhcp_option_duplicate"], "the same value with the other object present is the duplicate"


@pytest.mark.asyncio
async def test_an_edit_of_an_option_that_a_subnet_lists_is_not_a_delete_and_reads_nobody(client, respx_mock, monkeypatch):
    host_id = await _setup(client, respx_mock, "fw-14b6")
    _no_users(respx_mock)
    _subnet_using(respx_mock, U)
    Object(respx_mock, "kea_option")
    asked = []

    async def spy(*args, **kwargs):
        asked.append(args)
        return [], True

    monkeypatch.setattr(dhcp_option_refs, "users_of", spy)
    plan = (await _preview(client, host_id, kind="kea_option", action="set", uuid=U, fields={"data": "iPXE"})).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True and asked == [], "only a delete looks for users"
    await _preview(client, host_id, kind="kea_option", action="del", uuid=U, fields={})
    assert len(asked) == 1


@pytest.mark.asyncio
async def test_a_change_of_a_field_that_is_not_about_boot_does_not_even_look_at_the_leases(client, respx_mock, opnexus_seen, monkeypatch):
    host_id = await _setup(client, respx_mock, "fw-14c7")
    _subnet_node(respx_mock, description="lab")
    opnexus_seen["leases"]["kea"] = ["192.168.77.120"]
    asked = []
    real = kinds._boot_clients

    async def spy(*args, **kwargs):
        asked.append(args)
        return await real(*args, **kwargs)

    monkeypatch.setattr(kinds, "_boot_clients", spy)
    await _preview(client, host_id, kind="kea_subnet", action="set", uuid="s1", fields={"description": "lab 2"})
    assert asked == []
    await _preview(client, host_id, kind="kea_subnet", action="set", uuid="s1", fields={"option_data.boot_file_name": "undionly.kpxe"})
    assert len(asked) == 1


@pytest.mark.asyncio
async def test_a_boot_value_that_is_sent_again_unchanged_is_no_boot_change(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-14c8")
    _subnet_node(respx_mock, option_data={"boot_file_name": "undionly.kpxe"})
    opnexus_seen["leases"]["kea"] = ["192.168.77.120"]
    plan = (await _preview(client, host_id, **BOOT_EDIT)).json()
    assert "dhcp_boot_change_affects_clients" not in _codes(plan["warnings"])
    plan = (await _preview(client, host_id, **{**BOOT_EDIT, "fields": {"option_data.boot_file_name": "other.kpxe"}})).json()
    assert "dhcp_boot_change_affects_clients" in _codes(plan["warnings"])


def test_only_a_selected_entry_of_a_select_answer_is_a_reference():
    assert dhcp_option_refs._ids({"a": {"value": "x", "selected": 1}, "b": {"value": "y", "selected": 0}, "c": {"selected": "1"}, "d": "plain"}) == {"a", "c"}
    assert dhcp_option_refs._ids("a, b,,c") == {"a", "b", "c"} and dhcp_option_refs._ids(None) == set() and dhcp_option_refs._ids({"": {"selected": 1}}) == set()


@pytest.mark.asyncio
async def test_an_object_that_names_the_same_thing_in_two_fields_is_listed_once(firewall_objects):
    firewall_objects["rows"] = {"dnsmasq_option": [{"uuid": "o1", "tag": U, "set_tag": U, "description": "both"}]}
    refs, complete = await dhcp_option_refs.collect(HOST, "dnsmasq_tag")
    assert refs == {U: ["both"]} and complete is True
    gathered, _ = await dhcp_option_refs._gather(HOST, "dnsmasq_tag", dhcp_option_refs.Reads(HOST))
    assert gathered == {U: [("dnsmasq_option", "o1", "both")]}, "the user itself is kept once, not only its name"


@pytest.mark.asyncio
async def test_options_and_hosts_count_with_the_tag_they_set(firewall_objects):
    firewall_objects["rows"] = {"dnsmasq_option": [{"uuid": "o1", "tag": "", "set_tag": U, "description": "setter"}],
                                "dhcp_host": [{"uuid": "h1", "set_tag": U, "host": "printer"}]}
    refs, complete = await dhcp_option_refs.collect(HOST, "dnsmasq_tag")
    assert refs == {U: ["setter", "printer"]} and complete is True


@pytest.mark.asyncio
async def test_the_users_of_a_thing_are_asked_once_per_request(monkeypatch):
    from app.services.network_kinds_core import read_memo
    calls = []

    async def scan(host, target):       # the read behind users_of: only users_of itself is under test here, so its own memo is what counts
        calls.append(target)
        return {U: [("kea_subnet", "s1", "a subnet")]}, True

    monkeypatch.setattr(dhcp_option_refs, "_scan", scan)
    with read_memo():
        first = await dhcp_option_refs.users_of(HOST, "kea_option", U)
        second = await dhcp_option_refs.users_of(HOST, "kea_option", U)
    assert first == second == (["a subnet"], True) and calls == ["kea_option"]
    await dhcp_option_refs.users_of(HOST, "kea_option", U)
    await dhcp_option_refs.users_of(HOST, "kea_option", U)
    assert len(calls) == 3, "outside a request nothing is kept"


@pytest.mark.asyncio
async def test_the_names_and_the_ids_of_the_users_of_several_options_come_from_one_read(monkeypatch):
    """P2-20 review L-3: a plan that deletes k own options asks who uses them (names for the block, ids for the lift) with ONE read, not 2k."""
    from app.services.network_kinds_core import read_memo
    calls = []
    other = "99999999-0000-4000-8000-000000000009"

    async def gather(host, target, reads):
        calls.append(target)
        return {U: [("kea_subnet", "s1", "a subnet"), ("kea_reservation", "r1", "a subnet")], other: [("kea_reservation", "r2", "printer")]}, True

    monkeypatch.setattr(dhcp_option_refs, "_gather", gather)
    with read_memo():
        assert await dhcp_option_refs.users_of(HOST, "kea_option", U) == (["a subnet"], True), "two users with one name are one name"
        assert await dhcp_option_refs.user_keys(HOST, "kea_option", U) == (frozenset({("kea_subnet", "s1"), ("kea_reservation", "r1")}), True)
        assert await dhcp_option_refs.user_keys(HOST, "kea_option", other) == (frozenset({("kea_reservation", "r2")}), True)
        assert await dhcp_option_refs.users_of(HOST, "kea_option", other) == (["printer"], True)
        assert await dhcp_option_refs.user_keys(HOST, "kea_option", "not-used") == (frozenset(), True)
    assert calls == ["kea_option"]


@pytest.mark.asyncio
async def test_an_option_that_is_used_is_never_reported_but_it_does_not_make_the_rest_unknown(firewall_objects):
    firewall_objects["rows"] = {"kea_option": [{"uuid": U, "description": "used"}], "kea_subnet": [{"uuid": "s1", "subnet": "192.0.2.0/24", "option": U}]}
    firewall_objects["search_fails"] = {"kea_reservation"}
    facts = await dhcp_option_checks.read(HOST)
    assert facts.unused == [] and facts.unused_reason == "", "the one option is used for sure: nothing to report, nothing unknown"


@pytest.mark.asyncio
async def test_boot_facts_from_a_partial_read_are_unknown_unless_something_was_found(firewall_objects):
    boot = {"option_data.boot_file_name": "", "option_data.tftp_server_name": "", "next_server": ""}
    firewall_objects["rows"] = {"kea_option": [], "kea_subnet": [{"uuid": "s1", "subnet": "192.0.2.0/24", **boot}]}
    firewall_objects["search_fails"] = {"kea_reservation"}
    facts = await dhcp_option_checks.read(HOST)
    assert facts.boot is None and facts.boot_reason == "refs_incomplete"
    firewall_objects["rows"]["kea_subnet"][0]["option_data.boot_file_name"] = "pxe.0"
    facts = await dhcp_option_checks.read(HOST, fresh=True)
    assert [i["uuid"] for i in facts.boot] == ["s1"] and facts.boot_reason == ""


# ── review round (Opus): the cache of the checks, the shared read budget, the data of a Kea option, the words of dnsmasq, Kea after an apply ──────

@pytest.fixture(autouse=True)
def _fresh_option_cache():
    dhcp_option_checks._cache.clear()
    yield
    dhcp_option_checks._cache.clear()


def _kea_world(firewall_objects):
    firewall_objects["rows"] = {"kea_option": [{"uuid": U, "description": "lonely"}], "kea_subnet": [{"uuid": "s1", "subnet": "192.0.2.0/24", "option": ""}],
                                "kea_reservation": []}


@pytest.mark.asyncio
async def test_the_facts_of_the_checks_are_read_once_a_minute_and_again_when_asked_for(firewall_objects, monkeypatch):
    _kea_world(firewall_objects)
    searches = firewall_objects["searches"]
    clock = [1000.0]
    monkeypatch.setattr(dhcp_option_checks, "_now", lambda: clock[0])
    first = await dhcp_option_checks.read(HOST)
    count = len(searches)
    assert count == 3 and (await dhcp_option_checks.read(HOST)) is first and len(searches) == count, "the second view reads nothing"
    clock[0] += 59
    await dhcp_option_checks.read(HOST)
    assert len(searches) == count, "still inside the minute"
    clock[0] += 2
    await dhcp_option_checks.read(HOST)
    assert len(searches) == 2 * count, "after the minute it reads again"
    await dhcp_option_checks.read(HOST, fresh=True)
    assert len(searches) == 3 * count, "fresh always reads"


@pytest.mark.asyncio
async def test_an_entry_that_ran_out_is_dropped_and_a_failed_fresh_read_replaces_the_old_one(firewall_objects, monkeypatch):
    _kea_world(firewall_objects)
    clock = [1000.0]
    monkeypatch.setattr(dhcp_option_checks, "_now", lambda: clock[0])
    other = SimpleNamespace(id="22222222-2222-4222-8222-222222222222")
    await dhcp_option_checks.read(other)
    clock[0] += 61
    await dhcp_option_checks.read(HOST)
    assert set(dhcp_option_checks._cache) == {str(HOST.id)}, "the entry of the other firewall ran out and is gone"
    firewall_objects["search_fails"] = {"kea_reservation"}
    failed = await dhcp_option_checks.read(HOST, fresh=True)
    until, kept = dhcp_option_checks._cache[str(HOST.id)]
    assert kept is failed and failed.unused is None, "a failed fresh read replaces the old answer: the old one must not be shown again"
    assert until == clock[0] + dhcp_option_checks.CACHE_SECONDS_INCOMPLETE


@pytest.mark.asyncio
async def test_at_most_eight_objects_are_read_at_the_same_time(firewall_objects):
    import asyncio
    firewall_objects["rows"] = {"kea_subnet": [{"uuid": f"s{i}", "subnet": f"192.0.2.{i}/32"} for i in range(30)], "kea_reservation": []}
    running = peak = 0

    async def slow(host, kind, uuid):
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.01)
        running -= 1
        return {}

    import app.services.opnsense_client as client_module
    original = client_module.get_network_item
    client_module.get_network_item = slow
    try:
        await dhcp_option_checks.read(HOST)
    finally:
        client_module.get_network_item = original
    assert 1 < peak <= 8


@pytest.mark.asyncio
async def test_each_search_and_object_is_read_once_for_both_checks(firewall_objects):
    firewall_objects["rows"] = {"kea_option": [], "kea_subnet": [{"uuid": "s1", "subnet": "192.0.2.0/24"}], "kea_reservation": [{"uuid": "k1", "ip_address": "192.0.2.9"}]}
    firewall_objects["nodes"] = {"s1": {"option": {}}, "k1": {"option": {}}}
    await dhcp_option_checks.read(HOST)
    assert sorted(firewall_objects["gets"]) == [("kea_reservation", "k1"), ("kea_subnet", "s1")], "no object is read for the second check again"
    assert sorted(firewall_objects["searches"]) == ["kea_option", "kea_reservation", "kea_subnet"], "and no search either"


@pytest.mark.asyncio
async def test_the_two_checks_share_one_budget_of_object_reads(firewall_objects, monkeypatch):
    monkeypatch.setattr(dhcp_option_refs, "CAP", 4)
    firewall_objects["rows"] = {"kea_option": [{"uuid": U, "description": "x"}],
                                "kea_subnet": [{"uuid": f"s{i}", "subnet": f"192.0.2.{i}/32"} for i in range(3)],
                                "kea_reservation": [{"uuid": f"k{i}", "ip_address": f"192.0.2.{10 + i}"} for i in range(3)]}
    await dhcp_option_checks.read(HOST)
    assert len(firewall_objects["gets"]) <= 4, "one budget for the whole read, not one per check"


@pytest.mark.asyncio
async def test_an_incomplete_read_is_kept_for_a_shorter_time_and_a_change_forgets_the_cache(firewall_objects, monkeypatch):
    _kea_world(firewall_objects)
    clock = [1000.0]
    monkeypatch.setattr(dhcp_option_checks, "_now", lambda: clock[0])
    firewall_objects["search_fails"] = {"kea_reservation"}
    first = await dhcp_option_checks.read(HOST)
    count = len(firewall_objects["searches"])
    assert (await dhcp_option_checks.read(HOST)) is first and len(firewall_objects["searches"]) == count, "a failed read is not repeated at every view"
    clock[0] += 19
    await dhcp_option_checks.read(HOST)
    assert len(firewall_objects["searches"]) == count, "still inside the 20 seconds"
    clock[0] += 2
    firewall_objects["search_fails"] = set()
    complete = await dhcp_option_checks.read(HOST)
    assert len(firewall_objects["searches"]) == 2 * count and complete is not first, "after 20 seconds it reads again"
    clock[0] += 30
    assert (await dhcp_option_checks.read(HOST)) is complete, "a complete answer lasts the full minute"
    kinds.release_guard_throttle(HOST)
    assert str(HOST.id) not in dhcp_option_checks._cache, "a finished change makes the next view read again"


@pytest.mark.asyncio
async def test_a_refused_option_search_does_not_make_every_view_read_everything_again(firewall_objects, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(dhcp_option_checks, "_now", lambda: clock[0])
    firewall_objects["rows"] = {"kea_subnet": [{"uuid": f"s{i}", "subnet": f"192.0.2.{i}/32"} for i in range(5)], "kea_reservation": []}
    firewall_objects["search_fails"] = {"kea_option"}
    for _ in range(3):
        facts = await dhcp_option_checks.read(HOST)
    assert facts.unused is None and facts.boot is not None, "only the unused-option check is lost"
    assert firewall_objects["searches"].count("kea_option") == 1, "403/404 of the option search: one read, then the cache"
    assert len(firewall_objects["gets"]) <= 5
    clock[0] += 25
    await dhcp_option_checks.read(HOST)
    assert firewall_objects["searches"].count("kea_option") == 2, "half complete is incomplete: tried again after 20 seconds, not kept for a minute"


@pytest.mark.asyncio
async def test_more_objects_than_the_budget_are_not_read_again_at_every_view(firewall_objects, monkeypatch):
    monkeypatch.setattr(dhcp_option_refs, "CAP", 3)
    firewall_objects["rows"] = {"kea_option": [{"uuid": U, "description": "x"}], "kea_subnet": [{"uuid": f"s{i}", "subnet": f"192.0.2.{i}/32"} for i in range(8)],
                                "kea_reservation": []}
    await dhcp_option_checks.read(HOST)
    gets = len(firewall_objects["gets"])
    assert gets == 3
    await dhcp_option_checks.read(HOST)
    await dhcp_option_checks.read(HOST)
    assert len(firewall_objects["gets"]) == gets, "the budget ran out once; the next views take the cached answer"


# The data of an own Kea option must be a value of its encoding: Kea reads the text by it.
FITS = [("uint8", "0"), ("uint8", "255"), ("uint16", "65535"), ("uint32", "4294967295"), ("int32", "-2147483648"), ("int32", "2147483647"),
        ("int8", "-128"), ("int8", "127"), ("int16", "-32768"), ("int16", "32767"),
        ("ipv4-address", "192.0.2.1"), ("ipv4-address", "192.0.2.1, 192.0.2.2"), ("ipv6-address", "2001:db8::1"), ("boolean", "true"),
        ("boolean", "0"), ("boolean", "1"), ("boolean", "TRUE"), ("boolean", "False"), ("hex", "aabbcc"), ("hex", "0A1bFF"), ("hex", "ab"), ("fqdn", "tftp.example.test"),
        ("string", "x" * 255), ("string", "pxelinux.0"), ("string", "ä" * 100)]
# Live 1.44 (LBC-2, OPNsense 26.7.10 `add_option` probes): decimal integers only, hex = byte pairs without `0x` and `:`, ONE fqdn without a trailing dot,
# no quote in a string, a boolean is true/false/0/1 in any case.
MISFITS = [("uint8", "256"), ("uint8", "-1"), ("uint8", "abc"), ("uint16", "65536"), ("uint32", "4294967296"), ("int32", "2147483648"),
           ("int32", "-2147483649"), ("int8", "128"), ("int8", "-129"), ("int16", "32768"), ("int16", "-32769"), ("uint8", "0x100"), ("uint8", "0xzz"),
           ("uint8", "0x1F"), ("uint16", "0xFFFF"), ("int32", "0x1F"), ("int32", "-5x"),
           ("uint8", "\u0661\u0662"), ("int32", "\uff11"),
           ("ipv4-address", "192.0.2.256"), ("ipv4-address", "192.0.2.1,"), ("ipv4-address", "tftp.example.test"), ("ipv4-address", "10.0.0.1/24"),
           ("ipv4-address", "2001:db8::1"), ("ipv6-address", "192.0.2.1"), ("ipv6-address", "fe80::1%eth0"), ("ipv6-address", "2001:db8::1/64"),
           ("ipv4-address", "\uff11.0.0.1"), ("boolean", "yes"), ("boolean", "2"), ("hex", "abc"), ("hex", "zz"),
           ("hex", "0x"), ("hex", "aa-bb"), ("hex", "aa bb"), ("hex", "a:bcd"), ("hex", "aa:"), ("hex", "0x1F"), ("hex", "a:b:c"), ("hex", "0a:0b"), ("hex", "0xAABB"),
           ("fqdn", "bad name.test"), ("fqdn", "-bad.test"), ("fqdn", "a..b"),
           ("fqdn", ("a" * 64) + ".test"), ("fqdn", ".".join(["abcdefghi"] * 30)), ("fqdn", "a.test,"), ("fqdn", "a.test,b c.test"),
           ("fqdn", "a.example,b.example"), ("fqdn", "tftp.example.test."),
           ("string", "x" * 256), ("string", "ä" * 128), ("string", "tftp'x"), ("string", 'tftp"x')]


@pytest.mark.parametrize("encoding,data", FITS)
def test_data_that_fits_its_encoding_is_accepted(encoding, data):
    kinds.check_option_data("kea_option", "add", {"encoding": encoding, "data": data})
    kinds.check_option_data("kea_option", "add", {"match_encoding": encoding, "match_data": data})
    kinds.check_option_data("kea_option", "set", {"encoding": encoding, "data": data}, {"data"})


@pytest.mark.parametrize("encoding,data", MISFITS)
def test_data_that_does_not_fit_its_encoding_is_a_422_with_the_field(encoding, data):
    from fastapi import HTTPException
    for pair, field in ((("encoding", "data"), "data"), (("match_encoding", "match_data"), "match_data")):
        with pytest.raises(HTTPException) as caught:
            kinds.check_option_data("kea_option", "add", {pair[0]: encoding, pair[1]: data})
        assert caught.value.status_code == 422 and caught.value.detail["params"]["field"] == field


# The encoding must be one the firewall takes for the code (live 1.44 LBC-2, probes in `Q-b-kea-option-validation.txt`): the standard option's own type or
# hex; a private code (128-254 that Kea defines nothing for) takes hex only.
CODE_FITS = [("6", "ipv4-address", "198.18.30.1"), ("6", "hex", "c6121e01"), ("66", "string", "tftp.example.test"), ("66", "hex", "74667470"),
             ("15", "fqdn", "example.test"), ("19", "boolean", "true"), ("23", "uint8", "64"), ("2", "int32", "-3600"), ("51", "uint32", "86400"),
             ("60", "string", "PXEClient"), ("252", "hex", "6162"), ("224", "hex", "0a"), ("254", "hex", "ff"),
             ("999", "string", "abc"), ("120", "uint8", "1"), ("223", "string", "abc"), ("128", "string", "abc"), ("255", "string", "abc"), ("", "string", "abc"), ("x", "string", "abc")]      # no verdict: a code that is not Kea's table, not private, no number
CODE_MISFITS = [("6", "string", "x"), ("6", "uint16", "1"), ("66", "ipv4-address", "192.0.2.1"), ("15", "string", "example.test"), ("19", "uint8", "1"),
                ("23", "boolean", "true"), ("252", "string", "abc"), ("252", "uint16", "4242"), ("252", "ipv4-address", "192.0.2.1"), ("224", "fqdn", "example.test"),
                ("254", "boolean", "true"), ("60", "uint8", "1")]


@pytest.mark.parametrize("code,encoding,data", CODE_FITS)
def test_an_encoding_the_firewall_takes_for_the_code_is_accepted(code, encoding, data):
    kinds.check_option_data("kea_option", "add", {"code": code, "encoding": encoding, "data": data})
    kinds.check_option_data("kea_option", "add", {"match_code": code, "match_encoding": encoding, "match_data": data})


@pytest.mark.parametrize("code,encoding,data", CODE_MISFITS)
def test_an_encoding_the_firewall_refuses_for_the_code_is_a_422_on_the_encoding_field(code, encoding, data):
    from fastapi import HTTPException
    for pair, field in ((("code", "encoding", "data"), "encoding"), (("match_code", "match_encoding", "match_data"), "match_encoding")):
        with pytest.raises(HTTPException) as caught:
            kinds.check_option_data("kea_option", "add", {pair[0]: code, pair[1]: encoding, pair[2]: data})
        assert caught.value.status_code == 422 and caught.value.detail["params"]["field"] == field


def test_the_code_counts_for_an_edit_that_touches_it_and_not_for_one_that_does_not():
    from fastapi import HTTPException
    merged = {"code": "252", "encoding": "string", "data": "abc"}
    for touched in ({"code"}, {"encoding"}, {"data"}):
        with pytest.raises(HTTPException):
            kinds.check_option_data("kea_option", "set", merged, touched)
    kinds.check_option_data("kea_option", "set", merged, {"description"})
    kinds.check_option_data("kea_option", "add", {"code": "252", "encoding": "string", "data": ""})      # no data: no verdict, as before
    kinds.check_option_data("kea_option", "add", {"code": "252", "encoding": "", "data": "abc"})


def test_the_eight_probes_the_firewall_refused_and_the_one_it_took_give_the_same_verdict_here():
    """The table of `Q-b-kea-option-validation.txt` (OPNsense 26.7.10): the previews said yes to eight of these."""
    from fastapi import HTTPException
    refused = [("252", "string", "abc"), ("252", "hex", "0x1F"), ("252", "hex", "a:b:c"), ("2", "int32", "0x1F"), ("23", "uint8", "0x1F"),
               ("15", "fqdn", "a.example,b.example"), ("66", "string", "tftp'x"), ("6", "string", "x")]
    for code, encoding, data in refused:
        with pytest.raises(HTTPException):
            kinds.check_option_data("kea_option", "add", {"code": code, "encoding": encoding, "data": data})
    kinds.check_option_data("kea_option", "add", {"code": "19", "encoding": "boolean", "data": "TRUE"})


def test_the_object_as_it_will_be_is_judged_not_only_what_is_sent():
    from fastapi import HTTPException
    merged = {"encoding": "uint8", "data": "300", "description": "ttl"}
    for touched in ({"data"}, {"encoding"}, {"data", "description"}):
        with pytest.raises(HTTPException):
            kinds.check_option_data("kea_option", "set", merged, touched)
    kinds.check_option_data("kea_option", "set", merged, {"description"})      # an unrelated edit of an object that was wrong already is not blocked
    with pytest.raises(HTTPException):
        kinds.check_option_data("kea_option", "add", merged, None)
    with pytest.raises(HTTPException) as caught:
        kinds.check_option_data("kea_option", "set", {"match_encoding": "boolean", "match_data": "maybe"}, {"match_data"})
    assert caught.value.detail["params"]["field"] == "match_data"
    kinds.check_option_data("kea_option", "set", {"encoding": "uint8", "data": "300"}, {"match_data"})      # the other pair is not what is touched


def test_no_data_no_encoding_unknown_encoding_other_kind_and_delete_have_no_verdict():
    kinds.check_option_data("kea_option", "add", {"data": "whatever 300"})
    kinds.check_option_data("kea_option", "add", {"encoding": "something-new", "data": "whatever"})
    kinds.check_option_data("kea_option", "add", {"encoding": "uint8", "data": ""})
    kinds.check_option_data("kea_option", "add", {"encoding": "uint8", "data": "   "})
    kinds.check_option_data("kea_subnet", "add", {"encoding": "uint8", "data": "999"})
    kinds.check_option_data("kea_option", "del", {"encoding": "uint8", "data": "999"})


@pytest.mark.asyncio
async def test_a_blank_form_gives_the_encoding_an_add_without_one_gets(monkeypatch):
    reads = []
    answer = {"option": {}}

    async def blank(host, kind, uuid):
        reads.append((kind, uuid))
        if isinstance(answer["option"], Exception):
            raise answer["option"]
        return answer["option"]

    monkeypatch.setattr(opnsense_client, "get_network_item", blank)
    answer["option"] = {"code": "", "encoding": {"string": {"value": "string", "selected": 0}, "uint8": {"value": "uint8", "selected": 1}}, "data": "",
                        "match_encoding": {"": {"value": "None", "selected": 1}, "uint8": {"value": "uint8", "selected": 0}}}
    assert await kinds.option_defaults(HOST, "kea_option", "add", {"data": "300"}) == {"encoding": "uint8"}
    assert reads == [("kea_option", None)]
    assert await kinds.option_defaults(HOST, "kea_option", "add", {"data": "x", "match_data": "y"}) == {"encoding": "uint8"}, "an empty default is no default"
    assert await kinds.option_defaults(HOST, "kea_option", "add", {"data": "300", "encoding": "uint8"}) == {} and len(reads) == 2, "nothing to fill in: no read"
    assert await kinds.option_defaults(HOST, "kea_option", "add", {"description": "d"}) == {}
    assert await kinds.option_defaults(HOST, "kea_option", "set", {"data": "300"}) == {}
    assert await kinds.option_defaults(HOST, "kea_subnet", "add", {"data": "300"}) == {} and len(reads) == 2
    answer["option"] = opnsense_client.OpnsenseAPIError("boom")
    assert await kinds.option_defaults(HOST, "kea_option", "add", {"data": "300"}) == {}, "an unreadable form: no verdict"


@pytest.mark.asyncio
async def test_a_misfit_is_refused_through_the_route_before_anything_is_read(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14enc")
    resp = await _preview(client, host_id, kind="kea_option", action="add", fields={"code": "23", "encoding": "uint8", "data": "300", "description": "ttl"})
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == "data"
    assert not [c for c in respx_mock.calls if c.request.method == "POST"]


def _blank_option_form(default="uint8"):
    """The blank form of an own Kea option, as `_setup(..., **{"/kea/dhcpv4/get_option": ...})` takes it: the firewall's choice of encoding is `default`."""
    return httpx.Response(200, json={"option": {
        "code": "", "data": "", "description": "",
        "encoding": {"string": {"value": "string", "selected": int(default == "string")}, "uint8": {"value": "uint8", "selected": int(default == "uint8")}}}})


@pytest.mark.asyncio
@pytest.mark.parametrize("edit,field", [({"data": "300"}, "data"), ({"encoding": "boolean"}, "data")])
async def test_an_edit_of_the_data_alone_or_the_encoding_alone_is_judged_on_the_whole_object(client, respx_mock, edit, field):
    host_id = await _setup(client, respx_mock, f"fw-14c1-{'-'.join(edit)}")
    obj = Object(respx_mock, "kea_option")
    obj.node.update({"code": "200", "encoding": "uint8", "data": "10"})      # a code the firewall puts no limit on: the whole object is judged by its data
    resp = await _preview(client, host_id, kind="kea_option", action="set", uuid=U, fields=edit)
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == field, resp.text
    assert not obj.written


@pytest.mark.asyncio
async def test_an_edit_that_keeps_the_data_valid_and_an_unrelated_edit_of_a_wrong_object_pass(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14c1ok")
    obj = Object(respx_mock, "kea_option")
    obj.node.update({"code": "200", "encoding": "uint8", "data": "10"})      # a code the firewall puts no limit on: the whole object is judged by its data
    ok = await _preview(client, host_id, kind="kea_option", action="set", uuid=U, fields={"data": "200"})
    assert ok.status_code == 200 and ok.json()["can_execute"] is True
    obj.node.update({"data": "300"})        # already wrong on the firewall
    other = await _preview(client, host_id, kind="kea_option", action="set", uuid=U, fields={"description": "renamed"})
    assert other.status_code == 200 and other.json()["can_execute"] is True


@pytest.mark.asyncio
async def test_an_add_without_an_encoding_is_judged_by_the_default_of_the_firewall(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14c1add", **{"/kea/dhcpv4/get_option": _blank_option_form("uint8")})
    fields = {"code": "23", "data": "300", "description": "ttl"}
    resp = await _preview(client, host_id, kind="kea_option", action="add", fields=fields)
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == "data"
    ok = await _preview(client, host_id, kind="kea_option", action="add", fields={**fields, "data": "64"})
    assert ok.status_code == 200
    unread = await _setup(client, respx_mock, "fw-14c1un", base="https://10.20.31.71", **{"/kea/dhcpv4/get_option": httpx.Response(500, text="boom")})
    resp = await _preview(client, unread, kind="kea_option", action="add", fields=fields)
    assert resp.status_code == 200, "a blank form that cannot be read: the firewall decides"


# dnsmasq reads a tag name, a boot file and a value as one word of its line.
@pytest.mark.parametrize("kind,field,text", [("dnsmasq_tag", "tag", "a,b"), ("dnsmasq_tag", "tag", "a b"), ("dnsmasq_boot", "filename", "a,b"),
                                              ("dnsmasq_boot", "filename", "my file"), ("dnsmasq_boot", "servername", "a b"), ("dnsmasq_boot", "servername", "a,b"),
                                              ("dnsmasq_option", "set_tag", "a,b"), ("dnsmasq_option", "set_tag", "a b")])
def test_a_comma_or_blank_in_a_word_of_dnsmasq_is_refused(kind, field, text):
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as caught:
        kinds.check_fields(kind, {field: text})
    assert caught.value.status_code == 422 and caught.value.detail["params"]["field"] == field


def test_a_list_of_servers_is_one_value_and_a_tag_list_is_not_judged():
    kinds.check_fields("dnsmasq_option", {"value": "my company name", "set_tag": "pxe"})      # a text value may hold blanks
    kinds.check_fields("dnsmasq_option", {"value": "192.0.2.53,192.0.2.54", "tag": "u1,u2", "set_tag": "uuid-1"})
    kinds.check_fields("dnsmasq_boot", {"tag": "u1,u2", "filename": "pxe.0", "servername": "tftp.example.test"})
    kinds.check_fields("dnsmasq_tag", {"tag": "pxe"})
    kinds.check_fields("kea_subnet", {"option_data.boot_file_name": "my file.0"})      # Kea reads the file name as one value


# Live 1.44 (LD-7): the firewall refuses a host name with a blank or an empty label after the preview said `can_execute`.
@pytest.mark.parametrize("kind,field", [("kea_reservation", "hostname"), ("dhcp_host", "host")])
@pytest.mark.parametrize("text", ["opnexus..test", "opnexus test", "a. b", ".opnexus", "tab\there"])
def test_a_host_name_with_a_blank_or_an_empty_label_is_refused(kind, field, text):
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as caught:
        kinds.check_fields(kind, {field: text})
    assert caught.value.status_code == 422 and caught.value.detail["params"]["field"] == field


@pytest.mark.parametrize("kind,field", [("kea_reservation", "hostname"), ("dhcp_host", "host")])
def test_a_plain_host_name_and_a_field_that_is_not_a_host_name_pass(kind, field):
    for text in ("opnexus", "opnexus.example.test", "host-1_a", "", "opnexus.example.test."):
        kinds.check_fields(kind, {field: text})
    kinds.check_fields("kea_reservation", {"description": "two  words..here"})      # only the host name is judged
    kinds.check_fields("dhcp_host", {"descr": "a..b", "domain": "example.test"})


# Live 1.44 (LE-4): `next_server = 198.18.30.999` passed the preview and the firewall refused it (a 502; in a batch a roll back).
@pytest.mark.parametrize("kind", ["kea_subnet", "kea_reservation"])
@pytest.mark.parametrize("text", ["198.18.30.999", "198.18.30", "198.18.30.1.5", "boot.example.test", "2001:db8::1", "198.18.30.-1", "198.18.30.\u0661", "1.2.3.256", " 1.2.3.4.5"])
def test_a_next_server_that_is_no_ipv4_address_is_refused(kind, text):
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as caught:
        kinds.check_fields(kind, {"next_server": text})
    assert caught.value.status_code == 422 and caught.value.detail["params"]["field"] == "next_server"


@pytest.mark.parametrize("kind", ["kea_subnet", "kea_reservation"])
def test_an_ipv4_next_server_or_none_passes(kind):
    for text in ("198.18.30.99", " 10.0.0.1 ", "255.255.255.255", "0.0.0.0", ""):
        kinds.check_fields(kind, {"next_server": text})
    kinds.check_fields("dhcp_range", {"next_server": "not checked here"})      # the field belongs to the two Kea kinds


# The DHCP service after an apply: the firewall answers the apply with success even when the service refused its new configuration and stopped.
def _state(service, enabled, running):
    from app.schemas.dhcp import DhcpServices, DhcpServiceState
    off = DhcpServiceState(installed=True, enabled=False, running=False)
    on = DhcpServiceState(installed=True, enabled=enabled, running=running)
    return DhcpServices(backend=service if enabled else "none", dnsmasq=on if service == "dnsmasq" else off, isc=off, kea=on if service == "kea" else off)


@pytest.fixture
def quick_looks(monkeypatch):
    monkeypatch.setattr(kinds, "RECHECK_SECONDS", 0)


@pytest.mark.asyncio
@pytest.mark.parametrize("service,kind", [("kea", "kea_option"), ("kea", "kea_subnet"), ("kea", "kea_reservation"), ("kea", "kea_settings"),
                                          ("dnsmasq", "dnsmasq_option"), ("dnsmasq", "dnsmasq_boot"), ("dnsmasq", "dnsmasq_tag"),
                                          ("dnsmasq", "dhcp_range"), ("dnsmasq", "dhcp_host")])      # live 1.44 (LBC-1): a range that left dnsmasq down was "verified"
@pytest.mark.parametrize("enabled,running,down", [(True, False, True), (True, True, False), (False, False, False), (True, None, False), (None, False, False)])
async def test_a_service_that_is_on_but_does_not_run_after_an_apply_is_down(monkeypatch, quick_looks, service, kind, enabled, running, down):
    calls = []

    async def detect(host, *, fresh=False):
        calls.append(fresh)
        return _state(service, enabled, running)

    monkeypatch.setattr(dhcp_service, "detect", detect)
    assert await REAL_SERVICE_DOWN(HOST, kind) == (service if down else None)
    assert all(calls), "always a fresh read"
    assert len(calls) == (kinds.RECHECK_LOOKS if down else 1), "it looks again until the looks are used up, and stops at the first sign of life"


@pytest.mark.asyncio
async def test_only_the_kinds_of_the_two_services_are_looked_at_and_the_other_service_does_not_count(monkeypatch, quick_looks):
    async def detect(host, *, fresh=False):
        return _state("dnsmasq", True, False)        # dnsmasq is down, Kea is off

    monkeypatch.setattr(dhcp_service, "detect", detect)
    assert await REAL_SERVICE_DOWN(HOST, "kea_option") is None, "a Kea change is not blamed on dnsmasq"
    assert await REAL_SERVICE_DOWN(HOST, "dnsmasq_option") == "dnsmasq"
    async def kea_stopped(host, *, fresh=False):
        return _state("kea", True, False)

    monkeypatch.setattr(dhcp_service, "detect", kea_stopped)
    assert await REAL_SERVICE_DOWN(HOST, "kea_option") == "kea" and await REAL_SERVICE_DOWN(HOST, "dnsmasq_option") is None
    for kind in ("dns_host", "vlan"):
        assert await REAL_SERVICE_DOWN(HOST, kind) is None, kind
    assert await REAL_SERVICE_DOWN(HOST, "dhcp_range") is None and await REAL_SERVICE_DOWN(HOST, "dhcp_host") is None, "dnsmasq is not the stopped one here: Kea is"


@pytest.mark.asyncio
@pytest.mark.parametrize("come_back_at", [2, 3, 4])
async def test_a_service_that_comes_back_within_the_looks_is_not_down(monkeypatch, quick_looks, come_back_at):
    answers = iter([_state("kea", True, False)] * (come_back_at - 1) + [_state("kea", True, True)])

    async def detect(host, *, fresh=False):
        return next(answers)

    monkeypatch.setattr(dhcp_service, "detect", detect)
    assert await REAL_SERVICE_DOWN(HOST, "kea_option") is None


@pytest.mark.asyncio
async def test_the_looks_wait_between_them_and_the_whole_check_has_a_deadline(monkeypatch):
    import asyncio
    sleeps = []
    real_sleep = asyncio.sleep

    async def sleep(seconds):
        sleeps.append(seconds)
        await real_sleep(0)

    async def detect(host, *, fresh=False):
        return _state("kea", True, False)

    monkeypatch.setattr(kinds.asyncio, "sleep", sleep)
    monkeypatch.setattr(dhcp_service, "detect", detect)
    assert await REAL_SERVICE_DOWN(HOST, "kea_option") == "kea"
    assert sleeps == [kinds.RECHECK_SECONDS] * (kinds.RECHECK_LOOKS - 1) and kinds.RECHECK_SECONDS * (kinds.RECHECK_LOOKS - 1) == 6

    async def hangs(host, *, fresh=False):
        await real_sleep(30)

    monkeypatch.setattr(kinds.asyncio, "sleep", real_sleep)
    monkeypatch.setattr(dhcp_service, "detect", hangs)
    monkeypatch.setattr(kinds, "RECHECK_DEADLINE", 0.05)
    assert await REAL_SERVICE_DOWN(HOST, "kea_option") is None, "a firewall that does not answer does not hold the change up, and is not reported as down"


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,service", [("kea_option", "kea"), ("dnsmasq_tag", "dnsmasq")])
async def test_a_change_after_which_the_service_does_not_run_is_unverified_and_says_why(client, respx_mock, opnexus_seen, kind, service):
    opnexus_seen["service_down"] = service
    spec = KINDS[kind]
    host_id = await _setup(client, respx_mock, f"fw-14kd-{kind}")
    _backup(respx_mock)
    obj = Object(respx_mock, kind, held=False)
    change = {"kind": kind, "action": "add", "fields": spec["add"]}
    plan = (await _preview(client, host_id, **change)).json()
    done = (await _execute(client, host_id, plan["token"], **change)).json()
    assert obj.written and done["verified"] is False and done["mismatches"] == [f"{service}_not_running"]
    assert [e.status for e in await _audit(host_id)] == ["started", "unverified"]


@pytest.mark.asyncio
async def test_the_audit_names_an_object_by_its_description_when_it_has_no_name(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14nm")
    _backup(respx_mock)
    Object(respx_mock, "kea_option", held=False)
    change = {"kind": "kea_option", "action": "add", "fields": KINDS["kea_option"]["add"]}
    plan = (await _preview(client, host_id, **change)).json()
    await _execute(client, host_id, plan["token"], **change)
    assert (await _audit(host_id))[0].entity_name == "vendor class test"


@pytest.mark.asyncio
async def test_the_audit_names_an_edited_object_by_the_description_it_had(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-14nme")
    _backup(respx_mock)
    Object(respx_mock, "kea_option")
    change = {"kind": "kea_option", "action": "set", "uuid": U, "fields": {"data": "iPXE"}}
    plan = (await _preview(client, host_id, **change)).json()
    await _execute(client, host_id, plan["token"], **change)
    assert (await _audit(host_id))[0].entity_name == "vendor class test"


@pytest.mark.asyncio
async def test_the_lease_read_of_an_execute_asks_the_firewall_which_service_runs_not_the_cache(monkeypatch):
    """C3: the cached answer of `dhcp_service.detect` (300 s) says Kea is off; it was switched on outside OPNexus since. The real `detect` is used here
    (the other tests replace it), only the firewall's answer and the lease table are faked."""
    from app.schemas.dhcp import DhcpServices, DhcpServiceState
    dhcp_leases._last_read.clear()
    dhcp_service._cache.clear()
    answers = {"kea_on": False}
    seen = []

    async def detect_now(host):
        off = DhcpServiceState(installed=True, enabled=False, running=False)
        kea = DhcpServiceState(installed=True, enabled=answers["kea_on"], running=answers["kea_on"])
        return DhcpServices(backend="kea" if answers["kea_on"] else "none", dnsmasq=off, isc=off, kea=kea)

    async def fake_leases(host, services, limit=0):
        seen.append(services.kea.enabled)
        return _listed([("kea", "192.0.2.5")] if services.kea.enabled else [])

    monkeypatch.setattr(dhcp_service, "_detect", detect_now)
    monkeypatch.setattr(dhcp_leases, "leases", fake_leases)
    monkeypatch.setattr(kinds, "_lease_read", REAL_LEASE_READ)
    try:
        await dhcp_service.detect(HOST)                  # fills the cache: Kea off
        answers["kea_on"] = True
        got = await REAL_LEASE_READ(HOST, "kea", fresh=True)
        assert seen == [True] and got is not None and [str(a) for a in got[0]] == ["192.0.2.5"], "an execute reads the services again"
        dhcp_leases._last_read.clear()
        answers["kea_on"] = False
        await REAL_LEASE_READ(HOST, "kea", fresh=False)
        assert seen[-1] is True, "a preview may use the cache (it still says what it said when it was filled)"
    finally:
        dhcp_service._cache.clear()


def test_hex_data_is_byte_pairs_and_never_empty():
    fits = kinds._option_data_fits
    assert fits("hex", "c0a8") and fits("hex", "C0A80101")
    assert not fits("hex", "") and not fits("hex", "  ")
    assert not fits("hex", "c0a") and not fits("hex", "0xc0a8") and not fits("hex", "c0:a8")
