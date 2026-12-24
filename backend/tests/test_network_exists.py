"""RV29: does the object a dialog is about to create exist on the firewall already? (route /network/exists, the preview warning, the service)"""
from types import SimpleNamespace

import httpx
import pytest

from app.services import network_exists_service as svc
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError
from tests.test_network_changes import MGMT, _preview, _setup, opnexus_seen  # noqa: F401 (autouse: what the firewall says about OPNexus's own address, as in the preview tests of the DHCP kinds)
from tests.test_network import DHCP_HOSTS, KEA_RESERVATIONS, ROUTES


async def _exists(client, host_id, kind, fields):
    return await client.post(f"/api/hosts/{host_id}/network/exists", json={"kind": kind, "fields": fields})


@pytest.mark.asyncio
async def test_same_key_and_values_is_same(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-x1")
    resp = await _exists(client, host_id, "dns_host", {"hostname": "NAS", "domain": "lan.example", "rr": "A", "server": "192.168.1.5", "description": "NAS"})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"state": "same", "uuid": "d1", "differs": []}


@pytest.mark.asyncio
async def test_same_key_other_value_is_different_and_names_the_field(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-x2")
    resp = await _exists(client, host_id, "dns_host", {"hostname": "nas", "domain": "lan.example", "rr": "A", "server": "192.168.1.99"})
    assert resp.json() == {"state": "different", "uuid": "d1", "differs": ["server"]}


@pytest.mark.asyncio
async def test_other_key_is_absent_and_an_alias_row_is_no_override(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-x3")
    assert (await _exists(client, host_id, "dns_host", {"hostname": "other", "domain": "lan.example", "rr": "A", "server": "192.168.1.5"})).json()["state"] == "absent"
    # "files" is an alias row of the list (isAlias): not an override of its own
    assert (await _exists(client, host_id, "dns_host", {"hostname": "files", "domain": "lan.example", "rr": "A", "server": "192.168.1.5"})).json()["state"] == "absent"
    # the record type is part of the key
    assert (await _exists(client, host_id, "dns_host", {"hostname": "nas", "domain": "lan.example", "rr": "AAAA", "server": "2001:db8::5"})).json()["state"] == "absent"


@pytest.mark.asyncio
async def test_kind_without_key_or_key_missing_is_unknown(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-x4")
    assert (await _exists(client, host_id, "lagg", {"members": "vtnet1"})).json()["state"] == "unknown"
    assert (await _exists(client, host_id, "dns_host", {"hostname": "nas"})).json()["state"] == "unknown"      # domain and type are the other half of the key
    assert (await _exists(client, host_id, "no_such_kind", {"a": "b"})).json()["state"] == "unknown"


@pytest.mark.asyncio
async def test_unreadable_firewall_is_unknown_not_an_error(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-x5", **{"/unbound/settings/search_host_override/": httpx.Response(500, json={"errorMessage": "boom"})})
    resp = await _exists(client, host_id, "dns_host", {"hostname": "nas", "domain": "lan.example", "rr": "A", "server": "192.168.1.5"})
    assert resp.status_code == 200 and resp.json()["state"] == "unknown"


@pytest.mark.asyncio
async def test_other_kinds_use_their_own_keys(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-x6")
    # dnsmasq host: the hardware address is the key (case does not matter), the IP is a value
    assert (await _exists(client, host_id, "dhcp_host", {"hwaddr": "02:00:00:AA:BB:CC", "ip": "192.168.1.30"})).json()["state"] == "same"
    assert (await _exists(client, host_id, "dhcp_host", {"hwaddr": "02:00:00:aa:bb:cc", "ip": "192.168.1.31"})).json() == {"state": "different", "uuid": "h1", "differs": ["ip"]}
    # Kea reservation: the subnet is an id of THIS firewall, never compared
    assert (await _exists(client, host_id, "kea_reservation", {"hw_address": "02:00:00:aa:bb:dd", "ip_address": "192.168.77.120", "subnet": "another-uuid"})).json()["state"] == "same"
    assert (await _exists(client, host_id, "route", {"network": "10.9.0.0/16", "gateway": "WAN_GW"})).json()["state"] == "same"
    assert (await _exists(client, host_id, "route", {"network": "10.10.0.0/16", "gateway": "WAN_GW"})).json()["state"] == "absent"


@pytest.mark.asyncio
async def test_forward_and_dot_are_told_apart_by_the_type(monkeypatch):
    async def rows(host, kind):
        return [{"uuid": "a", "domain": "corp.example", "server": "192.0.2.53", "type": "forward"}]
    monkeypatch.setattr(opnsense_client, "search_network_objects", rows)
    host = SimpleNamespace(name="fw")
    assert (await svc.find(host, "dns_forward", {"domain": "corp.example", "server": "192.0.2.53"})).state == "same"
    assert (await svc.find(host, "dns_dot", {"domain": "corp.example", "server": "192.0.2.53"})).state == "absent"


@pytest.mark.asyncio
async def test_fields_missing_in_the_row_are_read_from_the_object(monkeypatch):
    async def rows(host, kind):
        return [{"uuid": "t1", "tunable": "net.inet.ip.forwarding"}]
    async def held(host, kind, uuid):
        return {"tunable": "net.inet.ip.forwarding", "value": "1", "descr": "x"}
    monkeypatch.setattr(opnsense_client, "search_network_objects", rows)
    monkeypatch.setattr(svc.network_change_service, "item", held)
    host = SimpleNamespace(name="fw")
    assert (await svc.find(host, "tunable", {"tunable": "net.inet.ip.forwarding", "value": "1"})).state == "same"
    assert (await svc.find(host, "tunable", {"tunable": "net.inet.ip.forwarding", "value": "0"})).differs == ("value",)


@pytest.mark.asyncio
async def test_a_list_without_the_key_column_is_unknown_not_absent(monkeypatch):
    async def rows(host, kind):
        return [{"uuid": "r1", "something_else": "x"}]
    monkeypatch.setattr(opnsense_client, "search_network_objects", rows)
    assert (await svc.find(SimpleNamespace(name="fw"), "route", {"network": "10.9.0.0/16"})).state == "unknown"


@pytest.mark.asyncio
async def test_preview_of_an_add_warns_when_the_same_entry_exists(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-x7")
    same = {"kind": "dns_host", "action": "add", "fields": {"hostname": "nas", "domain": "lan.example", "rr": "A", "server": "192.168.1.5", "description": "NAS"}}
    plan = (await _preview(client, host_id, **same)).json()
    assert [w["code"] for w in plan["warnings"] if w["code"] == "entry_exists_same"] == ["entry_exists_same"]
    assert plan["warnings"][-1]["params"] == {"host": "fw-x7", "outcome": "twice"}      # RV33: the text says what writing it again does for this kind
    other = {**same, "fields": {**same["fields"], "server": "192.168.1.6"}}
    assert "entry_exists_same" not in [w["code"] for w in (await _preview(client, host_id, **other)).json()["warnings"]]


@pytest.mark.asyncio
async def test_preview_of_a_route_for_a_known_network_via_another_gateway_warns_and_names_it(client, respx_mock):
    """RV33 (RV32a F-3): the firewall accepts two routes for one network, so no block, but the preview names the route that is there."""
    host_id = await _setup(client, respx_mock, "fw-x8")
    other = {"kind": "route", "action": "add", "fields": {"network": "10.9.0.0/16", "gateway": "OTHER_GW", "descr": "second"}}
    plan = (await _preview(client, host_id, **other)).json()
    found = [w for w in plan["warnings"] if w["code"] == "entry_route_network_exists"]
    assert found and found[0]["params"] == {"host": "fw-x8", "via": "WAN_GW"}
    assert not plan["blocks"] and plan["can_execute"] is True
    same = {**other, "fields": {**other["fields"], "gateway": "WAN_GW", "descr": "lab"}}
    codes = [w["code"] for w in (await _preview(client, host_id, **same)).json()["warnings"]]
    assert "entry_exists_same" in codes and "entry_route_network_exists" not in codes
    new = {**other, "fields": {**other["fields"], "network": "10.77.0.0/16"}}
    assert "entry_route_network_exists" not in [w["code"] for w in (await _preview(client, host_id, **new)).json()["warnings"]]


def test_every_natural_key_names_known_fields():
    from app.services import network_change_service
    for kind, alternatives in svc.NATURAL_KEYS.items():
        assert kind in network_change_service.FIELDS, kind
        for alternative in alternatives:
            assert set(alternative) <= network_change_service.FIELDS[kind], (kind, alternative)


@pytest.mark.asyncio
async def test_the_check_writes_nothing_to_the_audit_trail(client, respx_mock):
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models.audit import AuditEvent
    host_id = await _setup(client, respx_mock, "fw-x8")
    assert (await _exists(client, host_id, "dns_host", {"hostname": "nas", "domain": "lan.example", "rr": "A"})).status_code == 200
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.kind == "network"))).all()
    assert rows == []


# ── RV30: the same read says whether another entry holds a key the firewall enforces: the preview of an add BLOCKS ────────────────────────────

def _blocks(plan):
    return {b["code"]: b["params"] for b in plan["blocks"]}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,fields,key", [
    ("vlan", {"if": "vtnet1", "tag": "10", "descr": "another description"}, "if, tag"),
    ("gateway", {"name": "WAN_GW", "gateway": "10.20.30.9", "interface": "wan", "ipprotocol": "inet"}, "name"),
    ("dhcp_host", {"hwaddr": "02:00:00:AA:BB:CC", "ip": "192.168.1.31", "host": "other", "domain": "lan.example"}, "hwaddr"),
    ("dhcp_host", {"hwaddr": "02:00:00:aa:bb:ee", "ip": "192.168.1.30", "host": "other", "domain": "lan.example"}, "ip"),
    ("dhcp_host", {"hwaddr": "02:00:00:aa:bb:ee", "ip": "192.168.1.32", "host": "Printer", "domain": "lan.example"}, "host, domain"),
    ("kea_reservation", {"subnet": "s1", "ip_address": "192.168.77.120", "hw_address": "02:00:00:aa:bb:99"}, "ip_address"),
    ("kea_reservation", {"subnet": "s1", "ip_address": "192.168.77.121", "hw_address": "02:00:00:AA:BB:DD"}, "subnet, hw_address"),
    ("kea_subnet", {"subnet": "192.168.77.5/24", "pools": "192.168.77.10-192.168.77.20"}, "subnet"),
])
async def test_an_add_whose_enforced_key_is_taken_is_blocked_in_the_preview(client, respx_mock, kind, fields, key):
    host_id = await _setup(client, respx_mock, "fw-k1")
    plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
    assert plan["can_execute"] is False
    assert _blocks(plan)["entry_key_taken"]["key"] == key and _blocks(plan)["entry_key_taken"]["host"] == "fw-k1"


@pytest.mark.asyncio
async def test_a_free_key_or_the_same_entry_is_no_block(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k2")
    free = (await _preview(client, host_id, kind="vlan", action="add", fields={"if": "vtnet1", "tag": "20"})).json()
    assert "entry_key_taken" not in _blocks(free) and free["can_execute"] is True
    # the same tag on ANOTHER interface is another VLAN
    other = (await _preview(client, host_id, kind="vlan", action="add", fields={"if": "vtnet2", "tag": "10"})).json()
    assert "entry_key_taken" not in _blocks(other)
    # the very same entry: the warning with the tick of the dialog (RV29), not a refusal
    same = (await _preview(client, host_id, kind="vlan", action="add", fields={"if": "vtnet1", "tag": "10", "descr": ""})).json()
    assert "entry_key_taken" not in _blocks(same)
    assert "entry_exists_same" in [w["code"] for w in same["warnings"]]
    # several A records for one name are legitimate: other values with the same name are NOT a block
    dns = (await _preview(client, host_id, kind="dns_host", action="add",
                          fields={"hostname": "nas", "domain": "lan.example", "rr": "A", "server": "192.168.1.99"})).json()
    assert dns["blocks"] == [] and dns["can_execute"] is True


@pytest.mark.asyncio
async def test_a_virtual_ip_is_judged_by_its_address_and_a_carp_vhid_by_its_interface(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k3")
    base = {"mode": "carp", "password": "x" * 12, "advbase": "1", "advskew": "0"}
    address = (await _preview(client, host_id, kind="vip", action="add", fields={**base, "interface": "opt1", "network": "192.168.1.1/32", "vhid": "30"})).json()
    assert _blocks(address)["entry_key_taken"]["key"] == "address"
    vhid = (await _preview(client, host_id, kind="vip", action="add", fields={**base, "interface": "lan", "network": "192.168.1.77/24", "vhid": "10"})).json()
    assert _blocks(vhid)["entry_key_taken"]["key"] == "interface, vhid"
    free = (await _preview(client, host_id, kind="vip", action="add", fields={**base, "interface": "lan", "network": "192.168.1.77/24", "vhid": "11"})).json()
    assert "entry_key_taken" not in _blocks(free)


@pytest.mark.asyncio
async def test_a_second_identical_virtual_ip_is_the_warning_of_the_existing_entry(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k4")
    fields = {"interface": "lan", "mode": "carp", "network": "192.168.1.1/24", "vhid": "10", "advbase": "1", "advskew": "0", "descr": "CARP LAN", "password": "x" * 12}
    plan = (await _preview(client, host_id, kind="vip", action="add", fields=fields)).json()
    assert "entry_exists_same" in [w["code"] for w in plan["warnings"]]
    assert "entry_key_taken" not in _blocks(plan)


@pytest.mark.asyncio
async def test_a_set_or_a_delete_is_not_judged_by_the_add_check(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k5")
    from tests.test_network_changes import _item
    _item(respx_mock, "/interfaces/vlan_settings/getItem/v1", "vlan", {"if": {"vtnet1": {"selected": 1}}, "tag": "10", "descr": "x"})
    plan = (await _preview(client, host_id, kind="vlan", action="set", uuid="v1", fields={"descr": "renamed"})).json()
    assert plan["blocks"] == []


def _rows(monkeypatch, rows):
    async def read(host, kind):
        return rows
    monkeypatch.setattr(opnsense_client, "search_network_objects", read)


@pytest.mark.asyncio
async def test_the_kinds_that_had_no_key_find_their_duplicate(monkeypatch):
    host = SimpleNamespace(name="fw", id="h")
    _rows(monkeypatch, [{"uuid": "a1", "host": "p1", "hostname": "www", "domain": "example.test", "description": ""}])
    alias = {"host": "p1", "hostname": "www", "domain": "example.test", "description": ""}
    assert (await svc.check(host, "dns_host_alias", alias)).existence.state == "same"
    taken = await svc.check(host, "dns_host_alias", {**alias, "description": "other"})
    assert taken.taken == ("host", "hostname", "domain") and taken.existence.state == "different"
    assert (await svc.check(host, "dns_host_alias", {**alias, "host": "p2"})).taken is None

    _rows(monkeypatch, [{"uuid": "o1", "type": "set", "option": "6", "option6": "", "interface": "lan", "tag": "", "value": "192.0.2.53", "description": ""}])
    option = {"type": "set", "option": "6", "interface": "lan", "value": "192.0.2.53"}
    assert (await svc.check(host, "dnsmasq_option", option)).existence.state == "same"
    assert (await svc.check(host, "dnsmasq_option", {**option, "value": "192.0.2.54"})).taken == ("type", "option", "option6", "interface", "tag")
    assert (await svc.check(host, "dnsmasq_option", {**option, "interface": "opt1"})).taken is None      # another interface: another option
    assert (await svc.check(host, "dnsmasq_option", {"type": "set", "value": "x"})).taken is None         # no code: no key

    _rows(monkeypatch, [{"uuid": "b1", "interface": "lan", "tag": "", "filename": "pxelinux.0", "servername": "", "address": "192.0.2.69", "description": ""}])
    boot = {"interface": "lan", "filename": "pxelinux.0", "address": "192.0.2.69"}
    assert (await svc.check(host, "dnsmasq_boot", boot)).existence.state == "same"
    assert (await svc.check(host, "dnsmasq_boot", {**boot, "address": "192.0.2.70"})).taken == ("interface", "tag", "filename")
    assert (await svc.check(host, "dnsmasq_boot", {**boot, "filename": "other.0"})).taken is None

    _rows(monkeypatch, [{"uuid": "r1", "enabled": "1", "interface": "lan", "destination": "d1"}])
    relay = {"interface": "lan", "destination": "d1", "enabled": "1"}
    assert (await svc.check(host, "dhcrelay_relay", relay)).existence.state == "same"
    assert (await svc.check(host, "dhcrelay_relay", {**relay, "enabled": "0"})).taken == ("interface", "destination")


@pytest.mark.asyncio
async def test_what_an_earlier_row_deletes_is_not_in_the_way(monkeypatch):
    host = SimpleNamespace(name="fw", id="h")
    _rows(monkeypatch, [{"uuid": "v1", "if": "vtnet1", "tag": "10", "descr": "old"}])
    assert (await svc.check(host, "vlan", {"if": "vtnet1", "tag": "10", "descr": "new"})).taken == ("if", "tag")
    assert (await svc.check(host, "vlan", {"if": "vtnet1", "tag": "10", "descr": "new"}, frozenset({"v1"}))).taken is None
    assert (await svc.check(host, "vlan", {"if": "vtnet1", "tag": "10", "descr": "old"}, frozenset({"v1"}))).existence.state == "absent"


@pytest.mark.asyncio
async def test_a_list_that_cannot_be_read_is_never_a_block(monkeypatch):
    async def broken(host, kind):
        raise OpnsenseAPIError("down")
    monkeypatch.setattr(opnsense_client, "search_network_objects", broken)
    result = await svc.check(SimpleNamespace(name="fw", id="h"), "vlan", {"if": "vtnet1", "tag": "10"})
    assert result.existence.state == "unknown" and result.taken is None


def test_every_enforced_key_names_known_fields():
    from app.services import network_change_service
    virtual = {"address", "carp"}      # read off the network and the mode of a virtual IP
    for kind, keys in svc.ENFORCED.items():
        assert kind in network_change_service.FIELDS, kind
        for fields, optional in keys:
            assert set(fields) - virtual <= network_change_service.FIELDS[kind], (kind, fields)
            assert optional <= set(fields)
