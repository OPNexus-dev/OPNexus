"""Writes to VLANs / virtual IPs / gateways / routes, and the safety around them."""
import ipaddress
import json
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import network_kinds_dhcp as _kinds
from tests.test_network import GATEWAYS, INTERFACES_INFO, _host, _mock

REAL_KEA_MANUAL, REAL_KEA_ON, REAL_ISC_RUNNING, REAL_ISC_IDLE = _kinds._kea_manual, _kinds._kea_switched_on, _kinds._isc_running, _kinds._isc_idle      # the autouse fixture below replaces all four in every test

MGMT = "https://10.20.30.57"
OPNEXUS = "192.0.2.10"           # the address OPNexus is seen from in the tests of the DHCP lock-out guard (plan 1.44 WP-18)
OPNEXUS_MAC = "00:00:5e:00:53:01"


@pytest.fixture(autouse=True)
def dnsmasq_interface_list(respx_mock):
    """1.46 live fix F3: the preview of a dnsmasq range that names an interface reads the interface list of the dnsmasq settings (``dnsmasq/settings/get``), on every firewall of
    a test. The fixture lists `lan` only. It is a catch-all and so shadows a route that a test registers for that call later (the first route that matches wins): such a test
    removes it first, ``respx_mock.routes.pop("dnsmasq_interface_list")``."""
    from tests import opnsense_fixtures as fx
    respx_mock.get(url__regex=r".*/api/dnsmasq/settings/get$", name="dnsmasq_interface_list").mock(return_value=httpx.Response(200, json=fx.load("dnsmasq_settings_get")))


@pytest.fixture(autouse=True)
def opnexus_seen(monkeypatch):
    """What the firewall says about OPNexus's own address (``own_source_address``) and the lease behind it. Default: an address no test
    object touches and no lease; a test sets ``state["address"]`` (None = cannot be told, an exception = the firewall refuses),
    ``state["macs"]`` (the lease's hardware addresses; None = cannot be told) or ``state["real_macs"] = True`` (read the leases through the
    mocked firewall, with the real throttle: it is reset for every test)."""
    from app.services import dhcp_leases, network_kinds_dhcp as svc, opnsense_client      # `_own_macs` lives in network_kinds_dhcp since P2-00
    dhcp_leases._last_read.clear()
    state = {"address": "203.0.113.200", "macs": set(), "real_macs": False, "asked": 0, "leases": {"kea": [], "dnsmasq": []}, "leases_complete": True, "service_down": None,
             "kea_on": False, "kea_manual": False, "isc_on": False, "isc_idle": []}
    real_macs = svc._own_macs

    async def seen_from(host):
        state["asked"] += 1
        if callable(state["address"]):           # a test that needs another answer for every look: a function without arguments
            return state["address"]()
        if isinstance(state["address"], Exception):
            raise state["address"]
        return state["address"]

    async def macs(host, own, **kw):
        if not state["real_macs"]:
            return None if state["macs"] is None else set(state["macs"])
        return await real_macs(host, own, **kw)

    async def lease_addresses(host, backend, **kw):
        """The active leases of one DHCP service for the option kinds (P2-14): `state["leases"][backend]` = addresses, None = cannot be told."""
        value = state["leases"][backend]
        return None if value is None else [ipaddress.ip_address(a) for a in value]

    monkeypatch.setattr(opnsense_client, "own_source_address", seen_from)
    monkeypatch.setattr(svc, "_own_macs", macs)
    async def lease_read(host, backend, **kw):
        """The same for the Kea settings guard (P2-15): (addresses, complete); `state["leases_complete"]` False = the table is longer than what was read."""
        value = state["leases"][backend]
        return None if value is None else ([ipaddress.ip_address(a) for a in value], state["leases_complete"])

    async def service_down(host, kind):
        """After an apply of a Kea kind or a dnsmasq option, boot entry or tag (P2-14): `state["service_down"]` = "kea" / "dnsmasq" = that service is
        switched on and does not run; the real check is tested on its own."""
        return state["service_down"] if kind in svc.RUNNING_AFTER_APPLY else None

    async def kea_switched_on(host):
        """Live 1.44 (LBC-1): whether Kea is switched on, which blocks a dnsmasq range add (`state["kea_on"]`: True / False / None = cannot be told)."""
        return state["kea_on"]

    async def isc_running(host):
        """Live 1.44 (LD-1): whether ISC dhcpd runs on ANY interface, which blocks a dnsmasq range add (`state["isc_on"]`: True / False / None = cannot be told)."""
        return state["isc_on"]

    async def isc_idle(host):
        """G4 fix (M-3): the interfaces ISC is set up for while it does not run (`state["isc_idle"]`: [] = none, None = the set-up cannot be read)."""
        return state["isc_idle"]

    async def kea_manual(host):
        """Live 1.44 (LBC-7): Kea set to a hand-written configuration (`state["kea_manual"]`: True / False / None = cannot be told)."""
        return state["kea_manual"]

    monkeypatch.setattr(svc, "_kea_switched_on", kea_switched_on)
    monkeypatch.setattr(svc, "_isc_running", isc_running)
    monkeypatch.setattr(svc, "_isc_idle", isc_idle)
    monkeypatch.setattr(svc, "_kea_manual", kea_manual)
    monkeypatch.setattr(svc, "_lease_addresses", lease_addresses)
    monkeypatch.setattr(svc, "_lease_read", lease_read)
    monkeypatch.setattr(svc, "service_down", service_down)
    return state


def _url(path, base=MGMT):
    return f"{base}/api{path}"


def _backup(respx_mock, base=MGMT, status=200):
    return respx_mock.get(_url("/core/backup/download/this", base)).mock(
        return_value=httpx.Response(status, content=b"<opnsense/>"))


def _item(respx_mock, path, key, node, base=MGMT):
    respx_mock.get(_url(path, base)).mock(return_value=httpx.Response(200, json={key: node}))


def _unbound_status(respx_mock, base=MGMT, status=200):
    """`unbound/service/status`, which the preview of every DNS change reads to see whether the API user may apply Unbound (F-DNS-2)."""
    from tests import opnsense_fixtures as fx
    return respx_mock.get(_url("/unbound/service/status", base)).mock(return_value=httpx.Response(status, json=fx.load("unbound_service_status")))


async def _setup(client, respx_mock, name, base=MGMT, **overrides):
    host_id = await _host(client, respx_mock, base=base, name=name)
    _mock(respx_mock, base=base, **overrides)
    _unbound_status(respx_mock, base)
    return host_id


def _body(call):
    return json.loads(call.request.content.decode())


async def _preview(client, host_id, **payload):
    return await client.post(f"/api/hosts/{host_id}/network/changes/preview", json=payload)


async def _execute(client, host_id, token, ack=False, risks=None, **payload):
    """``risks``: the ``acknowledged_risks`` of the call (Q7-03); None leaves the field out (the plain boolean path)."""
    extra = {} if risks is None else {"acknowledged_risks": risks}
    return await client.post(f"/api/hosts/{host_id}/network/changes",
                             json={**payload, "preview_token": token, "acknowledge": ack, **extra})


async def _audit(host_id):
    async with SessionLocal() as db:
        rows = await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.kind == "network")
                                .order_by(AuditEvent.created_at))
        return list(rows.all())


VLAN_ADD = {"kind": "vlan", "action": "add", "fields": {"if": "vtnet1", "tag": "20", "descr": "guests"}}


@pytest.mark.asyncio
async def test_preview_add_is_read_only_and_shows_diff(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c1")
    resp = await _preview(client, host_id, **VLAN_ADD)
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert plan["can_execute"] is True and plan["requires_acknowledgement"] is False
    assert {c["field"] for c in plan["changes"]} == {"if", "tag", "descr"}
    assert len(plan["token"]) == 64
    assert not [c for c in respx_mock.calls if c.request.method == "POST" and "/api/hosts" not in str(c.request.url)
                and "vlan_settings" in str(c.request.url)]


@pytest.mark.asyncio
async def test_execute_add_backs_up_writes_applies_and_verifies(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c2")
    backup = _backup(respx_mock)
    add = respx_mock.post(_url("/interfaces/vlan_settings/addItem")).mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "new-vlan"}))
    reconf = respx_mock.post(_url("/interfaces/vlan_settings/reconfigure")).mock(
        return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/interfaces/vlan_settings/getItem/new-vlan", "vlan",
          {"if": {"vtnet1": {"selected": 1}}, "tag": "20", "descr": "guests"})
    token = (await _preview(client, host_id, **VLAN_ADD)).json()["token"]

    resp = await _execute(client, host_id, token, **VLAN_ADD)
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert result["uuid"] == "new-vlan" and result["verified"] is True and result["backup_id"].endswith(".xml")
    assert backup.called and reconf.called
    assert _body(add.calls.last) == {"vlan": {"if": "vtnet1", "tag": "20", "descr": "guests"}}
    assert [e.status for e in await _audit(host_id)] == ["started", "applied"]


@pytest.mark.asyncio
async def test_stale_token_is_refused_and_nothing_is_written(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c3")
    add = respx_mock.post(_url("/interfaces/vlan_settings/addItem")).mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "x"}))
    resp = await _execute(client, host_id, "0" * 64, **VLAN_ADD)
    assert resp.status_code == 409
    assert not add.called


@pytest.mark.asyncio
async def test_token_changes_when_the_fields_change(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c4")
    one = (await _preview(client, host_id, **VLAN_ADD)).json()["token"]
    other = dict(VLAN_ADD, fields={**VLAN_ADD["fields"], "tag": "21"})
    two = (await _preview(client, host_id, **other)).json()["token"]
    assert one != two
    # a token for the first request cannot be used for the second
    assert (await _execute(client, host_id, one, **other)).status_code == 409


@pytest.mark.asyncio
async def test_backup_failure_aborts_before_any_write(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c5")
    _backup(respx_mock, status=500)
    add = respx_mock.post(_url("/interfaces/vlan_settings/addItem")).mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "x"}))
    token = (await _preview(client, host_id, **VLAN_ADD)).json()["token"]
    resp = await _execute(client, host_id, token, **VLAN_ADD)
    assert resp.status_code == 502
    assert resp.json()["detail"]["code"] == "NETWORK_BACKUP_FAILED"
    assert not add.called
    assert [e.status for e in await _audit(host_id)] == ["aborted"]


@pytest.mark.asyncio
async def test_firewall_rejection_is_reported_and_not_applied(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c6")
    _backup(respx_mock)
    respx_mock.post(_url("/interfaces/vlan_settings/addItem")).mock(
        return_value=httpx.Response(200, json={"result": "failed", "validations": {"vlan.tag": "bad"}}))
    reconf = respx_mock.post(_url("/interfaces/vlan_settings/reconfigure")).mock(
        return_value=httpx.Response(200, json={"status": "ok"}))
    token = (await _preview(client, host_id, **VLAN_ADD)).json()["token"]
    resp = await _execute(client, host_id, token, **VLAN_ADD)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "UPSTREAM_REJECTED"
    assert not reconf.called
    assert (await _audit(host_id))[-1].status == "rejected"


@pytest.mark.asyncio
async def test_apply_failure_is_never_reported_as_success(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c7")
    _backup(respx_mock)
    respx_mock.post(_url("/interfaces/vlan_settings/addItem")).mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "x"}))
    respx_mock.post(_url("/interfaces/vlan_settings/reconfigure")).mock(side_effect=httpx.ReadTimeout("slow"))
    token = (await _preview(client, host_id, **VLAN_ADD)).json()["token"]
    resp = await _execute(client, host_id, token, **VLAN_ADD)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN"
    assert resp.json()["detail"]["params"]["backup_id"].endswith(".xml")
    assert (await _audit(host_id))[-1].status == "apply_uncertain"


@pytest.mark.asyncio
async def test_unknown_field_is_rejected_not_forwarded(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c8")
    resp = await _preview(client, host_id, kind="vlan", action="add", fields={"if": "vtnet1", "tag": "9", "evil": "x"})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID"


@pytest.mark.asyncio
async def test_changing_the_management_vlan_needs_acknowledgement(client, respx_mock):
    # fw reached on 192.168.1.2 = the LAN VLAN device
    base = "https://192.168.1.2"
    vlans = {"rows": [{"uuid": "v-mgmt", "if": "vtnet1", "tag": "10", "pcp": "0", "descr": "", "vlanif": "vtnet1_vlan10 [LAN]"}]}
    host_id = await _setup(client, respx_mock, "fw-c9", base=base, **{
        "/interfaces/vlan_settings/searchItem": httpx.Response(200, json=vlans)})
    _item(respx_mock, "/interfaces/vlan_settings/getItem/v-mgmt", "vlan",
          {"if": {"vtnet1": {"selected": 1}}, "tag": "10", "descr": "", "vlanif": "vtnet1_vlan10"}, base=base)
    _backup(respx_mock, base)
    respx_mock.post(_url("/interfaces/vlan_settings/setItem/v-mgmt", base)).mock(
        return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.post(_url("/interfaces/vlan_settings/reconfigure", base)).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    change = {"kind": "vlan", "action": "set", "uuid": "v-mgmt", "fields": {"descr": "renamed"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["requires_acknowledgement"] is True
    assert plan["risks"][0]["code"] == "management_interface"
    refused = await _execute(client, host_id, plan["token"], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"
    allowed = await _execute(client, host_id, plan["token"], ack=True, **change)
    assert allowed.status_code == 200, allowed.text
    assert (await _audit(host_id))[0].details["acknowledged"] is True


@pytest.mark.asyncio
async def test_vip_password_never_leaves_the_server(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c10")
    _item(respx_mock, "/interfaces/vip_settings/getItem/vip1", "vip", {
        "interface": {"lan": {"selected": 1}}, "mode": {"carp": {"selected": 1}}, "network": "192.168.1.1/24",
        "vhid": "10", "password": "STORED-SECRET", "descr": "CARP LAN", "advskew": "0"})
    _backup(respx_mock)
    set_route = respx_mock.post(_url("/interfaces/vip_settings/setItem/vip1")).mock(
        return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.get(_url("/diagnostics/interface/get_vip_status")).mock(return_value=httpx.Response(200, json={"rows": [{"vhid": "10", "status": "BACKUP"}]}))
    respx_mock.post(_url("/interfaces/vip_settings/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    change = {"kind": "vip", "action": "set", "uuid": "vip1", "fields": {"password": "NEW-SECRET", "advskew": "100"}}
    resp = await _preview(client, host_id, **change)
    assert "STORED-SECRET" not in resp.text and "NEW-SECRET" not in resp.text
    plan = resp.json()
    assert {"field": "password", "before": None, "after": "(gesetzt)"} in plan["changes"]
    assert [w["code"] for w in plan["warnings"]] == ["carp_change"]
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    assert "NEW-SECRET" not in done.text
    assert _body(set_route.calls.last)["vip"]["password"] == "NEW-SECRET"  # but it does reach the firewall
    for event in await _audit(host_id):
        assert "NEW-SECRET" not in json.dumps(event.details) and "STORED-SECRET" not in json.dumps(event.details)


@pytest.mark.asyncio
async def test_default_gateway_and_default_route_need_acknowledgement(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c11")
    _item(respx_mock, "/routing/settings/getGateway/g1", "gateway_item",
          {"name": "WAN_GW", "interface": {"wan": {"selected": 1}}, "gateway": "10.20.30.1", "priority": "255"})
    plan = (await _preview(client, host_id, kind="gateway", action="del", uuid="g1", fields={})).json()
    assert {r["code"] for r in plan["risks"]} >= {"default_gateway", "management_gateway"}

    route = (await _preview(client, host_id, kind="route", action="add",
                            fields={"network": "0.0.0.0/0", "gateway": "WAN_GW"})).json()
    assert [r["code"] for r in route["risks"]] == ["default_route"]
    covers = (await _preview(client, host_id, kind="route", action="add",
                             fields={"network": "10.20.0.0/16", "gateway": "WAN_GW"})).json()
    assert [r["code"] for r in covers["risks"]] == ["route_covers_management"]
    harmless = (await _preview(client, host_id, kind="route", action="add",
                               fields={"network": "172.16.0.0/16", "gateway": "WAN_GW"})).json()
    assert harmless["risks"] == [] and harmless["requires_acknowledgement"] is False


@pytest.mark.asyncio
async def test_delete_is_verified_by_absence(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c12")
    _item(respx_mock, "/routes/routes/getroute/r1", "route", {"network": "10.9.0.0/16", "gateway": {"WAN_GW": {"selected": 1}}, "descr": "lab", "enabled": "1"})
    _backup(respx_mock)
    respx_mock.post(_url("/routes/routes/delroute/r1")).mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    respx_mock.post(_url("/routes/routes/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    # after the delete the route list no longer contains it
    respx_mock.get(_url("/routes/routes/searchroute")).mock(return_value=httpx.Response(200, json={"rows": []}))
    change = {"kind": "route", "action": "del", "uuid": "r1", "fields": {}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["risks"] == []  # 10.9.0.0/16 does not touch the management address
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True


@pytest.mark.asyncio
async def test_missing_object_is_404(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c13")
    respx_mock.get(_url("/interfaces/vlan_settings/getItem/ghost")).mock(return_value=httpx.Response(200, json={"vlan": {}}))
    resp = await _preview(client, host_id, kind="vlan", action="del", uuid="ghost", fields={})
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_unknown_management_path_is_treated_as_risky(client, respx_mock):
    # The address OPNexus uses belongs to no interface (NAT, or a CARP address): be careful, not optimistic.
    base = "https://10.20.30.99"
    host_id = await _setup(client, respx_mock, "fw-c14", base=base)
    _item(respx_mock, "/routes/routes/getroute/r2", "route", {"network": "172.16.0.0/16", "gateway": {"WAN_GW": {"selected": 1}}, "enabled": "1"}, base=base)
    plan = (await _preview(client, host_id, kind="route", action="set", uuid="r2", fields={"descr": "x"}, )).json()
    assert [r["code"] for r in plan["risks"]] == ["management_unknown"]
    add = (await _preview(client, host_id, kind="route", action="add", fields={"network": "172.17.0.0/16", "gateway": "WAN_GW"})).json()
    assert add["risks"] == []  # a new, harmless object cannot cut anything


@pytest.mark.asyncio
async def test_template_returns_the_firewalls_own_choices(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c15")
    _item(respx_mock, "/routes/routes/getroute", "route", {
        "network": "", "descr": "", "enabled": "1", "secretless": "x",
        "gateway": {"Null4": {"value": "Null4", "selected": 0}, "WAN_GW": {"value": "WAN_GW - 10.20.30.1", "selected": 1}}})
    resp = await client.get(f"/api/hosts/{host_id}/network/template/route")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["gateway"]["value"] == "WAN_GW"
    assert [o["value"] for o in body["gateway"]["options"]] == ["Null4", "WAN_GW"]
    assert "secretless" not in body  # only fields that may be sent
    assert (await client.get(f"/api/hosts/{host_id}/network/template/bogus")).status_code == 404


@pytest.mark.asyncio
async def test_inventory_reads_route_enabled_flag(client, respx_mock):
    # Real 26.7.x route rows say enabled "1"/"0", not disabled.
    rows = {"rows": [{"uuid": "r1", "network": "10.9.0.0/16", "gateway": "WAN_GW", "descr": "on", "enabled": "1"},
                     {"uuid": "r2", "network": "10.8.0.0/16", "gateway": "WAN_GW", "descr": "off", "enabled": "0"}]}
    host_id = await _setup(client, respx_mock, "fw-c16", **{"/routes/routes/searchroute": httpx.Response(200, json=rows)})
    routes = (await client.get(f"/api/hosts/{host_id}/network")).json()["routes"]
    assert [(r["network"], r["disabled"]) for r in routes] == [("10.9.0.0/16", False), ("10.8.0.0/16", True)]


@pytest.mark.asyncio
async def test_delete_preview_lists_only_meaningful_fields(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c17")
    _item(respx_mock, "/interfaces/vlan_settings/getItem/v9", "vlan",
          {"if": {"vtnet1": {"selected": 1}}, "tag": "40", "descr": "x", "vlanif": "vlan01", "pcp": ""})
    plan = (await _preview(client, host_id, kind="vlan", action="del", uuid="v9", fields={})).json()
    assert {c["field"] for c in plan["changes"]} == {"if", "tag", "descr"}


@pytest.mark.asyncio
async def test_item_endpoint_returns_current_values_without_secrets(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-c18")
    _item(respx_mock, "/interfaces/vip_settings/getItem/vip1", "vip", {
        "interface": {"lan": {"selected": 1}}, "mode": {"carp": {"selected": 1}}, "network": "192.168.1.1/24",
        "vhid": "10", "password": "STORED-SECRET", "address": "192.168.1.1/24", "descr": "CARP LAN"})
    resp = await client.get(f"/api/hosts/{host_id}/network/item/vip/vip1")
    assert resp.status_code == 200, resp.text
    assert "STORED-SECRET" not in resp.text
    assert resp.json() == {"interface": "lan", "mode": "carp", "network": "192.168.1.1/24", "vhid": "10", "descr": "CARP LAN"}
    assert (await client.get(f"/api/hosts/{host_id}/network/item/vip/..%2Fx")).status_code == 404


# ── interface assignment / IP configuration ──────────────────────────────

def _pending(respx_mock, status="ok", base=MGMT):
    respx_mock.get(_url("/interfaces/assignment/pending", base)).mock(return_value=httpx.Response(200, json={"status": status}))


IF_ADD = {"kind": "interface", "action": "add", "fields": {"if": "vtnet1_vlan20", "descr": "GUEST", "enable": "1",
                                                           "type4": "staticv4", "ipaddr": "10.20.0.1/24"}}


@pytest.mark.asyncio
async def test_interface_add_stages_applies_and_verifies(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-i1")
    _pending(respx_mock)
    _backup(respx_mock)
    add = respx_mock.post(_url("/interfaces/assignment/addItem")).mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "opt1"}))
    reconf = respx_mock.post(_url("/interfaces/assignment/reconfigure")).mock(
        return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/interfaces/assignment/getItem/opt1", "interface", {
        "if": {"vtnet1_vlan20": {"selected": 1}}, "descr": "GUEST", "enable": "1",
        "type4": {"staticv4": {"selected": 1}}, "ipaddr": "10.20.0.1/24"})
    plan = (await _preview(client, host_id, **IF_ADD)).json()
    assert plan["can_execute"] is True and plan["risks"] == []
    done = await _execute(client, host_id, plan["token"], **IF_ADD)
    assert done.status_code == 200, done.text
    assert done.json()["uuid"] == "opt1" and done.json()["verified"] is True
    assert _body(add.calls.last)["interface"]["ipaddr"] == "10.20.0.1/24"
    assert reconf.called


@pytest.mark.asyncio
async def test_interface_changes_are_blocked_on_firewalls_without_the_api(client, respx_mock):
    thin = {"rows": [{"uuid": "wan", "identifier": "wan", "descr": "", "if": "vtnet0"}]}  # 26.7.1: no type4
    host_id = await _setup(client, respx_mock, "fw-i2", **{"/interfaces/assignment/searchItem": httpx.Response(200, json=thin)})
    plan = (await _preview(client, host_id, **IF_ADD)).json()
    assert plan["can_execute"] is False
    assert [b["code"] for b in plan["blocks"]] == ["interface_api_unavailable"]
    resp = await _execute(client, host_id, plan["token"], **IF_ADD)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED"


@pytest.mark.asyncio
async def test_staged_changes_from_someone_else_block_a_new_change(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-i3")
    _pending(respx_mock, status="pending")
    plan = (await _preview(client, host_id, **IF_ADD)).json()
    assert [b["code"] for b in plan["blocks"]] == ["interface_changes_pending"]
    add = respx_mock.post(_url("/interfaces/assignment/addItem")).mock(return_value=httpx.Response(200, json={"result": "saved"}))
    assert (await _execute(client, host_id, plan["token"], **IF_ADD)).status_code == 409
    assert not add.called


@pytest.mark.asyncio
async def test_deleting_an_interface_lists_the_rules_that_will_vanish(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-i4")
    _pending(respx_mock)
    _item(respx_mock, "/interfaces/assignment/getItem/opt1", "interface", {
        "if": {"vtnet1_vlan20": {"selected": 1}}, "descr": "GUEST", "enable": "1"})
    respx_mock.get(_url("/firewall/filter/searchRule")).mock(return_value=httpx.Response(200, json={"rows": [
        {"uuid": "a", "description": "guest out", "interface": "opt1", "is_automatic": False},
        {"uuid": "b", "description": "multi", "interface": "lan,opt1", "is_automatic": False},
        {"uuid": "c", "description": "other", "interface": "lan", "is_automatic": False},
        {"uuid": "d", "description": "system", "interface": "opt1", "is_automatic": True}]}))
    plan = (await _preview(client, host_id, kind="interface", action="del", uuid="opt1", fields={})).json()
    risk = next(r for r in plan["risks"] if r["code"] == "interface_rules_removed")
    assert risk["params"]["count"] == 2 and "guest out" in risk["params"]["names"] and "other" not in risk["params"]["names"]
    assert plan["requires_acknowledgement"] is True


ISC_OPT1 = b"""<?xml version="1.0"?><opnsense><dhcpd><opt1><enable>1</enable><range><from>198.51.100.10</from><to>198.51.100.20</to></range>
<staticmap><mac>00:00:5e:00:53:63</mac><ipaddr>198.51.100.50</ipaddr><hostname>host-d</hostname></staticmap></opt1></dhcpd></opnsense>"""


@pytest.mark.asyncio
async def test_deleting_an_interface_warns_when_the_old_isc_server_keeps_a_section_for_it(client, respx_mock):
    """1.46 (LE-9): OPNsense deletes the rules of the interface, not its DHCP section of the old ISC server; the preview says so (counts only, no MAC address or name)."""
    host_id = await _setup(client, respx_mock, "fw-i4b")
    _pending(respx_mock)
    _item(respx_mock, "/interfaces/assignment/getItem/opt1", "interface", {"if": {"vtnet1_vlan20": {"selected": 1}}, "descr": "GUEST", "enable": "1"})
    respx_mock.get(_url("/firewall/filter/searchRule")).mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(_url("/core/backup/download/this")).mock(return_value=httpx.Response(200, content=ISC_OPT1))
    plan = (await _preview(client, host_id, kind="interface", action="del", uuid="opt1", fields={})).json()
    found = [w for w in plan["warnings"] if w["code"] == "interface_isc_section"]
    assert len(found) == 1 and found[0]["params"] == {"ranges": 1, "reservations": 1}
    assert "00:00:5e" not in json.dumps(plan) and "host-d" not in json.dumps(plan)
    assert plan["requires_acknowledgement"] is False, "a warning, not a block and not a risk to confirm"
    assert plan["can_execute"] is True


@pytest.mark.asyncio
async def test_no_isc_warning_without_a_section_or_when_the_config_cannot_be_read(client, respx_mock):
    other = "https://10.20.30.58"
    for name, base, backup in (("fw-i4c", MGMT, httpx.Response(200, content=b"<opnsense><dhcpd><lan><enable>1</enable></lan></dhcpd></opnsense>")),
                               ("fw-i4d", other, httpx.Response(500, json={}))):
        host_id = await _setup(client, respx_mock, name, base=base)
        _pending(respx_mock, base=base)
        _item(respx_mock, "/interfaces/assignment/getItem/opt1", "interface", {"if": {"vtnet1_vlan20": {"selected": 1}}, "descr": "GUEST", "enable": "1"}, base=base)
        respx_mock.get(_url("/firewall/filter/searchRule", base)).mock(return_value=httpx.Response(200, json={"rows": []}))
        respx_mock.get(_url("/core/backup/download/this", base)).mock(return_value=backup)
        plan = (await _preview(client, host_id, kind="interface", action="del", uuid="opt1", fields={})).json()
        assert "interface_isc_section" not in [w["code"] for w in plan["warnings"]], name
        assert plan["can_execute"] is True, name


@pytest.mark.asyncio
async def test_changing_the_management_interface_needs_acknowledgement(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-i5")   # reached on 10.20.30.57 = wan
    _pending(respx_mock)
    _item(respx_mock, "/interfaces/assignment/getItem/wan", "interface", {
        "if": {"vtnet0": {"selected": 1}}, "descr": "WAN", "enable": "1", "type4": {"staticv4": {"selected": 1}},
        "ipaddr": "10.20.30.57/24"})
    plan = (await _preview(client, host_id, kind="interface", action="set", uuid="wan", fields={"ipaddr": "10.20.30.77/24"})).json()
    assert [r["code"] for r in plan["risks"]] == ["management_interface"]
    assert plan["requires_acknowledgement"] is True


@pytest.mark.asyncio
async def test_locked_interface_cannot_be_deleted_and_says_why(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-i6")
    _pending(respx_mock)
    _item(respx_mock, "/interfaces/assignment/getItem/opt1", "interface",
          {"if": {"vtnet1_vlan20": {"selected": 1}}, "descr": "GUEST", "enable": "1", "lock": "1"})
    respx_mock.get(_url("/firewall/filter/searchRule")).mock(return_value=httpx.Response(200, json={"rows": []}))
    plan = (await _preview(client, host_id, kind="interface", action="del", uuid="opt1", fields={})).json()
    assert [b["code"] for b in plan["blocks"]] == ["interface_locked"] and plan["can_execute"] is False


# ── DNS / DHCP objects ───────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_kea_subnet_options_are_sent_nested_and_read_back_flat(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-d1")
    _backup(respx_mock)
    add = respx_mock.post(_url("/kea/dhcpv4/addSubnet")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "sn1"}))
    respx_mock.post(_url("/kea/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/kea/dhcpv4/getSubnet/sn1", "subnet4", {
        "subnet": "192.168.50.0/24", "pools": "192.168.50.100-192.168.50.200", "description": "lab", "option_data_autocollect": "0",
        "option_data": {"routers": {"192.168.50.1": {"value": "192.168.50.1", "selected": 1}, "": {"value": "", "selected": 0}},
                        "domain_name": "lab.example"}})
    change = {"kind": "kea_subnet", "action": "add", "fields": {
        "subnet": "192.168.50.0/24", "pools": "192.168.50.100-192.168.50.200", "description": "lab", "option_data_autocollect": "0",
        "option_data.routers": "192.168.50.1", "option_data.domain_name": "lab.example"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["risks"] == []  # DHCP data cannot cut the connection, even with an unknown management path
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert _body(add.calls.last) == {"subnet4": {
        "subnet": "192.168.50.0/24", "pools": "192.168.50.100-192.168.50.200", "description": "lab", "option_data_autocollect": "0",
        "option_data": {"routers": "192.168.50.1", "domain_name": "lab.example"}}}


@pytest.mark.asyncio
async def test_dns_override_on_unknown_management_path_is_not_treated_as_risky(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-d2", base="https://10.20.30.98")
    _item(respx_mock, "/unbound/settings/get_host_override/h1", "host",
          {"hostname": "nas", "domain": "lan.example", "server": "192.168.1.5", "rr": {"A": {"value": "A", "selected": 1}}},
          base="https://10.20.30.98")
    plan = (await _preview(client, host_id, kind="dns_host", action="set", uuid="h1", fields={"server": "192.168.1.6"})).json()
    assert plan["risks"] == [] and plan["can_execute"] is True
    assert plan["changes"] == [{"field": "server", "before": "192.168.1.5", "after": "192.168.1.6"}]


@pytest.mark.asyncio
async def test_dns_change_on_a_firewall_entered_by_name_needs_acknowledgement(client, respx_mock):
    """R12b-3 (G11): OPNexus finds the firewall by name; a change to the firewall's own Unbound can break that lookup."""
    base = "https://fw-hostname.lab.test"
    host_id = await _setup(client, respx_mock, "fw-d4", base=base)
    _item(respx_mock, "/unbound/settings/get_host_override/h1", "host",
          {"hostname": "fw-hostname", "domain": "lab.test", "server": "192.0.2.5", "rr": {"A": {"value": "A", "selected": 1}}}, base=base)
    plan = (await _preview(client, host_id, kind="dns_host", action="set", uuid="h1", fields={"server": "192.0.2.6"})).json()
    assert [r["code"] for r in plan["risks"]] == ["hostname_dns"]
    assert plan["risks"][0]["params"] == {"host": "fw-hostname.lab.test"}
    assert plan["requires_acknowledgement"] is True and plan["can_execute"] is True
    refused = await _execute(client, host_id, plan["token"], kind="dns_host", action="set", uuid="h1", fields={"server": "192.0.2.6"})
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"
    assert "hostname_dns" in refused.json()["detail"]["params"]["reasons"]
    forward = (await _preview(client, host_id, kind="dns_forward", action="add", fields={"domain": "lab.test", "server": "198.51.100.53"})).json()
    assert [r["code"] for r in forward["risks"]] == ["hostname_dns"]


@pytest.mark.asyncio
async def test_dns_change_on_a_firewall_entered_by_ip_is_still_harmless(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-d5", base="https://10.20.30.97")
    _item(respx_mock, "/unbound/settings/get_host_override/h1", "host",
          {"hostname": "nas", "domain": "lan.example", "server": "192.168.1.5", "rr": {"A": {"value": "A", "selected": 1}}}, base="https://10.20.30.97")
    plan = (await _preview(client, host_id, kind="dns_host", action="set", uuid="h1", fields={"server": "192.168.1.6"})).json()
    assert plan["risks"] == [] and plan["requires_acknowledgement"] is False


@pytest.mark.asyncio
async def test_a_hostname_only_matters_for_dns_changes(client, respx_mock):
    base = "https://fw-hostname2.lab.test"
    host_id = await _setup(client, respx_mock, "fw-d6", base=base)
    plan = (await _preview(client, host_id, **VLAN_ADD)).json()
    assert "hostname_dns" not in [r["code"] for r in plan["risks"]]


def test_base_url_hostname_tells_names_from_addresses():
    from types import SimpleNamespace
    from app.services.network_change_service import base_url_hostname
    name = lambda url: base_url_hostname(SimpleNamespace(base_url=url))
    assert name("https://fw.example.org:8443") == "fw.example.org"
    assert name("https://10.1.2.3") is None and name("https://[2001:db8::1]:8443") is None and name("") is None


# LBC-3 (live, 26.7.10): a firewall without an own Kea option / dnsmasq tag / subnet answers an EMPTY select as `[]`; it must reach the dialog as "".
EMPTY_SELECTS = [("kea_subnet", "option"), ("kea_reservation", "option"), ("kea_reservation", "subnet"), ("dnsmasq_option", "tag"),
                 ("dnsmasq_option", "set_tag"), ("dnsmasq_boot", "tag")]


@pytest.mark.parametrize("kind,field", EMPTY_SELECTS)
def test_flatten_turns_an_empty_select_into_nothing_not_the_text_brackets(kind, field):
    from app.services.network_kinds_core import flatten
    flat = flatten(kind, {field: [], "description": "x"})
    assert flat[field] == "" and flat["description"] == "x"
    assert "[]" not in flat.values()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,field", EMPTY_SELECTS)
async def test_template_and_item_of_an_empty_select_are_empty_with_no_choices(monkeypatch, kind, field):
    from app.services import network_change_service as svc, opnsense_client
    node = {field: [], "description": "tpl"}

    async def get_network_item(host, kind_, uuid):
        return dict(node)

    monkeypatch.setattr(opnsense_client, "get_network_item", get_network_item)
    tpl = await svc.template(SimpleNamespace(), kind)
    assert tpl[field] == {"value": "", "options": []}
    assert tpl["description"] == {"value": "tpl", "options": None}
    assert (await svc.item(SimpleNamespace(), kind, "u1"))[field] == ""


@pytest.mark.asyncio
async def test_template_keeps_the_choices_of_a_select_that_has_some(monkeypatch):
    from app.services import network_change_service as svc, opnsense_client

    async def get_network_item(host, kind_, uuid):
        return {"option": {"o-1": {"value": "routers", "selected": 0}, "o-2": {"value": "dns", "selected": 1}}}

    monkeypatch.setattr(opnsense_client, "get_network_item", get_network_item)
    tpl = await svc.template(SimpleNamespace(), "kea_subnet")
    assert tpl["option"]["value"] == "o-2" and [o["value"] for o in tpl["option"]["options"]] == ["o-1", "o-2"]


@pytest.mark.asyncio
async def test_template_turns_tokenizer_fields_into_comma_text(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-d3")
    _item(respx_mock, "/dnsmasq/settings/getHost", "host", {
        "host": "", "domain": "", "local": "0",
        "ip": {"": {"value": "", "selected": 1}},
        "hwaddr": {"aa:bb:cc:dd:ee:ff": {"value": "aa:bb:cc:dd:ee:ff", "selected": 1}, "11:22:33:44:55:66": {"value": "11:22:33:44:55:66", "selected": 1}}})
    body = (await client.get(f"/api/hosts/{host_id}/network/template/dhcp_host")).json()
    assert body["ip"]["value"] == "" and body["hwaddr"]["value"] == "aa:bb:cc:dd:ee:ff,11:22:33:44:55:66"


@pytest.mark.asyncio
async def test_unlisted_secret_fields_never_reach_the_audit_log(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-d4")
    _backup(respx_mock)
    _item(respx_mock, "/kea/dhcpv4/getSubnet/sn9", "subnet4", {
        "subnet": "192.168.9.0/24", "description": "old", "ddns_domain_key_secret": "KEA-DDNS-SECRET"})
    respx_mock.post(_url("/kea/dhcpv4/setSubnet/sn9")).mock(return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.post(_url("/kea/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    change = {"kind": "kea_subnet", "action": "set", "uuid": "sn9", "fields": {"description": "new"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert (await _execute(client, host_id, plan["token"], **change)).status_code == 200
    assert "KEA-DDNS-SECRET" not in json.dumps([e.details for e in await _audit(host_id)])


@pytest.mark.asyncio
async def test_vip_description_edit_does_not_reapply_the_vip(client, respx_mock):
    # Re-applying a CARP VIP for a description edit left it in INIT on both prod nodes (2026-10-20).
    host_id = await _setup(client, respx_mock, "fw-v2")
    _item(respx_mock, "/interfaces/vip_settings/getItem/vip1", "vip", {
        "interface": {"lan": {"selected": 1}}, "mode": {"carp": {"selected": 1}}, "network": "192.168.1.50/24",
        "vhid": "12", "advskew": "0", "descr": "old"})
    _backup(respx_mock)
    respx_mock.post(_url("/interfaces/vip_settings/setItem/vip1")).mock(return_value=httpx.Response(200, json={"result": "saved"}))
    reconf = respx_mock.post(_url("/interfaces/vip_settings/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    change = {"kind": "vip", "action": "set", "uuid": "vip1", "fields": {"descr": "new"}}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    assert not reconf.called


@pytest.mark.asyncio
async def test_vip_edit_reports_a_vip_that_is_not_live(client, respx_mock, monkeypatch):
    async def no_sleep(_):
        return None
    monkeypatch.setattr("app.services.network_change_service.asyncio.sleep", no_sleep)
    host_id = await _setup(client, respx_mock, "fw-v3")
    _item(respx_mock, "/interfaces/vip_settings/getItem/vip1", "vip", {
        "interface": {"lan": {"selected": 1}}, "mode": {"carp": {"selected": 1}}, "network": "192.168.1.50/24",
        "vhid": "13", "advskew": "0", "descr": "x"})
    _backup(respx_mock)
    respx_mock.post(_url("/interfaces/vip_settings/setItem/vip1")).mock(return_value=httpx.Response(200, json={"result": "saved"}))
    reconf = respx_mock.post(_url("/interfaces/vip_settings/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    respx_mock.get(_url("/diagnostics/interface/get_vip_status")).mock(
        return_value=httpx.Response(200, json={"rows": [{"vhid": "13", "status": "DISABLED"}]}))
    change = {"kind": "vip", "action": "set", "uuid": "vip1", "fields": {"advskew": "20"}}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    assert done.json()["verified"] is False and "carp_vip_inactive" in done.json()["mismatches"]
    assert reconf.call_count == 2  # one retry


@pytest.mark.asyncio
async def test_vip_edit_always_repeats_the_address(client, respx_mock):
    # OPNsense blanks a VIP's address when an update leaves out "network" (seen live on 26.7.6).
    host_id = await _setup(client, respx_mock, "fw-v1")
    _item(respx_mock, "/interfaces/vip_settings/getItem/vip1", "vip", {
        "interface": {"lan": {"selected": 1}}, "mode": {"carp": {"selected": 1}}, "network": "192.168.1.50/24",
        "vhid": "11", "advskew": "0", "descr": "x"})
    _backup(respx_mock)
    put = respx_mock.post(_url("/interfaces/vip_settings/setItem/vip1")).mock(return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.get(_url("/diagnostics/interface/get_vip_status")).mock(return_value=httpx.Response(200, json={"rows": [{"vhid": "11", "status": "BACKUP"}]}))
    respx_mock.post(_url("/interfaces/vip_settings/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    change = {"kind": "vip", "action": "set", "uuid": "vip1", "fields": {"advskew": "20"}}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    # ...and the interface: OPNsense queues a delete of the live address when the posted interface differs
    # from the stored one, and the reconfigure then drops the VIP (seen live 2026-10-20).
    assert _body(put.calls.last)["vip"] == {"advskew": "20", "network": "192.168.1.50/24", "interface": "lan"}


@pytest.mark.asyncio
async def test_verification_catches_a_field_that_changed_without_being_asked(client, respx_mock):
    # The firewall dropped an untouched field while saving: that must not be reported as a clean success.
    host_id = await _setup(client, respx_mock, "fw-v2")
    state = iter([
        {"descr": "old", "network": "172.16.0.0/16", "gateway": {"WAN_GW": {"selected": 1}}, "enabled": "1"},   # preview (before)
        {"descr": "old", "network": "172.16.0.0/16", "gateway": {"WAN_GW": {"selected": 1}}, "enabled": "1"},   # execute re-preview
        {"descr": "new", "network": "", "gateway": {"WAN_GW": {"selected": 1}}, "enabled": "1"},                # read-back: network wiped
    ])
    respx_mock.get(_url("/routes/routes/getroute/r5")).mock(side_effect=lambda req: httpx.Response(200, json={"route": next(state)}))
    _backup(respx_mock)
    respx_mock.post(_url("/routes/routes/setroute/r5")).mock(return_value=httpx.Response(200, json={"result": "saved"}))
    respx_mock.post(_url("/routes/routes/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    change = {"kind": "route", "action": "set", "uuid": "r5", "fields": {"descr": "new"}}
    plan = (await _preview(client, host_id, **change)).json()
    done = (await _execute(client, host_id, plan["token"], **change)).json()
    assert done["verified"] is False and done["mismatches"] == ["network"]


# ── generic object kinds ─────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_objects_list_returns_only_the_display_columns(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-o1")
    respx_mock.get(_url("/syslog/settings/searchDestinations")).mock(return_value=httpx.Response(200, json={"rows": [
        {"uuid": "d1", "enabled": "1", "transport": "udp4", "hostname": "192.0.2.10", "port": "514", "program": "", "level": "info",
         "facility": "daemon", "certificate": "SECRET-CERT-REF", "description": "central"}]}))
    body = (await client.get(f"/api/hosts/{host_id}/network/objects/syslog_destination")).json()
    assert body["available"] is True and body["rows"][0]["hostname"] == "192.0.2.10"
    assert "certificate" not in body["rows"][0] and "facility" not in body["rows"][0]
    assert (await client.get(f"/api/hosts/{host_id}/network/objects/vlan")).status_code == 404  # typed kinds have their own lists


@pytest.mark.asyncio
async def test_objects_list_reports_a_missing_api_instead_of_failing(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-o2")
    respx_mock.get(_url("/interfaces/gre_settings/searchItem")).mock(return_value=httpx.Response(404, json={"errorMessage": "Endpoint not found"}))
    body = (await client.get(f"/api/hosts/{host_id}/network/objects/gre")).json()
    assert body == {"available": False, "columns": body["columns"], "rows": []}


@pytest.mark.asyncio
async def test_tunables_always_need_acknowledgement_and_defaults_cannot_be_edited(client, respx_mock):
    from tests.system_support import FakeSystem      # 1.47 B-5: the preview reads the firewall's own list of tunables (type, default, names)
    system = FakeSystem(respx_mock, MGMT)
    host_id = await _setup(client, respx_mock, "fw-o3")
    add = (await _preview(client, host_id, kind="tunable", action="add", fields={"tunable": "net.inet.icmp.icmplim", "value": "250"})).json()
    assert [r["code"] for r in add["risks"]] == ["tunable_change"] and add["requires_acknowledgement"] is True
    builtin = next(u for u, r in system.rows.items() if r["tunable"] == "net.inet.tcp.drop_synfin")
    default = (await _preview(client, host_id, kind="tunable", action="set", uuid=builtin, fields={"value": "0"})).json()
    assert [b["code"] for b in default["blocks"]] == ["tunable_default_row"] and default["can_execute"] is False


@pytest.mark.asyncio
async def test_lagg_or_bridge_containing_the_management_device_needs_acknowledgement(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-o4")   # reached on vtnet0
    mine = (await _preview(client, host_id, kind="lagg", action="add", fields={"members": "vtnet0,vtnet2", "proto": "failover"})).json()
    assert [r["code"] for r in mine["risks"]] == ["management_member"]
    other = (await _preview(client, host_id, kind="lagg", action="add", fields={"members": "vtnet2,vtnet3", "proto": "failover"})).json()
    assert other["risks"] == []


@pytest.mark.asyncio
async def test_vxlan_and_gif_are_listed_and_changed_like_the_other_devices(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-o5")
    respx_mock.get(_url("/interfaces/vxlan_settings/searchItem")).mock(return_value=httpx.Response(200, json={"rows": [
        {"uuid": "x1", "vxlanif": "vxlan1", "vxlanid": "100", "vxlanlocal": "10.20.30.57", "vxlanremote": "10.20.30.58",
         "vxlangroup": "", "vxlandev": "lan", "secret_like": "dropped"}]}))
    body = (await client.get(f"/api/hosts/{host_id}/network/objects/vxlan")).json()
    assert body["rows"][0]["vxlanid"] == "100" and "secret_like" not in body["rows"][0]
    _backup(respx_mock)
    add = respx_mock.post(_url("/interfaces/gif_settings/addItem")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "g1"}))
    respx_mock.post(_url("/interfaces/gif_settings/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/interfaces/gif_settings/getItem/g1", "gif", {"local-addr": "10.20.30.57", "remote-addr": "198.51.100.9", "descr": "t"})
    change = {"kind": "gif", "action": "add", "fields": {"local-addr": "10.20.30.57", "remote-addr": "198.51.100.9", "descr": "t"}}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert _body(add.calls.last) == {"gif": change["fields"]}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,field,bad,good", [
    ("vlan", "tag", ["0", "4095", "-1", "abc", "20.5", "99999"], ["1", "20", "4094"]),
    ("vlan", "pcp", ["8", "-1"], ["0", "7"]),
    ("vip", "vhid", ["0", "256"], ["1", "255", ""]),
    ("vip", "advbase", ["0", "255"], ["1", "254"]),
    ("vip", "advskew", ["255", "-5"], ["0", "254"]),
])
async def test_numbers_outside_the_firewalls_range_are_refused_in_the_preview(client, respx_mock, kind, field, bad, good):
    """T6: a VLAN tag of 4095 used to come back from the firewall as 502 UPSTREAM_REJECTED; now 422 with the field name,
    before the firewall is asked anything (ranges from Interfaces/Vlan.xml and Vip.xml)."""
    host_id = await _setup(client, respx_mock, f"fw-r-{kind}-{field}")
    base_fields = {"vlan": {"if": "vtnet1", "tag": "20"}, "vip": {"interface": "lan", "mode": "carp", "network": "192.0.2.1/24"}}[kind]
    for value in bad:
        resp = await _preview(client, host_id, kind=kind, action="add", fields={**base_fields, field: value})
        assert resp.status_code == 422, (field, value)
        assert resp.json()["detail"] == {"code": "NETWORK_FIELD_INVALID", "params": {"field": field}}
    for value in good:
        resp = await _preview(client, host_id, kind=kind, action="add", fields={**base_fields, field: value})
        assert resp.status_code == 200, (field, value, resp.text)


# ── 1.44 DNS strand: Kette A, WP-01 (F-DNS-1) ──────────────────────────────

def _forward_node(kind, **fields):
    """A row of Unbound's forward/DoT node as get_forward/get_dot answer it (type is a select field, the values as in the fixtures)."""
    base = {"enabled": "1", "domain": "", "server": "198.51.100.53", "port": "853", "verify": "", "forward_tcp_upstream": "0",
            "forward_first": "0", "description": ""}
    return {**base, **fields, "type": {"forward": {"value": "Forward", "selected": int(kind == "forward")},
                                       "dot": {"value": "DNS over TLS", "selected": int(kind == "dot")}}}


DOT_ADD = {"kind": "dns_dot", "action": "add", "fields": {
    "domain": "", "server": "198.51.100.53", "port": "853", "verify": "dns.example.test", "description": "DoT upstream"}}


@pytest.mark.asyncio
async def test_dns_dot_add_posts_to_add_dot_with_body_key_dot(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-f1")
    _backup(respx_mock)
    add = respx_mock.post(_url("/unbound/settings/add_dot")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dot1"}))
    wrong = respx_mock.post(url__regex=r".*/unbound/settings/(add|set)Forward.*").mock(return_value=httpx.Response(200, json={}))
    reconf = respx_mock.post(_url("/unbound/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/unbound/settings/get_dot/dot1", "dot", _forward_node("dot", **DOT_ADD["fields"]))
    plan = (await _preview(client, host_id, **DOT_ADD)).json()
    assert plan["can_execute"] is True and {c["field"] for c in plan["changes"]} >= {"server", "port", "verify"}
    done = await _execute(client, host_id, plan["token"], **DOT_ADD)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert _body(add.calls.last) == {"dot": DOT_ADD["fields"]}
    assert reconf.called and not wrong.called


def test_dns_forward_fields_have_no_type_and_no_verify():
    from app.services import network_change_service as svc
    assert "type" not in svc.FIELDS["dns_forward"] and "verify" not in svc.FIELDS["dns_forward"]
    assert "type" not in svc.FIELDS["dns_dot"] and "verify" in svc.FIELDS["dns_dot"]
    assert "type" not in svc.OBJECT_COLUMNS["dns_forward"] and "type" not in svc.OBJECT_COLUMNS["dns_dot"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,field", [("dns_forward", "type"), ("dns_forward", "verify"), ("dns_dot", "type")])
async def test_a_field_the_kind_does_not_have_is_refused_before_the_firewall(client, respx_mock, kind, field):
    host_id = await _setup(client, respx_mock, f"fw-f2-{kind}-{field}")
    resp = await _preview(client, host_id, kind=kind, action="add", fields={"server": "198.51.100.53", field: "dot"})
    assert resp.status_code == 422
    assert resp.json()["detail"] == {"code": "NETWORK_FIELD_INVALID", "params": {"field": field}}


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["set", "del"])
async def test_dns_forward_set_on_a_dot_row_is_not_found_and_nothing_is_written(client, respx_mock, action):
    host_id = await _setup(client, respx_mock, f"fw-f3-{action}")
    backup = _backup(respx_mock)
    _item(respx_mock, "/unbound/settings/getForward/dot1", "dot", _forward_node("dot", verify="dns.example.test"))
    writes = respx_mock.post(url__regex=r".*/unbound/(settings|service)/.*").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    change = {"kind": "dns_forward", "action": action, "uuid": "dot1", "fields": {"server": "198.51.100.54"} if action == "set" else {}}
    resp = await _preview(client, host_id, **change)
    assert resp.status_code == 404 and resp.json()["detail"]["code"] == "NETWORK_ITEM_NOT_FOUND"
    # a valid token for the same row cannot exist, so the execute path is refused the same way
    done = await _execute(client, host_id, "0" * 64, **change)
    assert done.status_code == 404
    assert not writes.called and not backup.called
    assert (await client.get(f"/api/hosts/{host_id}/network/item/dns_forward/dot1")).status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["set", "del"])
async def test_dns_dot_set_on_a_forward_row_is_not_found(client, respx_mock, action):
    host_id = await _setup(client, respx_mock, f"fw-f4-{action}")
    backup = _backup(respx_mock)
    _item(respx_mock, "/unbound/settings/get_dot/fwd1", "dot", _forward_node("forward", domain="internal", server="127.0.0.1"))
    writes = respx_mock.post(url__regex=r".*/unbound/(settings|service)/.*").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    change = {"kind": "dns_dot", "action": action, "uuid": "fwd1", "fields": {"server": "198.51.100.54"} if action == "set" else {}}
    resp = await _preview(client, host_id, **change)
    assert resp.status_code == 404 and resp.json()["detail"]["code"] == "NETWORK_ITEM_NOT_FOUND"
    assert not writes.called and not backup.called
    assert (await client.get(f"/api/hosts/{host_id}/network/item/dns_dot/fwd1")).status_code == 404


@pytest.mark.asyncio
async def test_a_row_of_the_matching_type_is_still_edited(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-f5")
    _item(respx_mock, "/unbound/settings/get_dot/dot1", "dot", _forward_node("dot", server="198.51.100.53", verify="dns.example.test"))
    _item(respx_mock, "/unbound/settings/getForward/fwd1", "dot", _forward_node("forward", domain="internal", server="127.0.0.1"))
    dot = (await _preview(client, host_id, kind="dns_dot", action="set", uuid="dot1", fields={"port": "8853"})).json()
    fwd = (await _preview(client, host_id, kind="dns_forward", action="set", uuid="fwd1", fields={"port": "5353"})).json()
    assert dot["changes"] == [{"field": "port", "before": "853", "after": "8853"}] and dot["can_execute"] is True
    assert fwd["changes"] == [{"field": "port", "before": "853", "after": "5353"}] and fwd["can_execute"] is True
    # the type is not part of what is shown, compared or sent
    assert all(c["field"] != "type" for c in dot["changes"] + fwd["changes"])


@pytest.mark.asyncio
async def test_dns_dot_list_reads_search_dot(client, respx_mock):
    from tests import opnsense_fixtures as fx
    host_id = await _setup(client, respx_mock, "fw-f6")
    search = respx_mock.get(_url("/unbound/settings/search_dot")).mock(return_value=httpx.Response(200, json=fx.load("unbound_search_dot")))
    body = (await client.get(f"/api/hosts/{host_id}/network/objects/dns_dot")).json()
    assert search.called and body["available"] is True
    assert body["columns"] == ["enabled", "domain", "server", "port", "verify", "description"]
    assert body["rows"] == [{"uuid": "00000000-0000-4000-8000-000000000801", "enabled": "1", "domain": "", "server": "198.51.100.53",
                             "port": "853", "verify": "dns.example.test", "description": "DoT upstream (derived row)"}]
    # an OPNsense without the DoT action answers 404: the list says "not available" instead of failing
    respx_mock.get(_url("/unbound/settings/search_dot")).mock(return_value=httpx.Response(404, json={}))
    assert (await client.get(f"/api/hosts/{host_id}/network/objects/dns_dot")).json()["available"] is False


@pytest.mark.asyncio
async def test_a_list_the_api_user_may_not_read_says_forbidden_instead_of_502(client, respx_mock):
    """Live 1.44: with a restricted API user (no "Services: Unbound") the forward and DoT lists of Network > DNS came back as 502, shown as
    "request failed". A 403 of the firewall is a missing privilege: the list says so, the page stays usable."""
    host_id = await _setup(client, respx_mock, "fw-f6b")
    for kind, path in (("dns_dot", "/unbound/settings/search_dot"), ("dns_forward", "/unbound/settings/searchForward")):
        respx_mock.get(_url(path)).mock(return_value=httpx.Response(403, json={"status": 403, "message": "Forbidden"}))
        resp = await client.get(f"/api/hosts/{host_id}/network/objects/{kind}")
        assert resp.status_code == 200, (kind, resp.text)
        assert resp.json()["available"] is False and resp.json()["reason"] == "forbidden" and resp.json()["rows"] == []
    # a broken answer is still an error, not "forbidden"
    respx_mock.get(_url("/unbound/settings/search_dot")).mock(return_value=httpx.Response(500, json={}))
    assert (await client.get(f"/api/hosts/{host_id}/network/objects/dns_dot")).status_code == 502


@pytest.mark.asyncio
async def test_dns_dot_form_is_read_from_get_dot(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-f7")
    tpl = respx_mock.get(_url("/unbound/settings/get_dot")).mock(return_value=httpx.Response(200, json={"dot": _forward_node("dot")}))
    body = (await client.get(f"/api/hosts/{host_id}/network/template/dns_dot")).json()
    assert tpl.called and "verify" in body and "type" not in body


@pytest.mark.asyncio
async def test_dns_dot_change_needs_hostname_dns_ack_like_forward(client, respx_mock):
    base = "https://fw-hostname3.lab.test"
    host_id = await _setup(client, respx_mock, "fw-f8", base=base)
    plan = (await _preview(client, host_id, **DOT_ADD)).json()
    assert [r["code"] for r in plan["risks"]] == ["hostname_dns"] and plan["requires_acknowledgement"] is True
    refused = await _execute(client, host_id, plan["token"], **DOT_ADD)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"
    from app.services import network_change_service as svc
    assert "dns_dot" in svc.DNS_KINDS


# ── 1.44 DNS strand: Kette A, WP-02 (F-DNS-2) ──────────────────────────────

DNS_ADDS = [
    ("dns_host", {"hostname": "host-a", "domain": "example.test", "rr": "A", "server": "192.0.2.10"}),
    ("dns_forward", {"domain": "internal", "server": "198.51.100.53"}),
    ("dns_dot", {"server": "198.51.100.53", "port": "853", "verify": "dns.example.test"}),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,fields", DNS_ADDS)
async def test_dns_preview_blocks_when_the_apply_right_is_missing(client, respx_mock, kind, fields):
    host_id = await _setup(client, respx_mock, f"fw-g1-{kind}")
    status = _unbound_status(respx_mock, status=403)
    plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
    assert status.called
    assert [b["code"] for b in plan["blocks"]] == ["dns_apply_right_missing"] and plan["can_execute"] is False
    assert plan["changes"], "the diff is still shown"


@pytest.mark.asyncio
async def test_dns_execute_with_missing_apply_right_writes_nothing(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-g2")
    backup = _backup(respx_mock)
    writes = respx_mock.post(url__regex=r".*/unbound/(settings|service)/.*").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "x"}))
    change = {"kind": "dns_host", "action": "add", "fields": DNS_ADDS[0][1]}
    ok_plan = (await _preview(client, host_id, **change)).json()
    assert ok_plan["blocks"] == []
    _unbound_status(respx_mock, status=403)
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["token"] == ok_plan["token"], "the right is not part of the token: the execute step must check it again itself"
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 409 and done.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED"
    assert "dns_apply_right_missing" in done.json()["detail"]["params"]["reasons"]
    assert not writes.called and not backup.called
    assert await _audit(host_id) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [200, 404, 500, "timeout"])
async def test_dns_preview_status_that_is_not_a_refusal_does_not_block(client, respx_mock, answer):
    host_id = await _setup(client, respx_mock, f"fw-g3-{answer}")
    if answer == "timeout":
        respx_mock.get(_url("/unbound/service/status")).mock(side_effect=httpx.ReadTimeout("slow"))
    else:
        _unbound_status(respx_mock, status=answer)
    plan = (await _preview(client, host_id, kind="dns_host", action="add", fields=DNS_ADDS[0][1])).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_non_dns_kinds_do_not_read_the_unbound_status(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-g4")
    status = _unbound_status(respx_mock, status=403)
    for kind, fields in (("vlan", {"if": "vtnet1", "tag": "20"}), ("dhcp_range", {"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20"})):
        plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
        assert "dns_apply_right_missing" not in [b["code"] for b in plan["blocks"]]
        if kind == "vlan":
            assert plan["ha_sync"] is None, "a kind that is no DNS kind reads no sync role of a DNS service at all"
    assert not status.called


# ── 1.44 DNS strand: Kette A, WP-03 (F-DNS-3) ──────────────────────────────

PAIR = {"a": "https://10.20.30.81", "b": "https://10.20.30.82"}


async def _pair(client, respx_mock, tag, *, a_answer="source", b_answer="receiver", a_target=None):
    """Two nodes of one cluster; `a` is the sync source of Unbound, `b` the receiver (answers can be overridden: a status int = refusal).
    The source syncs to the address of `b` (a_target: another address; P2-02/S-2 compares it with the addresses of the nodes)."""
    from tests import opnsense_fixtures as fx
    ids = {}
    for key, name in (("a", f"fw-{tag}1"), ("b", f"fw-{tag}2")):
        respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
        resp = await client.post("/api/hosts", json={"name": name, "base_url": PAIR[key], "api_key": "k", "api_secret": "s", "cluster_name": f"pair-{tag}"})
        ids[key] = resp.json()["id"]
        _mock(respx_mock, base=PAIR[key])
        _unbound_status(respx_mock, PAIR[key])
    for key, answer in (("a", a_answer), ("b", b_answer)):
        if isinstance(answer, int):
            reply = httpx.Response(answer, json={})
        else:
            body = fx.load(f"core_hasync_get_{answer}")
            if body["hasync"]["synchronizetoip"]:
                body["hasync"]["synchronizetoip"] = a_target or PAIR["b"].removeprefix("https://")
            reply = httpx.Response(200, json=body)
        respx_mock.get(f"{PAIR[key]}/api/core/hasync/get").mock(return_value=reply)
    return ids


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,fields", DNS_ADDS)
async def test_dns_change_on_the_sync_receiver_is_blocked(client, respx_mock, kind, fields):
    ids = await _pair(client, respx_mock, f"h1{kind}")
    plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
    assert [b["code"] for b in plan["blocks"]] == ["dns_ha_sync_target"] and plan["can_execute"] is False
    assert plan["blocks"][0]["params"] == {"source": f"fw-h1{kind}1"}
    assert plan["ha_sync"] == {"role": "receiver", "source_host": f"fw-h1{kind}1"}


@pytest.mark.asyncio
async def test_dns_execute_on_the_sync_receiver_writes_nothing(client, respx_mock):
    ids = await _pair(client, respx_mock, "h2")
    backup = _backup(respx_mock, PAIR["b"])
    writes = respx_mock.post(url__regex=r".*/unbound/(settings|service)/.*").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "x"}))
    change = {"kind": "dns_host", "action": "add", "fields": DNS_ADDS[0][1]}
    plan = (await _preview(client, ids["b"], **change)).json()
    done = await _execute(client, ids["b"], plan["token"], **change)
    assert done.status_code == 409 and done.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED"
    assert "dns_ha_sync_target" in done.json()["detail"]["params"]["reasons"]
    assert not writes.called and not backup.called


@pytest.mark.asyncio
async def test_dns_change_on_the_sync_source_is_not_blocked(client, respx_mock):
    ids = await _pair(client, respx_mock, "h3")
    plan = (await _preview(client, ids["a"], kind="dns_host", action="add", fields=DNS_ADDS[0][1])).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert plan["ha_sync"] == {"role": "source", "source_host": None}
    assert "cluster_synced_by_ha" in [w["code"] for w in plan["warnings"]] and "cluster_peers" not in [w["code"] for w in plan["warnings"]]      # RV18b F-3


@pytest.mark.asyncio
async def test_dns_change_on_a_pair_without_sync_is_as_before(client, respx_mock):
    ids = await _pair(client, respx_mock, "h4", a_answer="receiver", b_answer="receiver")
    plan = (await _preview(client, ids["b"], kind="dns_host", action="add", fields=DNS_ADDS[0][1])).json()
    assert plan["blocks"] == [] and plan["ha_sync"] == {"role": "none", "source_host": None}
    assert [w["code"] for w in plan["warnings"]] == ["cluster_peers_setting"]      # RV18b F-3: no VIPs and gateways sentence for DNS


@pytest.mark.asyncio
async def test_dns_change_with_an_unreadable_partner_warns_but_is_not_blocked(client, respx_mock):
    ids = await _pair(client, respx_mock, "h5", a_answer=403, b_answer="receiver")
    plan = (await _preview(client, ids["b"], kind="dns_host", action="add", fields=DNS_ADDS[0][1])).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert {"code": "dns_ha_sync_unknown", "params": {"hosts": "fw-h51"}} in plan["warnings"]
    assert plan["ha_sync"]["role"] == "unknown"


@pytest.mark.asyncio
async def test_dns_change_with_a_sync_target_that_is_no_node_warns_but_is_not_blocked(client, respx_mock):
    """P2-02/S-2: the source syncs to an address of none of the cluster's firewalls: whether `b` receives is unclear, so it is no block."""
    ids = await _pair(client, respx_mock, "h5b", a_target="192.0.2.250")
    plan = (await _preview(client, ids["b"], kind="dns_host", action="add", fields=DNS_ADDS[0][1])).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert {"code": "dns_ha_sync_target_unclear", "params": {"source": "fw-h5b1"}} in plan["warnings"]
    assert "dns_ha_sync_unknown" not in [w["code"] for w in plan["warnings"]]
    assert plan["ha_sync"]["role"] == "unknown" and "192.0.2.250" not in str(plan)         # the target address is never returned


@pytest.mark.asyncio
async def test_other_kinds_on_the_sync_receiver_are_not_blocked_and_read_no_ha_settings(client, respx_mock):
    ids = await _pair(client, respx_mock, "h6")
    hasync = respx_mock.get(f"{PAIR['b']}/api/core/hasync/get").mock(return_value=httpx.Response(200, json={}))
    plan = (await _preview(client, ids["b"], **VLAN_ADD)).json()
    assert plan["blocks"] == [] and plan["ha_sync"] is None and not hasync.called


@pytest.mark.asyncio
async def test_the_sync_password_never_reaches_the_preview_or_the_audit_log(client, respx_mock):
    from tests import opnsense_fixtures as fx
    secret = "SYNC-PASSWORD-DO-NOT-LEAK"
    ids = await _pair(client, respx_mock, "h7")
    answer = fx.load("core_hasync_get_source")
    answer["hasync"]["synchronizetoip"] = PAIR["b"].removeprefix("https://")
    answer["hasync"]["password"] = secret
    respx_mock.get(f"{PAIR['a']}/api/core/hasync/get").mock(return_value=httpx.Response(200, json=answer))
    _backup(respx_mock, PAIR["a"])
    respx_mock.post(url__regex=r".*/unbound/settings/(add_host_override|addHostOverride)").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "o1"}))
    respx_mock.post(_url("/unbound/service/reconfigure", PAIR["a"])).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/unbound/settings/get_host_override/o1", "host", {"hostname": "host-a", "domain": "example.test", "server": "192.0.2.10"}, base=PAIR["a"])
    change = {"kind": "dns_host", "action": "add", "fields": DNS_ADDS[0][1]}
    resp = await _preview(client, ids["a"], **change)
    assert secret not in resp.text
    done = await _execute(client, ids["a"], resp.json()["token"], **change)
    assert done.status_code == 200 and secret not in done.text
    assert secret not in json.dumps([e.details for e in await _audit(ids["a"])])


# ── 1.44 DNS strand: Kette A, WP-04 (F-DNS-4: TXT, TTL, alias names) ───────

@pytest.mark.asyncio
async def test_dns_host_txt_sends_txtdata(client, respx_mock):
    from tests import opnsense_fixtures as fx
    host_id = await _setup(client, respx_mock, "fw-i1")
    _backup(respx_mock)
    row = fx.load("unbound_search_host_override")["rows"][1]       # a TXT override with text and a TTL
    fields = {"hostname": row["hostname"], "domain": row["domain"], "rr": "TXT", "txtdata": row["txtdata"], "ttl": row["ttl"]}
    add = respx_mock.post(url__regex=r".*/unbound/settings/(add_host_override|addHostOverride)").mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "t1"}))
    respx_mock.post(_url("/unbound/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/unbound/settings/get_host_override/t1", "host", {
        **fields, "enabled": "1", "rr": {"TXT": {"value": "TXT (text)", "selected": 1}, "A": {"value": "A", "selected": 0}}})
    change = {"kind": "dns_host", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    assert {c["field"] for c in plan["changes"]} == {"hostname", "domain", "rr", "txtdata", "ttl"}
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert _body(add.calls.last) == {"host": {"hostname": "host-c", "domain": "example.test", "rr": "TXT", "txtdata": "v=spf1 -all", "ttl": "300"}}


@pytest.mark.asyncio
@pytest.mark.parametrize("ttl,ok", [("300", True), ("0", True), ("", True), ("3600", True), ("5m", False), ("-1", False), ("1.5", False),
                                    ("١٢٣", False), ("300 ", True), (" 3 0", False)])
async def test_dns_host_ttl_must_be_digits(client, respx_mock, ttl, ok):
    host_id = await _setup(client, respx_mock, "fw-i2")
    resp = await _preview(client, host_id, kind="dns_host", action="add", fields={"hostname": "host-a", "domain": "example.test", "rr": "A", "server": "192.0.2.10", "ttl": ttl})
    if ok:
        assert resp.status_code == 200, resp.text
    else:
        assert resp.status_code == 422 and resp.json()["detail"] == {"code": "NETWORK_FIELD_INVALID", "params": {"field": "ttl"}}


@pytest.mark.asyncio
async def test_ttl_and_txtdata_belong_to_the_host_override_only(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-i3")
    for kind in ("dns_forward", "dns_dot"):
        for field in ("ttl", "txtdata"):
            resp = await _preview(client, host_id, kind=kind, action="add", fields={"server": "198.51.100.53", field: "1"})
            assert resp.status_code == 422, (kind, field)


def _override_rows(respx_mock, rows, base=MGMT):
    respx_mock.get(_url("/unbound/settings/search_host_override/", base)).mock(return_value=httpx.Response(200, json={"rows": rows}))


@pytest.mark.asyncio
async def test_deleting_an_override_warns_about_its_aliases(client, respx_mock):
    from tests import opnsense_fixtures as fx
    host_id = await _setup(client, respx_mock, "fw-i4")
    rows = fx.load("unbound_search_host_override")["rows"]
    _override_rows(respx_mock, rows)
    _item(respx_mock, "/unbound/settings/get_host_override/00000000-0000-4000-8000-000000000701", "host",
          {"hostname": "host-a", "domain": "example.test", "server": "192.0.2.10", "rr": {"A": {"selected": 1}}})
    plan = (await _preview(client, host_id, kind="dns_host", action="del", uuid="00000000-0000-4000-8000-000000000701", fields={})).json()
    assert {"code": "dns_host_aliases_deleted", "params": {"count": 1}} in plan["warnings"]
    assert plan["can_execute"] is True and plan["requires_acknowledgement"] is False, "a notice, not a block and no extra confirmation"


@pytest.mark.asyncio
async def test_deleting_an_override_without_aliases_has_no_alias_warning(client, respx_mock):
    from tests import opnsense_fixtures as fx
    host_id = await _setup(client, respx_mock, "fw-i5")
    _override_rows(respx_mock, fx.load("unbound_search_host_override")["rows"])
    _item(respx_mock, "/unbound/settings/get_host_override/00000000-0000-4000-8000-000000000703", "host",
          {"hostname": "host-c", "domain": "example.test", "rr": {"TXT": {"selected": 1}}, "txtdata": "v=spf1 -all"})
    plan = (await _preview(client, host_id, kind="dns_host", action="del", uuid="00000000-0000-4000-8000-000000000703", fields={})).json()
    assert "dns_host_aliases_deleted" not in [w["code"] for w in plan["warnings"]]


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["row missing", "search refused", "search broken"])
async def test_the_alias_warning_needs_the_row_and_never_fails_the_preview(client, respx_mock, case):
    from tests import opnsense_fixtures as fx
    host_id = await _setup(client, respx_mock, "fw-i6")
    if case == "row missing":
        _override_rows(respx_mock, [r for r in fx.load("unbound_search_host_override")["rows"] if r["hostname"] != "host-a"])
    else:
        respx_mock.get(_url("/unbound/settings/search_host_override/")).mock(return_value=httpx.Response(403 if case == "search refused" else 200, json={} if case == "search refused" else ["x"]))
        respx_mock.get(_url("/unbound/settings/searchHostOverride")).mock(return_value=httpx.Response(403, json={}))
    _item(respx_mock, "/unbound/settings/get_host_override/00000000-0000-4000-8000-000000000701", "host",
          {"hostname": "host-a", "domain": "example.test", "server": "192.0.2.10", "rr": {"A": {"selected": 1}}})
    resp = await _preview(client, host_id, kind="dns_host", action="del", uuid="00000000-0000-4000-8000-000000000701", fields={})
    assert resp.status_code == 200 and "dns_host_aliases_deleted" not in [w["code"] for w in resp.json()["warnings"]]


@pytest.mark.asyncio
async def test_other_changes_do_not_read_the_override_list_for_aliases(client, respx_mock):
    from tests import opnsense_fixtures as fx
    host_id = await _setup(client, respx_mock, "fw-i7")
    listing = respx_mock.get(_url("/unbound/settings/search_host_override/")).mock(return_value=httpx.Response(200, json=fx.load("unbound_search_host_override")))
    _item(respx_mock, "/unbound/settings/get_host_override/00000000-0000-4000-8000-000000000701", "host",
          {"hostname": "host-a", "domain": "example.test", "server": "192.0.2.10", "rr": {"A": {"selected": 1}}})
    await _preview(client, host_id, kind="dns_host", action="set", uuid="00000000-0000-4000-8000-000000000701", fields={"server": "192.0.2.11"})
    await _preview(client, host_id, kind="dns_host", action="add", fields={"hostname": "x", "domain": "example.test", "rr": "A", "server": "192.0.2.12"})
    # `_mock` reads the same list once per preview for the page inventory; the alias lookup would be one more call than that. The preview of an ADD reads it once more
    # to see whether the entry exists already (RV29): 2 + 1.
    assert listing.call_count == 3


# ── 1.44 DHCP strand: Kette A, WP-05 (Kea checks before the preview: S1, S6) ──

def _no_write(respx_mock):
    return not [c for c in respx_mock.calls if c.request.method == "POST"]


def _kea_reservation(**fields):
    return {"kind": "kea_reservation", "action": "add", "fields": {
        "subnet": "s1", "ip_address": "192.168.77.121", "hw_address": "00:00:5e:00:53:01", "description": "printer", **fields}}


async def _kea_code(client, host_id, **change):
    resp = await _preview(client, host_id, **change)
    return resp.status_code, (resp.json()["detail"] if resp.status_code != 200 else None)


@pytest.mark.asyncio
async def test_kea_reservation_with_mac_and_client_id_is_422_and_nothing_is_written(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k1")
    status, detail = await _kea_code(client, host_id, **_kea_reservation(client_id="01:00:00:5e:00:53:01"))
    assert status == 422 and detail == {"code": "KEA_MAC_OR_CLIENT_ID", "params": {}}
    assert _no_write(respx_mock)


@pytest.mark.asyncio
async def test_kea_reservation_with_neither_is_422(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k2")
    status, detail = await _kea_code(client, host_id, **_kea_reservation(hw_address=""))
    assert status == 422 and detail["code"] == "KEA_MAC_OR_CLIENT_ID"
    only_id = await _preview(client, host_id, **_kea_reservation(hw_address="", client_id="01:00:00:5e:00:53:01"))
    only_mac = await _preview(client, host_id, **_kea_reservation())
    assert only_id.status_code == 200 and only_mac.status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("ip,inside", [("192.168.77.120", True), ("192.168.77.1", True), ("192.168.77.255", True), ("192.168.77.0", True),
                                       (str(ipaddress.ip_address("192.168.77.255") + 1), False), (str(ipaddress.ip_address("192.168.77.0") - 1), False), ("10.9.9.9", False), ("2001:db8::1", False)])
async def test_kea_reservation_outside_its_subnet_is_422(client, respx_mock, ip, inside):
    host_id = await _setup(client, respx_mock, "fw-k3")
    resp = await _preview(client, host_id, **_kea_reservation(ip_address=ip))
    if inside:
        assert resp.status_code == 200, resp.text
    else:
        assert resp.status_code == 422
        assert resp.json()["detail"] == {"code": "KEA_IP_OUTSIDE_SUBNET", "params": {"ip": ip, "subnet": "192.168.77.0/24"}}
    assert _no_write(respx_mock)


@pytest.mark.asyncio
async def test_kea_reservation_in_a_subnet_the_inventory_does_not_know_gets_no_verdict(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k4")
    resp = await _preview(client, host_id, **_kea_reservation(subnet="no-such-subnet", ip_address="10.9.9.9"))
    assert resp.status_code == 200, "the firewall decides what it does not show us"


KEA_POOLS = [
    ("192.0.2.100-192.0.2.200", True), ("192.0.2.100-192.0.2.255", True),       # a pool that ends on the last address is inside
    ("192.0.2.0-192.0.2.255", True), ("192.0.2.100-192.0.3.5", False), ("192.0.1.255-192.0.2.5", False),
    ("192.0.2.0/25", True), ("192.0.2.0/24", True), ("192.0.2.0/23", False), ("198.51.100.10-198.51.100.20", False),
    ("192.0.2.10-192.0.2.20, 192.0.2.30-192.0.2.40", True), ("192.0.2.10-192.0.2.20,198.51.100.5-198.51.100.9", False),
    ("192.0.2.10-2001:db8::1", False), ("2001:db8::/32", False), ("not-a-pool", True), ("", True),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("pools,ok", KEA_POOLS)
async def test_kea_pool_outside_subnet_is_422(client, respx_mock, pools, ok):
    host_id = await _setup(client, respx_mock, "fw-k5")
    change = {"kind": "kea_subnet", "action": "add", "fields": {"subnet": "192.0.2.0/24", "pools": pools, "description": "lab"}}
    resp = await _preview(client, host_id, **change)
    if ok:
        assert resp.status_code == 200, resp.text
    else:
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "KEA_POOL_OUTSIDE_SUBNET"
        assert resp.json()["detail"]["params"]["subnet"] == "192.0.2.0/24"
    assert _no_write(respx_mock)


@pytest.mark.asyncio
async def test_kea_reservation_without_an_address_is_422_the_firewall_refuses_it(client, respx_mock):
    """Live 1.44 (LBC-4): OPNsense 26.7.10 answers a Kea reservation without an address with "Address not in specified subnet"."""
    host_id = await _setup(client, respx_mock, "fw-k2b")
    for blank in ("", "   "):
        status, detail = await _kea_code(client, host_id, **_kea_reservation(ip_address=blank))
        assert status == 422 and detail == {"code": "KEA_IP_REQUIRED", "params": {}}
    no_key = _kea_reservation()
    del no_key["fields"]["ip_address"]
    assert (await _kea_code(client, host_id, **no_key))[1]["code"] == "KEA_IP_REQUIRED"
    assert _no_write(respx_mock)
    # an edit is judged only when it touches the address: a description edit of an old reservation without one is not stopped
    _item(respx_mock, "/kea/dhcpv4/getReservation/k9", "reservation", {
        "subnet": {"s1": {"value": "192.168.77.0/24", "selected": 1}}, "ip_address": "", "hw_address": "00:00:5e:00:53:01", "description": "old"})
    edit = lambda **f: _preview(client, host_id, kind="kea_reservation", action="set", uuid="k9", fields=f)
    assert (await edit(description="renamed")).status_code == 200
    assert (await edit(ip_address="")).json()["detail"]["code"] == "KEA_IP_REQUIRED"
    assert (await edit(ip_address="192.168.77.130")).status_code == 200


@pytest.mark.asyncio
async def test_kea_pool_error_names_the_pool_that_is_outside(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k6")
    change = {"kind": "kea_subnet", "action": "add", "fields": {"subnet": "192.0.2.0/24", "pools": "192.0.2.10-192.0.2.20, 198.51.100.5-198.51.100.9"}}
    detail = (await _preview(client, host_id, **change)).json()["detail"]
    assert detail["params"] == {"pool": "198.51.100.5-198.51.100.9", "subnet": "192.0.2.0/24"}


@pytest.mark.asyncio
async def test_kea_del_is_not_validated(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k7")
    _item(respx_mock, "/kea/dhcpv4/getReservation/k9", "reservation", {
        "subnet": {"s1": {"value": "192.168.77.0/24", "selected": 1}}, "ip_address": "10.9.9.9",
        "hw_address": "00:00:5e:00:53:01", "client_id": "01:00:00:5e:00:53:01"})
    _item(respx_mock, "/kea/dhcpv4/getSubnet/k8", "subnet4", {"subnet": "192.0.2.0/24", "pools": "198.51.100.5-198.51.100.9"})
    for kind, uuid in (("kea_reservation", "k9"), ("kea_subnet", "k8")):
        resp = await _preview(client, host_id, kind=kind, action="del", uuid=uuid, fields={})
        assert resp.status_code == 200 and resp.json()["can_execute"] is True


@pytest.mark.asyncio
async def test_kea_edit_checks_what_the_edit_touches_and_leaves_the_rest_alone(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k8")
    # an old reservation that is already wrong (both identifiers, address outside the subnet)
    _item(respx_mock, "/kea/dhcpv4/getReservation/k9", "reservation", {
        "subnet": {"s1": {"value": "192.168.77.0/24", "selected": 1}}, "ip_address": "10.9.9.9", "description": "old",
        "hw_address": "00:00:5e:00:53:01", "client_id": "01:00:00:5e:00:53:01"})
    edit = lambda **f: _preview(client, host_id, kind="kea_reservation", action="set", uuid="k9", fields=f)
    assert (await edit(description="renamed")).status_code == 200, "a description edit is not blocked by an old fault"
    assert (await edit(hostname="printer")).status_code == 200
    assert (await edit(hw_address="00:00:5e:00:53:02")).json()["detail"]["code"] == "KEA_MAC_OR_CLIENT_ID"
    assert (await edit(client_id="")).status_code == 200, "clearing one identifier fixes that fault; the address was not touched"
    fixed = await edit(client_id="", ip_address="192.168.77.130")
    assert fixed.status_code == 200, fixed.text
    assert (await edit(ip_address="10.9.9.8", client_id="")).json()["detail"]["code"] == "KEA_IP_OUTSIDE_SUBNET"


def test_validate_kea_is_pure_and_ignores_other_kinds():
    from types import SimpleNamespace
    from app.services.network_change_service import validate_kea
    net = SimpleNamespace(kea_subnets=[SimpleNamespace(uuid="s1", subnet="192.0.2.0/24")])
    validate_kea("dhcp_host", "add", {"hwaddr": "x", "client_id": "y", "ip": "10.9.9.9"}, net)
    validate_kea("vlan", "add", {}, net)
    validate_kea("kea_reservation", "del", {"hw_address": "a", "client_id": "b"}, net)
    validate_kea("kea_reservation", "add", {"subnet": "s1", "ip_address": "192.0.2.5", "hw_address": "00:00:5e:00:53:01"}, net)


# ── 1.44 DHCP strand: Kette A, WP-06 (Kea "collect options automatically": S2) ──

def _warning_codes(plan):
    return [w["code"] for w in plan["warnings"]]


def _kea_subnet_change(action="add", uuid=None, **fields):
    base = {"subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.150"} if action == "add" else {}
    return {"kind": "kea_subnet", "action": action, "uuid": uuid, "fields": {**base, **fields}}


def _kea_subnet_node(respx_mock, uuid="sa1", **fields):
    _item(respx_mock, f"/kea/dhcpv4/getSubnet/{uuid}", "subnet4", {"subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.150", **fields})


@pytest.mark.asyncio
async def test_autocollect_with_option_values_is_blocked(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-l1")
    plan = (await _preview(client, host_id, **_kea_subnet_change(
        option_data_autocollect="1", **{"option_data.routers": "192.0.2.1", "option_data.ntp_servers": "192.0.2.2", "option_data.domain_name_servers": ""}))).json()
    assert plan["blocks"] == [{"code": "kea_autocollect_overrides", "params": {"fields": "option_data.routers, option_data.ntp_servers"}}]
    assert plan["can_execute"] is False and "kea_autocollect" not in _warning_codes(plan)


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["option_data.routers", "option_data.domain_name_servers", "option_data.ntp_servers"])
async def test_every_option_field_the_firewall_overwrites_blocks(client, respx_mock, field):
    host_id = await _setup(client, respx_mock, "fw-l1a")
    plan = (await _preview(client, host_id, **_kea_subnet_change(option_data_autocollect="1", **{field: "example.test"}))).json()
    assert plan["blocks"] == [{"code": "kea_autocollect_overrides", "params": {"fields": field}}]


@pytest.mark.asyncio
async def test_the_domain_name_is_not_blocked_with_autocollect(client, respx_mock):
    """Live 1.44 (KeaDhcpv4::setNodes, 26.7.10): the firewall resets routers, DNS and NTP servers, never the domain name."""
    host_id = await _setup(client, respx_mock, "fw-l1c")
    plan = (await _preview(client, host_id, **_kea_subnet_change(option_data_autocollect="1", **{"option_data.domain_name": "lab.example.test"}))).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True and "kea_autocollect" in _warning_codes(plan)


@pytest.mark.asyncio
async def test_a_new_subnet_without_the_autocollect_switch_gets_the_firewalls_default_and_blocks_option_values(client, respx_mock):
    """Live 1.44: OPNsense 26.7.10 creates a Kea subnet with "collect options automatically" ON when the change does not name it, so a gateway
    sent with it is reset at the next save of the Kea settings. The preview reads the default from the firewall's blank form."""
    host_id = await _setup(client, respx_mock, "fw-l1d")
    plan = (await _preview(client, host_id, **_kea_subnet_change(**{"option_data.routers": "192.0.2.254"}))).json()
    assert plan["blocks"] == [{"code": "kea_autocollect_overrides", "params": {"fields": "option_data.routers"}}] and plan["can_execute"] is False
    # without option values only the notice
    quiet = (await _preview(client, host_id, **_kea_subnet_change())).json()
    assert quiet["blocks"] == [] and "kea_autocollect" in _warning_codes(quiet)
    # a form that switches it off by default, or one that cannot be read, judges the change as it is
    respx_mock.get(_url("/kea/dhcpv4/getSubnet")).mock(return_value=httpx.Response(200, json={"subnet4": {"option_data_autocollect": "0"}}))
    off = (await _preview(client, host_id, **_kea_subnet_change(**{"option_data.routers": "192.0.2.254"}))).json()
    assert off["blocks"] == [] and "kea_autocollect" not in _warning_codes(off)
    respx_mock.get(_url("/kea/dhcpv4/getSubnet")).mock(return_value=httpx.Response(404, json={}))
    unknown = (await _preview(client, host_id, **_kea_subnet_change(**{"option_data.routers": "192.0.2.254"}))).json()
    assert unknown["blocks"] == []
    # an explicit switch wins over the default and needs no read of the form
    form = respx_mock.get(_url("/kea/dhcpv4/getSubnet")).mock(return_value=httpx.Response(200, json={"subnet4": {"option_data_autocollect": "1"}}))
    reads = form.call_count
    explicit = (await _preview(client, host_id, **_kea_subnet_change(option_data_autocollect="0", **{"option_data.routers": "192.0.2.254"}))).json()
    assert explicit["blocks"] == [] and form.call_count == reads


@pytest.mark.asyncio
async def test_autocollect_with_option_values_is_blocked_on_execute_too(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-l1b")
    backup = _backup(respx_mock)
    change = _kea_subnet_change(option_data_autocollect="1", **{"option_data.domain_name_servers": "192.0.2.53"})
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 409 and "kea_autocollect_overrides" in done.json()["detail"]["params"]["reasons"]
    assert _no_write(respx_mock) and not backup.called


@pytest.mark.asyncio
async def test_autocollect_without_option_values_only_warns(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-l2")
    plan = (await _preview(client, host_id, **_kea_subnet_change(option_data_autocollect="1"))).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert "kea_autocollect" in _warning_codes(plan)
    assert plan["requires_acknowledgement"] is False


@pytest.mark.asyncio
async def test_switching_autocollect_off_and_setting_routers_in_one_change_is_allowed(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-l3")
    _kea_subnet_node(respx_mock, option_data_autocollect="1")
    plan = (await _preview(client, host_id, **_kea_subnet_change("set", "sa1", option_data_autocollect="0", **{"option_data.routers": "192.0.2.1"}))).json()
    assert plan["blocks"] == [] and "kea_autocollect" not in _warning_codes(plan) and plan["can_execute"] is True
    assert {c["field"] for c in plan["changes"]} == {"option_data_autocollect", "option_data.routers"}
    # with the switch off from the start the values are plain values
    plain = (await _preview(client, host_id, **_kea_subnet_change(option_data_autocollect="0", **{"option_data.routers": "192.0.2.1"}))).json()
    assert plain["blocks"] == [] and "kea_autocollect" not in _warning_codes(plain)


@pytest.mark.asyncio
async def test_a_subnet_that_already_collects_blocks_new_values_but_only_warns_for_other_edits(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-l4")
    _kea_subnet_node(respx_mock, option_data_autocollect="1", **{"option_data": {"routers": "192.0.2.1"}}, description="old")
    values = (await _preview(client, host_id, **_kea_subnet_change("set", "sa1", **{"option_data.routers": "192.0.2.9"}))).json()
    assert [b["code"] for b in values["blocks"]] == ["kea_autocollect_overrides"]
    other = (await _preview(client, host_id, **_kea_subnet_change("set", "sa1", description="new"))).json()
    assert other["blocks"] == [], "the value the firewall collected is not the user's"
    assert "kea_autocollect" in _warning_codes(other) and other["can_execute"] is True


@pytest.mark.asyncio
async def test_autocollect_is_sent_and_read_back_like_any_other_field(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-l5")
    _backup(respx_mock)
    add = respx_mock.post(_url("/kea/dhcpv4/addSubnet")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "sn5"}))
    respx_mock.post(_url("/kea/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _kea_subnet_node(respx_mock, "sn5", option_data_autocollect="1")
    change = _kea_subnet_change(option_data_autocollect="1")
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert _body(add.calls.last)["subnet4"]["option_data_autocollect"] == "1"


@pytest.mark.asyncio
async def test_other_kinds_and_deletes_are_not_checked_for_autocollect(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-l6")
    _kea_subnet_node(respx_mock, option_data_autocollect="1")
    plan = (await _preview(client, host_id, kind="kea_subnet", action="del", uuid="sa1", fields={})).json()
    assert plan["blocks"] == [] and "kea_autocollect" not in _warning_codes(plan)


# ── 1.44 DHCP strand: Kette A, WP-07 (restart notice on every DHCP change: S4) ──

DHCP_CHANGES = [
    ("dhcp_host", "dnsmasq", {"host": "host-a", "domain": "example.test", "ip": "192.0.2.50", "hwaddr": "00:00:5e:00:53:01"}),
    ("dhcp_range", "dnsmasq", {"interface": "lan", "start_addr": "192.0.2.100", "end_addr": "192.0.2.150"}),
    ("kea_subnet", "kea", {"subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.150"}),
    ("kea_reservation", "kea", {"subnet": "s1", "ip_address": "192.168.77.121", "hw_address": "00:00:5e:00:53:01"}),
    # P2-14: own options and network boot restart the service as well
    ("kea_option", "kea", {"code": "60", "encoding": "string", "data": "PXEClient", "description": "vendor class test"}),
    ("dnsmasq_option", "dnsmasq", {"type": "set", "option": "6", "value": "192.0.2.53", "description": "dns test"}),
    ("dnsmasq_boot", "dnsmasq", {"interface": "lan", "filename": "pxelinux.0"}),
    ("dnsmasq_tag", "dnsmasq", {"tag": "newtag"}),
]


def test_the_dhcp_kinds_are_the_ones_that_restart_a_service():
    from app.services import network_change_service as svc
    # kea_settings (P2-15) has no add, so it is not in the table of adds; kea_peer (1.45 K1) is tested in test_kea_ha_guard.py, kea_ctrl_agent (1.46 K5) in test_kea_ctrl_agent.py, kea_ddns and kea_subnet_ddns (1.46 V2a) in test_kea_ddns.py
    assert dict(svc.DHCP_KINDS) == {**{kind: service for kind, service, _ in DHCP_CHANGES}, "kea_settings": "kea", "kea_peer": "kea", "kea_ctrl_agent": "kea", "kea_ddns": "kea", "kea_subnet_ddns": "kea",
                                       "dhcrelay_relay": "dhcrelay", "dhcrelay_dest": "dhcrelay"}      # 1.46 V3a: tested in test_dhcrelay_write.py


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,service,fields", DHCP_CHANGES)
async def test_every_dhcp_kind_warns_about_the_restart(client, respx_mock, kind, service, fields):
    host_id = await _setup(client, respx_mock, f"fw-m1-{kind}")
    plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
    assert {"code": "dhcp_service_restart", "params": {"service": service}} in plan["warnings"]
    assert ("dhcp_dnsmasq_reloads_dns_and_filter" in _warning_codes(plan)) is (service == "dnsmasq")
    assert plan["can_execute"] is True and plan["blocks"] == []


# ── live 1.44 (LBC-1, LBC-7): Kea and dnsmasq share UDP port 67; a hand-written Kea configuration ignores every object ──

DNSMASQ_RANGE = DHCP_CHANGES[1][2]


@pytest.mark.asyncio
async def test_a_dnsmasq_range_is_blocked_while_kea_is_switched_on(client, respx_mock, opnexus_seen):
    """dnsmasq binds *:67, Kea its interface address:67: the range would leave dnsmasq without a socket (live: `FAILED to start up`), and the change
    was reported as verified. Blocked regardless of the interface (strictbind is not exposed by the inventory)."""
    host_id = await _setup(client, respx_mock, "fw-l1a")
    opnexus_seen["kea_on"] = True
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert plan["blocks"] == [{"code": "dnsmasq_blocked_by_kea", "params": {}}] and plan["can_execute"] is False
    assert _no_write(respx_mock)
    refused = await _execute(client, host_id, plan["token"], kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)
    assert refused.status_code == 409 and "dnsmasq_blocked_by_kea" in refused.json()["detail"]["params"]["reasons"] and _no_write(respx_mock)


@pytest.mark.asyncio
async def test_a_dnsmasq_range_is_blocked_while_isc_runs_on_any_interface(client, respx_mock, opnexus_seen):
    """Live 1.44 (LD-1): ISC dhcpd holds *:67 on every address, whatever interface it serves, so dnsmasq `failed to bind DHCP server socket` for a range on
    another interface; with a DNS dnsmasq the DNS went down with it."""
    host_id = await _setup(client, respx_mock, "fw-l1isc")
    opnexus_seen["isc_on"] = True
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert plan["blocks"] == [{"code": "dnsmasq_blocked_by_isc", "params": {}}] and plan["can_execute"] is False
    assert _no_write(respx_mock)
    refused = await _execute(client, host_id, plan["token"], kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)
    assert refused.status_code == 409 and "dnsmasq_blocked_by_isc" in refused.json()["detail"]["params"]["reasons"] and _no_write(respx_mock)
    opnexus_seen["kea_on"] = True
    both = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert [b["code"] for b in both["blocks"]] == ["dnsmasq_blocked_by_kea", "dnsmasq_blocked_by_isc"]
    opnexus_seen["kea_on"] = False
    opnexus_seen["isc_on"] = False
    free = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert free["blocks"] == [] and free["risks"] == []
    opnexus_seen["isc_on"] = True
    _item(respx_mock, "/dnsmasq/settings/getRange/r1", "range", {"interface": {"lan": {"selected": 1}}, "start_addr": "192.0.2.100", "end_addr": "192.0.2.150"})
    for action, fields in (("set", {"end_addr": "192.0.2.160"}), ("del", {})):
        again = (await _preview(client, host_id, kind="dhcp_range", action=action, uuid="r1", fields=fields)).json()
        assert again["blocks"] == [], f"{action}: only a new range binds a socket"
    host = (await _preview(client, host_id, kind="dhcp_host", action="add", fields=DHCP_CHANGES[0][2])).json()
    assert host["blocks"] == [], "a host entry binds no socket"


@pytest.mark.asyncio
async def test_a_dnsmasq_range_with_an_isc_that_is_stopped_but_set_up_is_a_risk_to_confirm(client, respx_mock, opnexus_seen):
    """G4 fix (A M-3): a dhcpd that is stopped (by hand, crashed) but enabled in its configuration binds UDP *:67 on every address when it starts again."""
    host_id = await _setup(client, respx_mock, "fw-g4m3")
    opnexus_seen["isc_idle"] = ["lan", "opt1"]
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert plan["blocks"] == [] and plan["requires_acknowledgement"] is True
    assert [(r["code"], r["params"]) for r in plan["risks"]] == [("dhcp_isc_configured_inactive", {"service": "dnsmasq", "interfaces": "lan, opt1"})]
    opnexus_seen["isc_idle"] = None             # the set-up cannot be read: it may be enabled
    assert [r["code"] for r in (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()["risks"]] == ["dhcp_isc_state_unknown"]
    opnexus_seen["isc_idle"] = []               # stopped and set up nowhere: nothing to say
    free = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert free["risks"] == [] and free["blocks"] == []
    opnexus_seen["isc_idle"] = ["lan"]
    opnexus_seen["isc_on"] = True               # running: the block says it, no second statement
    running = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert [b["code"] for b in running["blocks"]] == ["dnsmasq_blocked_by_isc"] and running["risks"] == []
    _item(respx_mock, "/dnsmasq/settings/getRange/r1", "range", {"interface": {"lan": {"selected": 1}}, "start_addr": "192.0.2.100", "end_addr": "192.0.2.150"})
    opnexus_seen["isc_on"] = False
    assert (await _preview(client, host_id, kind="dhcp_range", action="set", uuid="r1", fields={"end_addr": "192.0.2.160"})).json()["risks"] == [], "only a new range is judged"


@pytest.mark.asyncio
async def test_the_real_isc_idle_read_asks_the_configuration_only_for_an_installed_stopped_isc(monkeypatch):
    from types import SimpleNamespace
    from app.schemas.dhcp import DhcpServices, DhcpServiceState
    from app.services import dhcp_service, isc_source
    from tests.test_kea_settings import _isc
    host = SimpleNamespace(id="h-idle", name="fw-idle")
    asked = []
    states = {"isc": DhcpServiceState(installed=True, enabled=False, running=False)}

    async def detect(host, *, fresh=False):
        off = DhcpServiceState(installed=True, enabled=False, running=False)
        return DhcpServices(backend="none", dnsmasq=off, kea=off, isc=states["isc"])

    config = {"value": (_isc("lan", "opt1"), "ok")}

    async def live(host, **kw):
        asked.append(1)
        return config["value"]

    monkeypatch.setattr(dhcp_service, "detect", detect)
    monkeypatch.setattr(isc_source, "live", live)
    assert await REAL_ISC_IDLE(host) == ["lan", "opt1"] and len(asked) == 1
    config["value"] = (None, "unavailable")
    assert await REAL_ISC_IDLE(host) is None
    config["value"] = (_isc(), "ok")
    assert await REAL_ISC_IDLE(host) == []
    asked.clear()
    for state in (DhcpServiceState(installed=False, enabled=False, running=False), DhcpServiceState(installed=True, enabled=True, running=True),
                  DhcpServiceState(installed=None, enabled=None, running=None)):
        states["isc"] = state
        assert await REAL_ISC_IDLE(host) == [] and asked == [], "not installed, running or unknown: the configuration is not asked"


@pytest.mark.asyncio
async def test_a_stopped_isc_whose_only_checkbox_sits_on_a_switched_off_interface_is_no_risk_but_a_switched_on_one_still_is(monkeypatch):
    """H5 (c): ISC has no global switch, only the checkbox per interface, and the checkbox of an interface that is itself switched off does nothing (dhcpd.inc
    serves the interfaces the firewall lists as configured). So "stopped and set up nowhere" must not name that interface; one that is on still counts."""
    from types import SimpleNamespace
    from app.schemas.dhcp import DhcpServices, DhcpServiceState
    from app.services import dhcp_service, isc_dhcp_config, isc_source
    host = SimpleNamespace(id="h-idle-off", name="fw-idle-off")
    off = DhcpServiceState(installed=True, enabled=False, running=False)

    async def detect(host, *, fresh=False):
        return DhcpServices(backend="none", dnsmasq=off, kea=off, isc=off)

    def xml(*, opt1_on: bool):
        nets = f"<lan><enable>1</enable><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><opt1>{'<enable>1</enable>' if opt1_on else ''}<ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></opt1>"
        return isc_dhcp_config.parse(f"<opnsense><interfaces>{nets}</interfaces><dhcpd><opt1><enable>1</enable></opt1></dhcpd></opnsense>".encode())

    config = {"value": (xml(opt1_on=False), "ok")}

    async def live(host, **kw):
        return config["value"]

    monkeypatch.setattr(dhcp_service, "detect", detect)
    monkeypatch.setattr(isc_source, "live", live)
    assert await REAL_ISC_IDLE(host) == [], "the checkbox is on, the interface is off: dhcpd would serve nothing there"
    config["value"] = (xml(opt1_on=True), "ok")
    assert await REAL_ISC_IDLE(host) == ["opt1"], "interface and checkbox on: a start of dhcpd binds *:67"


@pytest.mark.asyncio
async def test_a_dnsmasq_range_with_an_isc_that_cannot_be_read_is_a_risk_to_confirm(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-l1isc2")
    opnexus_seen["isc_on"] = None
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert plan["blocks"] == [] and [r["code"] for r in plan["risks"]] == ["dhcp_isc_state_unknown"] and plan["requires_acknowledgement"] is True


@pytest.mark.asyncio
async def test_a_dnsmasq_range_with_kea_off_is_free_and_only_an_add_is_judged(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-l1b")
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert plan["blocks"] == [] and plan["risks"] == [] and plan["can_execute"] is True
    opnexus_seen["kea_on"] = True
    _item(respx_mock, "/dnsmasq/settings/getRange/r1", "range", {"interface": {"lan": {"selected": 1}}, "start_addr": "192.0.2.100", "end_addr": "192.0.2.150"})
    for action, fields in (("set", {"end_addr": "192.0.2.160"}), ("del", {})):
        again = (await _preview(client, host_id, kind="dhcp_range", action=action, uuid="r1", fields=fields)).json()
        assert again["blocks"] == [], f"{action}: a range that is there already is not made worse by an edit, and can be taken away"
    host = (await _preview(client, host_id, kind="dhcp_host", action="add", fields=DHCP_CHANGES[0][2])).json()
    assert host["blocks"] == [], "a host entry binds no socket"


@pytest.mark.asyncio
async def test_a_dnsmasq_range_with_a_kea_that_cannot_be_read_is_a_risk_to_confirm(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-l1c")
    opnexus_seen["kea_on"] = None
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DNSMASQ_RANGE)).json()
    assert plan["blocks"] == [] and [r["code"] for r in plan["risks"]] == ["dhcp_kea_state_unknown"] and plan["requires_acknowledgement"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,fields", [(k, f) for k, s, f in DHCP_CHANGES if s == "kea" and k != "kea_settings"])
async def test_every_kea_kind_is_blocked_while_kea_runs_a_hand_written_configuration(client, respx_mock, opnexus_seen, kind, fields):
    """Live 1.44 (LBC-7): with `manual_config` = 1 Kea ignores every object saved in OPNsense; only `kea_settings` was blocked, the rest was reported as done."""
    host_id = await _setup(client, respx_mock, f"fw-l7-{kind}")
    free = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
    assert "kea_manual_config" not in [b["code"] for b in free["blocks"]]
    opnexus_seen["kea_manual"] = True
    plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
    assert [b["code"] for b in plan["blocks"]] == ["kea_manual_config"] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], kind=kind, action="add", fields=fields)
    assert refused.status_code == 409 and "kea_manual_config" in refused.json()["detail"]["params"]["reasons"] and _no_write(respx_mock)
    opnexus_seen["kea_manual"] = None
    assert (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()["blocks"] == [], "a state that cannot be read gives no verdict"


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,add_path,get_path,body_key", [("dhcp_range", "/dnsmasq/settings/addRange", "/dnsmasq/settings/getRange/dr1", "range"),
                                                              ("dhcp_host", "/dnsmasq/settings/addHost", "/dnsmasq/settings/getHost/dr1", "host")])
async def test_a_dnsmasq_that_did_not_come_back_after_a_range_or_host_is_unverified(client, respx_mock, opnexus_seen, kind, add_path, get_path, body_key):
    """Live 1.44 (LBC-1): the apply answered success, dnsmasq stayed down ("failed to bind DHCP server socket"), OPNexus said `verified: true`."""
    host_id = await _setup(client, respx_mock, f"fw-l1r-{kind}")
    _backup(respx_mock)
    fields = dict(next(f for k, s, f in DHCP_CHANGES if k == kind))
    respx_mock.post(_url(add_path)).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dr1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    node = {**fields, "interface": {"lan": {"selected": 1}}} if kind == "dhcp_range" else fields
    _item(respx_mock, get_path, body_key, node)
    change = {"kind": kind, "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    opnexus_seen["service_down"] = "dnsmasq"
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is False and done.json()["mismatches"] == ["dnsmasq_not_running"], done.text


@pytest.mark.asyncio
async def test_a_manual_kea_does_not_block_the_dnsmasq_kinds(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-l7b")
    opnexus_seen["kea_manual"] = True
    for kind, service, fields in DHCP_CHANGES:
        if service == "dnsmasq":
            assert (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()["blocks"] == [], kind


@pytest.mark.asyncio
async def test_the_real_reads_of_the_two_guards(monkeypatch):
    """The reads behind both verdicts, not replaced: `general.manual_config` of the Kea settings, and Kea switched on (fresh service detection)."""
    from types import SimpleNamespace
    from app.schemas.dhcp import DhcpServices, DhcpServiceState
    from app.services import dhcp_service, opnsense_client
    host = SimpleNamespace(id="h-real", name="fw-real")
    answers = {"node": {"general": {"manual_config": "1", "enabled": "1"}}}

    async def settings(host, kind, paths):
        if isinstance(answers["node"], Exception):
            raise answers["node"]
        return answers["node"]

    monkeypatch.setattr(opnsense_client, "get_settings_item", settings)
    assert await REAL_KEA_MANUAL(host) is True
    answers["node"] = {"general": {"manual_config": "0"}}
    assert await REAL_KEA_MANUAL(host) is False
    answers["node"] = {"general": {}}
    assert await REAL_KEA_MANUAL(host) is None
    answers["node"] = opnsense_client.OpnsenseAPIError("boom")
    assert await REAL_KEA_MANUAL(host) is None
    seen = []

    async def detect(host, *, fresh=False):
        seen.append(fresh)
        off, on = DhcpServiceState(installed=True, enabled=False, running=False), DhcpServiceState(installed=True, enabled=True, running=True)
        return DhcpServices(backend="kea", dnsmasq=off, isc=off, kea=on)

    monkeypatch.setattr(dhcp_service, "detect", detect)
    assert await REAL_KEA_ON(host) is True and seen == [True], "always fresh: a Kea switched on a moment ago counts"
    assert await REAL_ISC_RUNNING(host) is False and seen == [True, True], "ISC is read through the same fresh detection (here: not installed or stopped)"

    async def detect_isc(host, *, fresh=False):
        on, unknown = DhcpServiceState(installed=True, enabled=True, running=True), DhcpServiceState(installed=None, enabled=None, running=None)
        return DhcpServices(backend="isc", dnsmasq=DhcpServiceState(installed=True, enabled=False, running=False), isc=on, kea=unknown)

    monkeypatch.setattr(dhcp_service, "detect", detect_isc)
    assert await REAL_ISC_RUNNING(host) is True and await REAL_KEA_ON(host) is None


@pytest.mark.asyncio
async def test_the_restart_notice_is_also_shown_for_edits_and_deletes(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-m2")
    _item(respx_mock, "/dnsmasq/settings/getRange/r1", "range", {"interface": {"lan": {"selected": 1}}, "start_addr": "192.0.2.100", "end_addr": "192.0.2.150"})
    for action, fields in (("set", {"end_addr": "192.0.2.160"}), ("del", {})):
        plan = (await _preview(client, host_id, kind="dhcp_range", action=action, uuid="r1", fields=fields)).json()
        assert "dhcp_service_restart" in _warning_codes(plan), action


@pytest.mark.asyncio
async def test_the_restart_warning_needs_no_acknowledgement(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-m3")
    _backup(respx_mock)
    respx_mock.post(_url("/dnsmasq/settings/addHost")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dh1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/dnsmasq/settings/getHost/dh1", "host", {"host": "host-a", "domain": "example.test", "ip": "192.0.2.50", "hwaddr": "00:00:5e:00:53:01"})
    change = {"kind": "dhcp_host", "action": "add", "fields": DHCP_CHANGES[0][2]}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["requires_acknowledgement"] is False and plan["risks"] == []
    done = await _execute(client, host_id, plan["token"], ack=False, **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text


@pytest.mark.asyncio
async def test_other_kinds_carry_no_restart_notice(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-m4")
    for kind, fields in (("vlan", {"if": "vtnet1", "tag": "20"}), ("dns_host", DNS_ADDS[0][1])):
        plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
        assert not {"dhcp_service_restart", "dhcp_dnsmasq_reloads_dns_and_filter"} & set(_warning_codes(plan)), kind


# ── 1.44 DHCP strand: WP-11b (dhcp_ha_sync_target: a notice, never a block) ──

DHCP_SYNC_ITEM = {"dnsmasq": "dnsforwarder", "kea": "kea"}


def _syncs(respx_mock, base, *items, target=PAIR["b"].removeprefix("https://")):
    """The HA settings of the node at `base`: syncs exactly `items` (ids of `syncitems`) to `target` ("" = syncs to nobody)."""
    from tests import opnsense_fixtures as fx
    answer = fx.load("core_hasync_get_source")
    for key, option in answer["hasync"]["syncitems"].items():
        option["selected"] = 1 if key in items else 0
    answer["hasync"]["synchronizetoip"] = target
    respx_mock.get(f"{base}/api/core/hasync/get").mock(return_value=httpx.Response(200, json=answer))


DNSMASQ_CHANGES = [c for c in DHCP_CHANGES if c[1] == "dnsmasq"]
KEA_CHANGES = [c for c in DHCP_CHANGES if c[1] == "kea"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,service,fields", DNSMASQ_CHANGES)
async def test_dhcp_change_on_the_sync_receiver_warns_and_names_the_source(client, respx_mock, kind, service, fields):
    """dnsmasq: a notice only (entries marked `nosync` exist there). Kea blocks: see test_kea_change_on_the_sync_receiver_is_blocked."""
    ids = await _pair(client, respx_mock, f"k1{kind}")
    _syncs(respx_mock, PAIR["a"], DHCP_SYNC_ITEM[service])
    plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
    assert {"code": "dhcp_ha_sync_target", "params": {"service": service, "source": f"fw-k1{kind}1"}} in plan["warnings"]
    assert plan["blocks"] == [] and plan["can_execute"] is True and plan["requires_acknowledgement"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,service,fields", DHCP_CHANGES)
async def test_the_preview_of_a_dhcp_kind_shows_the_sync_role_like_the_dns_kinds(client, respx_mock, kind, service, fields):
    """Live LBC-11: the Kea kinds showed `ha_sync` = null on the receiver (the DNS kinds showed the role)."""
    ids = await _pair(client, respx_mock, f"k8{kind}")
    _syncs(respx_mock, PAIR["a"], DHCP_SYNC_ITEM[service])
    receiver = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
    assert receiver["ha_sync"] == {"role": "receiver", "source_host": f"fw-k8{kind}1"}
    source = (await _preview(client, ids["a"], kind=kind, action="add", fields=fields)).json()
    assert source["ha_sync"] == {"role": "source", "source_host": None}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,service,fields", DHCP_CHANGES)
async def test_dhcp_change_on_the_sync_source_carries_no_sync_notice(client, respx_mock, kind, service, fields):
    ids = await _pair(client, respx_mock, f"k2{kind}")
    _syncs(respx_mock, PAIR["a"], DHCP_SYNC_ITEM[service])
    plan = (await _preview(client, ids["a"], kind=kind, action="add", fields=fields)).json()
    assert "dhcp_ha_sync_target" not in _warning_codes(plan) and plan["blocks"] == []
    assert "kea_ha_sync_unknown" not in _warning_codes(plan)


@pytest.mark.asyncio
@pytest.mark.parametrize("synced", ["dnsresolver", "kea", "dnsforwarder"])
async def test_the_notice_follows_the_item_of_the_dhcp_service(client, respx_mock, synced):
    """dnsmasq kinds look at `dnsforwarder`, Kea kinds at `kea`; Unbound's `dnsresolver` is neither."""
    ids = await _pair(client, respx_mock, f"k3{synced}")
    _syncs(respx_mock, PAIR["a"], synced)
    for kind, service, fields in DHCP_CHANGES:
        plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
        expected = DHCP_SYNC_ITEM.get(service) == synced
        if service == "kea":      # Kea blocks instead of warning (P2-05)
            assert ("kea_ha_sync_target" in [b["code"] for b in plan["blocks"]]) is expected and "dhcp_ha_sync_target" not in _warning_codes(plan), (kind, synced)
        else:
            assert ("dhcp_ha_sync_target" in _warning_codes(plan)) is expected, (kind, synced)


@pytest.mark.asyncio
async def test_a_sync_target_without_the_item_or_the_item_without_a_target_gives_no_notice(client, respx_mock):
    ids = await _pair(client, respx_mock, "k4")
    _syncs(respx_mock, PAIR["a"], "dnsforwarder", "kea", target="")
    for kind, service, fields in DHCP_CHANGES:
        plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
        assert "dhcp_ha_sync_target" not in _warning_codes(plan), kind


@pytest.mark.asyncio
async def test_an_unreadable_partner_gives_no_dhcp_notice_and_no_block(client, respx_mock):
    ids = await _pair(client, respx_mock, "k5", a_answer=403)
    plan = (await _preview(client, ids["b"], kind="dhcp_host", action="add", fields=DHCP_CHANGES[0][2])).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert "dhcp_ha_sync_target" not in _warning_codes(plan) and "dns_ha_sync_unknown" not in _warning_codes(plan)
    assert "dhcp_service_restart" in _warning_codes(plan)


@pytest.mark.asyncio
async def test_a_dhcp_change_on_a_host_without_cluster_reads_no_ha_settings(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-k6")
    hasync = respx_mock.get(f"{MGMT}/api/core/hasync/get").mock(return_value=httpx.Response(200, json={}))
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields=DHCP_CHANGES[1][2])).json()
    assert "dhcp_ha_sync_target" not in _warning_codes(plan) and not hasync.called


@pytest.mark.asyncio
async def test_the_dhcp_notice_is_only_for_dhcp_kinds_and_dhcp_kinds_do_not_get_the_dns_block(client, respx_mock):
    ids = await _pair(client, respx_mock, "k7")
    _syncs(respx_mock, PAIR["a"], "dnsforwarder", "kea", "dnsresolver")
    for kind, fields in (("vlan", VLAN_ADD["fields"]), ("dns_host", DNS_ADDS[0][1])):
        plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
        assert "dhcp_ha_sync_target" not in _warning_codes(plan), kind
    plan = (await _preview(client, ids["b"], kind="dhcp_host", action="add", fields=DHCP_CHANGES[0][2])).json()
    assert "dns_ha_sync_target" not in [b["code"] for b in plan["blocks"]]
    assert plan["ha_sync"] == {"role": "receiver", "source_host": "fw-k71"}      # the role is shown for the DHCP kinds too (LBC-11); no DNS block comes with it


@pytest.mark.asyncio
async def test_a_dhcp_change_on_the_receiver_is_still_written_without_acknowledgement(client, respx_mock):
    ids = await _pair(client, respx_mock, "k8")
    _syncs(respx_mock, PAIR["a"], "dnsforwarder")
    _backup(respx_mock, PAIR["b"])
    respx_mock.post(_url("/dnsmasq/settings/addHost", PAIR["b"])).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dh1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure", PAIR["b"])).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/dnsmasq/settings/getHost/dh1", "host", {"host": "host-a", "domain": "example.test", "ip": "192.0.2.50", "hwaddr": "00:00:5e:00:53:01"}, base=PAIR["b"])
    change = {"kind": "dhcp_host", "action": "add", "fields": DHCP_CHANGES[0][2]}
    plan = (await _preview(client, ids["b"], **change)).json()
    assert "dhcp_ha_sync_target" in _warning_codes(plan)
    done = await _execute(client, ids["b"], plan["token"], ack=False, **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text


@pytest.mark.asyncio
async def test_the_sync_password_does_not_reach_the_dhcp_preview(client, respx_mock):
    secret = "SYNC-PASSWORD-DO-NOT-LEAK"
    ids = await _pair(client, respx_mock, "k9")
    from tests import opnsense_fixtures as fx
    body = fx.load("core_hasync_get_source")
    body["hasync"]["synchronizetoip"] = PAIR["b"].removeprefix("https://")
    body["hasync"]["syncitems"]["dnsforwarder"]["selected"] = 1
    body["hasync"]["password"] = secret
    respx_mock.get(f"{PAIR['a']}/api/core/hasync/get").mock(return_value=httpx.Response(200, json=body))
    resp = await _preview(client, ids["b"], kind="dhcp_host", action="add", fields=DHCP_CHANGES[0][2])
    assert "dhcp_ha_sync_target" in resp.text and secret not in resp.text


# ── 1.44 DHCP strand: WP-18 (lock-out guard: a DHCP change that can cut OPNexus or a registered firewall off from its address) ──
# `opnexus_seen` (top of the file) says which address the firewall sees OPNexus come from and which hardware address its lease has.

OWN = {"dhcp_host": "192.0.2.50", "kea_reservation": "192.168.77.121"}      # an address inside the subnet "s1" for Kea (KEA_SUBNETS)
OTHER_MAC = "00:00:5e:00:53:77"


def _risk_codes(plan):
    return [r["code"] for r in plan["risks"]]


def _reservation(kind, ip, mac=OTHER_MAC, **extra):
    if kind == "dhcp_host":
        return {"host": "host-a", "domain": "example.test", "ip": ip, "hwaddr": mac, **extra}
    return {"subnet": "s1", "ip_address": ip, "hw_address": mac, **extra}


def _existing_reservation(respx_mock, kind, ip, mac=OTHER_MAC):
    """The reservation `x1` as the firewall holds it; returns its uuid."""
    if kind == "dhcp_host":
        _item(respx_mock, "/dnsmasq/settings/getHost/x1", "host", {"host": "host-b", "domain": "example.test", "ip": ip, "hwaddr": mac})
    else:
        _item(respx_mock, "/kea/dhcpv4/getReservation/x1", "reservation",
              {"subnet": {"s1": {"value": "192.168.77.0/24", "selected": 1}}, "ip_address": ip, "hw_address": mac})
    return "x1"


async def _reservation_plan(client, respx_mock, host_id, kind, action, *, ip, mac=OTHER_MAC, new_ip=None, new_mac=None):
    """Preview of an add, an edit (of a reservation that holds ``ip`` / ``mac`` now; ``new_*`` is what the edit sends) or a delete."""
    if action == "add":
        return (await _preview(client, host_id, kind=kind, action="add", fields=_reservation(kind, ip, mac))).json()
    uuid = _existing_reservation(respx_mock, kind, ip, mac)
    sent = {}
    if new_ip:
        sent["ip" if kind == "dhcp_host" else "ip_address"] = new_ip
    if new_mac:
        sent["hwaddr" if kind == "dhcp_host" else "hw_address"] = new_mac
    if action == "set" and not sent:
        sent = {"descr" if kind == "dhcp_host" else "description": "renamed"}
    return (await _preview(client, host_id, kind=kind, action=action, uuid=uuid, fields=sent if action == "set" else {})).json()


RESERVATION_KINDS = ("dhcp_host", "kea_reservation")


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", RESERVATION_KINDS)
@pytest.mark.parametrize("action", ["add", "set", "del"])
async def test_reservation_of_the_opnexus_address_needs_ack(client, respx_mock, opnexus_seen, kind, action):
    host_id = await _setup(client, respx_mock, f"fw-w1-{kind}-{action}")
    opnexus_seen["address"] = OWN[kind]
    plan = await _reservation_plan(client, respx_mock, host_id, kind, action, ip=OWN[kind])
    assert {"code": "dhcp_opnexus_address", "params": {"address": OWN[kind]}} in plan["risks"], plan
    assert plan["requires_acknowledgement"] is True and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_reservation_of_the_opnexus_address_is_refused_without_ack_and_written_with_it(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-w2")
    opnexus_seen["address"] = OWN["dhcp_host"]
    backup = _backup(respx_mock)
    add = respx_mock.post(_url("/dnsmasq/settings/addHost")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dh1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fields = _reservation("dhcp_host", OWN["dhcp_host"])
    _item(respx_mock, "/dnsmasq/settings/getHost/dh1", "host", fields)
    change = {"kind": "dhcp_host", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()

    refused = await _execute(client, host_id, plan["token"], ack=False, **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED", refused.text
    assert "dhcp_opnexus_address" in refused.json()["detail"]["params"]["reasons"]
    assert not add.called and not backup.called, "nothing may be read for a backup or written before the acknowledgement"
    assert [e.status for e in await _audit(host_id)] == []

    done = await _execute(client, host_id, plan["token"], ack=True, **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert add.called
    started = (await _audit(host_id))[0]
    assert started.details["acknowledged"] is True and "dhcp_opnexus_address" in started.details["risks"]


@pytest.mark.asyncio
async def test_the_acknowledgement_is_decided_at_execute_time_not_at_preview_time(client, respx_mock, opnexus_seen):
    """A preview taken while OPNexus sits elsewhere must not carry the change through once the address is the one reserved."""
    host_id = await _setup(client, respx_mock, "fw-w3")
    add = respx_mock.post(_url("/dnsmasq/settings/addHost")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dh1"}))
    change = {"kind": "dhcp_host", "action": "add", "fields": _reservation("dhcp_host", OWN["dhcp_host"])}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["risks"] == []
    opnexus_seen["address"] = OWN["dhcp_host"]
    refused = await _execute(client, host_id, plan["token"], ack=False, **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not add.called


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", RESERVATION_KINDS)
@pytest.mark.parametrize("action,spelling", [("add", "00-00-5E-00-53-01"), ("set", "00:00:5e:00:53:01"), ("del", "00:00:5E:00:53:01")])
async def test_reservation_with_the_opnexus_mac_needs_ack(client, respx_mock, opnexus_seen, kind, action, spelling):
    """The reservation names another address, but the hardware address of OPNexus's own lease: at its next renewal OPNexus would move."""
    host_id = await _setup(client, respx_mock, f"fw-w4-{kind}-{action}")
    opnexus_seen["address"] = OPNEXUS
    opnexus_seen["macs"] = {OPNEXUS_MAC}
    other_ip = "192.0.2.60" if kind == "dhcp_host" else "192.168.77.130"
    plan = await _reservation_plan(client, respx_mock, host_id, kind, action, ip=other_ip, mac=spelling)
    assert {"code": "dhcp_opnexus_address", "params": {"address": OPNEXUS}} in plan["risks"], plan
    assert plan["requires_acknowledgement"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", RESERVATION_KINDS)
async def test_an_edit_that_moves_a_reservation_away_from_the_opnexus_mac_still_needs_ack(client, respx_mock, opnexus_seen, kind):
    host_id = await _setup(client, respx_mock, f"fw-w5-{kind}")
    opnexus_seen["address"] = OPNEXUS
    opnexus_seen["macs"] = {OPNEXUS_MAC}
    other_ip = "192.0.2.60" if kind == "dhcp_host" else "192.168.77.130"
    plan = await _reservation_plan(client, respx_mock, host_id, kind, "set", ip=other_ip, mac=OPNEXUS_MAC, new_mac=OTHER_MAC)
    assert "dhcp_opnexus_address" in _risk_codes(plan), "the OLD side counts too"


@pytest.mark.asyncio
async def test_the_mac_of_the_own_lease_is_read_through_the_firewall_and_never_leaves_the_assessment(client, respx_mock, opnexus_seen):
    """The whole chain: own address -> the lease of that address in the firewall's lease table -> its MAC -> the reservation that carries it.
    The MAC is used for the verdict only: not in the answer, not in the audit trail, not in a log line."""
    import logging
    from app.services import dhcp_leases
    from tests.test_dhcp_service import _serve
    from tests.test_dhcp_leases import _leases_answers
    host_id = await _setup(client, respx_mock, "fw-w6")
    mac = "00:00:5e:00:53:41"                                          # the MAC of the lease of 192.0.2.101 in the dnsmasq fixture
    opnexus_seen.update(address="192.0.2.101", real_macs=True)
    _serve(respx_mock, MGMT, _leases_answers())
    records = []
    class _Collect(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())
    collect = _Collect(level=logging.DEBUG)
    root = logging.getLogger()
    old_level = root.level
    root.addHandler(collect)
    root.setLevel(logging.DEBUG)
    try:
        # sent in another spelling, so that the canonical form of the lease's MAC could only come from the assessment
        plan = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.60", mac="00-00-5E-00-53-41")
        dhcp_leases._last_read.clear()      # the second preview would otherwise be throttled (it is tested below)
        other = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.61", mac=OTHER_MAC)
    finally:
        root.removeHandler(collect)
        root.setLevel(old_level)
    assert {"code": "dhcp_opnexus_address", "params": {"address": "192.0.2.101"}} in plan["risks"]
    assert other["risks"] == [], "another MAC is no reason"
    assert mac not in json.dumps(plan) and mac.upper() not in json.dumps(plan), "the lease's MAC is not part of the answer"
    logged = "\n".join(records)
    assert mac not in logged and mac.upper() not in logged
    assert [e for e in await _audit(host_id)] == []


@pytest.mark.asyncio
async def test_a_firewall_that_cannot_list_its_leases_leaves_only_the_address_to_go_by(client, respx_mock, opnexus_seen):
    from tests.test_dhcp_service import _serve, MISSING, DNSMASQ, KEA, ISC, SERVICES
    respx_mock.routes.pop("dnsmasq_interface_list")      # this test serves the dnsmasq settings itself (404: no dnsmasq)
    host_id = await _setup(client, respx_mock, "fw-w7")
    opnexus_seen.update(address="192.0.2.101", real_macs=True)
    _serve(respx_mock, MGMT, {DNSMASQ: MISSING, KEA: MISSING, ISC: MISSING, SERVICES: httpx.Response(403, json={})})
    plan = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.60", mac="00:00:5e:00:53:41")
    assert plan["risks"] == [] and plan["can_execute"] is True
    plan = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.101", mac="00:00:5e:00:53:41")
    assert _risk_codes(plan) == ["dhcp_opnexus_address"]


# ── The guard's lease read is throttled and bounded (security review Q7-02) ───────────────────────────────────────

def _own_warnings(plan):
    """The notices about OPNexus's own address or lease (a DHCP preview carries others too, e.g. the restart of the service)."""
    return [w["code"] for w in plan["warnings"] if w["code"].startswith("dhcp_opnexus_")]


LEASES_PATH = "/dnsmasq/leases/search"
LEASE_MAC = "00:00:5e:00:53:41"         # the MAC of the lease of 192.0.2.101 in the dnsmasq fixture


async def _lease_setup(client, respx_mock, name):
    from tests.test_dhcp_service import _serve
    from tests.test_dhcp_leases import _leases_answers
    host_id = await _setup(client, respx_mock, name)
    return host_id, _serve(respx_mock, MGMT, _leases_answers())


@pytest.mark.asyncio
async def test_two_previews_in_a_row_read_the_lease_table_once(client, respx_mock, opnexus_seen):
    host_id, routes = await _lease_setup(client, respx_mock, "fw-q1")
    opnexus_seen.update(address="192.0.2.101", real_macs=True)
    await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.60", mac=OTHER_MAC)
    await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.61", mac=OTHER_MAC)
    await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.62", mac=OTHER_MAC)
    assert routes[LEASES_PATH].call_count == 1


@pytest.mark.asyncio
async def test_a_preview_whose_lease_read_is_throttled_says_the_hardware_address_is_unknown_and_never_that_it_is_none(client, respx_mock, opnexus_seen):
    host_id, routes = await _lease_setup(client, respx_mock, "fw-q2")
    opnexus_seen.update(address="192.0.2.101", real_macs=True)
    first = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.60", mac=LEASE_MAC)
    assert _risk_codes(first) == ["dhcp_opnexus_address"] and _own_warnings(first) == []
    again = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.60", mac=LEASE_MAC)
    assert again["risks"] == [] and _own_warnings(again) == ["dhcp_opnexus_mac_unknown"], again["warnings"]
    assert routes[LEASES_PATH].call_count == 1
    assert again["token"] == first["token"], "the token does not depend on how the guard's read went"


@pytest.mark.asyncio
async def test_the_throttle_does_not_lose_the_acknowledgement_duty_because_execute_reads_anyway(client, respx_mock, opnexus_seen):
    host_id, routes = await _lease_setup(client, respx_mock, "fw-q3")
    opnexus_seen.update(address="192.0.2.101", real_macs=True)
    backup = _backup(respx_mock)
    add = respx_mock.post(_url("/dnsmasq/settings/addHost")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dh1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fields = _reservation("dhcp_host", "192.0.2.60", LEASE_MAC)
    _item(respx_mock, "/dnsmasq/settings/getHost/dh1", "host", fields)
    change = {"kind": "dhcp_host", "action": "add", "fields": fields}
    await _preview(client, host_id, **change)                                  # takes the read
    plan = (await _preview(client, host_id, **change)).json()                  # throttled: no risk shown
    assert plan["requires_acknowledgement"] is False and routes[LEASES_PATH].call_count == 1
    refused = await _execute(client, host_id, plan["token"], ack=False, **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED", refused.text
    assert routes[LEASES_PATH].call_count == 2, "the execute step reads regardless of the throttle"
    assert not add.called and not backup.called
    done = await _execute(client, host_id, plan["token"], ack=True, **change)
    assert done.status_code == 200 and add.called


@pytest.mark.asyncio
async def test_a_lease_table_longer_than_the_guard_reads_means_unknown_and_the_read_asks_for_no_more_rows(client, respx_mock, opnexus_seen, monkeypatch):
    from app.services import dhcp_leases
    host_id, routes = await _lease_setup(client, respx_mock, "fw-q4")
    opnexus_seen.update(address="192.0.2.150", real_macs=True)
    monkeypatch.setattr(dhcp_leases, "GUARD_MAX_ROWS", 1)       # the fixture's table has two active rows (sorted by address), the lease of .150 is the second
    plan = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.60", mac="00:00:5e:00:53:42")
    assert plan["risks"] == [] and _own_warnings(plan) == ["dhcp_opnexus_mac_unknown"]
    assert "rowCount=2" in str(routes[LEASES_PATH].calls.last.request.url), "limit + 1 rows are asked for, not the 2000 of the lease page"
    dhcp_leases._last_read.clear()
    monkeypatch.setattr(dhcp_leases, "GUARD_MAX_ROWS", 2)       # the whole table fits: the lease is found and its MAC counts
    assert _risk_codes(await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.61", mac="00:00:5e:00:53:42")) == ["dhcp_opnexus_address"]


@pytest.mark.asyncio
async def test_a_lease_read_that_fails_means_unknown_for_the_hardware_address_but_not_for_the_address(client, respx_mock, opnexus_seen):
    from tests.test_dhcp_service import _serve
    from tests.test_dhcp_leases import _leases_answers
    host_id = await _setup(client, respx_mock, "fw-q5")
    opnexus_seen.update(address="192.0.2.101", real_macs=True)
    _serve(respx_mock, MGMT, _leases_answers(**{"/dnsmasq/leases/search": httpx.Response(500, json={"errorMessage": "boom"})}))
    plan = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.60", mac=LEASE_MAC)
    assert plan["risks"] == [] and _own_warnings(plan) == ["dhcp_opnexus_mac_unknown"] and plan["can_execute"] is True
    from app.services import dhcp_leases
    dhcp_leases._last_read.clear()
    assert _risk_codes(await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.101", mac=LEASE_MAC)) == ["dhcp_opnexus_address"]


@pytest.mark.asyncio
async def test_a_lease_read_that_raises_is_unknown_not_empty(monkeypatch, opnexus_seen):
    """Even if the lease read itself raises (it should not: it lists a failing service as unavailable), the answer is "cannot be told"."""
    import uuid
    from types import SimpleNamespace
    from app.services import dhcp_leases, dhcp_service, network_change_service
    from app.services.opnsense_client import OpnsenseAPIError

    async def refuse(*args, **kwargs):
        raise OpnsenseAPIError("boom")

    async def detect(host, **kwargs):
        return None
    monkeypatch.setattr(dhcp_service, "detect", detect)
    monkeypatch.setattr(dhcp_leases, "leases", refuse)
    dhcp_leases._last_read.clear()
    opnexus_seen["real_macs"] = True       # the fixture's stand-in is off: the real function runs
    host = SimpleNamespace(id=uuid.uuid4())
    assert await network_change_service._own_macs(host, ipaddress.ip_address("192.0.2.10")) is None


def test_a_known_but_empty_and_an_unknown_hardware_address_are_different_things():
    from app.services.network_change_service import _assess_dhcp_lockout
    risks, warnings = [], []
    _assess_dhcp_lockout("dhcp_host", {}, {"ip": "192.0.2.5", "hwaddr": "00:00:5e:00:53:01"}, {"own": ipaddress.ip_address("192.0.2.10"), "own_macs": set()}, risks, warnings)
    assert risks == [] and warnings == []
    _assess_dhcp_lockout("dhcp_host", {}, {"ip": "192.0.2.5", "hwaddr": "00:00:5e:00:53:01"}, {"own": ipaddress.ip_address("192.0.2.10"), "own_macs": None}, risks, warnings)
    assert risks == [] and [w["code"] for w in warnings] == ["dhcp_opnexus_mac_unknown"]
    risks, warnings = [], []
    _assess_dhcp_lockout("dhcp_host", {}, {"ip": "192.0.2.10", "hwaddr": "00:00:5e:00:53:01"}, {"own": ipaddress.ip_address("192.0.2.10"), "own_macs": None}, risks, warnings)
    assert [r["code"] for r in risks] == ["dhcp_opnexus_address"] and warnings == []


RANGE_CASES = [   # (kind, what the object holds now, what the edit sends, the EDIT needs an acknowledgement, the DELETE does)
    ("dhcp_range", {"start_addr": "192.0.2.100", "end_addr": "192.0.2.150"}, {"end_addr": "192.0.2.160"}, False, False),
    ("dhcp_range", {"start_addr": "192.0.2.5", "end_addr": "192.0.2.15"}, {"description": "x"}, True, True),             # holds OPNexus now
    ("dhcp_range", {"start_addr": "192.0.2.5", "end_addr": "192.0.2.9"}, {"end_addr": "192.0.2.12"}, True, False),       # holds it afterwards
    ("dhcp_range", {"start_addr": "192.0.2.5", "end_addr": "192.0.2.15"}, {"start_addr": "192.0.2.11"}, True, True),     # held it, no longer
    ("kea_subnet", {"subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.150"}, {"description": "x"}, False, False),
    ("kea_subnet", {"subnet": "192.0.2.0/24", "pools": "192.0.2.1-192.0.2.20"}, {"description": "x"}, True, True),
    ("kea_subnet", {"subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.150"}, {"pools": "192.0.2.100-192.0.2.150, 192.0.2.8-192.0.2.12"}, True, False),
]
RANGE_ITEM = {"dhcp_range": ("/dnsmasq/settings/getRange/r1", "range"), "kea_subnet": ("/kea/dhcpv4/getSubnet/r1", "subnet4")}


def _range_object(respx_mock, kind, fields):
    path, key = RANGE_ITEM[kind]
    node = {"interface": {"lan": {"selected": 1}}, **fields} if kind == "dhcp_range" else dict(fields)
    _item(respx_mock, path, key, node)


@pytest.mark.asyncio
@pytest.mark.parametrize("index", range(len(RANGE_CASES)))
@pytest.mark.parametrize("action", ["set", "del"])
async def test_range_containing_the_opnexus_address_needs_ack(client, respx_mock, opnexus_seen, index, action):
    kind, held, sent, edit_risky, delete_risky = RANGE_CASES[index]
    host_id = await _setup(client, respx_mock, f"fw-w8-{index}{action}")
    opnexus_seen["address"] = OPNEXUS
    _range_object(respx_mock, kind, held)
    plan = (await _preview(client, host_id, kind=kind, action=action, uuid="r1", fields=sent if action == "set" else {})).json()
    expected = edit_risky if action == "set" else delete_risky
    assert ("dhcp_opnexus_address" in _risk_codes(plan)) is expected, plan
    assert plan["requires_acknowledgement"] is expected


@pytest.mark.asyncio
@pytest.mark.parametrize("index,kind,fields,risky", [(i, *case) for i, case in enumerate([
    ("dhcp_range", {"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20"}, True),                 # OPNexus is the first address
    ("dhcp_range", {"interface": "lan", "start_addr": "192.0.2.1", "end_addr": "192.0.2.10"}, True),                  # ... the last
    ("dhcp_range", {"interface": "lan", "start_addr": "192.0.2.11", "end_addr": "192.0.2.20"}, False),                # one past it
    ("dhcp_range", {"interface": "lan", "start_addr": "192.0.2.1", "end_addr": "192.0.2.9"}, False),
    ("dhcp_range", {"interface": "lan", "start_addr": "192.0.2.10", "mode": "static"}, True),                          # static has no end: the start alone
    ("kea_subnet", {"subnet": "192.0.2.0/24", "pools": "192.0.2.0/28"}, True),                                         # a pool written as a network
    ("kea_subnet", {"subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.110,192.0.2.9-192.0.2.11"}, True),       # the second of two pools
    ("kea_subnet", {"subnet": "192.0.2.0/24", "pools": "192.0.2.128/25"}, False),
]) ])
async def test_a_new_range_is_checked_against_the_opnexus_address_too(client, respx_mock, opnexus_seen, index, kind, fields, risky):
    host_id = await _setup(client, respx_mock, f"fw-w9-{index}")
    opnexus_seen["address"] = OPNEXUS
    plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
    assert ("dhcp_opnexus_address" in _risk_codes(plan)) is risky, plan
    assert plan["requires_acknowledgement"] is risky
    if risky:
        assert {"code": "dhcp_opnexus_address", "params": {"address": OPNEXUS}} in plan["risks"]


@pytest.mark.asyncio
async def test_a_range_of_the_other_ip_version_never_matches(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-w10")
    from tests.test_dhcp_range_v6 import _reads      # a new IPv6 range reads the IPv6 state of the firewall (Kea DHCPv6, radvd, services, dnsmasq switch)
    _reads(respx_mock)
    opnexus_seen["address"] = OPNEXUS
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields={"interface": "lan", "start_addr": "::1000", "end_addr": "::ffff:ffff"})).json()      # as a number it would cover 192.0.2.10
    assert plan["risks"] == []
    opnexus_seen["address"] = "2001:db8::1500"
    plan = (await _preview(client, host_id, kind="dhcp_range", action="add", fields={"interface": "lan", "start_addr": "2001:db8::1000", "end_addr": "2001:db8::2000"})).json()
    assert _risk_codes(plan) == ["dhcp_opnexus_address"]


@pytest.mark.asyncio
@pytest.mark.parametrize("unknown", [None, "refused", "no-address"])
async def test_unknown_own_address_risks_ranges_and_only_warns_reservations(client, respx_mock, opnexus_seen, unknown):
    from app.services.opnsense_client import OpnsenseAPIError
    host_id = await _setup(client, respx_mock, f"fw-w11-{unknown}")
    opnexus_seen["address"] = {None: None, "refused": OpnsenseAPIError("states: 403"), "no-address": "not-an-address"}[unknown]
    for kind, fields in (("dhcp_range", {"interface": "lan", "start_addr": "198.51.100.10", "end_addr": "198.51.100.20"}),
                         ("kea_subnet", {"subnet": "198.51.100.0/24", "pools": "198.51.100.10-198.51.100.20"})):
        plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
        assert {"code": "dhcp_opnexus_address_unknown", "params": {}} in plan["risks"], (kind, plan)
        assert plan["requires_acknowledgement"] is True
    for kind in RESERVATION_KINDS:
        plan = await _reservation_plan(client, respx_mock, host_id, kind, "add", ip="192.0.2.60" if kind == "dhcp_host" else "192.168.77.130")
        assert plan["risks"] == [] and plan["requires_acknowledgement"] is False and plan["can_execute"] is True
        assert {"code": "dhcp_opnexus_address_unknown", "params": {}} in plan["warnings"], (kind, plan)


@pytest.mark.asyncio
async def test_an_unknown_own_address_without_the_acknowledgement_is_refused_for_a_range(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-w12")
    opnexus_seen["address"] = None
    add = respx_mock.post(_url("/dnsmasq/settings/addRange")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "r9"}))
    change = {"kind": "dhcp_range", "action": "add", "fields": {"interface": "lan", "start_addr": "198.51.100.10", "end_addr": "198.51.100.20"}}
    plan = (await _preview(client, host_id, **change)).json()
    refused = await _execute(client, host_id, plan["token"], ack=False, **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not add.called


async def _registered(client, respx_mock, name, address):
    from tests.test_network import _host
    return await _host(client, respx_mock, base=f"https://{address}", name=name)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", RESERVATION_KINDS)
@pytest.mark.parametrize("action", ["add", "set", "del"])
async def test_reservation_of_a_managed_firewall_needs_ack(client, respx_mock, opnexus_seen, kind, action):
    host_id = await _setup(client, respx_mock, f"fw-w13-{kind}-{action}")
    managed = OWN[kind]
    await _registered(client, respx_mock, f"fw-other-{kind}-{action}", managed)
    plan = await _reservation_plan(client, respx_mock, host_id, kind, action, ip=managed)
    assert {"code": "dhcp_managed_host", "params": {"host": f"fw-other-{kind}-{action}", "address": managed}} in plan["risks"], plan
    assert plan["requires_acknowledgement"] is True
    assert "dhcp_opnexus_address" not in _risk_codes(plan)


@pytest.mark.asyncio
async def test_range_over_a_managed_firewall_needs_ack_and_the_firewall_itself_does_not_count(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-w14")
    await _registered(client, respx_mock, "fw-other-range", "198.51.100.15")
    change = {"kind": "dhcp_range", "action": "add", "fields": {"interface": "lan", "start_addr": "198.51.100.10", "end_addr": "198.51.100.20"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert {"code": "dhcp_managed_host", "params": {"host": "fw-other-range", "address": "198.51.100.15"}} in plan["risks"]
    # this firewall's own address (MGMT = 10.20.30.57) is not "another registered firewall"
    own = (await _preview(client, host_id, kind="dhcp_range", action="add", fields={"interface": "lan", "start_addr": "10.20.30.50", "end_addr": "10.20.30.60"})).json()
    assert "dhcp_managed_host" not in _risk_codes(own)


@pytest.mark.asyncio
async def test_an_unresolvable_name_of_another_firewall_does_not_break_the_preview(client, respx_mock, opnexus_seen, monkeypatch):
    import asyncio
    import time
    from app.services import network_service
    host_id = await _setup(client, respx_mock, "fw-w15")
    await _registered(client, respx_mock, "fw-slow", "198.51.100.99")
    real = network_service.management_addresses

    async def slow_for_the_other(host):
        if host.name == "fw-slow":
            await asyncio.sleep(60)
        return await real(host)

    monkeypatch.setattr(network_service, "management_addresses", slow_for_the_other)
    monkeypatch.setattr("app.services.network_kinds_dhcp.RESOLVE_SECONDS", 0.05)
    started = time.monotonic()
    plan = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="198.51.100.99")
    assert time.monotonic() - started < 20, "the slow name must not hold the preview up"
    assert plan["can_execute"] is True and plan["risks"] == [], "the slow name counts as unknown, not as a match"


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", RESERVATION_KINDS)
@pytest.mark.parametrize("action", ["add", "set", "del"])
async def test_unrelated_reservation_has_no_dhcp_risk(client, respx_mock, opnexus_seen, kind, action):
    host_id = await _setup(client, respx_mock, f"fw-w16-{kind}-{action}")
    opnexus_seen["address"] = OPNEXUS
    opnexus_seen["macs"] = {OPNEXUS_MAC}
    await _registered(client, respx_mock, f"fw-bystander-{kind}-{action}", "198.51.100.77")
    plan = await _reservation_plan(client, respx_mock, host_id, kind, action, ip=OWN[kind])
    assert plan["risks"] == [] and plan["requires_acknowledgement"] is False and plan["can_execute"] is True
    assert not [w for w in plan["warnings"] if w["code"].startswith("dhcp_opnexus") or w["code"] == "dhcp_managed_host"]


@pytest.mark.asyncio
async def test_other_kinds_are_not_looked_at_by_the_dhcp_guard(client, respx_mock, opnexus_seen):
    host_id = await _setup(client, respx_mock, "fw-w17")
    opnexus_seen["address"] = None
    for kind, fields in (("vlan", {"if": "vtnet1", "tag": "20"}), ("dns_host", DNS_ADDS[0][1])):
        plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
        assert not {"dhcp_opnexus_address", "dhcp_opnexus_address_unknown", "dhcp_managed_host"} & set(_risk_codes(plan) + _warning_codes(plan)), kind
    assert opnexus_seen["asked"] == 0, "only DHCP kinds ask the firewall which address OPNexus comes from"


def test_the_guard_is_pure_and_an_absent_guard_means_unknown():
    from app.services.network_change_service import _assess_dhcp_lockout
    risks, warnings = [], []
    _assess_dhcp_lockout("dhcp_range", {}, {"start_addr": "192.0.2.1", "end_addr": "192.0.2.9"}, None, risks, warnings)
    assert [r["code"] for r in risks] == ["dhcp_opnexus_address_unknown"] and warnings == []
    risks, warnings = [], []
    _assess_dhcp_lockout("dhcp_host", {}, {"ip": "192.0.2.5"}, None, risks, warnings)
    assert risks == [] and [w["code"] for w in warnings] == ["dhcp_opnexus_address_unknown"]
    risks, warnings = [], []
    _assess_dhcp_lockout("vlan", {}, {"tag": "1"}, None, risks, warnings)
    assert risks == [] and warnings == []


def test_the_guard_reads_several_addresses_and_hardware_addresses_in_one_field():
    import ipaddress
    from app.services.network_change_service import _assess_dhcp_lockout, _ips, _macs
    assert _ips("192.0.2.5, 192.0.2.6 not-an-address 2001:db8::1/64") == {ipaddress.ip_address(a) for a in ("192.0.2.5", "192.0.2.6", "2001:db8::1")}
    assert _macs("00-00-5E-00-53-01,00:00:5e:00:53:02 ") == {"00:00:5e:00:53:01", "00:00:5e:00:53:02"}
    own = ipaddress.ip_address("192.0.2.6")
    risks, warnings = [], []
    _assess_dhcp_lockout("dhcp_host", {}, {"ip": "192.0.2.5,192.0.2.6"}, {"own": own}, risks, warnings)
    assert [r["code"] for r in risks] == ["dhcp_opnexus_address"]
    risks, warnings = [], []
    _assess_dhcp_lockout("dhcp_host", {}, {"ip": "192.0.2.5", "hwaddr": "aa:bb:cc:dd:ee:ff,00-00-5E-00-53-01"}, {"own": own, "own_macs": {"00:00:5e:00:53:01"}}, risks, warnings)
    assert [r["code"] for r in risks] == ["dhcp_opnexus_address"]


# ── 1.44 Phase 2, P2-03: the confirmation is bound to the risks that were shown (Q7-03), H-2, H-3 ──

async def _two_risk_reservation(client, respx_mock, opnexus_seen, name):
    """A reservation of 192.0.2.50 that is OPNexus's own address AND the address of another registered firewall: two risks."""
    host_id = await _setup(client, respx_mock, name)
    opnexus_seen["address"] = OWN["dhcp_host"]
    await _registered(client, respx_mock, f"{name}-other", OWN["dhcp_host"])
    backup = _backup(respx_mock)
    add = respx_mock.post(_url("/dnsmasq/settings/addHost")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dh1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fields = _reservation("dhcp_host", OWN["dhcp_host"])
    _item(respx_mock, "/dnsmasq/settings/getHost/dh1", "host", fields)
    change = {"kind": "dhcp_host", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    assert sorted(_risk_codes(plan)) == ["dhcp_managed_host", "dhcp_opnexus_address"], plan
    return host_id, change, plan, backup, add


@pytest.mark.asyncio
async def test_ack_list_must_match_the_risks_at_execute(client, respx_mock, opnexus_seen):
    host_id, change, plan, backup, add = await _two_risk_reservation(client, respx_mock, opnexus_seen, "fw-ack1")
    for shown in ([], ["dhcp_opnexus_address"], ["dhcp_managed_host"],                                  # a part of the risks: refused
                  ["dhcp_opnexus_address", "dhcp_managed_host", "tunable_change"],                     # more than there are: refused
                  ["dhcp_opnexus_address_unknown"]):                                                    # others: refused
        refused = await _execute(client, host_id, plan["token"], ack=True, risks=shown, **change)
        assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_STALE", (shown, refused.text)
        detail = refused.json()["detail"]["params"]
        assert detail["seen"] == ", ".join(sorted(set(shown))) and detail["now"] == "dhcp_managed_host, dhcp_opnexus_address"
    assert not add.called and not backup.called, "nothing is read for a backup or written when the confirmation does not fit"
    assert [e.status for e in await _audit(host_id)] == []
    done = await _execute(client, host_id, plan["token"], ack=True, risks=["dhcp_managed_host", "dhcp_opnexus_address", "dhcp_managed_host"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert add.called
    started = (await _audit(host_id))[0]
    assert started.details["acknowledged_risks"] == ["dhcp_managed_host", "dhcp_opnexus_address"] and started.details["acknowledged"] is True


@pytest.mark.asyncio
async def test_ack_list_missing_keeps_the_boolean_path(client, respx_mock, opnexus_seen):
    host_id, change, plan, backup, add = await _two_risk_reservation(client, respx_mock, opnexus_seen, "fw-ack2")
    refused = await _execute(client, host_id, plan["token"], ack=False, **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not add.called
    done = await _execute(client, host_id, plan["token"], ack=True, **change)               # no list: the plain flag decides, as before
    assert done.status_code == 200 and add.called
    assert "acknowledged_risks" not in (await _audit(host_id))[0].details


@pytest.mark.asyncio
async def test_the_list_does_not_replace_the_acknowledgement_flag(client, respx_mock, opnexus_seen):
    """The right list without the flag (nobody typed the firewall's name) is still NETWORK_ACK_REQUIRED."""
    host_id, change, plan, backup, add = await _two_risk_reservation(client, respx_mock, opnexus_seen, "fw-ack3")
    refused = await _execute(client, host_id, plan["token"], ack=False, risks=_risk_codes(plan), **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not add.called


@pytest.mark.asyncio
async def test_the_own_address_is_looked_for_twice_only_at_execute_and_the_loss_is_remembered_once(monkeypatch):
    """Live 1.44 (LD-2): `retry` = the execute step; a preview looks once and a miss there is no surprise later; a miss at execute after a known preview is
    reported once through `own_address_lost`."""
    from types import SimpleNamespace
    from app.services import opnsense_client
    host = SimpleNamespace(id="host-ld2-unit", name="x")
    calls, queue = [], []

    async def own(h):
        calls.append(1)
        answer = queue.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(opnsense_client, "own_source_address", own)

    async def look(retry, *answers):
        calls.clear()
        queue[:] = list(answers)
        return await _kinds._own_address(host, retry=retry)

    boom = opnsense_client.OpnsenseAPIError("no state table")
    assert await look(False, None, "198.51.100.7") is None and len(calls) == 1, "a preview looks once"
    assert _kinds.own_address_lost(host) is False
    assert str(await look(True, "198.51.100.7", "198.51.100.8")) == "198.51.100.7" and len(calls) == 1, "the first answer ends the looking"
    assert str(await look(True, None, "198.51.100.8")) == "198.51.100.8" and len(calls) == 2
    assert str(await look(True, boom, "198.51.100.9")) == "198.51.100.9" and len(calls) == 2, "a refusal counts as no answer"
    assert _kinds.own_address_lost(host) is False
    assert await look(True, None, boom) is None and len(calls) == 2
    assert _kinds.own_address_lost(host) is True and _kinds.own_address_lost(host) is False, "known a moment ago, now not: said once"
    assert await look(False, None) is None and await look(True, None, None) is None
    assert _kinds.own_address_lost(host) is False, "the preview did not know it either: nothing was lost at execute"
    stranger = SimpleNamespace(id="host-ld2-never", name="y")
    queue[:] = [None, None]
    assert await _kinds._own_address(stranger, retry=True) is None and _kinds.own_address_lost(stranger) is False


def _answers(*values):
    """`state["address"]` that gives these answers one after the other (the last one stays)."""
    queue = list(values)
    return lambda: queue.pop(0) if len(queue) > 1 else queue[0]


@pytest.mark.asyncio
async def test_the_execute_looks_twice_for_the_address_of_opnexus(client, respx_mock, opnexus_seen):
    """Live 1.44 (LD-2): one pf state lookup in about 25 failed at execute and the change was refused for a confirmation that was never on screen."""
    host_id = await _setup(client, respx_mock, "fw-ld2a")
    _backup(respx_mock)
    fields = {"interface": "lan", "start_addr": "198.51.100.10", "end_addr": "198.51.100.20"}
    respx_mock.post(_url("/dnsmasq/settings/addRange")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "r9"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/dnsmasq/settings/getRange/r9", "range", {"interface": {"lan": {"selected": 1}}, **fields})
    change = {"kind": "dhcp_range", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["risks"] == [] and plan["requires_acknowledgement"] is False
    asked = opnexus_seen["asked"]
    opnexus_seen["address"] = _answers(None, "203.0.113.200")
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    assert opnexus_seen["asked"] - asked == 2, "the first look told nothing, the second one did"


@pytest.mark.asyncio
async def test_an_address_that_cannot_be_read_at_execute_is_the_stale_answer_when_the_preview_knew_it(client, respx_mock, opnexus_seen):
    """The preview knew the address and showed no risk; at execute neither look tells it: not a bare "confirmation required" for something that was never
    on screen, but the answer for risks that changed since the preview (the dialog then shows the new one). A preview that itself could not tell is no surprise."""
    host_id = await _setup(client, respx_mock, "fw-ld2b")
    backup = _backup(respx_mock)
    add = respx_mock.post(_url("/dnsmasq/settings/addRange")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "r9"}))
    change = {"kind": "dhcp_range", "action": "add", "fields": {"interface": "lan", "start_addr": "198.51.100.10", "end_addr": "198.51.100.20"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["risks"] == []
    opnexus_seen["address"] = None
    asked = opnexus_seen["asked"]
    stale = await _execute(client, host_id, plan["token"], **change)
    assert opnexus_seen["asked"] - asked == 2
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "NETWORK_ACK_STALE", stale.text
    assert stale.json()["detail"]["params"] == {"seen": "none", "now": "dhcp_opnexus_address_unknown"}
    assert not add.called and not backup.called
    seen_it = (await _preview(client, host_id, **change)).json()
    assert _risk_codes(seen_it) == ["dhcp_opnexus_address_unknown"]
    refused = await _execute(client, host_id, seen_it["token"], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED", "the preview showed it: the usual answer"
    assert not add.called


@pytest.mark.asyncio
async def test_unknown_own_address_acknowledged_then_concrete_risk_is_409(client, respx_mock, opnexus_seen):
    """The case of Q7-03: "own address unknown" was confirmed; at execute the address is known and lies inside the range."""
    host_id = await _setup(client, respx_mock, "fw-ack4")
    opnexus_seen["address"] = None
    backup = _backup(respx_mock)
    add = respx_mock.post(_url("/dnsmasq/settings/addRange")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "r9"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fields = {"interface": "lan", "start_addr": "192.0.2.10", "end_addr": "192.0.2.20"}
    _item(respx_mock, "/dnsmasq/settings/getRange/r9", "range", {"interface": {"lan": {"selected": 1}}, **fields})
    change = {"kind": "dhcp_range", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    assert _risk_codes(plan) == ["dhcp_opnexus_address_unknown"]
    opnexus_seen["address"] = "192.0.2.15"
    stale = await _execute(client, host_id, plan["token"], ack=True, risks=["dhcp_opnexus_address_unknown"], **change)
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "NETWORK_ACK_STALE", stale.text
    assert stale.json()["detail"]["params"] == {"seen": "dhcp_opnexus_address_unknown", "now": "dhcp_opnexus_address"}
    assert not add.called and not backup.called
    old_way = await _execute(client, host_id, plan["token"], ack=True, **change)             # the boolean alone would have let it through
    assert old_way.status_code == 200 and add.called


@pytest.mark.asyncio
async def test_a_risk_free_change_takes_only_an_empty_list(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-ack5")
    plan = (await _preview(client, host_id, **VLAN_ADD)).json()
    assert plan["risks"] == []
    refused = await _execute(client, host_id, plan["token"], risks=["tunable_change"], **VLAN_ADD)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_STALE"
    assert refused.json()["detail"]["params"] == {"seen": "tunable_change", "now": "none"}
    _backup(respx_mock)
    respx_mock.post(_url("/interfaces/vlan_settings/addItem")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "v9"}))
    respx_mock.post(_url("/interfaces/vlan_settings/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/interfaces/vlan_settings/getItem/v9", "vlan", {"if": {"vtnet1": {"selected": 1}}, "tag": "20", "descr": "guests"})
    done = await _execute(client, host_id, plan["token"], risks=[], **VLAN_ADD)
    assert done.status_code == 200, done.text


@pytest.mark.asyncio
async def test_the_list_is_checked_in_shape_and_size(client, respx_mock):
    host_id = await _setup(client, respx_mock, "fw-ack6")
    for bad in (["Not A Code"], ["x" * 65], ["a"] * 33, [""], "tunable_change", [1]):
        resp = await _execute(client, host_id, "0" * 64, risks=bad, **VLAN_ADD)
        assert resp.status_code == 422, bad


@pytest.mark.asyncio
async def test_the_preview_token_does_not_depend_on_the_list(client, respx_mock, opnexus_seen):
    """The token (and with it the fingerprint of an approval) is made by the preview, which takes no list: nothing about a pending approval changes."""
    host_id, change, plan, backup, add = await _two_risk_reservation(client, respx_mock, opnexus_seen, "fw-ack7")
    assert (await _preview(client, host_id, **change, acknowledged_risks=["whatever"])).json()["token"] == plan["token"]


@pytest.mark.asyncio
async def test_the_guard_throttle_is_released_after_a_change_went_through(client, respx_mock, opnexus_seen):
    """H-2: the execute step reads the lease table (starting the 10 s interval); the counter-change right after must not be told
    "cannot read the lease table"."""
    host_id, routes = await _lease_setup(client, respx_mock, "fw-h2")
    opnexus_seen.update(address="192.0.2.101", real_macs=True)
    _backup(respx_mock)
    respx_mock.post(_url("/dnsmasq/settings/addHost")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dh1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fields = _reservation("dhcp_host", "192.0.2.60", OTHER_MAC)
    _item(respx_mock, "/dnsmasq/settings/getHost/dh1", "host", fields)
    change = {"kind": "dhcp_host", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    calls = routes[LEASES_PATH].call_count
    again = (await _preview(client, host_id, kind="dhcp_host", action="del", uuid="dh1", fields={})).json()
    assert _own_warnings(again) == [], again["warnings"]
    assert routes[LEASES_PATH].call_count == calls + 1, "the counter-change's preview read the table instead of being refused"


@pytest.mark.asyncio
async def test_the_guard_throttle_is_kept_when_nothing_went_through(client, respx_mock, opnexus_seen):
    host_id, routes = await _lease_setup(client, respx_mock, "fw-h2b")
    opnexus_seen.update(address="192.0.2.101", real_macs=True)
    await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.60", mac=OTHER_MAC)
    again = await _reservation_plan(client, respx_mock, host_id, "dhcp_host", "add", ip="192.0.2.61", mac=OTHER_MAC)
    assert _own_warnings(again) == ["dhcp_opnexus_mac_unknown"] and routes[LEASES_PATH].call_count == 1


async def _guarded_change(client, respx_mock, opnexus_seen, name, *, backup=200, add=None, reconfigure=None):
    """A reservation of the address whose lease is OPNexus's own: the first preview reads the lease table (and starts the throttle), the second is
    throttled and so shows no risk. Returns (host id, routes, change, the throttled plan, the add route)."""
    host_id, routes = await _lease_setup(client, respx_mock, name)
    opnexus_seen.update(address="192.0.2.101", real_macs=True)
    _backup(respx_mock, status=backup)
    add_route = respx_mock.post(_url("/dnsmasq/settings/addHost")).mock(return_value=add or httpx.Response(200, json={"result": "saved", "uuid": "dh1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=reconfigure or httpx.Response(200, json={"status": "ok"}))
    fields = _reservation("dhcp_host", "192.0.2.60", LEASE_MAC)
    _item(respx_mock, "/dnsmasq/settings/getHost/dh1", "host", fields)
    change = {"kind": "dhcp_host", "action": "add", "fields": fields}
    await _preview(client, host_id, **change)
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["risks"] == [] and _own_warnings(plan) == ["dhcp_opnexus_mac_unknown"] and routes[LEASES_PATH].call_count == 1
    return host_id, routes, change, plan, add_route


@pytest.mark.asyncio
async def test_a_stale_confirmation_gives_the_throttle_back_so_the_next_preview_shows_the_risk(client, respx_mock, opnexus_seen):
    """The person saw only "hardware address unknown" (a throttled preview) and confirmed an empty list; the execute step reads regardless, finds the
    concrete risk and refuses. Its forced read restarted the throttle: without the release the next preview (an approval's does not force) would be
    refused the read, show "unknown" again and the person would go round in circles."""
    host_id, routes, change, plan, add = await _guarded_change(client, respx_mock, opnexus_seen, "fw-h2c")
    refused = await _execute(client, host_id, plan["token"], ack=True, risks=[], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_STALE", refused.text
    assert refused.json()["detail"]["params"]["now"] == "dhcp_opnexus_address" and not add.called
    assert routes[LEASES_PATH].call_count == 2, "the execute step read regardless of the throttle"
    again = (await _preview(client, host_id, **change)).json()
    assert routes[LEASES_PATH].call_count == 3, "the next preview reads the table again instead of being refused"
    assert _risk_codes(again) == ["dhcp_opnexus_address"] and _own_warnings(again) == []
    done = await _execute(client, host_id, again["token"], ack=True, risks=["dhcp_opnexus_address"], **change)
    assert done.status_code == 200 and add.called


FAILED_EXECUTE = {
    "wrong_token": ({}, dict(token="0" * 64, ack=True), "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"),
    "no_acknowledgement": ({}, dict(ack=False), "NETWORK_ACK_REQUIRED"),
    "backup_failed": ({"backup": 500}, dict(ack=True), "NETWORK_BACKUP_FAILED"),
    "write_refused": ({"add": httpx.Response(200, json={"result": "failed"})}, dict(ack=True), "UPSTREAM_REJECTED"),
    "apply_failed": ({"reconfigure": httpx.Response(500, json={"errorMessage": "boom"})}, dict(ack=True), "NETWORK_APPLY_UNCERTAIN"),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario", list(FAILED_EXECUTE))
async def test_an_execute_that_did_not_go_through_keeps_the_throttle(client, respx_mock, opnexus_seen, scenario):
    """H-2 is only for a change that was written AND applied: after a refusal or a failed write the interval that the forced read started stays,
    so a script that retries a failing call cannot make the firewall read its whole lease table every time."""
    setup, call, code = FAILED_EXECUTE[scenario]
    host_id, routes, change, plan, add = await _guarded_change(client, respx_mock, opnexus_seen, f"fw-h2d-{scenario}", **setup)
    refused = await _execute(client, host_id, call.get("token", plan["token"]), ack=call["ack"], **change)
    assert refused.status_code in (409, 502) and refused.json()["detail"]["code"] == code, refused.text
    assert routes[LEASES_PATH].call_count == 2, "the execute step read regardless of the throttle"
    again = (await _preview(client, host_id, **change)).json()
    assert routes[LEASES_PATH].call_count == 2, "the throttle is still in place: this preview was refused the read"
    assert _own_warnings(again) == ["dhcp_opnexus_mac_unknown"]


@pytest.mark.asyncio
async def test_a_kea_reservation_preview_names_the_subnet_by_its_network(client, respx_mock):
    """H-3: the subnet of a reservation is the subnet's UUID on the firewall; the preview carries the network next to it (`labels`)."""
    host_id = await _setup(client, respx_mock, "fw-h3")
    plan = (await _preview(client, host_id, kind="kea_reservation", action="add", fields=DHCP_CHANGES[3][2])).json()
    assert {"field": "subnet", "before": None, "after": "s1"} in plan["changes"]
    assert plan["labels"] == {"subnet": {"s1": "192.168.77.0/24"}}
    unknown = (await _preview(client, host_id, kind="kea_reservation", action="add", fields={**DHCP_CHANGES[3][2], "subnet": "gone"})).json()
    assert unknown["labels"] == {}, "an id the firewall does not list gets no name"
    other = (await _preview(client, host_id, kind="kea_subnet", action="add", fields=DHCP_CHANGES[2][2])).json()
    assert other["labels"] == {} and (await _preview(client, host_id, **VLAN_ADD)).json()["labels"] == {}


# ── P2-02 review follow-up: S4 (DHCP warns about an unclear sync target); S1 is covered in test_network_drift_sync.py ──

@pytest.mark.asyncio
@pytest.mark.parametrize("kind,service,fields", DHCP_CHANGES)
async def test_dhcp_change_with_a_sync_target_that_is_no_node_warns_about_the_unclear_target(client, respx_mock, kind, service, fields):
    """S4: before P2-02 this showed dhcp_ha_sync_target; with a target that no node has it must still say something."""
    ids = await _pair(client, respx_mock, f"k5{kind}")
    _syncs(respx_mock, PAIR["a"], DHCP_SYNC_ITEM[service], target="192.0.2.250")
    plan = (await _preview(client, ids["b"], kind=kind, action="add", fields=fields)).json()
    assert {"code": "dhcp_ha_sync_target_unclear", "params": {"service": service, "source": f"fw-k5{kind}1"}} in plan["warnings"]
    assert "dhcp_ha_sync_target" not in _warning_codes(plan) and plan["blocks"] == [] and plan["can_execute"] is True
    assert "kea_ha_sync_unknown" not in _warning_codes(plan)        # nothing is unreadable here, the target is just nobody's
    assert "192.0.2.250" not in str(plan)


# --- RV18b F-3: the cluster note of the preview -------------------------------------------------------------------------------------------------------

def _plain_net():
    from types import SimpleNamespace
    return SimpleNamespace(management_device=None, interfaces=[], unavailable=set(), vlans=[], gateways=[], dns_hosts=[], can_configure_interfaces=True)


@pytest.mark.parametrize("kind", ["dns_host", "dns_forward", "unbound_settings", "dhcp_range", "kea_subnet", "kea_reservation", "kea_settings", "dnsmasq_option"])
def test_cluster_note_never_names_vips_and_gateways_for_dns_and_dhcp(kind):
    from app.services.ha_sync_service import SyncRole
    from app.services.network_change_service import assess
    for role, expected in (("source", "cluster_synced_by_ha"), ("none", "cluster_peers_setting"), ("unknown", "cluster_peers_setting")):
        sync = SyncRole(role=role)
        ctx = {"ha_sync": sync} if kind.startswith("dns") or kind.startswith("unbound") else {"dhcp_ha_sync": sync}
        _, warnings, _ = assess(kind, "add", None, {}, {}, _plain_net(), set(), ["fw-b"], ctx)
        codes = [w["code"] for w in warnings]
        assert "cluster_peers" not in codes, (kind, role, codes)
        assert expected in codes, (kind, role, codes)
        assert [w["params"]["hosts"] for w in warnings if w["code"] == expected] == ["fw-b"]


def test_cluster_note_for_a_receiver_of_a_dns_sync_is_left_to_its_own_sentence():
    from app.services.ha_sync_service import SyncRole
    from app.services.network_change_service import assess
    _, warnings, blocks = assess("dns_host", "add", None, {}, {}, _plain_net(), set(), ["fw-a"], {"ha_sync": SyncRole(role="receiver", source_host="fw-a")})
    assert not [w for w in warnings if w["code"].startswith("cluster_")]
    assert [b["code"] for b in blocks] == ["dns_ha_sync_target"]


def test_cluster_note_with_vips_and_gateways_stays_for_kinds_the_sync_does_not_carry():
    from app.services.network_change_service import assess
    _, warnings, _ = assess("route", "add", None, {}, {"network": "198.51.100.0/24"}, _plain_net(), set(), ["fw-b"], {})
    assert [w["code"] for w in warnings if w["code"].startswith("cluster_")] == ["cluster_peers"]
