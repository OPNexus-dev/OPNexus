"""The move ISC -> Kea, stage 2 (1.44 Phase 2, P2-20): the report as the rows of a batch change, the prerequisites of the route, the whole way through the batch engine.

Pure part: `isc_migration.to_batch` (order, `$ref`, what never goes in, dependencies, the 100-row split, the second run). Route part: `POST .../dhcp/migration/batch`
(prerequisites, rights, nothing written, nothing logged). End to end: ISC fixture -> rows -> batch preview and execute against the small stateful firewall of the batch
tests (one backup, the writes in order, one Kea reconfigure, `$ref` resolved, a second run makes no duplicate). Everything is synthetic: documentation addresses
(192.0.2.x, 198.18.30.x), MAC addresses 00:00:5e:00:53:xx.
"""
import json
import logging
import re
import time

import httpx
import pytest
from fastapi import HTTPException

from app.schemas.dhcp import DhcpServices, DhcpServiceState
from app.schemas.network import HostNetwork, NetKeaReservation, NetKeaSubnet, NetVip
from app.services import network_kinds_dhcp
from app.services import network_kinds_dhcp as ncs_kinds
from app.services import dhcp_service, ha_sync_service, isc_migration, isc_source, network_batch_service as svc, network_service, opnsense_client
from app.services import network_change_service as ncs
from app.services.isc_dhcp_config import parse
from tests.network_batch_support import FakeFirewall
from tests.opnsense_fixtures import load_text
from tests.test_dhcp_leases import _account, _everything_stored  # noqa: F401
from tests.test_isc_migration import MAC_A, MAC_B, NB, _cfg, _existing, _map
from tests.test_network import _host, _mock
from tests.test_network_batch import _env, _events, _plan as _batch_plan, _preview as _batch_preview, _run as _batch_run
from tests.test_network_changes import MGMT, _unbound_status, opnexus_seen  # noqa: F401 - the fixture is used implicitly

MAC = re.compile(r"00:00:5e:00:53:[0-9a-f]{2}", re.I)
RANGE = "<range><from>192.0.2.100</from><to>192.0.2.150</to></range>"
POOL = "<pool><range><from>192.0.2.160</from><to>192.0.2.169</to></range></pool>"
BODY = RANGE + "<gateway>192.0.2.9</gateway><winsserver>192.0.2.7</winsserver><numberoptions><item><number>224</number><type>string</type><value>\"x\"</value></item></numberoptions>"


def _report(body: str = BODY, existing=None, key: str = "lan", **kw):
    return isc_migration.plan(_cfg(body, key=key, **kw), "kea", existing)


def _batch(body: str = BODY, existing=None, selected=None, key: str = "lan", **kw):
    return isc_migration.to_batch(_report(body, existing, key=key, **kw), key, selected)


def _kinds(plan) -> list[str]:
    return [i["kind"] for i in plan.items]


SUB_UUID = "aaaaaaaa-0000-4000-8000-0000000000a1"


def _sub(**kw):
    base = dict(uuid=SUB_UUID, subnet="192.0.2.0/24", pools="", routers="", dns_servers="", description="")
    base.update(kw)
    return NetKeaSubnet(**base)


# ── the order of the rows and the references ─────────────────────────────────────────────────────────────────────────────────────

def test_the_rows_are_options_then_the_subnet_then_the_reservations_with_references():
    plan = _batch(BODY + _map() + _map(mac=MAC_B, ip="192.0.2.51", host="host-b"))
    assert _kinds(plan) == ["kea_option", "kea_option", "kea_subnet", "kea_reservation", "kea_reservation"]
    assert [r.index for r in plan.rows] == [0, 1, 2, 3, 4] and all(i["action"] == "add" for i in plan.items)
    subnet = plan.items[2]["fields"]
    assert subnet["option"] == "$ref:0,$ref:1", "the subnet names its own options by the rows that add them"
    assert subnet["subnet"] == "192.0.2.0/24" and subnet["pools"] == "192.0.2.100-192.0.2.150" and "interface" not in subnet
    assert [plan.items[i]["fields"]["subnet"] for i in (3, 4)] == ["$ref:2", "$ref:2"]
    assert plan.items[3]["fields"]["hw_address"] == MAC_A and plan.items[3]["fields"]["ip_address"] == "192.0.2.50"
    assert plan.counts == {"kea_option": 2, "kea_subnet": 1, "kea_reservation": 2} and plan.remaining == 0


def test_without_own_options_the_subnet_has_no_option_field_and_the_pools_are_one_per_line():
    plan = _batch(RANGE + POOL)
    assert _kinds(plan) == ["kea_subnet"] and "option" not in plan.items[0]["fields"]
    assert plan.items[0]["fields"]["pools"] == "192.0.2.100-192.0.2.150\n192.0.2.160-192.0.2.169"


def test_every_field_of_every_row_is_one_the_change_flow_takes():
    """The real configuration of the live run L-A0 through all three kinds: no field name the single change would refuse (the preview would make it a row error)."""
    report = isc_migration.plan(parse(load_text("config_isc_dhcp_full.xml").encode()), "kea")
    plan = isc_migration.to_batch(report, "opt1")
    assert set(_kinds(plan)) == {"kea_option", "kea_subnet", "kea_reservation"}
    for row in plan.items:
        assert set(row["fields"]) <= ncs.FIELDS[row["kind"]], (row["kind"], set(row["fields"]) - ncs.FIELDS[row["kind"]])
        assert all(isinstance(v, str) for v in row["fields"].values())


# ── what never goes in ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_conflicts_and_manual_items_are_never_in_the_plan():
    existing = _existing(kea_subnets=[_sub()])
    plan = _batch(BODY + "<maxleasetime>86400</maxleasetime>" + _map(), existing)
    reasons = {s.id: s.reason for s in plan.skipped}
    assert reasons["lan/network/subnet"] == "kea_subnet_exists" and reasons["lan/lease_time/maxleasetime"] == "kea_no_max_lifetime"
    assert "kea_subnet" not in _kinds(plan) and "kea_option" not in _kinds(plan), "a subnet that exists is not overwritten, and nothing is put into it but reservations"
    assert _kinds(plan) == ["kea_reservation"] and plan.items[0]["fields"]["subnet"] == SUB_UUID


def test_an_overlapping_subnet_takes_the_reservations_with_it():
    plan = _batch(BODY + _map(), _existing(kea_subnets=[_sub(subnet="192.0.2.0/25")]))
    assert plan.items == [] and {s.reason for s in plan.skipped if s.category == "staticmap"} == {"kea_subnet_overlaps"}


def test_manual_assignments_stay_out_the_client_identifier_text_among_them():
    plan = _batch(RANGE + _map(mac="", ip="192.0.2.60", host="host-c", cid="01:00:00:5e:00:53:33") + _map(mac="nope", ip="192.0.2.61", host="host-d") + _map())
    assert _kinds(plan) == ["kea_subnet", "kea_reservation"]
    assert {s.reason for s in plan.skipped if s.category == "staticmap"} == {"client_id_unverified", "invalid_mac"}


def test_an_assignment_without_an_address_never_goes_in_not_even_when_ticked():
    """Live 1.44 (LBC-4): OPNsense refuses a Kea reservation without an address; the item is manual, so no selection can put it into a batch."""
    body = RANGE + _map(ip="") + _map(mac=MAC_B, ip="192.0.2.51", host="host-b")
    default = _batch(body)
    assert [i["fields"].get("ip_address") for i in default.items if i["kind"] == "kea_reservation"] == ["192.0.2.51"]
    assert {s.id: s.reason for s in default.skipped}["lan/staticmap/staticmap/1"] == "reservation_without_ip"
    ticked = _batch(body, selected=["lan/network/subnet", "lan/range/range", "lan/staticmap/staticmap/1", "lan/staticmap/staticmap/2"])
    assert [i["fields"].get("ip_address") for i in ticked.items if i["kind"] == "kea_reservation"] == ["192.0.2.51"]
    assert {s.id: s.reason for s in ticked.skipped}["lan/staticmap/staticmap/1"] == "reservation_without_ip"


def test_only_what_is_ticked_goes_in_and_an_id_the_report_does_not_know_is_counted():
    plan = _batch(BODY + _map(), selected=["lan/network/subnet", "lan/range/range", "gone/x/y"])
    assert _kinds(plan) == ["kea_subnet"] and plan.unknown_selected == 1
    assert {s.reason for s in plan.skipped if s.id.startswith("lan/option/")} == {"not_selected"}


def test_an_unknown_interface_is_a_key_error_and_a_target_other_than_kea_is_refused():
    with pytest.raises(KeyError):
        isc_migration.to_batch(_report(), "opt9")
    with pytest.raises(ValueError):
        isc_migration.to_batch(isc_migration.plan(_cfg(BODY), "dnsmasq"), "lan")


# ── dependencies ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_without_the_subnet_nothing_that_belongs_to_it_is_planned():
    """The second review of P2-13 said it: an item whose dependency is not in the plan goes with it, whatever else was ticked."""
    plan = _batch(BODY + _map(), selected=["lan/range/range", "lan/option/winsserver", "lan/staticmap/staticmap/1", "lan/option/gateway"])
    assert plan.items == []
    assert {s.reason for s in plan.skipped if s.id in ("lan/range/range", "lan/option/winsserver", "lan/staticmap/staticmap/1")} == {"dependency_missing"}


def test_the_dependents_of_a_dependent_go_too():
    """An option of an assignment depends on the assignment, and the assignment on the subnet: leave the subnet out and both are gone."""
    body = RANGE + _map(extra="<dnsserver>192.0.2.53</dnsserver>")
    full = _batch(body)
    assert full.items[1]["fields"]["option_data.domain_name_servers"] == "192.0.2.53", "the assignment's own DNS is part of its reservation"
    gone = _batch(body, selected=["lan/range/range", "lan/staticmap/staticmap/1", "lan/staticmap_option/dnsserver/1"])
    assert gone.items == []
    assert {s.reason for s in gone.skipped if s.id != "lan/network/subnet" and s.id in ("lan/range/range", "lan/staticmap/staticmap/1", "lan/staticmap_option/dnsserver/1")} == {"dependency_missing"}


def test_an_option_of_an_assignment_without_the_assignment_does_not_make_a_reservation():
    body = RANGE + _map(extra="<dnsserver>192.0.2.53</dnsserver>")
    plan = _batch(body, selected=["lan/network/subnet", "lan/range/range", "lan/staticmap_option/dnsserver/1"])
    assert _kinds(plan) == ["kea_subnet"], "no reservation with only an option in it"
    assert {s.id: s.reason for s in plan.skipped}["lan/staticmap_option/dnsserver/1"] == "dependency_missing"


def test_a_reservation_whose_subnet_is_neither_in_the_batch_nor_on_the_firewall_is_dropped():
    report = _report(RANGE + _map())
    for iface in report.interfaces:
        for item in iface.items:
            if item.category == "staticmap":
                item.depends_on = []          # as if the report had not said so: the plan must still not write a reservation into nothing
    plan = isc_migration.to_batch(report, "lan", ["lan/staticmap/staticmap/1"])
    assert plan.items == [] and {s.reason for s in plan.skipped if s.id == "lan/staticmap/staticmap/1"} == {"dependency_missing"}


def test_an_object_that_cannot_be_made_whole_is_dropped_with_its_items():
    report = _report(RANGE + _map())
    staticmap = next(i for i in report.interfaces[0].items if i.category == "staticmap")
    del staticmap.targets[0].fields["hw_address"]          # neither a MAC address nor a client id
    plan = isc_migration.to_batch(report, "lan")
    assert _kinds(plan) == ["kea_subnet"] and {s.id: s.reason for s in plan.skipped}["lan/staticmap/staticmap/1"] == "incomplete_object"


# ── more than 100 objects, and a second run ───────────────────────────────────────────────────────────────────────────────────

def _many(n: int) -> str:
    return "".join(_map(mac=f"00:00:5e:00:53:{i % 256:02x}", ip=f"198.18.{30 + i // 250}.{i % 250 + 1}", host=f"host-{i}") for i in range(n))


BIG_NET = "<lan><enable>1</enable><ipaddr>198.18.30.1</ipaddr><subnet>23</subnet><descr>LAN</descr></lan>"


def test_more_than_100_objects_are_split_per_interface_and_the_next_call_plans_the_rest_into_the_subnet_that_exists_then():
    body = "<range><from>198.18.31.200</from><to>198.18.31.210</to></range>" + _many(150)
    first = _batch(body, nets=BIG_NET)
    assert len(first.items) == 100 and _kinds(first)[0] == "kea_subnet" and first.counts == {"kea_subnet": 1, "kea_reservation": 99} and first.remaining == 51
    # the first batch is applied: the subnet and its 99 reservations are on the firewall; the next plan holds the rest, into the subnet that is there
    done = [NetKeaReservation(uuid=f"r{n}", subnet="198.18.30.0/23", ip_address=i["fields"]["ip_address"], hw_address=i["fields"]["hw_address"], hostname="", description="")
            for n, i in enumerate(first.items[1:])]
    existing = _existing(kea_subnets=[_sub(subnet="198.18.30.0/23")], kea_reservations=done)
    second = _batch(body, existing, nets=BIG_NET)
    assert len(second.items) == 51 and set(_kinds(second)) == {"kea_reservation"} and second.remaining == 0
    assert {i["fields"]["subnet"] for i in second.items} == {SUB_UUID} and second.already_present == 99
    assert not {i["fields"]["ip_address"] for i in second.items} & {r.ip_address for r in done}


def test_an_object_is_whole_only_with_what_makes_it_that_object():
    from app.schemas.dhcp_migration import MigrationTarget
    def obj(kind, **fields):
        return MigrationTarget(ref="x", kind=kind, fields=fields)
    problem = isc_migration._object_problem
    # a reservation names its client by the MAC address OR by the client id, never both and never neither
    assert not problem(obj("kea_reservation", hw_address=MAC_A)) and not problem(obj("kea_reservation", client_id="01:aa"))
    assert problem(obj("kea_reservation", hw_address=MAC_A, client_id="01:aa")) and problem(obj("kea_reservation", ip_address="192.0.2.1"))
    assert not problem(obj("kea_subnet", subnet="192.0.2.0/24")) and problem(obj("kea_subnet", pools="192.0.2.1-192.0.2.9"))
    whole = dict(code="224", encoding="string", data="x", description="d")
    assert not problem(obj("kea_option", **whole))
    for name in whole:
        assert problem(obj("kea_option", **{k: v for k, v in whole.items() if k != name})), name


def test_the_list_of_what_is_left_out_is_capped_but_counted():
    body = "<range><from>198.18.31.200</from><to>198.18.31.210</to></range>" + _many(350)
    plan = _batch(body, selected=["lan/network/subnet", "lan/range/range"], nets=BIG_NET)
    assert _kinds(plan) == ["kea_subnet"]
    assert len(plan.skipped) == isc_migration.SKIPPED_SHOWN == 300 and plan.skipped_total == 350


def test_the_row_limit_is_a_parameter_and_the_head_always_fits():
    plan = isc_migration.to_batch(_report(BODY + _map() + _map(mac=MAC_B, ip="192.0.2.51", host="host-b")), "lan", max_rows=4)
    assert len(plan.items) == 4 and plan.remaining == 1
    with pytest.raises(ValueError):
        isc_migration.to_batch(_report(BODY), "lan", max_rows=3)       # the options and the subnet alone do not fit: refused, never cut


def test_a_second_run_creates_no_duplicate_and_says_what_is_there_already():
    first = _batch(RANGE + _map() + _map(mac=MAC_B, ip="192.0.2.51", host="host-b"))
    assert first.counts == {"kea_subnet": 1, "kea_reservation": 2}
    there = [NetKeaReservation(uuid="r1", subnet="192.0.2.0/24", ip_address="192.0.2.50", hw_address=MAC_A, hostname="host-a", description=""),
             NetKeaReservation(uuid="r2", subnet="192.0.2.0/24", ip_address="192.0.2.51", hw_address=MAC_B, hostname="host-b", description="")]
    second = _batch(RANGE + _map() + _map(mac=MAC_B, ip="192.0.2.51", host="host-b"), _existing(kea_subnets=[_sub()], kea_reservations=there))
    assert second.items == [] and second.already_present == 2 and second.remaining == 0
    report = _report(RANGE + _map(), _existing(kea_subnets=[_sub()], kea_reservations=there[:1]))
    item = next(i for i in report.interfaces[0].items if i.category == "staticmap")
    assert (item.verdict, item.reason, item.targets) == ("not_needed", "reservation_already_present", [])


def test_the_same_address_with_another_mac_address_is_a_conflict_not_a_duplicate():
    other = [NetKeaReservation(uuid="r1", subnet="192.0.2.0/24", ip_address="192.0.2.50", hw_address=MAC_B, hostname="", description="")]
    plan = _batch(RANGE + _map(), _existing(kea_subnets=[_sub()], kea_reservations=other))
    assert plan.items == [] and plan.already_present == 0
    assert {s.id: s.reason for s in plan.skipped}["lan/staticmap/staticmap/1"] == "reservation_exists_ip"


def test_the_reservation_check_sees_the_network_the_firewall_names_in_its_display_text():
    """The inventory holds the subnet of a reservation as the firewall's display text (its network), the raw uuid only when the row has no text (a real row has `%subnet`)."""
    for shown in ("192.0.2.0/24", SUB_UUID):
        there = [NetKeaReservation(uuid="r1", subnet=shown, ip_address="192.0.2.77", hw_address=MAC_A, hostname="", description="")]
        item = next(i for i in _report(RANGE + _map(), _existing(kea_subnets=[_sub()], kea_reservations=there)).interfaces[0].items if i.category == "staticmap")
        assert (item.verdict, item.reason) == ("conflict", "reservation_exists_mac"), shown


def test_without_the_assignments_no_reservation_is_planned():
    report = isc_migration.redact(_report(RANGE + _map()))
    plan = isc_migration.to_batch(report, "lan")
    assert _kinds(plan) == ["kea_subnet"] and plan.reservations_hidden is True


def test_a_batch_names_the_other_interfaces_that_isc_still_serves_and_the_unrequested_options():
    """Live 1.44 (LD-1, LD-6): Kea cannot start while ISC runs on any interface, and the interfaces that stay lose their DHCP when it does; own Kea
    options reach every client of the subnet."""
    from tests.test_isc_migration import _two_interfaces
    report = isc_migration.plan(_two_interfaces(body="<winsserver>192.0.2.7</winsserver>"), "kea")
    lan, opt1 = isc_migration.to_batch(report, "lan"), isc_migration.to_batch(report, "opt1")
    assert "isc_other_interfaces" in lan.notes and "isc_other_interfaces" in opt1.notes, "each interface has the other one"
    assert "kea_options_unrequested" in lan.notes and "kea_options_unrequested" not in opt1.notes, "only a batch that moves an own option says it"
    alone = _batch(BODY)
    assert "isc_other_interfaces" not in alone.notes and "kea_options_unrequested" in alone.notes
    off = isc_migration.plan(_two_interfaces(second=""), "kea")
    assert "isc_other_interfaces" not in isc_migration.to_batch(off, "lan").notes, "ISC is not enabled on the other interface"


def test_notes_name_the_autocollect_fill_in_and_a_subnet_without_pools():
    plan = _batch("")
    assert plan.notes == ["subnet_without_pools", "autocollect_filled_on_save"]
    assert "autocollect_filled_on_save" not in _batch(RANGE + "<gateway>192.0.2.9</gateway>").notes
    assert _batch(RANGE + "<gateway>192.0.2.9</gateway>").items[0]["fields"]["option_data_autocollect"] == "0"


# ── the route: prerequisites, rights, nothing written ─────────────────────────────────────────────────────────────────────────

SYNTHETIC = "config_isc_dhcp_synthetic.xml"


def _services(kea: bool | None = True) -> DhcpServices:
    return DhcpServices(backend="isc", isc=DhcpServiceState(installed=True, enabled=True, running=True), kea=DhcpServiceState(installed=kea, enabled=False, running=False), dnsmasq=DhcpServiceState(installed=False, enabled=False, running=False))


def _settings(enabled="0", interfaces=(), manual="0"):
    return {"general": {"enabled": enabled, "manual_config": manual, "interfaces": {k: {"value": k, "selected": int(k in interfaces)} for k in ("lan", "opt1", "opt2")}}}


class _Fw:
    """What the route reads, replaced at the places it reads from: nothing of the firewall's API is needed to judge the prerequisites."""

    def __init__(self, monkeypatch, xml: str = SYNTHETIC, net: HostNetwork | None = None):
        self.settings = _settings()
        self.role = ha_sync_service.SyncRole("none")
        self.services = _services()
        self.net = net
        self.isc = parse(load_text(xml).encode()) if isinstance(xml, str) and xml.endswith(".xml") else xml
        self.isc_status = "ok"
        self.reads = {"settings": 0, "isc": 0}

        async def live(host, *, account=None):
            self.reads["isc"] += 1
            return (self.isc.model_copy(deep=True) if self.isc is not None else None), self.isc_status

        async def get_settings(host, kind, paths):
            self.reads["settings"] += 1
            if isinstance(self.settings, Exception):
                raise self.settings
            return self.settings

        async def detect(host, fresh=False):
            return self.services

        async def role(db, host, item):
            return self.role

        async def inventory(host):
            if isinstance(self.net, Exception):
                raise self.net
            return self.net or HostNetwork(host_id=str(host.id), host_name=host.name, interfaces=[], vlans=[], vips=[], gateways=[], routes=[],
                                           management_device=None, can_configure_interfaces=True, unavailable=[])

        monkeypatch.setattr(isc_source, "live", live)
        monkeypatch.setattr(opnsense_client, "get_settings_item", get_settings)
        monkeypatch.setattr(dhcp_service, "detect", detect)
        monkeypatch.setattr(ha_sync_service, "sync_role", role)
        monkeypatch.setattr(network_service, "get_host_network", inventory)


from app.routers import dhcp_migration as _migration_router

REAL_INTERVAL = _migration_router.BATCH_INTERVAL


@pytest.fixture(autouse=True)
def _vip_status(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


def _mig(**kw) -> dict:
    """The source and the time of a migration batch: the server refuses one without its plan time, or an old one (M1 of the review)."""
    return {"source": "migration", "planned_at": int(time.time()), **kw}


async def _call(client, host_id, interface="opt1", selected=None, target="kea", fingerprint=None, enable_kea=None):
    body: dict = {"interface": interface}
    if enable_kea is not None:
        body["enable_kea"] = enable_kea
    if selected is not None:
        body["selected"] = selected
    if fingerprint is not None:
        body["report_fingerprint"] = fingerprint
    return await client.post(f"/api/hosts/{host_id}/dhcp/migration/batch?target={target}", json=body)


async def _host_id(client, respx_mock, name="fw-mig2", base="https://fw-mig2.test"):
    return await _host(client, respx_mock, base=base, name=name)


@pytest.mark.asyncio
async def test_the_route_plans_one_interface_and_writes_nothing(client, respx_mock, monkeypatch):
    _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    before = len(respx_mock.calls)
    r = await _call(client, host_id, "lan")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store", r.text
    body = r.json()
    assert body["isc_status"] == "ok" and body["blocks"] == [] and body["valid_for_s"] == 300 and body["interface"] == "lan"
    assert body["plan"]["items"] and body["plan"]["counts"]["kea_subnet"] == 1
    assert {c.request.method for c in respx_mock.calls[before:]} <= {"GET"}, "the plan reads only"


@pytest.mark.asyncio
async def test_kea_serving_the_interface_blocks_the_assistant(client, respx_mock, monkeypatch):
    fw = _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    fw.settings = _settings(enabled="1", interfaces=("lan",))
    body = (await _call(client, host_id, "lan")).json()
    assert body["plan"] is None and body["blocks"] == [{"code": "kea_serves_interface", "params": {"interface": "lan"}}]
    # another interface is free; Kea switched off serves none, whatever the list says
    assert (await _call(client, host_id, "opt1")).json()["blocks"] == []
    fw.settings = _settings(enabled="0", interfaces=("lan",))
    assert (await _call(client, host_id, "lan")).json()["blocks"] == []


@pytest.mark.asyncio
async def test_unreadable_kea_state_is_a_block_not_a_pass(client, respx_mock, monkeypatch):
    fw = _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    fw.settings = opnsense_client.OpnsenseAPIError(502, "x")
    assert [b["code"] for b in (await _call(client, host_id, "lan")).json()["blocks"]] == ["kea_state_unreadable"]
    fw.settings = {}                                 # an answer without the fields is no answer
    assert [b["code"] for b in (await _call(client, host_id, "lan")).json()["blocks"]] == ["kea_state_unreadable"]
    fw.settings = {"general": {"interfaces": {}}}      # "enabled" is missing: Kea may well run
    assert [b["code"] for b in (await _call(client, host_id, "lan")).json()["blocks"]] == ["kea_state_unreadable"]
    fw.settings = _settings()
    fw.services = _services(kea=None)
    assert [b["code"] for b in (await _call(client, host_id, "lan")).json()["blocks"]] == ["kea_state_unreadable"]
    fw.services = _services(kea=False)
    assert "kea_not_installed" in [b["code"] for b in (await _call(client, host_id, "lan")).json()["blocks"]]


@pytest.mark.asyncio
async def test_a_receiver_of_the_kea_sync_and_a_manual_kea_block(client, respx_mock, monkeypatch):
    fw = _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    fw.role = ha_sync_service.SyncRole("receiver", source_host="fw-source")
    assert (await _call(client, host_id, "lan")).json()["blocks"] == [{"code": "kea_sync_receiver", "params": {"source": "fw-source"}}]
    fw.role = ha_sync_service.SyncRole("source")
    assert (await _call(client, host_id, "lan")).json()["blocks"] == []
    fw.settings = _settings(manual="1")
    assert [b["code"] for b in (await _call(client, host_id, "lan")).json()["blocks"]] == ["kea_manual_config"]


@pytest.mark.asyncio
async def test_objects_of_kea_that_cannot_be_read_stop_the_plan(client, respx_mock, monkeypatch):
    fw = _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    fw.net = opnsense_client.OpnsenseAPIError(502, "x")
    assert [b["code"] for b in (await _call(client, host_id, "lan")).json()["blocks"]] == ["kea_inventory_unreadable"]
    fw.net = HostNetwork(host_id="h", host_name="fw", interfaces=[], vlans=[], vips=[], gateways=[], routes=[], management_device=None, can_configure_interfaces=True,
                         unavailable=["kea_reservations"])
    body = (await _call(client, host_id, "lan")).json()
    assert body["plan"] is None and [b["code"] for b in body["blocks"]] == ["kea_inventory_unreadable"]


@pytest.mark.asyncio
async def test_the_isc_states_and_an_unknown_interface_are_answers_not_errors(client, respx_mock, monkeypatch):
    fw = _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    assert (await _call(client, host_id, "nope")).json()["blocks"] == [{"code": "interface_unknown", "params": {"interface": "nope"}}]
    for status in ("throttled", "unavailable"):
        fw.isc, fw.isc_status = None, status
        body = (await _call(client, host_id, "lan")).json()
        assert body["isc_status"] == status and body["plan"] is None
    fw.services = DhcpServices(backend="kea", isc=DhcpServiceState(installed=False, enabled=False, running=False), kea=DhcpServiceState(installed=True, enabled=False, running=False),
                               dnsmasq=DhcpServiceState(installed=False, enabled=False, running=False))
    assert (await _call(client, host_id, "lan")).json()["isc_status"] == "none"


@pytest.mark.asyncio
async def test_only_kea_is_a_target_and_the_interface_is_checked(client, respx_mock, monkeypatch):
    _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    assert (await _call(client, host_id, "lan", target="dnsmasq")).status_code == 422
    assert (await client.post(f"/api/hosts/{host_id}/dhcp/migration/batch", json={"interface": "../x"})).status_code == 422
    assert (await client.post(f"/api/hosts/{host_id}/dhcp/migration/batch", json={"interface": "lan", "selected": ["x" * 201]})).status_code == 422


@pytest.mark.asyncio
async def test_the_assignments_are_in_the_rows_only_with_hosts_leases_and_that_is_audited_without_content(client, respx_mock, monkeypatch):
    _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    shown = await _call(client, host_id, "lan")
    assert MAC.search(shown.text) and shown.json()["plan"]["reservations_hidden"] is False
    events = await _events(host_id, "dhcp")
    audited = [e for e in events if e.action == "migration.batch"]
    assert len(audited) == 1 and audited[0].details["rows"] > 0 and not MAC.search(str(audited[0].details))
    # hosts.prepare and hosts.read, but not hosts.leases: the subnet and the options, no assignment, nothing audited
    assert (await client.post("/api/roles", json={"name": "Preparer", "permissions": ["hosts.read", "hosts.prepare"]})).status_code == 201
    viewer = await _account(client, "pia-preparer", "preparer")
    try:
        r = await viewer.post(f"/api/hosts/{host_id}/dhcp/migration/batch", json={"interface": "lan"})
        body = r.json()
        assert r.status_code == 200 and body["plan"]["reservations_hidden"] is True and not MAC.search(r.text)
        assert {i["kind"] for i in body["plan"]["items"]} == {"kea_subnet"} or "kea_reservation" not in {i["kind"] for i in body["plan"]["items"]}
    finally:
        await viewer.aclose()
    assert len([e for e in await _events(host_id, "dhcp") if e.action == "migration.batch"]) == 1


@pytest.mark.asyncio
async def test_the_rows_need_hosts_prepare_and_hosts_read(client, respx_mock, monkeypatch):
    _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    assert (await client.post("/api/roles", json={"name": "ReadOnly", "permissions": ["hosts.read"]})).status_code == 201
    assert (await client.post("/api/roles", json={"name": "PrepOnly", "permissions": ["hosts.prepare"]})).status_code == 201
    for name, role in (("rita-readonly", "readonly"), ("paul-preponly", "preponly")):
        who = await _account(client, name, role)
        try:
            r = await who.post(f"/api/hosts/{host_id}/dhcp/migration/batch", json={"interface": "lan"})
            assert r.status_code == 403, (name, r.text)
        finally:
            await who.aclose()


@pytest.mark.asyncio
async def test_a_second_plan_of_one_firewall_inside_the_interval_is_throttled_and_a_slow_firewall_ends_the_plan(client, respx_mock, monkeypatch):
    from app.routers import dhcp_migration
    from app.services import dhcp_leases
    _Fw(monkeypatch)
    monkeypatch.setattr(dhcp_migration, "BATCH_INTERVAL", REAL_INTERVAL)       # the other tests of the file switch the interval off
    dhcp_leases._last_read.clear()
    host_id = await _host_id(client, respx_mock)
    first = await _call(client, host_id, "lan")
    assert first.status_code == 200
    # the second plan is refused before anything is read
    again = await _call(client, host_id, "lan")
    assert again.status_code == 429 and again.json()["detail"]["code"] == "NETWORK_BATCH_THROTTLED"
    assert dhcp_migration.BATCH_DEADLINE <= 60 and REAL_INTERVAL >= 1


@pytest.mark.asyncio
async def test_a_deadline_overrun_is_a_502_not_a_hang(client, respx_mock, monkeypatch):
    import asyncio
    from app.routers import dhcp_migration
    fw = _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)

    async def slow(host, *, account=None):
        await asyncio.sleep(5)
        return fw.isc, "ok"
    monkeypatch.setattr(isc_source, "live", slow)
    monkeypatch.setattr(dhcp_migration, "BATCH_DEADLINE", 0.2)
    r = await _call(client, host_id, "lan")
    assert r.status_code == 502 and r.json()["detail"]["code"] == "HOST_REQUEST_FAILED"


@pytest.mark.asyncio
async def test_no_option_value_and_no_mac_address_reaches_a_log(client, respx_mock, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock)
    shown = await _call(client, host_id, "lan")
    assert MAC.search(shown.text)
    for place in (await _everything_stored(), caplog.text):
        assert not MAC.search(place) and "host-192-0-2" not in place


# ── end to end: ISC fixture -> rows -> the batch engine -> the firewall ───────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _no_throttle(monkeypatch):
    from app.routers import dhcp_migration
    monkeypatch.setattr(svc, "PREVIEW_INTERVAL", 0)
    monkeypatch.setattr(svc, "MISMATCH_INTERVAL", 0)
    monkeypatch.setattr(dhcp_migration, "BATCH_INTERVAL", 0)
    svc._display_cache.clear()
    svc._mismatch_at.clear()


@pytest.mark.asyncio
async def test_the_real_configuration_goes_through_the_batch_engine_in_order_with_one_backup_and_one_kea_apply(client, respx_mock, monkeypatch):
    from app.services import network_service as ns
    real_inventory = ns.get_host_network
    host_id = await _host(client, respx_mock, base=MGMT, name="fw-mig3")
    fw = FakeFirewall(respx_mock, MGMT)
    _mock(respx_mock, base=MGMT)
    _unbound_status(respx_mock, MGMT)
    stub = _Fw(monkeypatch, "config_isc_dhcp_full.xml")
    monkeypatch.setattr(ns, "get_host_network", real_inventory)      # the batch engine reads the real inventory of the mock firewall
    rows = (await _call(client, host_id, "opt1")).json()
    assert rows["blocks"] == [], rows
    items = rows["plan"]["items"]
    assert [i["kind"] for i in items][:3] == ["kea_option"] * 3 and items[3]["kind"] == "kea_subnet" and "option" in items[3]["fields"]
    preview = await _batch_plan(client, host_id, items, **_mig(label="ISC to Kea opt1"))
    assert preview["rows"][3]["refs"] == [{"field": "option", "index": i} for i in range(3)] and preview["rows"][3]["ref"] == {"field": "option", "index": 0}
    assert preview["can_execute"], preview["blocks"]
    risks = sorted({g["code"] for g in preview["risks"]})
    resp = await _batch_run(client, host_id, items, preview["token"], ack=bool(risks), risks=risks if risks else None, **_mig(label="ISC to Kea opt1"))
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert result["status"] in ("applied", "unverified") and result["apply"] == {"kea": "ok"}
    assert fw.backups == 1 and fw.reconfigured == ["kea"], "one backup, ONE Kea apply for options, subnet and reservations together"
    kinds = [k for _a, k, _u, _p in fw.writes]
    assert kinds == [i["kind"] for i in items] and kinds.index("kea_subnet") > max(n for n, k in enumerate(kinds) if k == "kea_option")
    option_uuids = [result["created"][str(n)] for n in range(3)]
    subnet_uuid = result["created"]["3"]
    written_subnet = fw.writes[3][3]
    assert sorted(written_subnet["option"].split(",")) == sorted(option_uuids) and "$ref" not in str(fw.writes)
    assert all(w[3]["subnet"] == subnet_uuid for w in fw.writes if w[1] == "kea_reservation")
    assert "interface" not in written_subnet and "\n" in written_subnet["pools"], "several pools are written one per line; the subnet has no interface binding"
    batch = await _events(host_id)
    assert batch[0].details["source"] == "migration" and batch[0].details["label"] == "ISC to Kea opt1"
    assert stub.reads["isc"] == 1


async def _e2e(client, respx_mock, monkeypatch, name, xml="config_isc_dhcp_full.xml", settings=False):
    """The end-to-end set-up of the file: a mock firewall behind the batch engine, the ISC side and the prerequisites stubbed."""
    from app.services import network_service as ns
    real_inventory = ns.get_host_network
    host_id = await _host(client, respx_mock, base=MGMT, name=name)
    fw = FakeFirewall(respx_mock, MGMT, settings=settings)
    _mock(respx_mock, base=MGMT)
    _unbound_status(respx_mock, MGMT)
    stub = _Fw(monkeypatch, xml)
    monkeypatch.setattr(ns, "get_host_network", real_inventory)
    monkeypatch.setattr(network_kinds_dhcp, "RECHECK_SECONDS", 0)
    return host_id, fw, stub


def _kea_state(enabled, running):
    return DhcpServices(backend="kea" if enabled else "isc", isc=DhcpServiceState(installed=True, enabled=True, running=True),
                        kea=DhcpServiceState(installed=True, enabled=enabled, running=running), dnsmasq=DhcpServiceState(installed=False, enabled=False, running=False))


async def _apply_plan(client, host_id, interface="opt1"):
    items = (await _call(client, host_id, interface)).json()["plan"]["items"]
    preview = await _batch_plan(client, host_id, items, **_mig())
    risks = sorted({g["code"] for g in preview["risks"]})
    resp = await _batch_run(client, host_id, items, preview["token"], ack=bool(risks), risks=risks or None, **_mig())
    return items, resp


@pytest.mark.asyncio
async def test_a_migration_batch_with_kea_switched_off_is_applied_not_uncertain(client, respx_mock, monkeypatch):
    """The expected state while a migration prepares its objects: Kea is OFF and its service is stopped. That is no failure (H1 of the review)."""
    host_id, fw, stub = await _e2e(client, respx_mock, monkeypatch, "fw-mig7")
    fw.status["kea"] = "stopped"
    stub.services = _kea_state(False, False)
    items, resp = await _apply_plan(client, host_id)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] in ("applied", "unverified") and body["apply"] == {"kea": "ok"}
    statuses = [e.status for e in await _events(host_id)]
    assert statuses == ["started", body["status"]], "no apply_uncertain: the next batch of this firewall is not marked unfinished"
    # and the next batch (the second half of a split, or the way back) is not held up by an unfinished one
    again = await _batch_plan(client, host_id, [{"kind": "kea_option", "action": "add", "fields": {"code": "230", "encoding": "hex", "data": "79", "description": "next"}}], **_mig())
    assert "network_batch_unfinished" not in [b["code"] for b in again["blocks"]] and again["can_execute"] is True


@pytest.mark.asyncio
async def test_a_migration_batch_after_which_the_enabled_kea_does_not_run_is_uncertain(client, respx_mock, monkeypatch):
    host_id, fw, stub = await _e2e(client, respx_mock, monkeypatch, "fw-mig8")
    fw.status["kea"] = "stopped"
    stub.services = _kea_state(True, False)
    _items, resp = await _apply_plan(client, host_id)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN", resp.text
    assert resp.json()["detail"]["params"]["result"]["apply"] == {"kea": "not_running"}


@pytest.mark.asyncio
@pytest.mark.parametrize("service,enabled,running,expected", [
    ("kea", False, False, "ok"), ("kea", True, True, "ok"), ("kea", True, False, "not_running"), ("kea", None, None, "unknown"), ("kea", None, False, "unknown"),
    ("dnsmasq", False, False, "not_running"), ("unbound", True, False, "not_running"),
])
async def test_what_a_service_that_does_not_report_running_after_the_apply_means(monkeypatch, service, enabled, running, expected):
    monkeypatch.setattr(network_kinds_dhcp, "RECHECK_SECONDS", 0)
    calls = []

    async def detect(host, fresh=False):
        calls.append(fresh)
        return _kea_state(enabled, running)

    monkeypatch.setattr(dhcp_service, "detect", detect)
    assert await svc._stopped(object(), service) == expected
    assert all(calls), "always a fresh read"


@pytest.mark.asyncio
async def test_a_kea_settings_answer_without_the_enabled_flag_is_unknown_never_ok(monkeypatch):
    """Through the REAL detection (only the four reads of the firewall are replaced): the firewall answered, but the answer has no `general.enabled`. Kea may
    well be on and stopped, so the result of the apply is "unknown" (the batch ends `apply_uncertain`), and the detection says `enabled` is unknown, not off (N4)."""
    import uuid
    from types import SimpleNamespace
    monkeypatch.setattr(network_kinds_dhcp, "RECHECK_SECONDS", 0)
    kea = {"dhcpv4": {"general": {"interfaces": {}}}}

    async def kea_get(host):
        return kea

    async def dnsmasq_get(host):
        return {"dnsmasq": {"enable": "0", "dhcp_ranges": {}}}

    async def leases(host, row_count=1):
        raise opnsense_client.OpnsenseAPIError(404, "x")

    async def services(host):
        return {"rows": []}

    monkeypatch.setattr(opnsense_client, "kea_dhcpv4_settings", kea_get)
    monkeypatch.setattr(opnsense_client, "dnsmasq_settings", dnsmasq_get)
    monkeypatch.setattr(opnsense_client, "isc_leases", leases)
    monkeypatch.setattr(opnsense_client, "search_services", services)
    host = SimpleNamespace(id=uuid.uuid4())
    state = (await dhcp_service.detect(host, fresh=True)).kea
    assert state.installed is True and state.enabled is None
    assert await svc._stopped(host, "kea") == "unknown"
    # the same answer with the flag "0" is the expected state of a migration that prepares its objects, and "1" with no service in the list did not come up
    kea["dhcpv4"]["general"]["enabled"] = "0"
    assert await svc._stopped(host, "kea") == "ok"
    kea["dhcpv4"]["general"]["enabled"] = "1"
    assert await svc._stopped(host, "kea") == "not_running"
    dhcp_service.forget(host.id)


@pytest.mark.asyncio
async def test_a_state_that_cannot_be_read_at_all_is_unknown_never_ok(monkeypatch):
    async def detect(host, fresh=False):
        raise RuntimeError("boom")

    monkeypatch.setattr(dhcp_service, "detect", detect)
    assert await svc._stopped(object(), "kea") == "unknown"


@pytest.mark.asyncio
async def test_kea_that_comes_back_a_moment_after_the_restart_is_ok(monkeypatch):
    monkeypatch.setattr(network_kinds_dhcp, "RECHECK_SECONDS", 0)
    answers = iter([_kea_state(True, False), _kea_state(True, True)])

    async def detect(host, fresh=False):
        return next(answers)

    monkeypatch.setattr(dhcp_service, "detect", detect)
    assert await svc._stopped(object(), "kea") == "ok"


AUTOCOLLECT_BODIES = [
    "<gateway>192.0.2.1</gateway>", "<dnsserver>192.0.2.1</dnsserver>", "<ntpserver>192.0.2.1</ntpserver>",
    "<gateway>192.0.2.1</gateway><dnsserver>192.0.2.1</dnsserver><ntpserver>192.0.2.1</ntpserver>"]


@pytest.mark.parametrize("body", AUTOCOLLECT_BODIES)
def test_a_value_that_is_the_interface_address_is_not_sent_when_the_subnet_collects_it_itself(body):
    """H2 of the review: with `option_data_autocollect = 1` the preview refuses router, DNS and NTP fields (`kea_autocollect_overrides`); the plan must not send them."""
    report = _report(RANGE + body)
    items = {i.id: i for i in report.interfaces[0].items}
    for source in ("gateway", "dnsserver", "ntpserver"):
        if f"<{source}>" in body:
            item = items[f"lan/option/{source}"]
            assert (item.verdict, item.reason, item.targets) == ("not_needed", "autocollect_same", []), source
    plan = isc_migration.to_batch(report, "lan")
    fields = plan.items[0]["fields"]
    assert plan.items[0]["kind"] == "kea_subnet" and fields["option_data_autocollect"] == "1"
    assert not set(fields) & set(ncs_kinds.KEA_AUTOCOLLECT_FIELDS)


def test_the_value_names_of_the_report_and_of_the_assessment_are_the_same():
    assert isc_migration.KEA_AUTOCOLLECT_FIELDS == network_kinds_dhcp.KEA_AUTOCOLLECT_FIELDS


def test_a_router_that_is_not_the_interface_address_turns_the_collection_off_and_is_sent():
    plan = _batch(RANGE + "<gateway>192.0.2.9</gateway><dnsserver>192.0.2.1</dnsserver>")
    fields = plan.items[0]["fields"]
    assert fields["option_data_autocollect"] == "0" and fields["option_data.routers"] == "192.0.2.9"


@pytest.mark.asyncio
@pytest.mark.parametrize("body", AUTOCOLLECT_BODIES)
async def test_such_a_plan_can_be_executed(client, respx_mock, monkeypatch, body):
    host_id, fw, stub = await _e2e(client, respx_mock, monkeypatch, "fw-mig10", xml=_cfg(RANGE + body + _map()))
    stub.services = _kea_state(False, False)
    fw.status["kea"] = "stopped"
    items = (await _call(client, host_id, "lan")).json()["plan"]["items"]
    preview = await _batch_plan(client, host_id, items, **_mig())
    assert [b["code"] for b in preview["blocks"]] == [] and preview["can_execute"] is True, preview["blocks"]


@pytest.mark.asyncio
async def test_running_the_wizard_twice_plans_nothing_the_second_time(client, respx_mock, monkeypatch):
    from app.services import network_service as ns
    real_inventory = ns.get_host_network
    host_id = await _host(client, respx_mock, base=MGMT, name="fw-mig4")
    fw = FakeFirewall(respx_mock, MGMT)
    _mock(respx_mock, base=MGMT)
    _unbound_status(respx_mock, MGMT)
    _Fw(monkeypatch, "config_isc_dhcp_full.xml")
    monkeypatch.setattr(ns, "get_host_network", real_inventory)
    items = (await _call(client, host_id, "opt1")).json()["plan"]["items"]
    preview = await _batch_plan(client, host_id, items, **_mig())
    risks = sorted({g["code"] for g in preview["risks"]})
    assert (await _batch_run(client, host_id, items, preview["token"], ack=bool(risks), risks=risks or None, **_mig())).status_code == 200
    writes = len(fw.writes)
    again = (await _call(client, host_id, "opt1")).json()
    created = sum(1 for i in items if i["kind"] == "kea_reservation")
    assert created >= 1 and again["blocks"] == [] and again["plan"]["items"] == [] and again["plan"]["already_present"] == created
    reasons = {s["reason"] for s in again["plan"]["skipped"]}
    assert "kea_subnet_exists" in reasons, reasons
    assert len(fw.writes) == writes


@pytest.mark.asyncio
async def test_a_batch_of_this_kind_is_deleted_by_the_normal_means(client, respx_mock, monkeypatch):
    """The rows carry no state of their own: the objects the batch made are ordinary Kea objects, and the batch's inverse (delete the added objects, reservations first)
    is a batch change like any other (P2-21 builds the button; here that the engine takes it as ONE batch)."""
    from app.services import network_service as ns
    real_inventory = ns.get_host_network
    host_id = await _host(client, respx_mock, base=MGMT, name="fw-mig5")
    fw = FakeFirewall(respx_mock, MGMT)
    _mock(respx_mock, base=MGMT)
    _unbound_status(respx_mock, MGMT)
    _Fw(monkeypatch, "config_isc_dhcp_full.xml")
    monkeypatch.setattr(ns, "get_host_network", real_inventory)
    items = (await _call(client, host_id, "opt1")).json()["plan"]["items"]
    preview = await _batch_plan(client, host_id, items, **_mig())
    risks = sorted({g["code"] for g in preview["risks"]})
    result = (await _batch_run(client, host_id, items, preview["token"], ack=bool(risks), risks=risks or None, **_mig())).json()
    undo = [{"kind": i["kind"], "action": "del", "uuid": result["created"][str(n)], "fields": {}} for n, i in reversed(list(enumerate(items)))]
    # The guard of the options (P2-14) looks at the firewall as it is NOW, but lets an option go when every user that is left is deleted by an EARLIER row of the
    # same batch (P2-21): the way back is ONE batch, reservations, subnet, options. An option that goes before its users is still blocked.
    swapped = [u for u in undo if u["kind"] == "kea_option"] + [u for u in undo if u["kind"] != "kea_option"]
    wrong = await _batch_plan(client, host_id, swapped, source="undo")
    assert wrong["can_execute"] is False and [b["code"] for b in wrong["blocks"]] == ["dhcp_option_in_use"]
    whole = await _batch_plan(client, host_id, undo, source="undo")
    assert whole["can_execute"] is True and whole["counts"]["change"] == len(undo), whole["blocks"]
    risks = sorted({g["code"] for g in whole["risks"]})
    done = await _batch_run(client, host_id, undo, whole["token"], ack=bool(risks), risks=risks or None, source="undo")
    assert done.status_code == 200, done.text
    assert not any(fw.state[k] for k in ("kea_subnet", "kea_reservation", "kea_option"))


# ── the engine: lists of references, the option kind ─────────────────────────────────────────────────────────────────────────────

def test_kea_options_are_a_batch_kind_and_a_subnet_may_name_several_of_them():
    assert "kea_option" in svc.BATCH_KINDS and ("kea_subnet", "option") in svc.REF_FIELDS and ("kea_subnet", "option") in svc.LIST_REF_FIELDS
    assert svc.refs_of("kea_subnet", {"option": "$ref:0, $ref:3,abc"}) == [("option", 0), ("option", 3)]
    assert svc.ref_of("kea_subnet", {"option": "x,$ref:2"}) == ("option", 2)
    assert svc.refs_of("kea_subnet", {"description": "$ref:0"}) == [] and svc.refs_of("kea_option", {"option": "$ref:0"}) == []


def _req_items(*items: dict):
    from app.schemas.network_batch import NetworkBatchItem, NetworkBatchRequest
    return NetworkBatchRequest(items=[NetworkBatchItem(**i) for i in items])


def _opt(n: int) -> dict:
    return {"kind": "kea_option", "action": "add", "fields": {"code": str(200 + n), "encoding": "string", "data": "x", "description": f"o{n}"}}


def _sn(option: str) -> dict:
    return {"kind": "kea_subnet", "action": "add", "fields": {"subnet": "192.0.2.0/24", "option": option}}


def _refused(*items):
    with pytest.raises(HTTPException) as caught:
        svc.validate_request(_req_items(*items))
    assert caught.value.status_code == 422
    return caught.value.detail["params"]


@pytest.mark.parametrize("value,expected", [
    ("$ref:3", {"reason": "ref_forward", "index": 2, "field": "option", "target": 3}),
    ("$ref:0,$ref:2", {"reason": "ref_forward", "index": 2, "field": "option", "target": 2}),
    ("$ref:0,$ref:0", {"reason": "ref_syntax", "index": 2, "field": "option"}),
    ("$ref:00", {"reason": "ref_syntax", "index": 2, "field": "option"}),
    ("$other", {"reason": "ref_syntax", "index": 2, "field": "option"}),
])
def test_references_in_a_list_field_follow_the_same_rules(value, expected):
    assert _refused(_opt(0), _opt(1), _sn(value)) == expected


def test_a_reference_in_a_list_must_point_to_an_added_option_and_ids_stay_literal():
    assert _refused({"kind": "dns_host", "action": "add", "fields": {"hostname": "a", "domain": "example.test", "rr": "A", "server": "192.0.2.1"}}, _sn("$ref:0"))["reason"] == "ref_kind"
    assert _refused(_opt(0), {"kind": "kea_option", "action": "set", "uuid": "aaaaaaaa-0000-4000-8000-000000000001", "fields": {"data": "y"}}, _sn("$ref:1"))["reason"] == "ref_not_add"
    svc.validate_request(_req_items(_opt(0), _sn("aaaaaaaa-0000-4000-8000-000000000001,$ref:0")))          # a literal id next to a reference is fine
    gone = {"kind": "kea_option", "action": "del", "uuid": "aaaaaaaa-0000-4000-8000-000000000001", "fields": {}}
    assert _refused(gone, _sn("aaaaaaaa-0000-4000-8000-000000000001"))["reason"] == "ref_deleted"
    assert _refused({"kind": "kea_subnet", "action": "del", "uuid": "aaaaaaaa-0000-4000-8000-000000000002", "fields": {"option": "$ref:0"}})["reason"] == "ref_field"


OPT_X = "aaaaaaaa-0000-4000-8000-000000000001"
OPT_Y = "aaaaaaaa-0000-4000-8000-000000000002"
SUB_X = "bbbbbbbb-0000-4000-8000-000000000001"
RES_X = "cccccccc-0000-4000-8000-000000000001"


def _del(kind: str, uuid: str) -> dict:
    return {"kind": kind, "action": "del", "uuid": uuid, "fields": {}}


def _res(option: str, action: str = "add") -> dict:
    row = {"kind": "kea_reservation", "action": action, "fields": {"subnet": SUB_X, "ip_address": "192.0.2.50", "hw_address": "00:00:5e:00:53:50", "option": option}}
    if action == "set":
        row["uuid"] = RES_X
    return row


@pytest.mark.parametrize("items,expected", [
    # the option is named BEFORE the row that deletes it (any order, P2-20 review M-1), by a set or an add, in a subnet or a reservation
    ([{"kind": "kea_subnet", "action": "set", "uuid": SUB_X, "fields": {"option": OPT_X}}, _del("kea_option", OPT_X)], {"reason": "ref_deleted", "index": 0, "field": "option", "target": 1}),
    ([_del("kea_reservation", RES_X), {"kind": "kea_subnet", "action": "set", "uuid": SUB_X, "fields": {"option": OPT_X}}, _del("kea_option", OPT_X)],
     {"reason": "ref_deleted", "index": 1, "field": "option", "target": 2}),
    ([_sn(f"{OPT_Y},{OPT_X}"), _del("kea_option", OPT_X)], {"reason": "ref_deleted", "index": 0, "field": "option", "target": 1}),
    ([_res(OPT_X), _del("kea_option", OPT_X)], {"reason": "ref_deleted", "index": 0, "field": "option", "target": 1}),
    ([_res(f"{OPT_Y}, {OPT_X}", "set"), _del("kea_option", OPT_X)], {"reason": "ref_deleted", "index": 0, "field": "option", "target": 1}),
    # ... and AFTER it (a reservation's option was never looked at)
    ([_del("kea_option", OPT_X), _res(OPT_X)], {"reason": "ref_deleted", "index": 1, "field": "option", "target": 0}),
    ([_del("kea_option", OPT_X), _res(f"{OPT_Y},{OPT_X}", "set")], {"reason": "ref_deleted", "index": 1, "field": "option", "target": 0}),
    ([_del("kea_option", OPT_X), _sn(OPT_X)], {"reason": "ref_deleted", "index": 1, "field": "option", "target": 0}),
])
def test_a_row_that_names_an_option_another_row_deletes_is_refused_in_either_order(items, expected):
    assert _refused(*items) == expected


def test_an_option_that_no_other_row_deletes_and_deletes_that_name_nothing_pass():
    svc.validate_request(_req_items(_res(f"{OPT_Y},{OPT_X}"), _del("kea_option", "aaaaaaaa-0000-4000-8000-000000000003")))      # another option is deleted
    svc.validate_request(_req_items(_res(""), _del("kea_option", OPT_X)))                                                               # a reservation that lists none
    svc.validate_request(_req_items(_del("kea_reservation", RES_X), _del("kea_option", OPT_X)))                                          # deletes name nothing


def test_the_resolution_of_a_list_field_is_part_by_part_and_a_missing_row_stops_the_batch():
    row = {"kind": "kea_subnet", "fields": {"subnet": "192.0.2.0/24", "option": "$ref:0, aaaaaaaa-0000-4000-8000-000000000009 ,$ref:1"}, "refs": [{"field": "option", "index": 0}, {"field": "option", "index": 1}]}
    assert svc._resolve_send(row, {0: "u0", 1: "u1"})["option"] == "u0,aaaaaaaa-0000-4000-8000-000000000009,u1"
    with pytest.raises(KeyError):
        svc._resolve_send(row, {0: "u0"})
    assert svc._remap({"option": "old1,keep,old2"}, "kea_subnet", {"old1": "new1", "old2": "new2"}) == {"option": "new1,keep,new2"}
    assert svc._remap({"subnet": "old"}, "kea_reservation", {"old": "new"}) == {"subnet": "new"}
    assert svc._remap({"subnet": "old"}, "kea_option", {"old": "new"}) == {"subnet": "old"}


def test_only_the_pools_of_a_kea_subnet_may_hold_a_line_break():
    ok = ncs.validate_fields("kea_subnet", {"subnet": "192.0.2.0/24", "pools": "192.0.2.10-192.0.2.20\n192.0.2.30-192.0.2.40"})
    assert ok["pools"].count("\n") == 1
    for kind, fields in (("kea_subnet", {"description": "a\nb"}), ("kea_subnet", {"pools": "a\r\nb"}), ("kea_subnet", {"pools": "a\x00b"}), ("kea_reservation", {"description": "a\nb"})):
        with pytest.raises(HTTPException):
            ncs.validate_fields(kind, fields)
    svc.validate_request(_req_items({"kind": "kea_subnet", "action": "add", "fields": {"subnet": "192.0.2.0/24", "pools": "a\nb"}}))
    with pytest.raises(HTTPException):
        svc.validate_request(_req_items({"kind": "kea_subnet", "action": "add", "fields": {"subnet": "192.0.2.0/24", "description": "a\nb"}}))


@pytest.mark.asyncio
async def test_a_subnet_that_names_a_failed_option_row_is_an_error_row_whichever_option_it_is(client, respx_mock):
    host_id, fw = await _env(client, respx_mock, "fw-mig6")
    good = _opt(0)
    bad = {"kind": "kea_option", "action": "add", "fields": {"code": "225", "encoding": "string", "data": "x", "description": "bad", "bogus_field": "1"}}
    for refs, failed in (("$ref:0,$ref:1", 1), ("$ref:1,$ref:0", 1)):
        plan = await _batch_plan(client, host_id, [good, bad, _sn(refs)], source="api")
        assert plan["rows"][0]["verdict"] == "new" and plan["rows"][1]["verdict"] == "error", plan["rows"][1]
        assert plan["rows"][2]["verdict"] == "error" and plan["rows"][2]["error"] == {"code": "ref_target_error", "params": {"index": failed}}
        assert plan["token"] is None and fw.writes == []


# ── review round: the age of the plan, the prerequisites again at preview and execute, the fingerprint, the long pools ──────────────

def _req_at(planned_at, source="migration"):
    from app.schemas.network_batch import NetworkBatchItem, NetworkBatchRequest
    return NetworkBatchRequest(items=[NetworkBatchItem(**_opt(0))], source=source, planned_at=planned_at)


@pytest.mark.parametrize("planned_at,now,reason", [
    (None, 10_000, "plan_time_missing"), (10_000 - 301, 10_000, "plan_stale"), (10_000 + 61, 10_000, "plan_time_future")])
def test_a_migration_batch_without_a_time_or_with_an_old_or_future_one_is_refused(monkeypatch, planned_at, now, reason):
    monkeypatch.setattr(svc, "_epoch", lambda: now)
    with pytest.raises(HTTPException) as caught:
        svc.validate_request(_req_at(planned_at))
    assert caught.value.status_code == 422 and caught.value.detail["params"]["reason"] == reason
    if reason == "plan_stale":
        assert caught.value.detail["params"]["age"] == 301 and caught.value.detail["params"]["limit"] == isc_migration.ISC_MAX_AGE_S == 300


@pytest.mark.parametrize("planned_at", [10_000, 10_000 - 300, 10_000 + 60])
def test_a_fresh_plan_is_taken_and_the_other_sources_need_no_time(monkeypatch, planned_at):
    monkeypatch.setattr(svc, "_epoch", lambda: 10_000)
    svc.validate_request(_req_at(planned_at))
    svc.validate_request(_req_at(None, source="csv"))
    svc.validate_request(_req_at(1, source="api"))          # an old time means nothing for them


@pytest.mark.asyncio
async def test_a_plan_that_got_old_is_refused_at_preview_and_at_execute_before_anything_is_read(client, respx_mock, monkeypatch):
    host_id, fw, stub = await _e2e(client, respx_mock, monkeypatch, "fw-mig11")
    stub.services = _kea_state(False, False)
    answer = (await _call(client, host_id, "opt1")).json()
    items, planned_at = answer["plan"]["items"], answer["planned_at"]
    assert abs(planned_at - time.time()) < 60 and answer["valid_for_s"] == 300
    preview = await _batch_plan(client, host_id, items, source="migration", planned_at=planned_at)
    real = svc._epoch
    monkeypatch.setattr(svc, "_epoch", lambda: real() + 301)             # the approval is used five minutes later
    for resp in (await _batch_preview(client, host_id, items, source="migration", planned_at=planned_at),
                 await _batch_run(client, host_id, items, preview["token"], source="migration", planned_at=planned_at)):
        assert resp.status_code == 422 and resp.json()["detail"]["params"]["reason"] == "plan_stale", resp.text
    assert fw.writes == [] and fw.backups == 0
    missing = await _batch_run(client, host_id, items, preview["token"], source="migration")
    assert missing.json()["detail"]["params"]["reason"] == "plan_time_missing"


def test_the_stored_call_of_an_approval_keeps_the_time_of_the_plan():
    from app.services import approval_registry
    assert "planned_at" in approval_registry.BY_KEY["network.batch_execute"].body


def _rows_and_net(subnet="192.0.2.0/24", existing=(), interfaces=(("lan", "192.0.2.1/24"),)):
    from app.schemas.network import NetAddress, NetInterface
    rows = [{"index": 0, "kind": "kea_subnet", "action": "add", "verdict": "new", "blocks": [], "risks": [], "plan": {"_fields": {"subnet": subnet}, "_before": {}}}]
    net = HostNetwork(host_id="h", host_name="fw", vlans=[], vips=[], gateways=[], routes=[], management_device=None, can_configure_interfaces=True, unavailable=[],
                      kea_subnets=[NetKeaSubnet(uuid=f"aaaaaaaa-0000-4000-8000-00000000000{n}", subnet=cidr, pools="", routers="", dns_servers="", description="") for n, cidr in enumerate(existing, 1)],
                      interfaces=[NetInterface(device=f"em{n}", identifier=ident, description="", status="up", enabled=True, is_physical=True, mtu=None, mac=None, media=None,
                                               vlan_tag=None, vlan_parent=None, ipv4_type="Static IPv4", ipv6_type=None, addresses=[NetAddress(address=addr)])
                                  for n, (ident, addr) in enumerate(interfaces)])
    return rows, net


async def _checks(monkeypatch, settings, **kw):
    async def get_settings(host, kind, paths):
        if isinstance(settings, Exception):
            raise settings
        return settings
    monkeypatch.setattr(opnsense_client, "get_settings_item", get_settings)
    rows, net = _rows_and_net(**kw)
    risks = await svc._migration_checks(object(), rows, net)
    return [b["code"] for b in rows[0]["blocks"]], [r["code"] for r in risks], rows[0]["blocks"]


@pytest.mark.asyncio
async def test_the_prerequisites_are_judged_again_when_the_batch_runs(monkeypatch):
    from app.services.opnsense_client import OpnsenseAPIError
    assert await _checks(monkeypatch, _settings("0")) == ([], [], [])
    # Kea serves the interface the new subnet belongs to: blocked (the objects would be handed out at once)
    blocks, risks, raw = await _checks(monkeypatch, _settings("1", ("lan",)))
    assert blocks == ["migration_kea_serves_interface"] and raw[0]["params"] == {"interface": "lan"} and risks == ["migration_kea_running"]
    # Kea is on for ANOTHER interface only: allowed, with a risk that needs an acknowledgement
    blocks, risks, _raw = await _checks(monkeypatch, _settings("1", ("opt1",)))
    assert blocks == [] and risks == ["migration_kea_running"]
    # Kea switched off, even with interfaces ticked: nothing is served
    assert (await _checks(monkeypatch, _settings("0", ("lan",))))[:2] == ([], [])
    assert (await _checks(monkeypatch, _settings("0", manual="1")))[0] == ["migration_kea_manual"]
    # an unreadable or partial state is a block, never a pass
    assert (await _checks(monkeypatch, OpnsenseAPIError("x")))[0] == ["migration_kea_state_unreadable"]
    assert (await _checks(monkeypatch, {"general": {"enabled": "1"}}))[0] == ["migration_kea_state_unreadable"]


@pytest.mark.asyncio
async def test_a_subnet_that_overlaps_a_kea_subnet_that_exists_is_blocked_an_equal_one_is_left_to_the_duplicate_check(monkeypatch):
    assert (await _checks(monkeypatch, _settings("0"), existing=("192.0.2.0/25",)))[0] == ["migration_kea_overlaps"]
    # a bigger subnet that holds the new one overlaps just as well (documentation addresses only: the benchmarking range 198.18.0.0/15)
    assert (await _checks(monkeypatch, _settings("0"), subnet="198.18.30.0/24", existing=("198.18.0.0/16",)))[0] == ["migration_kea_overlaps"]
    assert (await _checks(monkeypatch, _settings("0"), subnet="198.18.30.0/24", existing=("198.18.30.0/24",)))[0] == []
    assert (await _checks(monkeypatch, _settings("0"), existing=("192.0.2.0/24",)))[0] == []
    assert (await _checks(monkeypatch, _settings("0"), existing=("198.51.100.0/24",)))[0] == []


def _reservation_row(ip: str, index: int = 0, verdict: str = "new", action: str = "add") -> dict:
    return {"index": index, "kind": "kea_reservation", "action": action, "verdict": verdict, "blocks": [], "risks": [],
            "plan": {"_fields": {"subnet": SUB_UUID, "ip_address": ip, "hw_address": "00:00:5e:00:53:11"}, "_before": {}}}


async def _reservation_checks(monkeypatch, settings, rows, interfaces=(("lan", "198.18.30.1/24"), ("opt1", "198.18.31.1/24"))):
    """`_migration_checks` for a batch that holds only the given rows (the second batch of a split)."""
    async def get_settings(host, kind, paths):
        return settings
    monkeypatch.setattr(opnsense_client, "get_settings_item", get_settings)
    _unused, net = _rows_and_net(interfaces=interfaces)
    risks = await svc._migration_checks(object(), rows, net)
    return [[(b["code"], b["params"]) for b in row["blocks"]] for row in rows], [r["code"] for r in risks]


@pytest.mark.asyncio
async def test_a_batch_of_reservations_only_is_blocked_when_kea_serves_the_interface_of_their_subnet(monkeypatch):
    """The second batch of a split holds only reservations: Kea may have been switched on for that interface after the first batch made the subnet (N3)."""
    served = ("migration_kea_serves_interface", {"interface": "lan"})
    rows = [_reservation_row("198.18.30.50", 0), _reservation_row("198.18.30.51", 1)]
    blocks, risks = await _reservation_checks(monkeypatch, _settings("1", ("lan",)), rows)
    assert blocks == [[served], [served]] and risks == ["migration_kea_running"]
    # one reservation in the served network, one in the network of an interface Kea does not serve: only the first is blocked
    rows = [_reservation_row("198.18.30.50", 0), _reservation_row("198.18.31.50", 1)]
    blocks, _risks = await _reservation_checks(monkeypatch, _settings("1", ("lan",)), rows)
    assert blocks == [[served], []]
    # an address outside every network of a served interface is not judged (and an address that is no address is skipped, not an error)
    rows = [_reservation_row("198.51.100.50", 0), _reservation_row("not-an-address", 1)]
    assert (await _reservation_checks(monkeypatch, _settings("1", ("lan",)), rows))[0] == [[], []]


@pytest.mark.asyncio
async def test_a_batch_of_reservations_is_not_blocked_when_kea_is_off_or_the_row_is_not_a_new_object(monkeypatch):
    # Kea switched off serves nothing, whatever the interface list says
    assert (await _reservation_checks(monkeypatch, _settings("0", ("lan",)), [_reservation_row("198.18.30.50")]))[0] == [[]]
    # Kea on for another interface only
    blocks, risks = await _reservation_checks(monkeypatch, _settings("1", ("opt1",)), [_reservation_row("198.18.30.50")])
    assert blocks == [[]] and risks == ["migration_kea_running"]
    # a reservation that is the same already or changed is not a new object the batch hands out
    rows = [_reservation_row("198.18.30.50", 0, verdict="same"), _reservation_row("198.18.30.51", 1, verdict="change", action="set")]
    assert (await _reservation_checks(monkeypatch, _settings("1", ("lan",)), rows))[0] == [[], []]


@pytest.mark.asyncio
async def test_the_checks_run_only_for_migration_and_only_when_kea_is_written(client, respx_mock, monkeypatch):
    host_id, fw, stub = await _e2e(client, respx_mock, monkeypatch, "fw-mig12")
    stub.services = _kea_state(False, False)
    items = (await _call(client, host_id, "opt1")).json()["plan"]["items"]
    stub.settings = _settings("0", manual="1")                      # changed after the plan was made
    migration = await _batch_plan(client, host_id, items, **_mig())
    assert "migration_kea_manual" in [b["code"] for b in migration["blocks"]] and migration["can_execute"] is False
    plain = await _batch_plan(client, host_id, items, source="api")
    assert "migration_kea_manual" not in [b["code"] for b in plain["blocks"]]


@pytest.mark.asyncio
async def test_kea_running_for_other_interfaces_is_a_risk_that_needs_an_acknowledgement(client, respx_mock, monkeypatch):
    host_id, fw, stub = await _e2e(client, respx_mock, monkeypatch, "fw-mig13")
    stub.services = _kea_state(True, True)
    stub.settings = _settings("1", ("opt2",))
    fw.status["kea"] = "running"
    items = (await _call(client, host_id, "opt1")).json()["plan"]["items"]
    preview = await _batch_plan(client, host_id, items, **_mig())
    assert preview["can_execute"] is True and preview["requires_acknowledgement"] is True
    assert "migration_kea_running" in [g["code"] for g in preview["risks"]]
    refused = await _batch_run(client, host_id, items, preview["token"], ack=False, **_mig())
    assert refused.status_code in (409, 422) and fw.writes == []


@pytest.mark.asyncio
async def test_a_kea_sync_role_that_cannot_be_read_blocks_the_plan_and_the_batch(client, respx_mock, monkeypatch):
    host_id, fw, stub = await _e2e(client, respx_mock, monkeypatch, "fw-mig14")
    stub.services = _kea_state(False, False)
    stub.role = ha_sync_service.SyncRole("unknown", unreadable=("fw-partner",))
    body = (await _call(client, host_id, "opt1")).json()
    assert body["plan"] is None and [b["code"] for b in body["blocks"]] == ["kea_sync_unknown"] and body["blocks"][0]["params"] == {"hosts": "fw-partner"}
    stub.role = ha_sync_service.SyncRole("none")
    items = (await _call(client, host_id, "opt1")).json()["plan"]["items"]
    stub.role = ha_sync_service.SyncRole("unknown", unreadable=("fw-partner",))        # the partner went away between the plan and the run
    preview = await _batch_plan(client, host_id, items, **_mig())
    assert "migration_kea_sync_unknown" in [b["code"] for b in preview["blocks"]] and preview["can_execute"] is False


@pytest.mark.asyncio
async def test_the_ids_of_a_plan_are_valid_for_the_report_they_came_from(client, respx_mock, monkeypatch):
    stub = _Fw(monkeypatch, "config_isc_dhcp_full.xml")
    host_id = await _host_id(client, respx_mock)
    shown = (await client.get(f"/api/hosts/{host_id}/dhcp/migration?target=kea")).json()["report"]
    ids = [i["id"] for iface in shown["interfaces"] if iface["key"] == "opt1" for i in iface["items"] if i["category"] == "network"]
    assert shown["fingerprint"] and len(shown["fingerprint"]) == 32 and ids
    ok = (await _call(client, host_id, "opt1", selected=ids, fingerprint=shown["fingerprint"])).json()
    assert ok["blocks"] == [] and ok["plan"] is not None
    for wrong in (None, "0" * 32):
        body = (await _call(client, host_id, "opt1", selected=ids, fingerprint=wrong)).json()
        assert body["plan"] is None and body["blocks"] == [{"code": "report_changed", "params": {}}]
    # everything (no list): no id is involved, so none is asked for
    assert (await _call(client, host_id, "opt1")).json()["plan"] is not None


def test_the_fingerprint_follows_the_ids_verdicts_and_who_an_assignment_is_not_the_values():
    a = _report(RANGE + _map())
    b = _report(RANGE + _map())
    assert isc_migration.fingerprint(a) == isc_migration.fingerprint(b)
    assert isc_migration.fingerprint(_report(RANGE + _map(mac=MAC_B))) != isc_migration.fingerprint(a), "another assignment under the same id"
    assert isc_migration.fingerprint(_report(RANGE + _map(ip="192.0.2.51"))) != isc_migration.fingerprint(a)
    assert isc_migration.fingerprint(_report(RANGE + _map() + _map(mac=MAC_B, ip="192.0.2.51"))) != isc_migration.fingerprint(a)
    assert isc_migration.fingerprint(_report(RANGE + "<gateway>192.0.2.9</gateway>" + _map())) == isc_migration.fingerprint(_report(RANGE + "<gateway>192.0.2.8</gateway>" + _map())), "a value is no part of it"
    assert isc_migration.fingerprint(isc_migration.redact(a)) != isc_migration.fingerprint(a), "a caller without the assignments has his own"
    # the same ids, but Kea holds the subnet now: the verdicts differ, so the ids may not be used for the old report
    assert isc_migration.fingerprint(_report(RANGE + _map(), _existing(kea_subnets=[_sub()]))) != isc_migration.fingerprint(a)
    changed = a.model_copy(deep=True)
    changed.interfaces[0].items[0].verdict = "manual" if changed.interfaces[0].items[0].verdict != "manual" else "direct"      # the verdict alone
    assert isc_migration.fingerprint(changed) != isc_migration.fingerprint(a)


def test_pools_that_do_not_fit_into_one_field_are_left_out_with_their_own_reason():
    pools = "".join(f"<pool><range><from>192.0.2.{100 + 4 * n}</from><to>192.0.2.{102 + 4 * n}</to></range></pool>" for n in range(12))
    plan = _batch(RANGE + pools)
    assert len("\n".join(["192.0.2.100-192.0.2.150"] + [f"192.0.2.{100 + 4 * n}-192.0.2.{102 + 4 * n}" for n in range(12)])) > 255
    assert plan.items == [] or "pools" not in plan.items[0]["fields"] or len(plan.items[0]["fields"]["pools"]) <= 255
    reasons = {s.reason for s in plan.skipped}
    assert "pools_too_long" in reasons and not any(i["kind"] == "kea_reservation" for i in plan.items)
    # the limit is the one the change flow applies
    ncs.validate_fields("kea_subnet", {"subnet": "192.0.2.0/24", "pools": "x" * isc_migration.POOLS_MAX_CHARS})
    with pytest.raises(HTTPException):
        ncs.validate_fields("kea_subnet", {"subnet": "192.0.2.0/24", "pools": "x" * (isc_migration.POOLS_MAX_CHARS + 1)})


def test_a_subnet_that_exists_while_what_belongs_into_it_does_not_is_said_not_left_silent():
    plan = _batch(BODY + _map(), _existing(kea_subnets=[_sub()]))
    assert "subnet_exists_items_left_out" in plan.notes
    assert "subnet_exists_items_left_out" not in _batch(BODY + _map()).notes


# ── H5 (a): a virtual IP as DNS server and router of the subnet ───────────────────────────────────────────────────────────────────

def _vip(address="192.0.2.2/24", interface="lan", mode="carp", vhid="10") -> NetVip:
    return NetVip(uuid="00000000-0000-4000-8000-000000000001", interface=interface, interface_label=interface.upper(), mode=mode, address=address, vhid=vhid,
                  advbase="1", advskew="0", description="")


def _vip_report(body: str = RANGE, **kw):
    return _report(body, _existing(vips=[_vip(), _vip("198.18.30.9/24"), _vip("192.0.2.3/24", mode="proxyarp"), _vip("192.0.2.4/24", interface="opt1")]), **kw)


def test_the_report_lists_the_virtual_ips_inside_the_network_of_the_interface_only():
    iface = _vip_report().interfaces[0]
    assert iface.address == "192.0.2.1" and [(v.address, v.mode, v.vhid) for v in iface.vips] == [("192.0.2.2", "carp", "10")], "no other network, no other mode, no other interface"


def test_a_virtual_ip_as_dns_server_switches_the_collection_off_and_writes_all_three_values_as_isc_sent_them():
    report = _vip_report()
    plain = isc_migration.to_batch(report, "lan").items[0]["fields"]
    assert plain["option_data_autocollect"] == "1" and not set(plain) & set(ncs_kinds.KEA_AUTOCOLLECT_FIELDS)
    plan = isc_migration.to_batch(report, "lan", dns_override={"lan": "192.0.2.2"})
    fields = plan.items[0]["fields"]
    assert (fields["option_data_autocollect"], fields["option_data.domain_name_servers"], fields["option_data.routers"]) == ("0", "192.0.2.2", "192.0.2.1")
    assert "option_data.ntp_servers" not in fields, "ISC sent no NTP server: none now"
    assert "dns_override_applied" in plan.notes and "autocollect_filled_on_save" not in plan.notes
    both = isc_migration.to_batch(report, "lan", dns_override={"lan": "192.0.2.2"}, gateway_override={"lan": "192.0.2.2"}).items[0]["fields"]
    assert both["option_data.routers"] == both["option_data.domain_name_servers"] == "192.0.2.2"
    own = isc_migration.to_batch(report, "lan", dns_override={"lan": "192.0.2.1"})
    assert own.items[0]["fields"] == plain and "dns_override_applied" not in own.notes, "the interface address is the default: nothing changes"


def test_a_virtual_ip_replaces_the_interface_address_that_isc_sent_explicitly_and_keeps_an_explicit_ntp_server():
    plan = isc_migration.to_batch(_vip_report(RANGE + "<dnsserver>192.0.2.1</dnsserver><ntpserver>192.0.2.1</ntpserver>"), "lan", dns_override={"lan": "192.0.2.2"})
    fields = plan.items[0]["fields"]
    assert (fields["option_data.domain_name_servers"], fields["option_data.ntp_servers"], fields["option_data_autocollect"]) == ("192.0.2.2", "192.0.2.1", "0")
    off = isc_migration.to_batch(_vip_report(RANGE + "<gateway>192.0.2.9</gateway>"), "lan", dns_override={"lan": "192.0.2.2"}).items[0]["fields"]
    assert off["option_data.domain_name_servers"] == "192.0.2.2" and off["option_data.routers"] == "192.0.2.9", "the collection was off: the empty DNS list was the interface address"


@pytest.mark.parametrize("override,reason", [({"lan": "192.0.2.77"}, "not_in_network"), ({"lan": "198.18.30.9"}, "not_in_network"), ({"lan": "nope"}, "not_in_network"),
                                             ({"opt1": "192.0.2.2"}, "interface_mismatch")])
def test_an_address_that_is_no_address_of_this_network_is_refused(override, reason):
    with pytest.raises(isc_migration.OverrideError) as exc:
        isc_migration.to_batch(_vip_report(), "lan", dns_override=override)
    assert exc.value.reason == reason
    with pytest.raises(isc_migration.OverrideError):
        isc_migration.to_batch(_vip_report(), "lan", gateway_override=override)


def test_a_dns_server_that_isc_sets_to_something_else_is_not_overwritten_by_the_choice():
    with pytest.raises(isc_migration.OverrideError) as exc:
        isc_migration.to_batch(_vip_report(RANGE + "<dnsserver>203.0.113.53</dnsserver>"), "lan", dns_override={"lan": "192.0.2.2"})
    assert (exc.value.reason, exc.value.which) == ("not_applicable", "dns")
    with pytest.raises(isc_migration.OverrideError):
        isc_migration.to_batch(_vip_report(RANGE + "<gateway>none</gateway>"), "lan", gateway_override={"lan": "192.0.2.2"})


def test_the_choice_is_not_used_where_the_subnet_is_not_in_the_batch_and_the_fingerprint_follows_the_virtual_ips():
    existing = _existing(vips=[_vip()], kea_subnets=[_sub()])
    plan = isc_migration.to_batch(_report(RANGE, existing), "lan", dns_override={"lan": "192.0.2.2"})
    assert plan.items == [] and "override_not_used" in plan.notes
    with_vip, without = _vip_report(), _report(RANGE, _existing())
    assert isc_migration.fingerprint(with_vip) != isc_migration.fingerprint(without), "a changed table of virtual IPs makes the old report stale"


@pytest.mark.asyncio
async def test_the_route_answers_422_for_an_address_that_is_not_one_of_the_network(client, respx_mock, monkeypatch):
    _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock, name="fw-h5a", base="https://fw-h5a.test")
    r = await client.post(f"/api/hosts/{host_id}/dhcp/migration/batch?target=kea", json={"interface": "lan", "dns_override": {"lan": "203.0.113.200"}})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "MIGRATION_OVERRIDE_INVALID" and r.json()["detail"]["params"]["reason"] == "not_in_network", r.text


# ── 1.45 K2: "create the subnets and switch Kea on" as ONE batch ──────────────────────────────────────────────────────────────────

def test_the_switch_row_is_the_last_row_and_names_the_interfaces_kea_serves_now_and_this_one():
    plan = isc_migration.to_batch(_report(BODY + _map()), "lan", enable_kea=["opt1"])
    assert plan.enables_kea is True and "kea_switched_on_by_batch" in plan.notes
    assert plan.items[-1] == {"kind": "kea_settings", "action": "set", "fields": {"general.enabled": "1", "general.interfaces": "lan,opt1"}}
    assert [i["kind"] for i in plan.items][:-1] == [i["kind"] for i in _batch(BODY + _map()).items], "everything before it is the plan without the switch"
    assert plan.rows[-1].kind == "kea_settings" and plan.rows[-1].item_ids == [] and plan.counts["kea_settings"] == 1


def test_without_the_request_no_switch_row_is_planned_and_an_empty_plan_gets_none():
    assert "kea_settings" not in _kinds(_batch(BODY + _map())) and _batch(BODY + _map()).enables_kea is False
    empty = isc_migration.to_batch(_report(BODY), "lan", ["nothing-of-this"], enable_kea=[])
    assert empty.items == [] and empty.enables_kea is False, "no objects, no switch"


def test_a_plan_that_leaves_reservations_for_the_next_call_does_not_switch_kea_on_yet():
    body = "<range><from>198.18.31.200</from><to>198.18.31.210</to></range>" + _many(150)
    first = isc_migration.to_batch(_report(body, nets=BIG_NET), "lan", enable_kea=[])
    assert first.remaining > 0 and first.enables_kea is False and "kea_switch_on_later" in first.notes
    assert "kea_settings" not in _kinds(first) and len(first.items) == 99, "one row of the 100 is kept free for the switch"
    done = [NetKeaReservation(uuid=f"r{n}", subnet="198.18.30.0/23", ip_address=i["fields"]["ip_address"], hw_address=i["fields"]["hw_address"], hostname="", description="")
            for n, i in enumerate(first.items[1:])]
    last = isc_migration.to_batch(_report(body, _existing(kea_subnets=[_sub(subnet="198.18.30.0/23")], kea_reservations=done), nets=BIG_NET), "lan", enable_kea=[])
    assert last.remaining == 0 and last.enables_kea is True and last.items[-1]["kind"] == "kea_settings", "the switch is the last row of the LAST batch"


def test_the_head_and_the_switch_must_fit_into_the_batch():
    with pytest.raises(ValueError):
        isc_migration.to_batch(_report(BODY), "lan", max_rows=3, enable_kea=[])      # the options, the subnet and the switch do not fit: refused, never cut


@pytest.mark.asyncio
async def test_the_route_adds_the_switch_only_when_asked_and_reads_which_interfaces_kea_serves(client, respx_mock, monkeypatch):
    fw = _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock, name="fw-mig-k2a", base="https://fw-mig-k2a.test")
    plain = (await _call(client, host_id, "opt1")).json()["plan"]
    assert "kea_settings" not in [i["kind"] for i in plain["items"]] and plain["enables_kea"] is False
    fw.settings = _settings(enabled="1", interfaces=("lan",))
    asked = (await _call(client, host_id, "opt1", enable_kea=True)).json()["plan"]
    assert asked["enables_kea"] is True and asked["items"][-1] == {"kind": "kea_settings", "action": "set", "fields": {"general.enabled": "1", "general.interfaces": "lan,opt1"}}
    fw.settings = _settings(enabled="0", interfaces=("lan",))
    off = (await _call(client, host_id, "opt1", enable_kea=True)).json()["plan"]
    assert off["items"][-1]["fields"]["general.interfaces"] == "opt1", "Kea is off: it serves nothing yet, the list is this interface"


@pytest.mark.asyncio
async def test_an_unreadable_kea_state_stops_the_plan_with_the_switch_too(client, respx_mock, monkeypatch):
    fw = _Fw(monkeypatch)
    host_id = await _host_id(client, respx_mock, name="fw-mig-k2b", base="https://fw-mig-k2b.test")
    fw.settings = opnsense_client.OpnsenseAPIError(500, "x")
    body = (await _call(client, host_id, "opt1", enable_kea=True)).json()
    assert body["plan"] is None and [b["code"] for b in body["blocks"]] == ["kea_state_unreadable"]


@pytest.mark.asyncio
async def test_the_switch_row_goes_through_the_guards_of_the_single_change_while_isc_still_runs(client, respx_mock, monkeypatch):
    """The point of the row: ISC holds the DHCP socket while it runs, so switching Kea on is judged in the SAME preview as the subnets."""
    host_id, fw, stub = await _e2e(client, respx_mock, monkeypatch, "fw-mig-k2c", xml=_cfg(RANGE + _map()), settings=True)
    stub.services = _kea_state(False, False)
    fw.status["kea"] = "stopped"
    items = (await _call(client, host_id, "lan", enable_kea=True)).json()["plan"]["items"]
    assert items[-1]["kind"] == "kea_settings"
    preview = await _batch_plan(client, host_id, items, **_mig())
    last = len(items) - 1
    found = {g["code"]: g["rows"] for g in preview["blocks"]}
    assert found, preview["risks"]
    assert set(found) <= {"kea_blocked_by_isc", "dhcp_service_conflict"} and all(rows == [last] for rows in found.values()), found
    assert preview["can_execute"] is False and all(r["error"] is None for r in preview["rows"])
