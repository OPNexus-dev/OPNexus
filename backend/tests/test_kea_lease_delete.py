"""1.46 K6: forgetting ONE Kea lease (`POST /api/hosts/{id}/dhcp/leases/delete`, the call `kea/leases4/delLease/{ip}` of OPNsense).

What is pinned: the flow of every gated change (preview, token, confirmation, apply), that the confirmation is ALWAYS asked for and says "cannot be undone",
that a state that changed since the preview is refused, that the lock-out risks of the DHCP guard apply to the own address, what is checked afterwards,
that the register (four-eyes) holds the route and that the audit entry carries neither the address nor the MAC address nor the name of the device, and that
the right `hosts.leases` is needed on top of `hosts.operate`. The firewall is mocked: the answers of the lease table are the fixture kea_leases4_search
(rows built from the OPNsense source, the lab has no leases); the delete itself is the controller of opnsense/core 26.7.10."""
import copy
import ipaddress
import json
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.schemas.dhcp import DhcpServices, DhcpServiceState
from app.models.host import OpnsenseHost
from app.services import approval_registry as registry, dhcp_leases, dhcp_service, kea_ha_guard, kea_lease_delete_service as service, opnsense_client
from tests import opnsense_fixtures as fx
from tests.test_dhcp_leases import _account
from tests.test_network_changes import MGMT, _setup, opnexus_seen  # noqa: F401
from tests.test_network_settings_kind import Firewall

DYNAMIC, STATIC = "192.0.2.101", "192.0.2.150"
MAC, NAME = "00:00:5e:00:53:51", "host-a"
SUBNETS = {"rows": [{"uuid": "s1", "subnet": "192.0.2.0/24", "pools": "192.0.2.100-192.0.2.200", "description": "lan", "option_data_autocollect": "0"}]}
DEL = "/api/hosts/{}/dhcp/leases/delete"


@pytest.fixture(autouse=True)
def _kea_there(monkeypatch):
    """Kea is installed and nothing else matters here (the detection is its own test); the throttle of the lease read starts empty."""
    dhcp_leases._last_read.clear()

    async def detect(host, *, fresh=False):
        off = DhcpServiceState(installed=False, enabled=False, running=False, interfaces=[])
        return DhcpServices(backend="kea", dnsmasq=off, kea=DhcpServiceState(installed=state["kea"], enabled=True, running=True, interfaces=[]), isc=off)

    state = {"kea": True}
    monkeypatch.setattr(dhcp_service, "detect", detect)
    yield state
    dhcp_leases._last_read.clear()


@pytest.fixture(autouse=True)
def _kea_service_state(monkeypatch):
    """The service state of Kea (`kea/service/status`) per firewall name; "running" unless a test says otherwise (F-D2)."""
    states: dict[str, str] = {}

    async def kea_state(host):
        return states.get(host.name, "running")

    monkeypatch.setattr(kea_ha_guard, "kea_state", kea_state)
    return states


class Table:
    """The lease table of a Kea and its `delLease`: `mode` "ok" removes the row and answers `{"status": "ok"}` like the controller, "refused" answers an
    error body with 200, "fail" a 500 that leaves the table as it is, "fail_gone" a 500 after the row was removed, "ok_stays" success that deletes nothing."""

    def __init__(self, respx_mock, mode="ok", base=MGMT):
        self.rows = copy.deepcopy(fx.load("kea_leases4_search")["rows"])
        self.mode = mode
        self.readable = True
        self.deleted: list[str] = []

        def search(request):
            if not self.readable:
                return httpx.Response(500, json={})
            return httpx.Response(200, json={"total": len(self.rows), "rowCount": len(self.rows), "current": 1, "rows": self.rows})

        def delete(request):
            address = request.url.path.rsplit("/", 1)[1]
            self.deleted.append(address)
            if self.mode == "refused":
                return httpx.Response(200, json={"status": "error", "message": "nope"})
            if self.mode == "fail":
                return httpx.Response(500, json={"errorMessage": "Failed to delete lease(s)"})
            if self.mode != "ok_stays":
                self.rows = [r for r in self.rows if r["address"] != address]
            if self.mode == "fail_gone":
                return httpx.Response(500, json={})
            return httpx.Response(200, json={"status": "ok"})

        self.search = respx_mock.get(f"{base}/api/kea/leases4/search").mock(side_effect=search)
        self.delete = respx_mock.post(url__regex=rf"{base}/api/kea/leases4/delLease/.*").mock(side_effect=delete)


async def _world(client, respx_mock, name, mode="ok", own="203.0.113.200", opnexus=None):
    host_id = await _setup(client, respx_mock, name, **{"/kea/dhcpv4/searchSubnet": httpx.Response(200, json=SUBNETS)})
    firewall = Firewall(respx_mock, extra={"enabled": "1"})
    table = Table(respx_mock, mode)
    if opnexus is not None:
        opnexus["address"] = own
    return host_id, table, firewall


async def _preview(client, host_id, address=DYNAMIC):
    dhcp_leases._last_read.clear()
    return await client.post(DEL.format(host_id) + "/preview", json={"address": address})


async def _run(client, host_id, token, address=DYNAMIC, ack=True, risks=("kea_lease_delete",), **extra):
    for key in [k for k in dhcp_leases._last_read if k[1].startswith("lease_delete_execute")]:
        dhcp_leases._last_read.pop(key)      # the throttle of the execute step is its own test (P12 N4); the others call it several times in a row
    body = {"address": address, "preview_token": token, "acknowledge": ack, **extra}
    if risks is not None:
        body["acknowledged_risks"] = list(risks)
    return await client.post(DEL.format(host_id), json=body)


async def _events(host_id):
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.action == "lease.delete").order_by(AuditEvent.created_at))).all())


def _codes(items):
    return [i["code"] for i in items]


# ── the preview ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_preview_of_a_dynamic_lease_always_asks_for_the_confirmation_and_shows_no_device(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld1")
    resp = await _preview(client, host_id)
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert len(plan["token"]) == 64 and plan["address"] == DYNAMIC and plan["kind"] == "dynamic" and plan["subnet"] == "192.0.2.0/24" and plan["interface"] == "LAN"
    assert _codes(plan["risks"]) == ["kea_lease_delete"] and plan["requires_acknowledgement"] is True and plan["can_execute"] is True and plan["blocks"] == []
    assert MAC not in resp.text and NAME not in resp.text and "00:00:5e" not in resp.text, "the preview carries no device"
    assert not table.delete.called, "a preview writes nothing"


@pytest.mark.asyncio
async def test_a_static_lease_gets_a_warning_that_the_reservation_stays(client, respx_mock, opnexus_seen):
    host_id, _, _ = await _world(client, respx_mock, "fw-ld2")
    plan = (await _preview(client, host_id, STATIC)).json()
    assert plan["kind"] == "static" and "kea_lease_static" in _codes(plan["warnings"]) and _codes(plan["risks"]) == ["kea_lease_delete"]


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["192.0.2.99", "192.0.2.160", "198.51.100.1"])
async def test_there_is_nothing_to_forget_for_an_address_without_an_active_lease(client, respx_mock, opnexus_seen, address):
    """No row, or a row that Kea does not count as active (state 1 = declined): a block, and no confirmation to give."""
    host_id, table, _ = await _world(client, respx_mock, "fw-ld3")
    plan = (await _preview(client, host_id, address)).json()
    assert _codes(plan["blocks"]) == ["kea_lease_not_found"] and plan["can_execute"] is False and plan["risks"] == [] and plan["requires_acknowledgement"] is False
    refused = await _run(client, host_id, plan["token"], address, risks=None)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED" and not table.delete.called


@pytest.mark.asyncio
async def test_without_kea_and_with_an_unreadable_table_it_is_a_block(client, respx_mock, opnexus_seen, _kea_there):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld4")
    table.readable = False
    assert _codes((await _preview(client, host_id)).json()["blocks"]) == ["kea_lease_unreadable"]
    table.readable = True
    _kea_there["kea"] = False
    assert _codes((await _preview(client, host_id)).json()["blocks"]) == ["kea_lease_no_kea"]
    assert not table.delete.called


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["192.0.2.1,192.0.2.2", "192.0.2.0/24", "2001:db8::1", " 192.0.2.101", "192.0.2.101 ", "192.0.2.01", "host-a", "", "192.0.2.101\n", "999.1.1.1"])
async def test_only_one_ipv4_address_is_accepted(client, respx_mock, opnexus_seen, address):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld5")
    for url, extra in ((DEL.format(host_id) + "/preview", {}), (DEL.format(host_id), {"preview_token": "0" * 64, "acknowledge": True})):
        resp = await client.post(url, json={"address": address, **extra})
        assert resp.status_code == 422, (url, resp.text)
    unknown = await client.post(DEL.format(host_id) + "/preview", json={"address": DYNAMIC, "mac": MAC})
    assert unknown.status_code == 422, "no field but the address"
    assert not table.delete.called and not table.search.called


@pytest.mark.asyncio
async def test_the_client_never_puts_a_list_into_the_path():
    from types import SimpleNamespace
    for bad in ("192.0.2.1,192.0.2.2", "192.0.2.1/32", "x", "192.0.2.1;"):
        with pytest.raises(ValueError):
            await opnsense_client.kea_delete_lease4(SimpleNamespace(id="x"), bad)


@pytest.mark.asyncio
async def test_the_preview_is_throttled_per_account_but_the_next_lease_can_be_forgotten_after_two_seconds(client, respx_mock, opnexus_seen, monkeypatch):
    host_id, _, _ = await _world(client, respx_mock, "fw-ld6")
    clock = [1000.0]
    monkeypatch.setattr(dhcp_leases, "_now", lambda: clock[0])
    assert (await _preview(client, host_id)).status_code == 200
    again = await client.post(DEL.format(host_id) + "/preview", json={"address": DYNAMIC})
    assert again.status_code == 429 and again.json()["detail"]["code"] == "DHCP_LEASES_THROTTLED" and again.json()["detail"]["params"]["wait"] <= 2
    clock[0] += 2.1      # P12 N7: it was 10 s, which made the dialog of the next lease wait
    assert (await client.post(DEL.format(host_id) + "/preview", json={"address": STATIC})).status_code == 200


@pytest.mark.asyncio
async def test_the_execute_step_is_throttled_and_a_wrong_token_is_refused_before_anything_else_is_read(client, respx_mock, opnexus_seen):
    """P12 N4: a wrong token used to cost a full plan (service detection, table, subnets, own address, HA settings) on every try."""
    host_id, table, _ = await _world(client, respx_mock, "fw-ld6b")
    plan = (await _preview(client, host_id)).json()

    def subnet_reads():
        return sum(1 for call in respx_mock.calls if "searchSubnet" in str(call.request.url))
    before = subnet_reads()
    wrong = await _run(client, host_id, "0" * 64)
    assert wrong.status_code == 409 and wrong.json()["detail"]["code"] == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"
    assert subnet_reads() == before, "the token is compared as soon as the lease is read: no subnet list, no own address, no HA settings"
    assert not table.delete.called
    # no clearing of the throttle now: the second attempt in a row is refused with the seconds to wait, whatever its token
    for token in ("1" * 64, plan["token"]):
        refused = await client.post(DEL.format(host_id), json={"address": DYNAMIC, "preview_token": token, "acknowledge": True, "acknowledged_risks": ["kea_lease_delete"]})
        assert refused.status_code == 429 and refused.json()["detail"]["code"] == "DHCP_LEASES_THROTTLED"
    assert not table.delete.called
    assert (await _run(client, host_id, plan["token"])).status_code == 200      # the right token works once the allowance is back


# ── the own access ──────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_lease_of_the_address_opnexus_uses_is_a_risk_that_names_it(client, respx_mock, opnexus_seen):
    host_id, _, _ = await _world(client, respx_mock, "fw-ld7", own=DYNAMIC, opnexus=opnexus_seen)
    plan = (await _preview(client, host_id)).json()
    assert {"code": "dhcp_opnexus_address", "params": {"address": DYNAMIC}} in plan["risks"] and plan["can_execute"] is True
    other = (await _preview(client, host_id, STATIC)).json()
    assert "dhcp_opnexus_address" not in _codes(other["risks"])


@pytest.mark.asyncio
async def test_an_own_address_that_cannot_be_told_is_a_warning(client, respx_mock, opnexus_seen):
    host_id, _, _ = await _world(client, respx_mock, "fw-ld8", own=None, opnexus=opnexus_seen)
    plan = (await _preview(client, host_id)).json()
    assert "dhcp_opnexus_address_unknown" in _codes(plan["warnings"]) and "dhcp_opnexus_address" not in _codes(plan["risks"]) and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_the_lease_of_another_firewall_that_opnexus_manages_is_a_risk(client, respx_mock, opnexus_seen):
    from tests.test_network import _host
    await _host(client, respx_mock, base=f"https://{STATIC}", name="fw-managed-ld9")
    host_id, _, _ = await _world(client, respx_mock, "fw-ld9")
    plan = (await _preview(client, host_id, STATIC)).json()
    assert {"code": "dhcp_managed_host", "params": {"host": "fw-managed-ld9", "address": STATIC}} in plan["risks"]


@pytest.mark.asyncio
async def test_a_kea_pair_is_a_risk_that_names_the_partner_and_no_hint_any_more(client, respx_mock, opnexus_seen):
    """Measured on a pair (Kea 3.0.5): the partner keeps the lease and gives it back. Without HA there is no such risk."""
    host_id, _, firewall = await _world(client, respx_mock, "fw-ld10")
    plan = (await _preview(client, host_id)).json()
    assert _codes(plan["risks"]) == ["kea_lease_delete"] and plan["warnings"] == []
    firewall.state["ha"]["enabled"] = "1"
    plan = (await _preview(client, host_id)).json()
    assert _codes(plan["risks"]) == ["kea_lease_delete", "kea_lease_delete_ha_unknown"], "HA on, but OPNexus knows no partner"
    assert "kea_lease_delete_ha" not in _codes(plan["warnings"]) and plan["requires_acknowledgement"] is True


# ── the pair (1.46 F-D1): the partner keeps the lease ──────────────────────────────────────────────────────────────────────

PARTNER = "https://10.20.30.58"
BOTH = ["kea_lease_delete", "kea_lease_delete_ha"]


async def _pair(client, respx_mock, name, partner_name, *, ha=True):
    """Two nodes of one cluster, each with its own Kea (settings and lease table); the partner holds the same lease."""
    host_id, table, firewall = await _world(client, respx_mock, name)
    partner_id = await _setup(client, respx_mock, partner_name, base=PARTNER, **{"/kea/dhcpv4/searchSubnet": httpx.Response(200, json=SUBNETS)})
    partner_fw = Firewall(respx_mock, base=PARTNER, extra={"enabled": "1"})
    partner_table = Table(respx_mock, base=PARTNER)
    if ha:
        firewall.state["ha"]["enabled"] = partner_fw.state["ha"]["enabled"] = "1"
    async with SessionLocal() as db:
        for hid in (host_id, partner_id):
            (await db.get(OpnsenseHost, uuid.UUID(hid))).cluster_name = f"pair-{name}"
        await db.commit()
    return host_id, partner_id, table, partner_table


@pytest.mark.asyncio
async def test_the_preview_of_a_pair_names_the_partner_and_does_not_read_it(client, respx_mock, opnexus_seen):
    host_id, _, table, partner_table = await _pair(client, respx_mock, "fw-ld30", "fw-ld30-b")
    plan = (await _preview(client, host_id)).json()
    assert _codes(plan["risks"]) == BOTH and plan["warnings"] == [] and plan["requires_acknowledgement"] is True
    assert {"code": "kea_lease_delete_ha", "params": {"partner": "fw-ld30-b"}} in plan["risks"]
    assert not partner_table.search.called, "the partner is named from the cluster: nothing is asked of it for a preview"


@pytest.mark.asyncio
async def test_the_pair_risk_has_to_be_confirmed_with_the_others(client, respx_mock, opnexus_seen):
    host_id, _, table, _ = await _pair(client, respx_mock, "fw-ld31", "fw-ld31-b")
    plan = (await _preview(client, host_id)).json()
    stale = await _run(client, host_id, plan["token"], risks=["kea_lease_delete"])          # the confirmation of a client that does not know the pair risk
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "NETWORK_ACK_STALE" and not table.delete.called
    unticked = await _run(client, host_id, plan["token"], ack=False, risks=None)
    assert unticked.status_code == 409 and unticked.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not table.delete.called
    assert (await _run(client, host_id, plan["token"], risks=BOTH)).status_code == 200 and table.deleted == [DYNAMIC]


@pytest.mark.asyncio
async def test_a_partner_that_still_has_the_lease_makes_the_answer_unverified_and_is_named(client, respx_mock, opnexus_seen):
    host_id, partner_id, table, partner_table = await _pair(client, respx_mock, "fw-ld32", "fw-ld32-b")
    plan = (await _preview(client, host_id)).json()
    done = await _run(client, host_id, plan["token"], risks=BOTH)
    assert done.status_code == 200, done.text
    assert done.json() == {"status": "unverified", "address": DYNAMIC, "verified": False, "mismatches": ["partner_still_has"],
                           "partner": {"host_id": partner_id, "host_name": "fw-ld32-b", "state": "still_has"}}
    assert partner_table.search.called and not partner_table.delete.called, "the partner is read, never written, by this call"
    events = await _events(host_id)
    assert [e.status for e in events] == ["started", "unverified"] and events[-1].message == "partner_still_has"
    assert events[-1].details["partner"] == "fw-ld32-b" and events[-1].details["partner_state"] == "still_has"
    stored = json.dumps([[e.entity_id, e.entity_name, e.message, e.details] for e in events])
    for leaked in (DYNAMIC, MAC, MAC.upper(), NAME):
        assert leaked not in stored, leaked


@pytest.mark.asyncio
async def test_a_partner_without_the_lease_leaves_it_verified(client, respx_mock, opnexus_seen):
    host_id, partner_id, _, partner_table = await _pair(client, respx_mock, "fw-ld33", "fw-ld33-b")
    partner_table.rows = [r for r in partner_table.rows if r["address"] != DYNAMIC]
    plan = (await _preview(client, host_id)).json()
    done = (await _run(client, host_id, plan["token"], risks=BOTH)).json()
    assert done["status"] == "applied" and done["verified"] is True and done["mismatches"] == []
    assert done["partner"] == {"host_id": partner_id, "host_name": "fw-ld33-b", "state": "clear"}
    assert partner_table.search.called


@pytest.mark.asyncio
async def test_a_partner_that_cannot_be_read_is_not_checked_and_not_verified(client, respx_mock, opnexus_seen):
    host_id, _, _, partner_table = await _pair(client, respx_mock, "fw-ld34", "fw-ld34-b")
    partner_table.readable = False
    plan = (await _preview(client, host_id)).json()
    done = (await _run(client, host_id, plan["token"], risks=BOTH)).json()
    assert done["status"] == "unverified" and done["verified"] is False and done["mismatches"] == ["partner_not_checked"]
    assert done["partner"]["state"] == "not_checked"
    assert (await _events(host_id))[-1].details["partner_state"] == "not_checked"


@pytest.mark.asyncio
async def test_a_partner_whose_kea_does_not_run_proves_nothing_with_an_empty_table(client, respx_mock, opnexus_seen, _kea_service_state):
    """Measured: the lease stays in the file of a stopped Kea and is there again at its start; its empty table is no "gone"."""
    host_id, _, _, partner_table = await _pair(client, respx_mock, "fw-ld35", "fw-ld35-b")
    partner_table.rows = []
    _kea_service_state["fw-ld35-b"] = "stopped"
    plan = (await _preview(client, host_id)).json()
    done = (await _run(client, host_id, plan["token"], risks=BOTH)).json()
    assert done["verified"] is False and done["mismatches"] == ["partner_not_checked"] and done["partner"]["state"] == "not_checked"


@pytest.mark.asyncio
async def test_a_pair_that_opnexus_does_not_know_is_not_checked_either(client, respx_mock, opnexus_seen):
    host_id, table, firewall = await _world(client, respx_mock, "fw-ld36")
    firewall.state["ha"]["enabled"] = "1"
    plan = (await _preview(client, host_id)).json()
    done = (await _run(client, host_id, plan["token"], risks=["kea_lease_delete", "kea_lease_delete_ha_unknown"])).json()
    assert done == {"status": "unverified", "address": DYNAMIC, "verified": False, "mismatches": ["partner_not_checked"], "partner": None}


@pytest.mark.asyncio
async def test_another_device_on_the_address_of_the_partner_is_not_the_forgotten_lease_and_not_a_free_address(client, respx_mock, opnexus_seen):
    """Review 1.46 K6: the forgotten lease is gone on the partner, but the address is held there for another device: not "clear", not verified, and no second
    call is offered (there is nothing of this device to forget)."""
    host_id, _, _, partner_table = await _pair(client, respx_mock, "fw-ld37", "fw-ld37-b")
    for row in partner_table.rows:
        if row["address"] == DYNAMIC:
            row["hwaddr"] = "00:00:5e:00:53:99"
    plan = (await _preview(client, host_id)).json()
    done = (await _run(client, host_id, plan["token"], risks=BOTH)).json()
    assert done["verified"] is False and done["status"] == "unverified" and done["mismatches"] == ["partner_other_device"]
    assert done["partner"]["state"] == "other_device"
    events = await _events(host_id)
    assert events[-1].status == "unverified" and events[-1].message == "partner_other_device" and events[-1].details["partner_state"] == "other_device"


@pytest.mark.asyncio
async def test_without_ha_the_partner_of_the_cluster_is_neither_named_nor_read(client, respx_mock, opnexus_seen):
    host_id, _, _, partner_table = await _pair(client, respx_mock, "fw-ld38", "fw-ld38-b", ha=False)
    plan = (await _preview(client, host_id)).json()
    assert _codes(plan["risks"]) == ["kea_lease_delete"]
    done = (await _run(client, host_id, plan["token"])).json()
    assert done["status"] == "applied" and done["partner"] is None and not partner_table.search.called


@pytest.mark.asyncio
async def test_the_second_deletion_is_its_own_call_on_the_partner_with_its_own_audit(client, respx_mock, opnexus_seen):
    host_id, partner_id, table, partner_table = await _pair(client, respx_mock, "fw-ld39", "fw-ld39-b")
    first = (await _run(client, host_id, (await _preview(client, host_id)).json()["token"], risks=BOTH)).json()
    assert first["mismatches"] == ["partner_still_has"] and first["partner"]["host_id"] == partner_id and not partner_table.delete.called
    plan = (await _preview(client, partner_id)).json()                  # the same address on the partner: its own preview, its own token
    assert plan["host_id"] == partner_id and plan["address"] == DYNAMIC and _codes(plan["risks"]) == BOTH
    assert {"code": "kea_lease_delete_ha", "params": {"partner": "fw-ld39"}} in plan["risks"]
    second = (await _run(client, partner_id, plan["token"], risks=BOTH)).json()
    assert second["status"] == "applied" and second["verified"] is True and second["partner"]["state"] == "clear" and second["partner"]["host_name"] == "fw-ld39"
    assert partner_table.deleted == [DYNAMIC] and table.deleted == [DYNAMIC]
    assert [e.status for e in await _events(partner_id)] == ["started", "applied"], "its own audit entries"


@pytest.mark.asyncio
async def test_the_partner_is_only_read_for_an_account_with_hosts_leases(client, respx_mock, opnexus_seen):
    host_id, _, table, partner_table = await _pair(client, respx_mock, "fw-ld40", "fw-ld40-b")
    plan = (await _preview(client, host_id)).json()
    operator = await _role_client(client, ["hosts.read", "hosts.operate", "policy.deploy"])
    try:
        assert (await _run(operator, host_id, plan["token"], risks=BOTH)).status_code == 403
    finally:
        await operator.aclose()
    assert not table.delete.called and not partner_table.search.called


# ── Kea does not run (F-D2) ────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_stopped_kea_says_so_instead_of_no_lease(client, respx_mock, opnexus_seen, _kea_service_state):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld41")
    table.rows = []                                                       # the table of a stopped Kea is empty
    assert _codes((await _preview(client, host_id)).json()["blocks"]) == ["kea_lease_not_found"], "Kea runs: there is just no lease"
    for state in ("stopped", "disabled"):
        _kea_service_state["fw-ld41"] = state
        plan = (await _preview(client, host_id)).json()
        assert _codes(plan["blocks"]) == ["kea_lease_not_running"] and plan["can_execute"] is False
    table.readable = False
    assert _codes((await _preview(client, host_id)).json()["blocks"]) == ["kea_lease_not_running"], "an unreadable table of a stopped Kea says the same"
    _kea_service_state["fw-ld41"] = "unknown"                             # no verdict (no right to read the service state): the old blocks
    assert _codes((await _preview(client, host_id)).json()["blocks"]) == ["kea_lease_unreadable"]
    assert not table.delete.called


@pytest.mark.asyncio
async def test_a_running_kea_with_the_lease_is_not_asked_for_its_service_state(client, respx_mock, opnexus_seen, monkeypatch):
    host_id, _, _ = await _world(client, respx_mock, "fw-ld42")
    asked = []

    async def kea_state(host):
        asked.append(host.name)
        return "running"
    monkeypatch.setattr(kea_ha_guard, "kea_state", kea_state)
    assert (await _preview(client, host_id)).json()["can_execute"] is True and asked == [], "no extra read when the lease is found"


# ── the execute ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_lease_is_deleted_once_checked_afterwards_and_audited_without_the_device(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld11")
    plan = (await _preview(client, host_id)).json()
    done = await _run(client, host_id, plan["token"])
    assert done.status_code == 200, done.text
    assert done.json() == {"status": "applied", "address": DYNAMIC, "verified": True, "mismatches": [], "partner": None}
    assert table.deleted == [DYNAMIC], "exactly one call, exactly the address that was asked for"
    events = await _events(host_id)
    assert [e.status for e in events] == ["started", "applied"] and {e.kind for e in events} == {"dhcp"}
    assert all(e.entity_name == "192.0.2.0/24" for e in events)
    stored = json.dumps([[e.entity_id, e.entity_name, e.message, e.details] for e in events])
    for leaked in (DYNAMIC, MAC, MAC.upper(), NAME, "00:00:5e"):
        assert leaked not in stored, leaked
    assert events[-1].details["undoable"] is False and events[-1].details["risks"] == ["kea_lease_delete"] and events[-1].details["subnet"] == "192.0.2.0/24"
    assert [r for r in respx_mock.calls if r.request.method == "POST" and "backup" in str(r.request.url)] == [], "a lease is not part of the configuration: no backup"


@pytest.mark.asyncio
async def test_the_confirmation_is_needed_every_time(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld12")
    plan = (await _preview(client, host_id)).json()
    refused = await _run(client, host_id, plan["token"], ack=False, risks=None)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not table.delete.called
    stale = await _run(client, host_id, plan["token"], risks=("kea_lease_delete", "dhcp_opnexus_address"))
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "NETWORK_ACK_STALE" and not table.delete.called
    assert await _events(host_id) == [], "a refusal before the apply is not an event of the lease"


@pytest.mark.asyncio
async def test_a_lease_that_was_taken_over_since_the_preview_is_refused(client, respx_mock, opnexus_seen):
    """Another device holds the address now: the token held a hash of the device, so the confirmation of the old lease does not carry over."""
    host_id, table, _ = await _world(client, respx_mock, "fw-ld13")
    plan = (await _preview(client, host_id)).json()
    for row in table.rows:
        if row["address"] == DYNAMIC:
            row["hwaddr"] = "00:00:5e:00:53:77"
    refused = await _run(client, host_id, plan["token"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"
    assert not table.delete.called


@pytest.mark.asyncio
async def test_a_lease_that_is_gone_since_the_preview_is_refused_as_changed(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld14")
    plan = (await _preview(client, host_id)).json()
    table.rows = [r for r in table.rows if r["address"] != DYNAMIC]
    refused = await _run(client, host_id, plan["token"])
    assert refused.status_code == 409 and not table.delete.called


@pytest.mark.asyncio
async def test_a_refusal_of_the_firewall_is_reported_and_audited_as_rejected(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld15", mode="refused")
    plan = (await _preview(client, host_id)).json()
    resp = await _run(client, host_id, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "UPSTREAM_REJECTED"
    assert [e.status for e in await _events(host_id)] == ["started", "rejected"]


@pytest.mark.asyncio
async def test_a_server_error_is_settled_by_reading_the_table_again(client, respx_mock, opnexus_seen):
    """The controller throws a UserException when Kea refuses (an HTTP 5xx): the outcome is read from the table, not guessed."""
    host_id, table, _ = await _world(client, respx_mock, "fw-ld16", mode="fail_gone")
    plan = (await _preview(client, host_id)).json()
    done = await _run(client, host_id, plan["token"])
    assert done.status_code == 200 and done.json()["verified"] is True and [e.status for e in await _events(host_id)] == ["started", "applied"]


@pytest.mark.asyncio
async def test_a_server_error_with_the_lease_still_there_is_a_rejection(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld17", mode="fail")
    plan = (await _preview(client, host_id)).json()
    resp = await _run(client, host_id, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "UPSTREAM_REJECTED" and [e.status for e in await _events(host_id)] == ["started", "rejected"]


@pytest.mark.asyncio
async def test_a_server_error_and_an_unreadable_table_is_uncertain_and_says_so(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld18", mode="fail_gone")
    plan = (await _preview(client, host_id)).json()
    table.readable = False
    resp = await _run(client, host_id, plan["token"])
    # the re-plan before the delete reads the table, too: it is unreadable, so that is a block, not a half done delete
    assert resp.status_code == 409 and not table.delete.called


@pytest.mark.asyncio
async def test_success_that_leaves_the_lease_in_the_table_is_reported_unverified(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld19", mode="ok_stays")
    plan = (await _preview(client, host_id)).json()
    done = await _run(client, host_id, plan["token"])
    assert done.status_code == 200 and done.json()["status"] == "unverified" and done.json()["verified"] is False and done.json()["mismatches"] == ["still_present"]
    assert [e.status for e in await _events(host_id)] == ["started", "unverified"]


@pytest.mark.asyncio
async def test_a_host_in_maintenance_is_refused(client, respx_mock, opnexus_seen, monkeypatch):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld20")
    plan = (await _preview(client, host_id)).json()

    async def closed(db, hosts):
        from app.errors import ErrorCode, api_error
        raise api_error(409, ErrorCode.NETWORK_CHANGE_RUNNING)
    monkeypatch.setattr(service, "ensure_no_maintenance", closed)
    assert (await _run(client, host_id, plan["token"])).status_code == 409 and not table.delete.called


# ── rights ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _role_client(client, permissions):
    role = f"lease-{uuid.uuid4().hex[:8]}"
    assert (await client.post("/api/roles", json={"name": role, "permissions": permissions})).status_code == 201
    return await _account(client, f"user-{uuid.uuid4().hex[:6]}", role)


@pytest.mark.asyncio
async def test_forgetting_a_lease_needs_hosts_leases_as_well_as_hosts_operate(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld21")
    plan = (await _preview(client, host_id)).json()
    operator = await _role_client(client, ["hosts.read", "hosts.operate", "policy.deploy"])         # may operate, may not see leases
    try:
        denied = await _run(operator, host_id, plan["token"])
        assert denied.status_code == 403 and denied.json()["detail"]["code"] == "PERMISSION_MISSING" and denied.json()["detail"]["params"]["permission"] == "hosts.leases"
        assert (await operator.post(DEL.format(host_id) + "/preview", json={"address": DYNAMIC})).status_code == 403
    finally:
        await operator.aclose()
    reader = await _role_client(client, ["hosts.read", "hosts.leases"])                            # may see leases, may not operate
    try:
        assert (await _run(reader, host_id, plan["token"])).status_code == 403
        assert (await _preview(reader, host_id)).status_code == 200, "the preview is a read of the lease table"
    finally:
        await reader.aclose()
    assert not table.delete.called and await _events(host_id) == []


@pytest.mark.asyncio
async def test_a_role_with_both_rights_may_forget_a_lease(client, respx_mock, opnexus_seen):
    host_id, table, _ = await _world(client, respx_mock, "fw-ld22")
    both = await _role_client(client, ["hosts.read", "hosts.leases", "hosts.operate", "policy.deploy"])
    try:
        plan = (await _preview(both, host_id)).json()
        assert (await _run(both, host_id, plan["token"])).status_code == 200
    finally:
        await both.aclose()
    assert table.deleted == [DYNAMIC]


# ── the register (four-eyes) and the route table ───────────────────────────────────────────────────────────────────────────

def test_the_route_is_in_the_register_with_the_fields_the_confirmation_needs():
    route = registry.BY_KEY["dhcp_lease.delete"]
    assert (route.method, route.path, route.kind, route.action) == ("POST", "/api/hosts/{host_id}/dhcp/leases/delete", "dhcp_lease", "delete")
    assert route.body == {"address", "preview_token", "acknowledge", "acknowledged_risks"} and route.ack == {"acknowledged_risks", "acknowledge"}
    assert "dhcp_lease" in registry.HOST_KINDS and route.host_param == "host_id"


def test_the_route_table_gives_the_preview_the_read_right_and_the_execute_the_operate_right():
    from app.route_permissions import ROUTES
    table = {(m, p): perm for m, p, perm, _scope in ROUTES}
    assert table[("POST", "/api/hosts/{host_id}/dhcp/leases/delete/preview")] == "hosts.leases"
    assert table[("POST", "/api/hosts/{host_id}/dhcp/leases/delete")] == "hosts.operate"


def test_the_summary_names_the_address_and_the_kind_of_the_audit_is_known():
    from app.services import audit_group_service
    assert "lease.delete" in audit_group_service.OWN_ACTIONS and service.AUDIT_ACTION == "lease.delete" and service.AUDIT_KIND == "dhcp"
    route = registry.BY_KEY["dhcp_lease.delete"]
    host = type("H", (), {"name": "fw-x", "id": uuid.uuid4()})()
    summary = registry.summary_of(route, host, host, {"address": DYNAMIC, "preview_token": "0" * 64})
    assert summary["code"] == "approvals.summary.dhcp_lease.delete" and summary["params"]["address"] == DYNAMIC and summary["params"]["name"] == "fw-x"


def test_the_token_changes_with_the_device_and_the_kind():
    from types import SimpleNamespace
    from app.schemas.dhcp import NetLease
    host = SimpleNamespace(id=uuid.uuid4(), base_url="https://fw.test")
    lease = NetLease(backend="kea", interface="LAN", address=DYNAMIC, mac=MAC, vendor="", hostname="x", expires_at=None, kind="dynamic", online=None, reservation_ref=None)
    same = service._token(host, DYNAMIC, lease)
    assert same == service._token(host, DYNAMIC, lease.model_copy(update={"hostname": "renamed", "vendor": "v"})), "a name is not the lease"
    assert same != service._token(host, DYNAMIC, lease.model_copy(update={"mac": "00:00:5e:00:53:99"}))
    assert same != service._token(host, DYNAMIC, lease.model_copy(update={"kind": "static"}))
    assert same != service._token(host, DYNAMIC, None)
    assert MAC not in same and ipaddress.IPv4Address(DYNAMIC).exploded not in same


# ── four-eyes (P12 M-1): asking for approval of a lease deletion needs hosts.leases, and the stored picture is only for those who hold it ──────────────────────

def test_the_register_names_hosts_leases_as_a_second_right_for_requesting_and_reading():
    from app.services import approval_service
    route = registry.BY_KEY["dhcp_lease.delete"]
    assert route.request_permissions == ("hosts.prepare", "hosts.leases")
    assert approval_service.read_permissions(route) == ("hosts.read", "hosts.leases")
    assert approval_service.may_read(route, {"hosts.read", "hosts.leases"}) and not approval_service.may_read(route, {"hosts.read"})
    assert not approval_service.may_read(route, {"hosts.leases"})
    assert approval_service.readable_route_keys({"hosts.read"}) .count("dhcp_lease.delete") == 0
    assert "dhcp_lease.delete" in approval_service.readable_route_keys({"hosts.read", "hosts.leases"})
    # every other route keeps exactly its one request right (the second right is for this kind only)
    keys = [r.key for r in registry.ROUTES if r.extra_permission]
    assert "dhcp_lease.delete" in keys and not [k for k in keys if k not in ("dhcp_lease.delete", "baseline.fix") and not k.startswith(("fw_accounts.", "fw_groups."))]


async def _asks(client, host_id, address=DYNAMIC):
    return await client.post("/api/approvals", json={"call": {"method": "POST", "path": DEL.format(host_id), "body": {"address": address}}, "comment": "forget it"})


@pytest.mark.asyncio
async def test_asking_for_a_lease_deletion_without_hosts_leases_is_refused_before_the_firewall_is_read(client, respx_mock, opnexus_seen):
    from tests.approval_support import set_mode
    host_id, table, _ = await _world(client, respx_mock, "fw-ld30")
    await set_mode("all")
    preparer = await _role_client(client, ["hosts.read", "hosts.prepare", "approvals.request", "approvals.read"])         # may prepare, may not see leases
    try:
        before = len(respx_mock.calls)
        denied = await _asks(preparer, host_id)
        assert denied.status_code == 403 and denied.json()["detail"]["code"] == "APPROVAL_PERMISSION_MISSING", denied.text
        assert denied.json()["detail"]["params"]["permission"] == "hosts.leases"
        assert len(respx_mock.calls) == before, "the lease table was not read to find out"
        assert DYNAMIC not in denied.text
    finally:
        await preparer.aclose()
    assert (await client.get("/api/approvals")).json() == []


@pytest.mark.asyncio
async def test_the_picture_of_a_lease_request_is_only_visible_with_hosts_leases(client, respx_mock, opnexus_seen):
    from tests.approval_support import set_mode
    host_id, table, _ = await _world(client, respx_mock, "fw-ld31")
    await set_mode("all")
    requester = await _role_client(client, ["hosts.read", "hosts.prepare", "hosts.leases", "approvals.request", "approvals.read"])
    try:
        dhcp_leases._last_read.clear()
        made = await _asks(requester, host_id)
        assert made.status_code == 201, made.text
        approval = made.json()["id"]
        assert (await requester.get(f"/api/approvals/{approval}")).json()["preview"]["address"] == DYNAMIC
    finally:
        await requester.aclose()
    seer = await _role_client(client, ["hosts.read", "approvals.read"])                 # reads requests, may not see leases
    try:
        assert (await seer.get(f"/api/approvals/{approval}")).status_code == 404, "no detail, so no stored address, interface or subnet"
        listed = await seer.get("/api/approvals")
        assert listed.status_code == 200 and listed.json() == [] and DYNAMIC not in listed.text and "192.0.2.0/24" not in listed.text
        summary = (await seer.get("/api/approvals/summary")).json()
        assert summary["open"] == 0
    finally:
        await seer.aclose()
    holder = await _role_client(client, ["hosts.read", "hosts.leases", "approvals.read"])
    try:
        assert (await holder.get(f"/api/approvals/{approval}")).status_code == 200
        assert [a["id"] for a in (await holder.get("/api/approvals")).json()] == [approval]
    finally:
        await holder.aclose()


@pytest.mark.asyncio
async def test_asking_for_approval_of_a_lease_deletion_reads_the_table_no_more_often_than_the_preview_does(client, respx_mock, opnexus_seen, monkeypatch):
    from tests.approval_support import set_mode
    host_id, table, _ = await _world(client, respx_mock, "fw-ld32")
    await set_mode("all")
    clock = [5000.0]
    monkeypatch.setattr(dhcp_leases, "_now", lambda: clock[0])
    requester = await _role_client(client, ["hosts.read", "hosts.prepare", "hosts.leases", "approvals.request", "approvals.read"])
    try:
        dhcp_leases._last_read.clear()
        assert (await _asks(requester, host_id)).status_code == 201
        reads = table.search.call_count
        again = await _asks(requester, host_id, STATIC)
        assert again.status_code == 429 and again.json()["detail"]["code"] == "DHCP_LEASES_THROTTLED", again.text
        assert table.search.call_count == reads, "a refused ask reads nothing"
        clock[0] += 6
        later = await _asks(requester, host_id, STATIC)
        assert later.status_code != 429, later.text                      # the allowance is over: the ask is judged on its merits again
        assert table.search.call_count > reads
    finally:
        await requester.aclose()


@pytest.mark.asyncio
async def test_an_open_request_is_withdrawn_when_the_requester_loses_hosts_leases(client, respx_mock, opnexus_seen):
    from app.models.approval import ApprovalRequest
    from app.services import approval_service
    from tests.approval_support import set_mode
    host_id, _table, _ = await _world(client, respx_mock, "fw-ld33")
    await set_mode("all")
    requester = await _role_client(client, ["hosts.read", "hosts.prepare", "hosts.leases", "approvals.request", "approvals.read"])
    try:
        dhcp_leases._last_read.clear()
        approval = (await _asks(requester, host_id)).json()["id"]
    finally:
        await requester.aclose()
    async with SessionLocal() as db:
        row = await db.get(ApprovalRequest, uuid.UUID(approval))
        both = frozenset({"approvals.request", "hosts.prepare", "hosts.leases"})
        assert await approval_service.requester_problem(db, row, registry.BY_KEY["dhcp_lease.delete"]) is None
        assert await approval_service.withdraw_after_role_change(db, row.requested_by_id, both) == 0
        assert await approval_service.withdraw_after_role_change(db, row.requested_by_id, frozenset({"approvals.request", "hosts.prepare"})) == 1
        await db.commit()
        assert (await db.get(ApprovalRequest, uuid.UUID(approval))).status == "withdrawn"
