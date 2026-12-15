"""1.45 H4: the CARP switch closes itself when the roles read back prove it, the open-action message names the action,
DHCP advice for a partner without DHCP never blocks and never changes the preview fingerprint."""
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models import HostOperation
from app.models.audit import AuditEvent
from app.routers import maintenance as maintenance_router
from app.schemas.dhcp import DhcpServices, DhcpServiceState
from app.services import dhcp_service
from app.services.host_maintenance_service import fingerprint
from tests.test_maintenance import execute, mock_reads, preview
from tests.test_rules import _create_host

A, B = "https://fw-a.test", "https://fw-b.test"


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch):
    waits = []

    async def fake_sleep(seconds):
        waits.append(seconds)
    monkeypatch.setattr(maintenance_router, "_sleep", fake_sleep)
    return waits


def _cluster_mock(respx_mock, after_toggle, fail_reads_after_toggle=0):
    """Two nodes. `after_toggle(roles, entering)` decides what the roles look like once a.test toggled."""
    roles = {A: {"role": "MASTER", "maintenance": False}, B: {"role": "BACKUP", "maintenance": False}}
    reads = {A: 0}
    failing = {"n": 0}
    for base in roles:
        def vip(request, base=base):
            reads[base] = reads.get(base, 0) + 1
            if base == A and failing["n"] > 0:
                failing["n"] -= 1
                raise httpx.ConnectError("restarting")
            cur = roles[base]
            return httpx.Response(200, json={"rows": [{"vhid": "1", "status": cur["role"]}],
                                             "carp": {"allow": "1", "maintenancemode": cur["maintenance"], "demotion": "0", "status_msg": ""}})
        respx_mock.get(f"{base}/api/diagnostics/interface/get_vip_status").mock(side_effect=vip)
        respx_mock.get(f"{base}/api/core/firmware/running").respond(200, json={"status": "ready"})

    def toggle(request):
        roles[A]["maintenance"] = not roles[A]["maintenance"]
        entering = roles[A]["maintenance"]
        failing["n"] = fail_reads_after_toggle
        after_toggle(roles, entering)
        return httpx.Response(200, json={"status": "ok", "action": "enter_maintenance" if entering else "leave_maintenance"})
    switch = respx_mock.post(f"{A}/api/diagnostics/interface/carp_status/maintenance").mock(side_effect=toggle)
    return roles, switch, reads


def _proper(roles, entering):
    roles[A]["role"], roles[B]["role"] = ("BACKUP", "MASTER") if entering else ("MASTER", "BACKUP")


async def _pair(client):
    a = await _create_host(client, "fw-a", A)
    b = await _create_host(client, "fw-b", B)
    for h in (a, b):
        await client.patch(f"/api/hosts/{h['id']}", json={"cluster_name": "ha"})
    return a, b


async def _carp(client, host):
    plan = (await client.post(f"/api/hosts/{host['id']}/maintenance/carp-preview")).json()
    return plan, await client.post(f"/api/hosts/{host['id']}/maintenance/carp-execute",
                                   json={"preview_id": plan["preview_id"], "confirm_name": host["name"], "acknowledge_downtime": True})


async def _audit(op_id, status):
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).where(AuditEvent.entity_id == op_id, AuditEvent.status == status))).all()
    return rows


@pytest.mark.asyncio
async def test_enter_and_leave_close_themselves_with_observed_roles(client, respx_mock, _no_waiting):
    roles, switch, _ = _cluster_mock(respx_mock, _proper)
    a, _b = await _pair(client)
    plan, entered = await _carp(client, a)
    assert plan["action"] == "carp_enter" and entered.status_code == 200, entered.text
    body = entered.json()
    assert body["status"] == "acknowledged" and "automatisch bestätigt" in body["message"] and switch.call_count == 1
    # the minimum wait of the hand confirmation was waited out (5 s after the request), not skipped
    assert _no_waiting and 0 < _no_waiting[0] <= maintenance_router.CARP_MIN_WAIT
    rows = await _audit(body["id"], "acknowledged")
    assert len(rows) == 1 and rows[0].details["automatic"] is True
    observed = {p["name"]: p["carp_status"] for p in rows[0].details["observed_roles"]}
    assert observed == {"fw-a": "BACKUP", "fw-b": "MASTER"}
    # nothing is left open: the next preview (the way back) is possible straight away
    plan, left = await _carp(client, a)
    assert plan["action"] == "carp_leave" and left.json()["status"] == "acknowledged" and "Normalbetrieb automatisch" in left.json()["message"]
    assert roles[A]["role"] == "MASTER" and switch.call_count == 2


@pytest.mark.asyncio
async def test_roles_not_reached_leave_the_operation_open_and_reads_are_bounded(client, respx_mock):
    # the toggle is accepted, maintenance mode is on, but the roles did not move (yet)
    roles, switch, reads = _cluster_mock(respx_mock, lambda roles, entering: None)
    a, _b = await _pair(client)
    plan, entered = await _carp(client, a)
    assert entered.json()["status"] == "submitted" and switch.call_count == 1
    after_preview = reads[A]
    # bounded: preview + execute read once each, the self-confirmation reads AUTO_CONFIRM_ATTEMPTS times
    assert after_preview <= 2 + maintenance_router.AUTO_CONFIRM_ATTEMPTS * 2
    # the hand confirmation still refuses what was not observed
    op_id = entered.json()["id"]
    async with SessionLocal() as db:
        from datetime import datetime, timedelta, timezone
        op = await db.get(HostOperation, uuid.UUID(op_id))
        op.started_at = datetime.now(timezone.utc) - timedelta(seconds=6)
        await db.commit()
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/{op_id}/acknowledge", json={"confirm_name": "fw-a"})
    assert refused.status_code == 409
    roles[A]["role"], roles[B]["role"] = "BACKUP", "MASTER"
    ok = await client.post(f"/api/hosts/{a['id']}/maintenance/{op_id}/acknowledge", json={"confirm_name": "fw-a"})
    assert ok.status_code == 200 and ok.json()["message"] == "Abschluss manuell geprüft und bestätigt."


@pytest.mark.asyncio
@pytest.mark.parametrize("a_role,b_role", [("MASTER", "BACKUP"), ("BACKUP", "BACKUP"), ("MASTER", "MASTER")])
async def test_wrong_roles_never_close_it(client, respx_mock, a_role, b_role):
    def wrong(roles, entering):
        roles[A]["role"], roles[B]["role"] = a_role, b_role
    _cluster_mock(respx_mock, wrong)
    a, _b = await _pair(client)
    _plan, entered = await _carp(client, a)
    assert entered.json()["status"] == "submitted"


@pytest.mark.asyncio
async def test_maintenance_mode_not_on_never_closes_enter(client, respx_mock):
    # roles look right, but this host did not report maintenance mode: no proof for "entered"
    def only_roles(roles, entering):
        roles[A]["role"], roles[B]["role"] = "BACKUP", "MASTER"
        roles[A]["maintenance"] = False
    _cluster_mock(respx_mock, only_roles)
    a, _b = await _pair(client)
    _plan, entered = await _carp(client, a)
    assert entered.json()["status"] == "submitted"


@pytest.mark.asyncio
async def test_a_read_that_fails_once_is_tried_again(client, respx_mock):
    _cluster_mock(respx_mock, _proper, fail_reads_after_toggle=2)   # the first read after the toggle fails (twice: both reads of one round)
    a, _b = await _pair(client)
    _plan, entered = await _carp(client, a)
    assert entered.json()["status"] == "acknowledged"


@pytest.mark.asyncio
async def test_unclear_toggle_is_never_confirmed_or_replayed(client, respx_mock):
    _cluster_mock(respx_mock, _proper)
    respx_mock.post(f"{A}/api/diagnostics/interface/carp_status/maintenance").mock(side_effect=httpx.ReadTimeout("timeout"))
    a, _b = await _pair(client)
    _plan, entered = await _carp(client, a)
    assert entered.json()["status"] == "unknown"


@pytest.mark.asyncio
async def test_closed_meanwhile_is_left_alone(client, respx_mock, monkeypatch):
    _cluster_mock(respx_mock, _proper)
    a, _b = await _pair(client)
    plan = (await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")).json()

    async def cancel_during_wait(seconds):
        # someone cancels while the self-confirmation waits: it must not overwrite that
        async with SessionLocal() as db:
            op = (await db.scalars(select(HostOperation).where(HostOperation.status == "submitted"))).first()
            op.status = "cancelled"
            await db.commit()
    monkeypatch.setattr(maintenance_router, "_sleep", cancel_during_wait)
    entered = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-execute",
                                json={"preview_id": plan["preview_id"], "confirm_name": "fw-a", "acknowledge_downtime": True})
    assert entered.json()["status"] == "cancelled"


@pytest.mark.asyncio
async def test_open_action_message_names_action_and_host(client, respx_mock):
    _cluster_mock(respx_mock, lambda roles, entering: None)  # stays open
    a, b = await _pair(client)
    _plan, entered = await _carp(client, a)
    assert entered.json()["status"] == "submitted"
    blocked = await client.post(f"/api/hosts/{b['id']}/maintenance/carp-preview")
    assert blocked.status_code == 409
    assert "Eine frühere Wartungsaktion (CARP-Übergabe auf fw-a) im Host/Cluster muss zuerst geprüft und abgeschlossen werden." in blocked.json()["detail"]["params"]["reason"]


@pytest.mark.asyncio
async def test_open_reboot_is_named_too(client, respx_mock):
    mock_reads(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    p = await preview(client, h)
    respx_mock.post("https://fw1.test/api/core/system/reboot").respond(200, json={"status": "ok"})
    assert (await execute(client, h, p.json())).json()["status"] == "submitted"
    state = (await client.get(f"/api/hosts/{h['id']}/maintenance")).json()["state"]
    assert any("(Neustart auf fw1)" in b for b in state["blocked"])


# --- DHCP advice -----------------------------------------------------------------------------------------------------

def _svc(enabled, running):
    return DhcpServiceState(installed=True, enabled=enabled, running=running)


def _services(kea=False, dnsmasq=False, unavailable=()):
    return DhcpServices(backend="kea" if kea else "none", dnsmasq=_svc(dnsmasq, dnsmasq), kea=_svc(kea, kea), isc=_svc(False, False), unavailable=list(unavailable))


def _fake_detect(monkeypatch, answers):
    async def detect(host, *, fresh=False):
        value = answers[host.name]
        if isinstance(value, Exception):
            raise value
        return value
    monkeypatch.setattr(dhcp_service, "detect", detect)


async def _state(client, host):
    return (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()["state"]


@pytest.mark.asyncio
async def test_notice_when_partner_has_no_dhcp(client, respx_mock, monkeypatch):
    _cluster_mock(respx_mock, _proper)
    mock_reads(respx_mock, base=A, carp="BACKUP")
    mock_reads(respx_mock, base=B, carp="MASTER")
    a, b = await _pair(client)
    _fake_detect(monkeypatch, {"fw-a": _services(kea=True), "fw-b": _services()})
    state = await _state(client, a)
    assert state["notices"] == [{"code": "partner_without_dhcp", "params": {"service": "kea", "partners": "fw-b"}}]
    assert state["blocked"] == [] or not any("DHCP" in x for x in state["blocked"])  # never a blocker


@pytest.mark.asyncio
@pytest.mark.parametrize("mine,theirs", [
    (_services(), _services()),                                   # this one serves nothing
    (_services(kea=True), _services(kea=True)),                   # partner serves too
    (_services(kea=True), _services(dnsmasq=True)),               # partner serves with another service
    (_services(kea=True), _services(unavailable=["services"])),   # unreadable partner: no claim
    (_services(kea=True), RuntimeError("boom")),                  # read fails: left out
])
async def test_notice_left_out(client, respx_mock, monkeypatch, mine, theirs):
    _cluster_mock(respx_mock, _proper)
    mock_reads(respx_mock, base=A, carp="BACKUP")
    mock_reads(respx_mock, base=B, carp="MASTER")
    a, _b = await _pair(client)
    _fake_detect(monkeypatch, {"fw-a": mine, "fw-b": theirs})
    state = await _state(client, a)
    assert state["notices"] == []


@pytest.mark.asyncio
async def test_no_notice_for_a_single_firewall(client, respx_mock, monkeypatch):
    mock_reads(respx_mock)
    h = await _create_host(client, "fw1", "https://fw1.test")
    _fake_detect(monkeypatch, {"fw1": _services(kea=True)})
    assert (await _state(client, h))["notices"] == []


@pytest.mark.asyncio
async def test_notice_on_the_carp_switch_preview_and_the_fingerprint_ignores_it(client, respx_mock, monkeypatch):
    _cluster_mock(respx_mock, _proper)
    a, _b = await _pair(client)
    _fake_detect(monkeypatch, {"fw-a": _services(kea=True), "fw-b": _services()})
    plan = (await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")).json()
    assert plan["state"]["notices"][0]["code"] == "partner_without_dhcp"
    # the advice disappears between preview and run (cached read changed): the preview is still valid
    _fake_detect(monkeypatch, {"fw-a": _services(kea=True), "fw-b": _services(kea=True)})
    entered = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-execute",
                                json={"preview_id": plan["preview_id"], "confirm_name": "fw-a", "acknowledge_downtime": True})
    assert entered.status_code == 200, entered.text


def test_fingerprint_ignores_notices_but_not_the_rest():
    base = {"host_id": "1", "blocked": [], "peers": [1]}
    with_notice = {**base, "notices": [{"code": "partner_without_dhcp", "params": {}}]}
    assert fingerprint(base) == fingerprint(with_notice) == fingerprint({**base, "notices": []})
    assert fingerprint({**base, "blocked": ["x"]}) != fingerprint(base)
