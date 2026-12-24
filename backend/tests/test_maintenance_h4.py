"""1.45 H4: the CARP switch closes itself when the roles read back prove it, the open-action message names the action,
DHCP advice for a partner without DHCP never blocks and never changes the preview fingerprint."""
import uuid
from datetime import datetime, timezone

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


async def _age(seconds=30):
    """The operations started `seconds` ago: a restore of a handover younger than CARP_MIN_WAIT does not supersede it (RV2-4); the tests do not wait for real."""
    from datetime import timedelta
    async with SessionLocal() as db:
        for op in (await db.scalars(select(HostOperation))).all():
            if op.started_at is not None:
                op.started_at = op.started_at - timedelta(seconds=seconds)
        await db.commit()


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
    # 1.47: flag set but demotion still 0 -> the operation says that the handover is not effective (instead of the plain request text)
    assert entered.json()["message"].startswith("CARP-Übergabe nicht wirksam")
    assert await _audit(entered.json()["id"], "submitted")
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
async def test_a_raised_demotion_keeps_the_plain_request_text(client, respx_mock):
    # maintenance on and demotion raised (as OPNsense does), only the partner has not taken over yet: no "not effective" claim
    roles, switch, _reads = _cluster_mock(respx_mock, lambda roles, entering: None)
    for base in roles:
        respx_mock.get(f"{base}/api/diagnostics/interface/get_vip_status").mock(side_effect=lambda request, base=base: httpx.Response(
            200, json={"rows": [{"vhid": "1", "status": roles[base]["role"]}],
                       "carp": {"allow": "1", "maintenancemode": roles[base]["maintenance"], "demotion": "240" if roles[base]["maintenance"] else "0", "status_msg": ""}}))
    a, _b = await _pair(client)
    _plan, entered = await _carp(client, a)
    assert entered.json()["status"] == "submitted"
    assert "nicht wirksam" not in entered.json()["message"]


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


# ── 1.47 live re-test R1-8: a handover that did not take effect leaves the firewall MASTER in maintenance mode with demotion 0 ──────────────────────

@pytest.mark.asyncio
async def test_the_answer_of_a_failed_handover_carries_the_diagnosis_and_the_way_out(client, respx_mock):
    _roles, _switch, _reads = _cluster_mock(respx_mock, lambda roles, entering: None)
    a, _b = await _pair(client)
    _plan, entered = await _carp(client, a)
    body = entered.json()
    assert body["status"] == "submitted" and body["diagnosis"] == "carp_handover_not_effective"
    assert "CARP-Normalbetrieb herstellen" in body["message"]                       # the way out is named in the message itself
    # a plain request (demotion raised, partner just not there yet) is no diagnosis
    assert maintenance_router.read_operation(HostOperation(id=uuid.uuid4(), host_id=uuid.uuid4(), action="carp_enter", status="submitted", message=maintenance_router.CARP_REQUESTED_MESSAGE["carp_enter"]))["diagnosis"] is None


@pytest.mark.asyncio
async def test_restore_normal_operation_works_for_a_master_in_maintenance_mode_with_demotion_zero(client, respx_mock):
    """The stuck state of R1-8: maintenance flag set, demotion 0, this firewall still MASTER, the partner BACKUP. The way back must not be refused with
    "No reachable CARP MASTER confirmed" (this firewall IS the master) and it must close itself when the flag is gone."""
    roles, switch, _ = _cluster_mock(respx_mock, lambda roles, entering: None)
    roles[A]["maintenance"] = True                                                  # stuck: flag on, role MASTER, demotion "0" (the mock's value)
    a, _b = await _pair(client)
    plan, left = await _carp(client, a)
    assert plan["action"] == "carp_leave" and left.status_code == 200, left.text
    assert left.json()["status"] == "acknowledged" and switch.call_count == 1 and roles[A]["maintenance"] is False


@pytest.mark.asyncio
async def test_restore_is_still_refused_when_nothing_carries_the_traffic(client, respx_mock):
    """The guard stays where it is right: a BACKUP in maintenance mode with a partner that is not MASTER, or a MASTER with a raised demotion counter, is refused."""
    roles, _switch, _ = _cluster_mock(respx_mock, lambda roles, entering: None)
    roles[A].update(maintenance=True, role="BACKUP")                                # both BACKUP: nobody carries the traffic
    a, _b = await _pair(client)
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert refused.status_code == 409 and "CARP-MASTER" in refused.text


@pytest.mark.asyncio
async def test_restore_is_refused_for_a_master_whose_demotion_is_raised(client, respx_mock):
    roles, _switch, _ = _cluster_mock(respx_mock, lambda roles, entering: None)
    roles[A]["maintenance"] = True
    for base in roles:
        respx_mock.get(f"{base}/api/diagnostics/interface/get_vip_status").mock(side_effect=lambda request, base=base: httpx.Response(
            200, json={"rows": [{"vhid": "1", "status": roles[base]["role"]}],
                       "carp": {"allow": "1", "maintenancemode": roles[base]["maintenance"], "demotion": "240" if base == A else "0", "status_msg": ""}}))
    a, _b = await _pair(client)
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert refused.status_code == 409 and "CARP-MASTER" in refused.text


# ── 1.47 live re-test S (D2): the restore is allowed while the failed handover is still open, and it closes that handover ─────────────────────────

def _firmware_reads(respx_mock):
    """What the status route reads of the firmware besides the CARP state."""
    for base in (A, B):
        respx_mock.get(f"{base}/api/core/firmware/info").respond(200, json={"product_version": "26.7.3"})
        respx_mock.get(f"{base}/api/core/firmware/status").respond(200, json={"status": "none", "all_packages": {}, "status_msg": "cached"})


@pytest.mark.asyncio
async def test_restore_works_while_the_failed_handover_is_still_open_and_closes_it(client, respx_mock):
    roles, switch, _ = _cluster_mock(respx_mock, lambda roles, entering: None)         # the handover does not take effect: flag on, demotion 0, still MASTER
    a, _b = await _pair(client)
    _plan, entered = await _carp(client, a)
    enter_id = entered.json()["id"]
    assert entered.json()["status"] == "submitted" and entered.json()["diagnosis"] == "carp_handover_not_effective"
    await _age()
    plan, left = await _carp(client, a)                                                  # the open handover no longer blocks the way back
    assert plan["action"] == "carp_leave" and left.status_code == 200, left.text
    assert left.json()["status"] == "acknowledged" and roles[A]["maintenance"] is False and switch.call_count == 2
    # no second state: the handover is closed, with a note that says why, in the history and in the audit trail
    _firmware_reads(respx_mock)
    status = (await client.get(f"/api/hosts/{a['id']}/maintenance")).json()
    old = next(o for o in status["operations"] if o["id"] == enter_id)
    assert old["status"] == "cancelled" and "CARP-Normalbetrieb herstellen" in old["message"] and old["diagnosis"] is None
    assert not [o for o in status["operations"] if o["status"] in ("starting", "submitted", "unknown")]
    rows = await _audit(enter_id, "cancelled")
    assert len(rows) == 1 and rows[0].details["superseded_by"] == left.json()["id"]
    # the next handover is possible again
    again = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert again.status_code == 200 and again.json()["action"] == "carp_enter"


@pytest.mark.asyncio
async def test_the_superseded_handover_reads_in_english_for_an_english_account(client, respx_mock):
    _roles, _switch, _ = _cluster_mock(respx_mock, lambda roles, entering: None)
    a, _b = await _pair(client)
    _plan, entered = await _carp(client, a)
    await _age()
    await _carp(client, a)
    await client.put("/api/settings", json={"language": "en"})
    _firmware_reads(respx_mock)
    status = (await client.get(f"/api/hosts/{a['id']}/maintenance")).json()
    old = next(o for o in status["operations"] if o["id"] == entered.json()["id"])
    assert old["status"] == "cancelled" and old["message"].startswith('Ended by "Restore CARP normal operation"')


@pytest.mark.asyncio
async def test_another_open_operation_still_blocks_the_restore(client, respx_mock):
    """Only the open handover of this firewall is superseded; any other open maintenance action (here a reboot) still blocks."""
    roles, switch, _ = _cluster_mock(respx_mock, lambda roles, entering: None)
    roles[A]["maintenance"] = True
    a, b = await _pair(client)
    async with SessionLocal() as db:
        db.add(HostOperation(host_id=uuid.UUID(b["id"]), host_name="fw-b", actor="admin", action="reboot", status="submitted",
                             expires_at=datetime.now(timezone.utc), fingerprint="x", snapshot={}))
        await db.commit()
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert refused.status_code == 409 and "Wartungsaktion" in refused.text and switch.call_count == 0


# ── RV2-4: a restore never cancels a handover whose toggle is still in flight, and a cancel is never overwritten ─────────────────────────────────

def _op(host_id, status, action="carp_enter", age=60):
    from datetime import timedelta
    return HostOperation(host_id=uuid.UUID(host_id) if isinstance(host_id, str) else host_id, host_name="fw-a", actor="admin", action=action, status=status,
                         started_at=datetime.now(timezone.utc) - timedelta(seconds=age), expires_at=datetime.now(timezone.utc), fingerprint="x", snapshot={})


def test_only_an_answered_and_old_enough_handover_of_this_firewall_may_be_superseded():
    from app.services.host_maintenance_service import supersedable_handover
    host = uuid.uuid4()
    assert supersedable_handover(_op(host, "submitted"), host) and supersedable_handover(_op(host, "unknown"), host)
    assert not supersedable_handover(_op(host, "starting"), host)                         # the toggle is in flight
    assert not supersedable_handover(_op(host, "submitted", age=1), host)                  # younger than CARP_MIN_WAIT
    assert not supersedable_handover(_op(host, "submitted", action="carp_leave"), host)
    assert not supersedable_handover(_op(host, "submitted", action="reboot"), host)
    assert not supersedable_handover(_op(host, "submitted"), uuid.uuid4())
    assert not supersedable_handover(_op(host, "acknowledged"), host)


@pytest.mark.asyncio
async def test_the_restore_supersedes_only_what_may_be_superseded(client, respx_mock):
    _cluster_mock(respx_mock, lambda roles, entering: None)
    a = await _create_host(client, "fw-a", A)
    async with SessionLocal() as db:
        rows = {name: _op(a["id"], status, age=age) for name, status, age in (("starting", "starting", 60), ("young", "submitted", 1), ("old", "submitted", 60), ("unknown", "unknown", 60))}
        leave = _op(a["id"], "starting", action="carp_leave")
        db.add_all([*rows.values(), leave])
        await db.commit()
        host = await db.get(maintenance_router.OpnsenseHost, uuid.UUID(a["id"]))
        done = await maintenance_router._supersede_open_handovers(db, host, leave)
        await db.commit()
        status = {name: (await db.get(HostOperation, op.id)).status for name, op in rows.items()}
    assert status == {"starting": "starting", "young": "submitted", "old": "cancelled", "unknown": "cancelled"}
    assert sorted(done) == sorted(str(rows[n].id) for n in ("old", "unknown"))


@pytest.mark.asyncio
async def test_a_restore_is_refused_while_the_handover_toggle_is_in_flight(client, respx_mock):
    roles, switch, _ = _cluster_mock(respx_mock, lambda roles, entering: None)
    roles[A]["maintenance"] = True                                                      # the firewall applied the flag before the starter's answer came back
    a, _b = await _pair(client)
    async with SessionLocal() as db:
        db.add(_op(a["id"], "starting"))
        await db.commit()
    refused = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")
    assert refused.status_code == 409 and "Wartungsaktion" in refused.text and switch.call_count == 0


async def _close_while_toggle_in_flight(client, respx_mock, monkeypatch, status):
    roles, switch, _ = _cluster_mock(respx_mock, lambda roles, entering: None)
    a, _b = await _pair(client)
    plan = (await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")).json()
    real = maintenance_router.client.toggle_carp_maintenance

    async def toggle_and_close(host):
        result = await real(host)                                                       # the firewall applies the flag ...
        async with SessionLocal() as other:                                             # ... and somebody closes the operation before the answer is written
            op = await other.get(HostOperation, uuid.UUID(plan["preview_id"]))
            assert op.status == "starting"
            op.status, op.message = status, "closed by hand"
            await other.commit()
        return result
    monkeypatch.setattr(maintenance_router.client, "toggle_carp_maintenance", toggle_and_close)
    resp = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-execute",
                             json={"preview_id": plan["preview_id"], "confirm_name": "fw-a", "acknowledge_downtime": True, "auto_revert_minutes": 15})
    return a, plan, resp


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["cancelled", "acknowledged"])
async def test_a_handover_closed_while_its_toggle_was_in_flight_stays_closed_but_still_gets_its_auto_revert(client, respx_mock, monkeypatch, status):
    """The row stays as the person closed it (RV2-4: a late answer never overwrites it). The auto-revert window is NOT tied to the row, though: the toggle answered
    enter_maintenance, so the firewall IS demoted, and without the window nobody would ever switch it back (late review M2; this test used to pin "no window")."""
    from app.services import carp_maintenance_window_service as windows
    a, plan, resp = await _close_while_toggle_in_flight(client, respx_mock, monkeypatch, status)
    assert resp.status_code == 200, resp.text
    async with SessionLocal() as db:
        op = await db.get(HostOperation, uuid.UUID(plan["preview_id"]))
        assert op.status == status and op.message == "closed by hand"                # not overwritten with "submitted"
        window = await windows.active_window(db, uuid.UUID(a["id"]))
        assert window is not None                                                      # the safety net the person asked for is there
        hint = (await db.scalars(select(AuditEvent).where(AuditEvent.entity_id == plan["preview_id"], AuditEvent.message.like("Die Übergabe wirkte nach dem Schließen%")))).all()
        assert len(hint) == 1 and hint[0].details == {"row_status": status}            # and the audit trail says why
    assert resp.json()["status"] == status


@pytest.mark.asyncio
async def test_the_window_of_a_late_handover_switches_the_firewall_back_when_it_runs_out(client, respx_mock, monkeypatch):
    from app.services import carp_maintenance_window_service as windows
    from datetime import timedelta
    roles, _switch, _ = _cluster_mock(respx_mock, _proper)
    a, _b = await _pair(client)
    plan = (await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")).json()
    real = maintenance_router.client.toggle_carp_maintenance

    async def toggle_and_cancel(host):
        result = await real(host)
        async with SessionLocal() as other:
            op = await other.get(HostOperation, uuid.UUID(plan["preview_id"]))
            op.status, op.message = "cancelled", "closed by hand"
            await other.commit()
        return result
    monkeypatch.setattr(maintenance_router.client, "toggle_carp_maintenance", toggle_and_cancel)
    await client.post(f"/api/hosts/{a['id']}/maintenance/carp-execute",
                      json={"preview_id": plan["preview_id"], "confirm_name": "fw-a", "acknowledge_downtime": True, "auto_revert_minutes": 15})
    assert roles[A]["maintenance"] is True
    monkeypatch.undo()
    async with SessionLocal() as db:
        window = await windows.active_window(db, uuid.UUID(a["id"]))
        window.auto_revert_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        await db.commit()
    async with SessionLocal() as db:
        resolved = await windows.sweep_expired(db)
    assert [w.status for w in resolved] == ["reverted"] and roles[A]["maintenance"] is False


@pytest.mark.asyncio
async def test_a_handover_that_nobody_touched_still_goes_to_submitted_and_opens_its_window(client, respx_mock):
    from app.services import carp_maintenance_window_service as windows
    _cluster_mock(respx_mock, lambda roles, entering: None)
    a, _b = await _pair(client)
    plan = (await client.post(f"/api/hosts/{a['id']}/maintenance/carp-preview")).json()
    resp = await client.post(f"/api/hosts/{a['id']}/maintenance/carp-execute",
                             json={"preview_id": plan["preview_id"], "confirm_name": "fw-a", "acknowledge_downtime": True, "auto_revert_minutes": 15})
    assert resp.status_code == 200 and resp.json()["status"] == "submitted"
    async with SessionLocal() as db:
        assert await windows.active_window(db, uuid.UUID(a["id"])) is not None
