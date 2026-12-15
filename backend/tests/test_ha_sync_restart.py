"""1.45 K3: trigger OPNsense's own config sync now (`POST /api/hosts/{id}/ha-sync/restart[/preview]`, app/services/ha_sync_restart_service.py).

The firewall side is mocked from the source of opnsense/core 26.7.10 (`HasyncStatusController::restartAction`) and the measurements of LIVE-K0.md (2026-12-14):
`POST core/hasync_status/restart/kea-dhcp` on the sync SOURCE answers {"response": "Service `kea-dhcp[v4]' has been restarted.", "status": "ok"} (or
{"status": "error", "message": ...}) after about 10 s; `GET core/hasync_status/services` lists the PARTNER's services and names `kea-dhcp` only once Kea is on there.
"""
import json

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import ha_sync_restart_service as svc
from app.services import ha_sync_service, kea_ha_guard
from tests import opnsense_fixtures as fx
from tests.test_ha_sync_service import A, B, _add, _hasync, _source, _to

RESTART = f"{A}/api/core/hasync_status/restart/kea-dhcp"
CARRIER = f"{A}/api/core/hasync_status/restart/ntpd"
SERVICES = f"{A}/api/core/hasync_status/services"
LISTED = {"total": 2, "rowCount": 2, "current": 1, "rows": [{"name": "ntpd", "description": "Network Time Daemon", "status": True, "uid": "ntpd"},
                                                            {"name": "kea-dhcp", "description": "Kea DHCP", "status": False, "uid": "kea-dhcp"}]}
NOT_LISTED = {**LISTED, "total": 1, "rows": LISTED["rows"][:1]}
BACKUP_B = f"{B}/api/core/backup/download/this"


@pytest.fixture(autouse=True)
def kea_facts(monkeypatch):
    """What the service reads from Kea itself: HA off, the partner's Kea running afterwards (each test may change it)."""
    state = {"ha": False, "partner": "running"}

    async def ha_enabled(host):
        return state["ha"]

    async def kea_state(host):
        return state["partner"]

    monkeypatch.setattr(kea_ha_guard, "ha_enabled", ha_enabled)
    monkeypatch.setattr(kea_ha_guard, "kea_state", kea_state)
    ha_sync_service.clear_address_cache()
    return state


async def _pair(client, respx_mock, answer=None):
    """Two nodes of one cluster: A syncs `answer` (default: Kea and rules) to B."""
    a = await _add(client, respx_mock, "fw-a", A)
    b = await _add(client, respx_mock, "fw-b", B)
    _hasync(respx_mock, A, answer if answer is not None else _source(kea=True, rules=True))
    _hasync(respx_mock, B, fx.load("core_hasync_get_receiver"))
    return a, b


def _firewall(respx_mock, *, restart=None, backup=True, services=LISTED, services_status=200):
    calls = {
        "services": respx_mock.get(SERVICES).mock(return_value=httpx.Response(services_status, json=services)),
        "carrier": respx_mock.post(CARRIER).mock(return_value=httpx.Response(200, json={"response": "Service `ntpd' has been restarted.", "status": "ok"})),
        "restart": respx_mock.post(RESTART).mock(return_value=restart or httpx.Response(200, json={"response": "", "status": "ok"})),
        "backup": respx_mock.get(BACKUP_B).mock(return_value=httpx.Response(200 if backup else 500, content=b"<opnsense/>")),
    }
    return calls


async def _preview(client, host_id, **payload):
    return await client.post(f"/api/hosts/{host_id}/ha-sync/restart/preview", json=payload or {"item": "kea"})


async def _execute(client, host_id, token, ack=True, risks=None, **extra):
    body = {"item": "kea", "preview_token": token, "acknowledge": ack, **extra}
    if risks is not None:
        body["acknowledged_risks"] = risks
    return await client.post(f"/api/hosts/{host_id}/ha-sync/restart", json=body)


async def _audit(host_id):
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id, AuditEvent.action == svc.AUDIT_ACTION)
                                      .order_by(AuditEvent.created_at))).all())


def _codes(plan, part):
    return [x["code"] for x in plan[part]]


# ── the preview ────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_preview_on_the_source_names_the_receiver_the_service_and_everything_that_is_copied(client, respx_mock):
    a, _b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock)
    resp = await _preview(client, a)
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert plan["receivers"] == ["fw-b"] and plan["service"] == "kea-dhcp" and plan["item"] == "kea"
    assert plan["ticked"] == ["kea", "rules"]
    assert plan["can_execute"] is True and plan["blocks"] == [] and plan["requires_acknowledgement"] is True
    assert _codes(plan, "risks") == ["hasync_partner_restarts"] and _codes(plan, "warnings") == ["hasync_copies_all"]
    assert plan["warnings"][0]["params"]["items"] == "kea, rules"
    assert not calls["restart"].called and not calls["backup"].called, "a preview writes nothing and takes no backup"
    assert "_receivers" not in plan


@pytest.mark.asyncio
async def test_preview_adds_a_risk_when_kea_ha_is_on(client, respx_mock, kea_facts):
    a, _b = await _pair(client, respx_mock)
    _firewall(respx_mock)
    kea_facts["ha"] = True
    plan = (await _preview(client, a)).json()
    assert _codes(plan, "risks") == ["hasync_partner_restarts", "hasync_kea_ha_on"]


@pytest.mark.asyncio
async def test_preview_on_the_receiver_is_blocked(client, respx_mock):
    _a, b = await _pair(client, respx_mock)
    plan = (await _preview(client, b)).json()
    assert plan["can_execute"] is False and _codes(plan, "blocks") == ["hasync_not_source"]
    assert plan["blocks"][0]["params"] == {"role": "receiver", "source": "fw-a"}
    assert plan["receivers"] == []


@pytest.mark.asyncio
async def test_preview_on_a_node_that_does_not_sync_kea_is_blocked(client, respx_mock):
    a, _b = await _pair(client, respx_mock, _source(rules=True))
    plan = (await _preview(client, a)).json()
    assert _codes(plan, "blocks") == ["hasync_not_source"] and plan["blocks"][0]["params"]["role"] == "none"


@pytest.mark.asyncio
async def test_preview_without_a_cluster_is_blocked(client, respx_mock):
    a = await _add(client, respx_mock, "fw-solo", A, cluster=None)
    _hasync(respx_mock, A, _source(kea=True))
    plan = (await _preview(client, a)).json()
    assert _codes(plan, "blocks") == ["hasync_not_source"]


@pytest.mark.asyncio
async def test_preview_of_a_source_without_a_receiver_is_blocked(client, respx_mock, monkeypatch):
    """The target address is that of no node of the cluster: nobody receives."""
    a, _b = await _pair(client, respx_mock)

    async def nobody(hosts):
        return {h.name: frozenset() for h in hosts}

    monkeypatch.setattr(ha_sync_service, "receiver_items", nobody)
    calls = _firewall(respx_mock)
    plan = (await _preview(client, a)).json()
    assert plan["can_execute"] is False and plan["receivers"] == [] and _codes(plan, "blocks") == ["hasync_no_receiver"]
    assert plan["risks"] == [] and not calls["services"].called


@pytest.mark.asyncio
async def test_preview_refuses_an_item_the_plugin_does_not_know_and_extra_fields(client, respx_mock):
    a, _b = await _pair(client, respx_mock)
    assert (await _preview(client, a, item="dhcpd")).status_code == 422          # only the fixed list is accepted: no service name from the client
    assert (await _preview(client, a, item="kea", service="anything")).status_code == 422


@pytest.mark.asyncio
async def test_preview_with_unreadable_ha_settings_is_blocked_as_an_unknown_role(client, respx_mock):
    a = await _add(client, respx_mock, "fw-a", A)
    _hasync(respx_mock, A, status=500)
    plan = (await _preview(client, a)).json()
    assert plan["can_execute"] is False and _codes(plan, "blocks") == ["hasync_not_source"] and plan["blocks"][0]["params"]["role"] == "unknown"


@pytest.mark.asyncio
async def test_a_partner_that_does_not_list_kea_yet_gets_the_carrier_first_and_the_preview_says_so(client, respx_mock):
    a, _b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock, services=NOT_LISTED)
    plan = (await _preview(client, a)).json()
    assert _codes(plan, "warnings") == ["hasync_copies_all", "hasync_carrier"] and plan["warnings"][1]["params"] == {"service": "kea-dhcp", "carrier": "ntpd"}
    out = (await _execute(client, a, plan["token"])).json()
    assert out["status"] == "applied"
    assert [c.request.url.path.rsplit("/", 1)[1] for c in respx_mock.calls if c.request.method == "POST" and "hasync_status" in c.request.url.path] == ["ntpd", "kea-dhcp"]
    assert (await _audit(a))[0].details["carrier"] == "ntpd"


@pytest.mark.asyncio
async def test_a_service_list_that_cannot_be_read_is_no_reason_to_use_the_carrier(client, respx_mock):
    a, _b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock, services_status=403)
    plan = (await _preview(client, a)).json()
    assert _codes(plan, "warnings") == ["hasync_copies_all"] and plan["can_execute"] is True
    assert (await _execute(client, a, plan["token"])).status_code == 200
    assert calls["restart"].call_count == 1 and not calls["carrier"].called


@pytest.mark.asyncio
async def test_the_list_turning_up_between_preview_and_execute_makes_the_preview_outdated(client, respx_mock):
    a, _b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock, services=NOT_LISTED)
    plan = (await _preview(client, a)).json()
    calls["services"].mock(return_value=httpx.Response(200, json=LISTED))
    resp = await _execute(client, a, plan["token"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"
    assert not calls["restart"].called and not calls["carrier"].called


def test_the_token_changes_with_every_fact_it_covers():
    class H:
        id, base_url = "h1", "https://x"
    base = svc._token(H, "kea", "kea-dhcp", ["kea"], ["fw-b"], "source", True)
    assert base == svc._token(H, "kea", "kea-dhcp", ["kea"], ["fw-b"], "source", True)
    for changed in (("kea", "kea-dhcp", ["kea", "rules"], ["fw-b"], "source", True), ("kea", "kea-dhcp", ["kea"], ["fw-c"], "source", True),
                    ("kea", "other", ["kea"], ["fw-b"], "source", True), ("kea", "kea-dhcp", ["kea"], ["fw-b"], "receiver", True),
                    ("kea", "kea-dhcp", ["kea"], ["fw-b"], "source", False)):
        assert svc._token(H, *changed) != base


# ── the execute ────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_execute_takes_a_backup_of_the_receiver_triggers_once_and_audits(client, respx_mock):
    a, b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock)
    plan = (await _preview(client, a)).json()
    resp = await _execute(client, a, plan["token"], risks=["hasync_partner_restarts"])
    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert out["status"] == "applied" and out["verified"] is True and out["mismatches"] == []
    assert out["receivers"] == ["fw-b"] and out["partner_state"] == {"fw-b": "running"} and out["backup_ids"]["fw-b"].endswith(".xml")
    assert calls["backup"].call_count == 1 and calls["restart"].call_count == 1
    assert calls["restart"].calls[0].request.method == "POST" and calls["restart"].calls[0].request.url.path.endswith("/restart/kea-dhcp")
    rows = await _audit(a)
    assert [r.status for r in rows] == ["started", "applied"]
    details = rows[0].details
    assert details["receivers"] == ["fw-b"] and details["service"] == "kea-dhcp" and details["ticked"] == ["kea", "rules"]
    assert details["backup_ids"]["fw-b"] == out["backup_ids"]["fw-b"]
    assert "password" not in json.dumps(details).lower() and "secret" not in json.dumps(out).lower()


@pytest.mark.asyncio
async def test_execute_without_the_acknowledgement_is_refused_before_any_backup_or_write(client, respx_mock):
    a, _b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock)
    plan = (await _preview(client, a)).json()
    resp = await _execute(client, a, plan["token"], ack=False)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"
    assert not calls["backup"].called and not calls["restart"].called and await _audit(a) == []


@pytest.mark.asyncio
async def test_execute_refuses_a_changed_pair_and_stale_acknowledgements(client, respx_mock, kea_facts):
    a, _b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock)
    plan = (await _preview(client, a)).json()
    bad = await _execute(client, a, "0" * 64)
    assert bad.status_code == 409 and bad.json()["detail"]["code"] == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"
    kea_facts["ha"] = True        # a new risk appeared since the person looked
    stale = await _execute(client, a, plan["token"], risks=["hasync_partner_restarts"])
    assert stale.status_code == 409 and stale.json()["detail"]["code"] == "NETWORK_ACK_STALE"
    assert not calls["restart"].called and not calls["backup"].called


@pytest.mark.asyncio
async def test_execute_on_a_receiver_is_blocked(client, respx_mock):
    a, b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock)
    token = (await _preview(client, b)).json()["token"]
    resp = await _execute(client, b, token)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED"
    assert "hasync_not_source" in resp.json()["detail"]["params"]["reasons"] and not calls["restart"].called


@pytest.mark.asyncio
async def test_a_failed_backup_stops_everything(client, respx_mock):
    a, _b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock, backup=False)
    plan = (await _preview(client, a)).json()
    resp = await _execute(client, a, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BACKUP_FAILED"
    assert not calls["restart"].called
    assert [r.status for r in await _audit(a)] == ["aborted"]


@pytest.mark.asyncio
@pytest.mark.parametrize("reply,code,last", [
    (httpx.Response(200, json={"status": "error", "message": "partner not reachable"}), "UPSTREAM_REJECTED", "rejected"),
    (httpx.Response(200, json={"status": "failed"}), "UPSTREAM_REJECTED", "rejected"),
    (httpx.Response(400, json={"message": "no"}), "UPSTREAM_REJECTED", "rejected"),
    (httpx.Response(500, json={}), "NETWORK_APPLY_UNCERTAIN", "apply_uncertain"),
])
async def test_what_the_firewall_answers_is_reported_as_it_is(client, respx_mock, reply, code, last):
    a, _b = await _pair(client, respx_mock)
    _firewall(respx_mock, restart=reply)
    plan = (await _preview(client, a)).json()
    resp = await _execute(client, a, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == code
    assert [r.status for r in await _audit(a)] == ["started", last]


@pytest.mark.asyncio
async def test_a_timeout_after_the_request_went_out_is_uncertain_not_failed(client, respx_mock):
    a, _b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock)
    calls["restart"].mock(side_effect=httpx.ReadTimeout("slow"))
    plan = (await _preview(client, a)).json()
    resp = await _execute(client, a, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN"
    assert resp.json()["detail"]["params"]["backup_id"].endswith(".xml")
    assert calls["restart"].call_count == 1, "an uncertain trigger is never repeated"
    rows = await _audit(a)
    assert [r.status for r in rows] == ["started", "apply_uncertain"] and rows[1].details["partner_state"] == {"fw-b": "running"}


@pytest.mark.asyncio
@pytest.mark.parametrize("state,verified", [("running", True), ("disabled", True), ("stopped", False), ("unknown", False), ("not_installed", False)])
async def test_the_result_says_whether_the_partners_kea_came_back(client, respx_mock, kea_facts, state, verified):
    a, _b = await _pair(client, respx_mock)
    _firewall(respx_mock)
    kea_facts["partner"] = state
    plan = (await _preview(client, a)).json()
    out = (await _execute(client, a, plan["token"])).json()
    assert out["verified"] is verified and out["status"] == ("applied" if verified else "unverified")
    assert out["partner_state"] == {"fw-b": state} and (out["mismatches"] == [] if verified else out["mismatches"] == [f"kea_{state}:fw-b"])
    assert [r.status for r in await _audit(a)][-1] == ("applied" if verified else "unverified")


@pytest.mark.asyncio
async def test_the_trigger_is_a_post_and_the_service_name_is_fixed(client, respx_mock):
    """Whatever the client sends, the only path that is ever requested is the fixed one."""
    a, _b = await _pair(client, respx_mock)
    calls = _firewall(respx_mock)
    plan = (await _preview(client, a)).json()
    resp = await client.post(f"/api/hosts/{a}/ha-sync/restart", json={"item": "kea", "service": "configd", "preview_token": plan["token"], "acknowledge": True})
    assert resp.status_code == 422 and not calls["restart"].called
    assert svc.ITEMS["kea"].service == "kea-dhcp" and svc.ITEMS["kea"].sync_id == ha_sync_service.KEA and svc.CARRIER == "ntpd"
    from app.services import opnsense_client
    assert opnsense_client.HASYNC_RESTARTABLE == {"kea-dhcp", "ntpd"}


@pytest.mark.asyncio
async def test_the_client_refuses_any_other_service_name_and_waits_longer_than_the_default(respx_mock):
    from app.models.host import OpnsenseHost
    from app.services import opnsense_client
    host = OpnsenseHost(name="x", base_url=A, api_key="k")
    with pytest.raises(opnsense_client.OpnsenseAPIError):
        await opnsense_client.hasync_restart_service(host, "configd")
    assert opnsense_client.HASYNC_RESTART_TIMEOUT >= 30      # LIVE-K0: the call takes 9.5 to 10 s, the default read timeout of 10 s ended as "ambiguous"
