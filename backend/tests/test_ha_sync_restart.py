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

    async def no_drift(db, hosts):      # 1.46: the drift check is its own thing (test_ha_sync_unbound.py); here it cannot be read
        return None

    monkeypatch.setattr(svc, "_drift_rows", no_drift)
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


# ── RV30: who may copy? (the button of the page is shown on the source only) ───────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_role_says_source_on_the_source_and_receiver_on_the_receiver(client, respx_mock):
    a, b = await _pair(client, respx_mock)
    assert (await client.get(f"/api/hosts/{a}/ha-sync/role", params={"item": "kea"})).json()["role"] == "source"
    receiver = (await client.get(f"/api/hosts/{b}/ha-sync/role", params={"item": "kea"})).json()
    assert receiver["role"] == "receiver" and receiver["source_host"] == "fw-a"
    assert (await client.get(f"/api/hosts/{a}/ha-sync/role", params={"item": "nonsense"})).status_code == 422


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
    assert plan["warnings"][0]["params"]["items"] == "rules", "the others only: the item that is triggered is no news"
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
async def test_the_copies_all_warning_is_only_given_when_more_than_kea_is_ticked(client, respx_mock):
    """1.46: "not only Kea" with nothing else ticked announced something that is not there; with more it names the others, not Kea itself."""
    a, _b = await _pair(client, respx_mock, _source(kea=True))
    _firewall(respx_mock)
    only_kea = (await _preview(client, a)).json()
    assert only_kea["ticked"] == ["kea"] and _codes(only_kea, "warnings") == [] and only_kea["can_execute"] is True


@pytest.mark.asyncio
async def test_the_copies_all_warning_names_every_other_ticked_item(client, respx_mock):
    a, _b = await _pair(client, respx_mock, _source(kea=True, rules=True, nat=True))
    _firewall(respx_mock)
    plan = (await _preview(client, a)).json()
    assert _codes(plan, "warnings") == ["hasync_copies_all"] and plan["warnings"][0]["params"]["items"] == "nat, rules"


@pytest.mark.asyncio
async def test_a_sync_that_carries_the_firewall_accounts_needs_an_extra_acknowledgement(client, respx_mock):
    """1.47 B-2a: with "Users and groups" ticked the sync also copies the accounts (hashes, API keys) to the partner: a risk of its own, next to the restart risk."""
    a, _b = await _pair(client, respx_mock, _source(kea=True, users=True))
    _firewall(respx_mock)
    plan = (await _preview(client, a)).json()
    assert _codes(plan, "risks") == ["hasync_partner_restarts", "hasync_copies_accounts"]
    assert plan["risks"][1]["params"] == {"receivers": plan["receivers"][0]} and plan["requires_acknowledgement"] is True and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_no_accounts_risk_when_users_and_groups_are_not_ticked(client, respx_mock):
    a, _b = await _pair(client, respx_mock, _source(kea=True, rules=True))
    _firewall(respx_mock)
    assert "hasync_copies_accounts" not in _codes((await _preview(client, a)).json(), "risks")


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
    assert opnsense_client.HASYNC_RESTARTABLE == {"kea-dhcp", "ntpd", "dhcrelay", "unbound", "dnsmasq"}      # 1.46: the relay, Unbound and Dnsmasq joined; nothing else


@pytest.mark.asyncio
async def test_the_client_refuses_any_other_service_name_and_waits_longer_than_the_default(respx_mock):
    from app.models.host import OpnsenseHost
    from app.services import opnsense_client
    host = OpnsenseHost(name="x", base_url=A, api_key="k")
    with pytest.raises(opnsense_client.OpnsenseAPIError):
        await opnsense_client.hasync_restart_service(host, "configd")
    assert opnsense_client.HASYNC_RESTART_TIMEOUT >= 30      # LIVE-K0: the call takes 9.5 to 10 s, the default read timeout of 10 s ended as "ambiguous"


# ── 1.46 V3a: the second item, the DHCP relay (`restart/dhcrelay/{uuid}`, one call per enabled relay) ───────────────────────────

R1 = "00000000-0000-4000-8000-000000000611"
R2 = "00000000-0000-4000-8000-000000000614"
R3 = "00000000-0000-4000-8000-000000000615"


def _listed_relays(*ids):
    """The partner's service list with ntpd and one row per relay (`dhcrelay_services`: name `dhcrelay`, id = the uuid of the relay)."""
    rows = [{"name": "ntpd", "description": "Network Time Daemon", "status": True, "uid": "ntpd"}]
    rows += [{"name": "dhcrelay", "id": i, "description": "DHCP relay", "status": True, "uid": f"dhcrelay_{i}"} for i in ids]
    return {"total": len(rows), "rowCount": len(rows), "current": 1, "rows": rows}


def _relay_firewall(respx_mock, *, enabled=(R1,), disabled=(), listed=(R1,), services=None, backup=True):
    """Source A: its relays (`search_relay`), the partner's service list, the trigger calls; B: the backup."""
    rows = [{"uuid": i, "enabled": "1"} for i in enabled] + [{"uuid": i, "enabled": "0"} for i in disabled]
    calls = {
        "search": respx_mock.get(f"{A}/api/dhcrelay/settings/search_relay").mock(return_value=httpx.Response(200, json={"rows": rows, "rowCount": len(rows)})),
        "services": respx_mock.get(SERVICES).mock(return_value=httpx.Response(200, json=services or _listed_relays(*listed))),
        "carrier": respx_mock.post(CARRIER).mock(return_value=httpx.Response(200, json={"response": "ok", "status": "ok"})),
        "restart": respx_mock.post(url__regex=rf"{A}/api/core/hasync_status/restart/dhcrelay/.*").mock(return_value=httpx.Response(200, json={"response": "", "status": "ok"})),
        "bare": respx_mock.post(f"{A}/api/core/hasync_status/restart/dhcrelay").mock(return_value=httpx.Response(200, json={"status": "ok"})),
        "backup": respx_mock.get(BACKUP_B).mock(return_value=httpx.Response(200 if backup else 500, content=b"<opnsense/>")),
    }
    return calls


def _restarted(calls):
    return [c.request.url.path.rsplit("/", 1)[1] for c in calls["restart"].calls]


def _list_changes_with_the_sync(calls, before, after):
    """The partner's service list as OPNsense really gives it: what the partner ran before the sync, and after the first trigger call (the carrier or a restart, each
    of them runs the config sync first) what the copied configuration holds."""
    def answer(request):
        synced = calls["carrier"].called or calls["restart"].called
        return httpx.Response(200, json=_listed_relays(*(after if synced else before)))

    calls["services"].mock(side_effect=answer)


@pytest.fixture
def relay_state(monkeypatch):
    """What the partner's relays do afterwards (`dhcrelay_guard.state`, tested on its own in test_dhcrelay_write.py)."""
    state = {"value": "running"}

    async def fake(host):
        return state["value"]

    monkeypatch.setattr(svc.dhcrelay_guard, "state", fake)
    return state


async def _relay_pair(client, respx_mock, **ticked):
    return await _pair(client, respx_mock, _source(dhcrelay=True, **ticked))


async def _relay_preview(client, host_id):
    return await client.post(f"/api/hosts/{host_id}/ha-sync/restart/preview", json={"item": "dhcrelay"})


async def _relay_execute(client, host_id, token, ack=True, **extra):
    return await client.post(f"/api/hosts/{host_id}/ha-sync/restart", json={"item": "dhcrelay", "preview_token": token, "acknowledge": ack, **extra})


def test_the_relay_item_is_a_fixed_pair_of_names_and_the_client_takes_a_uuid_only():
    assert svc.ITEMS["dhcrelay"].sync_id == "dhcrelay" and svc.ITEMS["dhcrelay"].service == "dhcrelay" and svc.ITEMS["kea"].service == "kea-dhcp"
    assert "dhcrelay" in svc.opnsense_client.HASYNC_RESTARTABLE and "dhcpd" not in svc.opnsense_client.HASYNC_RESTARTABLE


@pytest.mark.asyncio
async def test_the_client_sends_the_relay_uuid_in_the_path_and_refuses_anything_else(client, respx_mock):
    from sqlalchemy import select

    from app.models.host import OpnsenseHost
    from app.services import opnsense_client
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock)
    async with SessionLocal() as db:
        host = await db.scalar(select(OpnsenseHost).where(OpnsenseHost.id == a))
    await opnsense_client.hasync_restart_service(host, "dhcrelay", R1)
    await opnsense_client.hasync_restart_service(host, "ntpd")
    assert _restarted(calls) == [R1] and calls["carrier"].call_count == 1
    for service, ident in (("dhcrelay", "../../x"), ("dhcrelay", "abc"), ("dhcrelay", R1 + "/x"), ("sshd", None), ("kea-dhcp", "not-a-uuid"), ("dhcrelay", "")):
        with pytest.raises(opnsense_client.OpnsenseAPIError):
            await opnsense_client.hasync_restart_service(host, service, ident)
    assert calls["restart"].call_count == 1 and not calls["bare"].called


@pytest.mark.asyncio
async def test_the_relay_preview_names_the_receiver_and_asks_nothing_about_kea(client, respx_mock, kea_facts):
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock)
    kea_facts["ha"] = True            # Kea HA on says nothing about the relay
    plan = (await _relay_preview(client, a)).json()
    assert plan["item"] == "dhcrelay" and plan["service"] == "dhcrelay" and plan["receivers"] == ["fw-b"] and plan["can_execute"] is True
    assert _codes(plan, "risks") == ["hasync_partner_restarts"] and plan["risks"][0]["params"]["service"] == "dhcrelay"
    assert plan["warnings"] == [] and plan["blocks"] == [] and plan["requires_acknowledgement"] is True
    assert not calls["restart"].called and not calls["carrier"].called and not calls["backup"].called, "a preview writes nothing"
    assert "_relays" not in plan


@pytest.mark.asyncio
async def test_the_relay_preview_names_the_other_ticked_items_with_its_own_warning(client, respx_mock):
    a, _b = await _relay_pair(client, respx_mock, rules=True, kea=True)
    _relay_firewall(respx_mock)
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "warnings") == ["hasync_copies_all_relay"] and plan["warnings"][0]["params"]["items"] == "kea, rules"


@pytest.mark.asyncio
async def test_the_relay_item_is_blocked_on_the_receiver_on_a_node_that_does_not_sync_it_and_names_itself(client, respx_mock):
    a, b = await _relay_pair(client, respx_mock, kea=True)
    _relay_firewall(respx_mock)
    plan = (await _relay_preview(client, b)).json()
    assert _codes(plan, "blocks") == ["hasync_not_source"] and plan["blocks"][0]["params"] == {"role": "receiver", "source": "fw-a", "item": "dhcrelay"}
    kea_plan = (await _preview(client, b)).json()
    assert kea_plan["blocks"][0]["params"] == {"role": "receiver", "source": "fw-a"}, "the Kea texts stay as they were"


@pytest.mark.asyncio
async def test_a_node_that_syncs_kea_but_not_the_relay_is_not_the_source_of_the_relay(client, respx_mock):
    a, _b = await _pair(client, respx_mock, _source(kea=True))
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "blocks") == ["hasync_not_source"] and plan["blocks"][0]["params"]["role"] == "none" and plan["blocks"][0]["params"]["item"] == "dhcrelay"


@pytest.mark.asyncio
async def test_a_source_without_a_receiver_says_so_for_the_relay_too(client, respx_mock, monkeypatch):
    a, _b = await _relay_pair(client, respx_mock)

    async def nobody(hosts):
        return {h.name: frozenset() for h in hosts}

    monkeypatch.setattr(ha_sync_service, "receiver_items", nobody)
    calls = _relay_firewall(respx_mock)
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "blocks") == ["hasync_no_receiver"] and plan["blocks"][0]["params"] == {"item": "dhcrelay"} and not calls["services"].called


@pytest.mark.asyncio
async def test_with_no_relay_switched_on_and_none_on_the_partner_there_is_nothing_to_trigger(client, respx_mock):
    a, _b = await _relay_pair(client, respx_mock)
    _relay_firewall(respx_mock, enabled=(), disabled=(R1,), listed=())
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "blocks") == ["hasync_no_relay"] and plan["can_execute"] is False


@pytest.mark.asyncio
async def test_a_relay_the_partner_runs_that_the_source_no_longer_has_is_a_stale_warning_and_the_trigger_still_goes_through(client, respx_mock, relay_state):
    """`dhcrelay_configure_id` kills only the relays of ITS model: one that was deleted or switched off here keeps running there until its service is restarted."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1,), listed=(R1, R2, R3))
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "warnings") == ["hasync_relay_stale"] and plan["warnings"][0]["params"] == {"count": 2} and plan["can_execute"] is True
    _list_changes_with_the_sync(calls, (R1, R2, R3), (R1,))      # the non-empty section replaces the partner's: R2 and R3 are gone from its list afterwards
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert _restarted(calls) == [R1], "only the relays of the source are restarted, never a uuid of the partner's own list"
    # F-J3: R2 and R3 are gone from the partner's configuration but nothing stopped their processes: the result says so instead of "applied"
    assert out["status"] == "unverified" and out["mismatches"] == ["dhcrelay_process_may_run"]


@pytest.mark.asyncio
async def test_every_enabled_relay_is_restarted_by_its_own_call_and_the_audit_names_them(client, respx_mock, relay_state):
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1, R2), disabled=(R3,), listed=(R1, R2, R3))
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "warnings") == ["hasync_relay_stale"] and plan["warnings"][0]["params"] == {"count": 1}, "R3 is switched off on the source"
    _list_changes_with_the_sync(calls, (R1, R2, R3), (R1, R2))
    out = (await _relay_execute(client, a, plan["token"], acknowledged_risks=["hasync_partner_restarts"])).json()
    # R3 is switched off here (its row is copied as off) but ran on the partner before: F-J3, the process may still run there
    assert out["status"] == "unverified" and out["verified"] is False and out["mismatches"] == ["dhcrelay_process_may_run"] and out["partner_state"] == {"fw-b": "running"} and out["backup_ids"]["fw-b"].endswith(".xml")
    assert _restarted(calls) == [R1, R2] and not calls["carrier"].called and not calls["bare"].called and calls["backup"].call_count == 1
    rows = await _audit(a)
    assert [r.status for r in rows] == ["started", "unverified"] and rows[0].entity_name == "dhcrelay"
    assert rows[0].details["item"] == "dhcrelay" and rows[0].details["relay_ids"] == [R1, R2] and rows[0].details["service"] == "dhcrelay"


@pytest.mark.asyncio
async def test_a_new_relay_the_partner_does_not_list_yet_gets_the_carrier_first_and_is_restarted_when_the_list_shows_it(client, respx_mock, relay_state):
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1,), listed=())
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "warnings") == ["hasync_carrier"] and plan["warnings"][0]["params"] == {"service": "dhcrelay", "carrier": "ntpd"}
    calls["services"].mock(side_effect=lambda request: httpx.Response(200, json=_listed_relays(*([R1] if calls["carrier"].called else []))))
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["status"] == "applied" and _restarted(calls) == [R1] and calls["carrier"].call_count == 1
    assert [c.request.url.path.rsplit("/", 1)[1] for c in respx_mock.calls if c.request.method == "POST" and "hasync_status" in c.request.url.path] == ["ntpd", R1]
    assert (await _audit(a))[0].details["carrier"] == "ntpd"


@pytest.mark.asyncio
async def test_a_relay_the_partner_still_does_not_list_after_the_sync_is_not_called_and_the_result_is_unverified(client, respx_mock, relay_state):
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1, R2), listed=(R1,))
    plan = (await _relay_preview(client, a)).json()
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["status"] == "unverified" and "dhcrelay_not_listed" in out["mismatches"] and _restarted(calls) == [R1]
    assert out["effect"] is None, "the relay is not compared: no \"could not be compared\" is said of it (review 1.46 K1)"
    assert calls["carrier"].call_count == 1, "the partner lists only one of the two: the carrier syncs first"


@pytest.mark.asyncio
async def test_switching_off_the_last_relay_runs_the_sync_through_the_carrier_alone(client, respx_mock, relay_state):
    """No relay is on any more: the carrier call syncs, and the relays of the partner's old configuration are listed as stale, not restarted (nothing to restart them by)."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(), disabled=(R1,), listed=(R1,))
    plan = (await _relay_preview(client, a)).json()
    assert plan["can_execute"] is True and _codes(plan, "warnings") == ["hasync_relay_stale"] and plan["warnings"][0]["params"] == {"count": 1}
    _list_changes_with_the_sync(calls, (R1,), ())      # the source still HAS the (switched-off) row: the section is copied and replaces the partner's
    relay_state["value"] = "disabled"
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert calls["carrier"].call_count == 1 and not calls["restart"].called and not calls["bare"].called
    # live test J (F-J3): the partner's row says "off", but the process it ran before is not stopped by the copy: not green any more
    assert out["status"] == "unverified" and out["verified"] is False and out["mismatches"] == ["dhcrelay_process_may_run"]


@pytest.mark.asyncio
async def test_a_relay_that_is_only_switched_off_here_is_not_reported_as_stopped_on_the_partner(client, respx_mock, relay_state):
    """F-J3: source R1 off (the row is there, so the section is copied), the partner ran R1. After the sync the partner's list no longer names it and its relay rows
    say "disabled", but the process is still there: `unverified` with its own mismatch (never the stale-relay one, the configuration IS right), audit entry `unverified`."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(), disabled=(R1,), listed=(R1,))
    plan = (await _relay_preview(client, a)).json()
    _list_changes_with_the_sync(calls, (R1,), ())
    relay_state["value"] = "disabled"
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["status"] == "unverified" and out["mismatches"] == ["dhcrelay_process_may_run"] and out["partner_state"] == {"fw-b": "disabled"}
    rows = await _audit(a)
    assert [r.status for r in rows] == ["started", "unverified"] and "dhcrelay_process_may_run" in rows[1].message


@pytest.mark.asyncio
async def test_a_relay_deleted_here_while_another_one_stays_leaves_its_process_on_the_partner(client, respx_mock, relay_state):
    """F-J3, the second way: R2 is gone from the source's section (R1 stays on), the sync replaces the partner's section but the process of R2 is not stopped."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1,), listed=(R1, R2))
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "warnings") == ["hasync_relay_stale"]
    _list_changes_with_the_sync(calls, (R1, R2), (R1,))
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["status"] == "unverified" and out["mismatches"] == ["dhcrelay_process_may_run"] and _restarted(calls) == [R1]


@pytest.mark.asyncio
async def test_a_partner_that_ran_nothing_extra_stays_green(client, respx_mock, relay_state):
    """The control of F-J3: nothing stale before the sync (the partner ran only what the source runs): no extra mismatch, applied."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1,), listed=(R1,))
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "warnings") == []
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["status"] == "applied" and out["mismatches"] == [] and _restarted(calls) == [R1]


@pytest.mark.asyncio
async def test_the_partner_is_never_written_to_to_stop_the_relay_process(client, respx_mock, relay_state):
    """F-J3, the decision: OPNexus does not stop the process on the partner. No call goes to the partner at all but the backup (the sync runs on the source)."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(), disabled=(R1,), listed=(R1,))
    plan = (await _relay_preview(client, a)).json()
    _list_changes_with_the_sync(calls, (R1,), ())
    relay_state["value"] = "disabled"
    await _relay_execute(client, a, plan["token"])
    writes = [c for c in respx_mock.calls if str(c.request.url).startswith(B) and c.request.method != "GET"]
    assert writes == []


# ── H-fixes F-H1 (live test H): the source has no relay row left, the partner keeps its relay ──────────────────────────────────

@pytest.mark.asyncio
async def test_a_source_without_any_relay_leaves_the_relay_on_the_partner_and_the_result_is_not_green(client, respx_mock, relay_state):
    """Measured live: with an EMPTY relay section on the source OPNsense does not copy the section, so the relay stays in the partner's configuration, keeps running
    and returns after every restart. The result must not say "the relays run on the partner" without a word: `unverified`, `dhcrelay_stale_on_partner`."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(), disabled=(), listed=(R1,))      # nothing on the source at all, R1 runs on the partner (and stays on its list)
    plan = (await _relay_preview(client, a)).json()
    assert plan["can_execute"] is True and _codes(plan, "warnings") == ["hasync_relay_stale"]
    relay_state["value"] = "running"      # the partner's own relay rows: R1 is on
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["status"] == "unverified" and out["verified"] is False and out["mismatches"] == ["dhcrelay_stale_on_partner"]
    assert out["partner_state"] == {"fw-b": "running"} and calls["carrier"].call_count == 1 and not calls["restart"].called
    rows = await _audit(a)
    assert [r.status for r in rows] == ["started", "unverified"] and "dhcrelay_stale_on_partner" in rows[1].message


@pytest.mark.asyncio
async def test_a_relay_on_the_partners_service_list_that_is_none_of_the_sources_is_stale_even_when_the_state_looks_fine(client, respx_mock, relay_state):
    """The list is read AFTER the sync: R2 is still on it although the source runs only R1 (the one signal that needs no read of the partner's own relay rows)."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1,), listed=(R1, R2))
    plan = (await _relay_preview(client, a)).json()
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["status"] == "unverified" and out["mismatches"] == ["dhcrelay_stale_on_partner"] and _restarted(calls) == [R1]


@pytest.mark.asyncio
@pytest.mark.parametrize("list_after,state", [((R1,), "disabled"), ((), "running")])
async def test_either_sign_alone_is_enough_the_service_list_or_the_state_of_the_partners_own_relays(client, respx_mock, relay_state, list_after, state):
    """The list after the sync still names the relay (the state says nothing), or the list is empty but the partner's own relay rows are switched on."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(), disabled=(), listed=(R1,))
    plan = (await _relay_preview(client, a)).json()
    _list_changes_with_the_sync(calls, (R1,), list_after)
    relay_state["value"] = state
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["status"] == "unverified" and "dhcrelay_stale_on_partner" in out["mismatches"]


@pytest.mark.asyncio
async def test_a_source_without_any_relay_and_a_partner_without_relays_is_nothing_to_do(client, respx_mock, relay_state):
    a, _b = await _relay_pair(client, respx_mock)
    _relay_firewall(respx_mock, enabled=(), disabled=(), listed=())
    plan = (await _relay_preview(client, a)).json()
    assert _codes(plan, "blocks") == ["hasync_no_relay"] and plan["can_execute"] is False


@pytest.mark.asyncio
async def test_a_partner_list_that_cannot_be_read_after_the_sync_claims_nothing_stale(client, respx_mock, relay_state):
    """No list, no verdict: the stale check never turns an unreadable answer into a finding (the state of the relays stays the verdict)."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1,), listed=(R1,))
    plan = (await _relay_preview(client, a)).json()
    answers = iter([httpx.Response(200, json=_listed_relays(R1)), httpx.Response(200, json=_listed_relays(R1))])
    calls["services"].mock(side_effect=lambda request: next(answers, httpx.Response(500, json={})))      # the preview's read and the one before the restart work, the last one fails
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["status"] == "applied" and out["mismatches"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("state,verified", [("running", True), ("disabled", True), ("stopped", False), ("unknown", False)])
async def test_the_result_says_whether_the_partners_relays_came_back(client, respx_mock, relay_state, state, verified):
    a, _b = await _relay_pair(client, respx_mock)
    _relay_firewall(respx_mock)
    relay_state["value"] = state
    plan = (await _relay_preview(client, a)).json()
    out = (await _relay_execute(client, a, plan["token"])).json()
    assert out["verified"] is verified and out["status"] == ("applied" if verified else "unverified")
    assert out["mismatches"] == ([] if verified else [f"dhcrelay_{state}:fw-b"])


@pytest.mark.asyncio
async def test_a_changed_relay_list_between_preview_and_execute_makes_the_preview_outdated(client, respx_mock):
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock)
    plan = (await _relay_preview(client, a)).json()
    calls["search"].mock(return_value=httpx.Response(200, json={"rows": [{"uuid": R1, "enabled": "1"}, {"uuid": R2, "enabled": "1"}]}))
    resp = await _relay_execute(client, a, plan["token"])
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN"
    assert not calls["restart"].called and not calls["backup"].called


@pytest.mark.asyncio
async def test_the_relay_list_of_the_source_that_cannot_be_read_is_a_502_never_a_guess(client, respx_mock):
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock)
    calls["search"].mock(return_value=httpx.Response(500, json={}))
    assert (await _relay_preview(client, a)).status_code == 502
    assert not calls["restart"].called


@pytest.mark.asyncio
async def test_an_uncertain_relay_trigger_is_not_repeated_and_the_state_is_written_down(client, respx_mock, relay_state):
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1, R2), listed=(R1, R2))
    calls["restart"].mock(side_effect=httpx.ReadTimeout("slow"))
    plan = (await _relay_preview(client, a)).json()
    resp = await _relay_execute(client, a, plan["token"])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN" and calls["restart"].call_count == 1
    rows = await _audit(a)
    assert [r.status for r in rows] == ["started", "apply_uncertain"] and rows[1].details["partner_state"] == {"fw-b": "running"}


def test_the_token_of_the_relay_item_covers_the_relays_and_the_one_of_kea_is_untouched():
    class H:
        id, base_url = "h1", "https://x"
    plain = svc._token(H, "kea", "kea-dhcp", ["kea"], ["fw-b"], "source", True)
    assert plain == svc._token(H, "kea", "kea-dhcp", ["kea"], ["fw-b"], "source", True, None), "a Kea token has no relay part"
    one = svc._token(H, "dhcrelay", "dhcrelay", ["dhcrelay"], ["fw-b"], "source", True, {"enabled": [R1], "stale": 0, "empty": False})
    for changed in ({"enabled": [R1, R2], "stale": 0, "empty": False}, {"enabled": [R1], "stale": 1, "empty": False}, {"enabled": [R1], "stale": 0, "empty": True}):
        assert svc._token(H, "dhcrelay", "dhcrelay", ["dhcrelay"], ["fw-b"], "source", True, changed) != one
