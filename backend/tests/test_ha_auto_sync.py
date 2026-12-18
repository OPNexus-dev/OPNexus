"""1.46: "Sync with the partner automatically after changes" (setting ``ha_auto_sync_clusters``, default: no cluster).

With the setting on for the cluster, a change that was applied and verified on the sync source is carried to the partner by OPNexus itself: the same road as the
click (plan, backup of the receiver, trigger, effect check, audit entry marked "automatic"). Whatever stops it is told in the answer of the change, never raised:
the change stays applied and the hint with its button stays. The firewall side and the drift check are the fakes of test_ha_sync_unbound.py.
"""
import asyncio
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import runtime_settings
from app.database import SessionLocal
from app.services import approval_gate, ha_sync_restart_service as svc, network_change_service
from tests.test_ha_sync_restart import A, R1, R2, _audit, _relay_firewall, _relay_pair, relay_state  # noqa: F401 - relay_state is a fixture
from tests.test_ha_sync_unbound import DNSMASQ, NEW_RECORD, _firewall, _host, _unbound_pair, facts  # noqa: F401 - the autouse fixture of the neighbour file

KEY = svc.AUTO_SETTING
BODY = {"kind": "dns_host", "action": "add", "fields": {"hostname": "app", "domain": "example.com", "server": "192.0.2.10"}, "preview_token": "t" * 64, "acknowledge": True}


@pytest.fixture
def auto_on(monkeypatch):
    monkeypatch.setitem(runtime_settings._cache, KEY, ["pair-1"])


@pytest.fixture
def applied(monkeypatch):
    """The change itself (tested elsewhere) answers with the result of one applied and verified change."""
    state = {"result": {"status": "applied", "uuid": "u1", "verified": True, "mismatches": [], "backup_id": "b.xml", "live_check": None}}

    async def done(*args, **kwargs):
        return dict(state["result"])

    monkeypatch.setattr(network_change_service, "execute", done)
    return state


def _arrives(facts):
    facts["rows"] = [NEW_RECORD]
    facts["after"] = []
    facts["answers"] = {"app.example.com": ["app.example.com. 3600 IN A 192.0.2.10"]}


async def _change(client, host_id, **over):
    resp = await client.post(f"/api/hosts/{host_id}/network/changes", json={**BODY, **over})
    assert resp.status_code == 200, resp.text
    return resp.json()


# ── the setting ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_setting_is_off_for_every_cluster_by_default():
    from app.models.host import OpnsenseHost
    spec = runtime_settings.BY_KEY[KEY]
    assert (spec.kind, spec.group) == ("list", "operation")
    assert runtime_settings.value(KEY) == [] and runtime_settings.shown(spec) == ([], "default")
    assert svc.auto_enabled(OpnsenseHost(name="x", base_url="https://192.0.2.1", api_key="k", cluster_name="pair-1")) is False


def test_the_setting_names_a_cluster_and_only_that_one(monkeypatch):
    from app.models.host import OpnsenseHost
    monkeypatch.setitem(runtime_settings._cache, KEY, ["pair-1"])
    node = lambda cluster: OpnsenseHost(name="x", base_url="https://192.0.2.1", api_key="k", cluster_name=cluster)      # noqa: E731
    assert svc.auto_enabled(node("pair-1")) is True
    assert svc.auto_enabled(node("pair-2")) is False and svc.auto_enabled(node(None)) is False


def test_the_list_is_checked_cleaned_and_sorted():
    spec = runtime_settings.BY_KEY[KEY]
    assert runtime_settings.validate(spec, [" b ", "a", "b"]) == ["a", "b"]
    for bad in ("pair-1", [1], [""], ["x" * 121], [None], {"a": 1}, ["a"] * 201 + ["b"]):
        if bad == ["a"] * 201 + ["b"]:
            bad = [f"c{i}" for i in range(201)]
        with pytest.raises(runtime_settings.SettingError):
            runtime_settings.validate(spec, bad)


@pytest.mark.asyncio
async def test_the_setting_is_saved_shown_and_reset_through_the_settings_route(client):
    put = await client.put("/api/settings/system", json={"values": {KEY: ["pair-1", "pair-0"]}})
    try:
        assert put.status_code == 200, put.text
        row = next(s for s in put.json()["settings"] if s["key"] == KEY)
        assert (row["kind"], row["value"], row["default"], row["source"]) == ("list", ["pair-0", "pair-1"], [], "ui")
        assert runtime_settings.value(KEY) == ["pair-0", "pair-1"]
        assert (await client.put("/api/settings/system", json={"values": {KEY: "pair-1"}})).status_code == 422
    finally:
        reset = await client.put("/api/settings/system", json={"values": {KEY: None}})
    assert reset.status_code == 200 and next(s for s in reset.json()["settings"] if s["key"] == KEY)["source"] == "default"
    assert runtime_settings.value(KEY) == []


# ── the change route ──────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_with_the_setting_off_nothing_is_triggered_and_the_hint_stays_as_it_was(client, respx_mock, applied, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    out = await _change(client, a)
    assert out["ha_sync"] == [{"item": "unbound", "receivers": ["fw-b"]}], "no `auto`: the dialog offers the button"
    assert not calls["restart"].called and not calls["backup"].called and await _audit(a) == []


@pytest.mark.asyncio
async def test_with_the_setting_on_the_change_is_carried_over_and_the_answer_says_so(client, respx_mock, applied, facts, auto_on):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    _arrives(facts)
    out = await _change(client, a)
    assert out["status"] == "applied"
    hint = out["ha_sync"][0]
    assert (hint["item"], hint["receivers"], hint["auto"]["status"], hint["auto"]["reason"]) == ("unbound", ["fw-b"], "applied", None)
    assert hint["auto"]["effect"]["arrived"] is True and hint["auto"]["partner_state"] == {"fw-b": "running"}
    assert calls["restart"].call_count == 1 and calls["backup"].call_count == 1, "one trigger, one backup of the receiver first"
    rows = await _audit(a)
    assert [r.status for r in rows] == ["started", "applied"]
    assert all(r.details["auto"] is True and r.message.startswith("Automatisch nach einer Änderung") for r in rows), "the audit trail says it was not a click"
    assert rows[0].details["acknowledged"] is True and rows[0].details["risks"] == ["hasync_partner_restarts_dns"]
    assert "192.0.2.10" not in json.dumps([r.details for r in rows])


@pytest.mark.asyncio
async def test_an_effect_that_did_not_arrive_is_told_as_unverified(client, respx_mock, applied, facts, auto_on):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = [NEW_RECORD]
    facts["after"] = [NEW_RECORD]
    facts["answers"] = {"app.example.com": []}
    auto = (await _change(client, a))["ha_sync"][0]["auto"]
    assert auto["status"] == "unverified" and auto["mismatches"] == ["sync_not_arrived"] and auto["effect"]["arrived"] is False
    assert [r.status for r in await _audit(a)] == ["started", "unverified"]


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [{"status": "unverified", "verified": False}, {"status": "applied", "verified": False}])
async def test_a_change_that_is_not_applied_and_verified_is_not_carried_over(client, respx_mock, applied, facts, auto_on, result):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    applied["result"].update(result)
    hint = (await _change(client, a))["ha_sync"][0]
    assert "auto" not in hint and not calls["restart"].called, "what is not sure on the source is not copied to the partner"


@pytest.mark.asyncio
async def test_a_change_on_the_receiver_is_never_carried_over(client, respx_mock, applied, facts, auto_on):
    _a, b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    assert (await _change(client, b))["ha_sync"] is None and not calls["restart"].called


@pytest.mark.asyncio
async def test_a_kind_without_a_sync_item_is_not_carried_over(client, respx_mock, applied, facts, auto_on):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    assert (await _change(client, a, kind="interface"))["ha_sync"] is None and not calls["restart"].called


@pytest.mark.asyncio
async def test_another_cluster_in_the_setting_does_not_switch_this_one_on(client, respx_mock, applied, facts, monkeypatch):
    monkeypatch.setitem(runtime_settings._cache, KEY, ["pair-2"])
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    assert "auto" not in (await _change(client, a))["ha_sync"][0] and not calls["restart"].called


@pytest.mark.asyncio
async def test_an_open_maintenance_skips_the_sync_and_the_change_stays_applied(client, respx_mock, applied, facts, auto_on):
    from app.models.host_operation import HostOperation
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    async with SessionLocal() as db:
        db.add(HostOperation(host_id=uuid.UUID(a), host_name="fw-a", actor="admin", action="reboot", status="submitted",
                             expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="x", snapshot={}))
        await db.commit()
    out = await _change(client, a)
    assert out["status"] == "applied" and out["ha_sync"][0]["auto"] == {"status": "skipped", "reason": "maintenance"}
    assert not calls["restart"].called and not calls["backup"].called
    rows = await _audit(a)
    assert [r.status for r in rows] == ["skipped"] and rows[0].details == {"item": "unbound", "auto": True, "reason": "maintenance"}


@pytest.mark.asyncio
async def test_a_sync_that_is_running_is_never_started_a_second_time(client, respx_mock, applied, facts, auto_on):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    async with svc.sync_lease(await _host("fw-a")):      # a click (or another change) of this firewall is running right now
        out = await _change(client, a)
    assert out["ha_sync"][0]["auto"] == {"status": "skipped", "reason": "running"}
    assert not calls["restart"].called and not calls["backup"].called
    assert [r.status for r in await _audit(a)] == ["skipped"]


@pytest.mark.asyncio
async def test_an_approval_duty_for_the_trigger_is_not_bypassed(client, respx_mock, applied, facts, auto_on, monkeypatch):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    asked = []

    async def needs_approval(route_key, db, obj):
        asked.append(route_key)
        return False

    monkeypatch.setattr(approval_gate, "ensure_free_to_deploy", needs_approval)
    out = await _change(client, a)
    assert asked == ["ha_sync.restart"], "the question is the one of the manual trigger: same route, same register entry"
    assert out["ha_sync"][0]["auto"] == {"status": "skipped", "reason": "approval"} and not calls["restart"].called
    assert [r.status for r in await _audit(a)] == ["skipped"]


@pytest.mark.asyncio
async def test_a_preview_with_a_block_skips_the_sync(client, respx_mock, applied, facts, auto_on, monkeypatch):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    real = svc.plan

    async def blocked(db, host, item, **kw):
        return {**await real(db, host, item, **kw), "blocks": [{"code": "hasync_no_receiver_unbound", "params": {}}]}

    monkeypatch.setattr(svc, "plan", blocked)
    assert (await _change(client, a))["ha_sync"][0]["auto"] == {"status": "skipped", "reason": "blocked"} and not calls["restart"].called


@pytest.mark.asyncio
async def test_a_backup_that_fails_stops_the_sync_and_says_failed(client, respx_mock, applied, facts, auto_on):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock, backup=False)
    out = await _change(client, a)
    assert out["status"] == "applied" and out["ha_sync"][0]["auto"] == {"status": "failed", "reason": "NETWORK_BACKUP_FAILED"}
    assert not calls["restart"].called, "no backup, no trigger"
    assert [r.status for r in await _audit(a)] == ["aborted"], "the entry of the failed start is the only one"


@pytest.mark.asyncio
async def test_a_trigger_that_times_out_is_uncertain_and_never_repeated(client, respx_mock, applied, facts, auto_on):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    calls["restart"].mock(side_effect=httpx.ReadTimeout("slow"))
    out = await _change(client, a)
    auto = out["ha_sync"][0]["auto"]
    assert (auto["status"], auto["reason"]) == ("failed", "NETWORK_APPLY_UNCERTAIN") and auto["backup_id"].endswith(".xml"), "the way back of the partner is named, as the click does"
    assert calls["restart"].call_count == 1
    assert [r.status for r in await _audit(a)] == ["started", "apply_uncertain"]


@pytest.mark.asyncio
async def test_a_trigger_the_firewall_refuses_says_failed(client, respx_mock, applied, facts, auto_on):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    calls["restart"].mock(return_value=httpx.Response(403, json={"status": "denied"}))
    assert (await _change(client, a))["ha_sync"][0]["auto"]["status"] == "failed"
    assert [r.status for r in await _audit(a)][-1] == "rejected"


@pytest.mark.asyncio
async def test_anything_unexpected_is_told_and_never_breaks_the_answer_of_the_change(client, respx_mock, applied, facts, auto_on, monkeypatch):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)

    async def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(svc, "plan", boom)
    out = await _change(client, a)
    assert out["status"] == "applied" and out["ha_sync"][0]["auto"] == {"status": "skipped", "reason": "error"}
    assert [r.status for r in await _audit(a)] == ["skipped"]


@pytest.mark.asyncio
async def test_two_items_are_synced_one_after_the_other_each_with_its_own_entry(client, respx_mock, facts, auto_on, monkeypatch):
    a, _b = await _unbound_pair(client, respx_mock, dnsforwarder=True)
    calls = _firewall(respx_mock)
    dnsmasq = respx_mock.post(DNSMASQ).mock(return_value=httpx.Response(200, json={"response": "ok", "status": "ok"}))
    async with SessionLocal() as db:
        hints = await svc.auto_after_change(db, await _host("fw-a"), [{"item": "dnsmasq", "receivers": ["fw-b"]}, {"item": "unbound", "receivers": ["fw-b"]}])
    assert [h["item"] for h in hints] == ["dnsmasq", "unbound"] and [h["auto"]["status"] for h in hints] == ["applied", "applied"]
    assert dnsmasq.call_count == 1 and calls["restart"].call_count == 1 and calls["backup"].call_count == 2, "each item is a sync of its own, with its own backup"
    assert [r.details["item"] for r in await _audit(a)] == ["dnsmasq", "dnsmasq", "unbound", "unbound"]


# ── the batch route ───────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("status,carried", [("applied", True), ("unverified", False), ("saved", False)])
async def test_the_batch_carries_over_only_when_it_is_applied(client, respx_mock, facts, auto_on, monkeypatch, status, carried):
    from app.services import network_batch_service
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    _arrives(facts)

    async def done(db, host, payload):
        return {"status": status, "batch_id": "b1", "backup_id": "b.xml", "created": {}, "rows": [], "apply": {}, "verified": status == "applied", "unverified_rows": [], "duration_ms": 1}

    monkeypatch.setattr(network_batch_service, "execute_leased", done)
    monkeypatch.setattr(network_batch_service, "validate_request", lambda payload: None)
    body = {"items": [{"kind": "dns_host", "action": "add", "fields": {"hostname": "app", "domain": "example.com", "server": "192.0.2.10"}}], "preview_token": "a" * 64, "acknowledge": True}
    resp = await client.post(f"/api/hosts/{a}/network/batches", json=body)
    assert resp.status_code == 200, resp.text
    hints = resp.json()["ha_sync"]
    if carried:
        assert hints[0]["auto"]["status"] == "applied" and calls["restart"].call_count == 1
    else:
        assert not calls["restart"].called and (hints is None or "auto" not in hints[0])


# ── review of 1.46 (B1, W1, W2, K2, K3) ───────────────────────────────────────────────────────────────────────────────────

async def _post_and_cancel_during_the_trigger(client, respx_mock, host_id, calls, url, body):
    """The browser is closed while OPNsense syncs: the request is cancelled in the middle of ``hasync_restart_service`` and the trigger is let through afterwards."""
    entered, gate = asyncio.Event(), asyncio.Event()
    asyncio.get_running_loop().call_later(25, gate.set)      # safety net: the assertions fail instead of hanging

    async def slow(_request):
        entered.set()
        await gate.wait()
        return httpx.Response(200, json={"response": "ok", "status": "ok"})

    calls["restart"].mock(side_effect=slow)
    first = asyncio.create_task(client.post(url, json=body))
    try:
        await asyncio.wait_for(entered.wait(), 20)
        first.cancel()                                     # the browser is gone
        await asyncio.sleep(0.3)
        assert not first.done(), "the request waits for the sync instead of dropping it"
        assert [r.status for r in await _audit(host_id)] == ["started"]
        with pytest.raises(Exception) as refused:          # the lease of the firewall is still held while OPNsense syncs
            async with svc.sync_lease(await _host("fw-a")):
                pass
        assert getattr(refused.value, "detail", {}).get("code") == "NETWORK_CHANGE_RUNNING"
    finally:
        gate.set()
    finished, _ = await asyncio.wait({first}, timeout=30)
    assert first in finished
    return first


@pytest.mark.asyncio
async def test_a_closed_browser_does_not_end_the_automatic_sync_of_a_single_change_half_way(client, respx_mock, applied, facts, auto_on):
    """Review 1.46 B1: the sync after a change runs in the same shielded task as the change. Without that, the cancel went past `except Exception`, left the audit
    entry at "started" and gave the lease back while OPNsense still synced."""
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    _arrives(facts)
    await _post_and_cancel_during_the_trigger(client, respx_mock, a, calls, f"/api/hosts/{a}/network/changes", BODY)
    assert [r.status for r in await _audit(a)] == ["started", "applied"], "the outcome is written although nobody waited for it"
    async with svc.sync_lease(await _host("fw-a")):      # given back when the sync has ended
        pass


@pytest.mark.asyncio
async def test_a_closed_browser_does_not_end_the_automatic_sync_of_a_batch_half_way(client, respx_mock, facts, auto_on, monkeypatch):
    from app.services import network_batch_service
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    _arrives(facts)

    async def done(db, host, payload):
        return {"status": "applied", "batch_id": "b1", "backup_id": "b.xml", "created": {}, "rows": [], "apply": {}, "verified": True, "unverified_rows": [], "duration_ms": 1}

    monkeypatch.setattr(network_batch_service, "execute_leased", done)
    monkeypatch.setattr(network_batch_service, "validate_request", lambda payload: None)
    body = {"items": [{"kind": "dns_host", "action": "add", "fields": {"hostname": "app", "domain": "example.com", "server": "192.0.2.10"}}], "preview_token": "a" * 64, "acknowledge": True}
    await _post_and_cancel_during_the_trigger(client, respx_mock, a, calls, f"/api/hosts/{a}/network/batches", body)
    assert [r.status for r in await _audit(a)] == ["started", "applied"]
    async with svc.sync_lease(await _host("fw-a")):
        pass


@pytest.mark.asyncio
async def test_the_automatic_sync_reads_the_comparison_twice_not_three_times(client, respx_mock, applied, facts, auto_on):
    """Review W2: the preview is read once (with the pending list) and handed to the execute; the second read is the check of the effect."""
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    _arrives(facts)
    assert (await _change(client, a))["ha_sync"][0]["auto"]["status"] == "applied" and facts["calls"] == 2


@pytest.mark.asyncio
async def test_the_warnings_and_the_pending_list_come_back_with_the_automatic_sync(client, respx_mock, applied, facts, auto_on):
    """Review W1: what the dialog of the click shows is not swallowed by the automatic sync."""
    a, _b = await _unbound_pair(client, respx_mock, rules=True)
    _firewall(respx_mock)
    _arrives(facts)
    auto = (await _change(client, a))["ha_sync"][0]["auto"]
    assert auto["status"] == "applied" and [w["code"] for w in auto["warnings"]] == ["hasync_copies_all_dns"] and auto["warnings"][0]["params"]["items"] == "rules"
    area = auto["pending"]["areas"][0]
    assert (area["item"], area["pending"], area["other"]) == ("dnsresolver", 1, 0) and "_rows" not in auto["pending"]
    assert "192.0.2.10" not in json.dumps(auto), "keys and counts only, never a value"


@pytest.mark.asyncio
async def test_rows_that_exist_only_on_the_partner_are_not_removed_by_the_automatic_sync(client, respx_mock, applied, facts, auto_on):
    """Review W1 (B): `pending.other` says "overwritten or removed by the sync". Nobody has seen that list: a person decides."""
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    facts["rows"] = [NEW_RECORD, {"category": "dns_hosts", "key": "hand.example.com|A", "status": "missing", "present_on": ["fw-b"], "missing_from": ["fw-a"],
                                  "signatures": {"fw-b": "192.0.2.9|1"}}]
    out = await _change(client, a)
    auto = out["ha_sync"][0]["auto"]
    assert out["status"] == "applied" and (auto["status"], auto["reason"]) == ("skipped", "needs_review")
    assert auto["pending"]["areas"][0]["other"] == 1 and auto["warnings"] == []
    assert not calls["restart"].called and not calls["backup"].called
    rows = await _audit(a)
    assert [r.status for r in rows] == ["skipped"] and rows[0].details == {"item": "unbound", "auto": True, "reason": "needs_review", "other": 1}
    assert "hand.example.com" not in json.dumps(rows[0].details)


@pytest.mark.asyncio
async def test_a_relay_the_partner_keeps_running_is_not_left_to_the_automatic_sync(client, respx_mock, applied, facts, auto_on, relay_state):
    """Review W1 (A): deleting a relay on the source with the automatic sync on. OPNsense takes the relay out of the partner's configuration but does not stop its
    process: a green "synced" would hide that the partner still relays. `skipped needs_review`, the button stays, nothing is copied."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1,), listed=(R1, R2))      # R2 was deleted here and still runs on the partner
    out = await _change(client, a, kind="dhcrelay_relay", action="del", uuid=R2, fields={})
    hint = out["ha_sync"][0]
    assert hint["item"] == "dhcrelay" and (hint["auto"]["status"], hint["auto"]["reason"]) == ("skipped", "needs_review")
    assert [w["code"] for w in hint["auto"]["warnings"]] == ["hasync_relay_stale"] and hint["auto"]["warnings"][0]["params"] == {"count": 1}
    assert not calls["restart"].called and not calls["carrier"].called and not calls["backup"].called
    rows = await _audit(a)
    assert [r.status for r in rows] == ["skipped"] and rows[0].details["reason"] == "needs_review" and rows[0].details["relays_stale"] == 1


@pytest.mark.asyncio
async def test_deleting_the_last_relay_of_the_source_is_left_to_a_person_and_never_reported_green(client, respx_mock, applied, facts, auto_on, relay_state):
    """H-fixes F-H1: the source has no relay row left, the partner runs one. OPNsense does not copy an empty section, so a sync would leave the relay there. The
    automatic sync does not start (`skipped needs_review`, the same road as any relay the partner keeps), so there is no green line either."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(), disabled=(), listed=(R1,))
    out = await _change(client, a, kind="dhcrelay_relay", action="del", uuid=R1, fields={})
    hint = out["ha_sync"][0]
    assert (hint["auto"]["status"], hint["auto"]["reason"]) == ("skipped", "needs_review") and hint["auto"]["warnings"][0]["code"] == "hasync_relay_stale"
    assert not calls["restart"].called and not calls["carrier"].called and not calls["backup"].called


@pytest.mark.asyncio
async def test_deleting_the_last_dnsmasq_host_runs_the_automatic_sync_and_says_what_stays_on_the_partner(client, respx_mock, applied, facts, auto_on):
    """H-fixes F-I1: the sync does its work (it can copy other things) but cannot remove the last entry; the answer carries the warning of the preview and the mismatch,
    so the box can say what to do. Not green."""
    from tests.test_ha_sync_restart import _pair
    from tests.test_ha_sync_service import _source
    from tests.test_ha_sync_unbound import LAST_HOST
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    calls = _firewall(respx_mock, path=DNSMASQ)
    facts["rows"], facts["after"], facts["source_empty"] = [LAST_HOST], [LAST_HOST], {"dhcp_hosts"}
    out = await _change(client, a, kind="dhcp_host", action="del", uuid="u1", fields={})
    auto = out["ha_sync"][0]["auto"]
    assert calls["restart"].call_count == 1 and auto["status"] == "unverified"
    assert "last_entries_on_partner" in auto["mismatches"] and auto["effect"]["left_on_partner"] == 1
    assert [w["code"] for w in auto["warnings"] if w["code"] == "hasync_last_entries_stay"] == ["hasync_last_entries_stay"]


@pytest.mark.asyncio
async def test_a_relay_pair_without_anything_stale_is_still_carried_over_and_has_no_effect_block(client, respx_mock, applied, facts, auto_on, relay_state):
    """Review K1: the relay item is not compared, so its answer carries no "effect" (the dialog must not say "the comparison could not be read")."""
    a, _b = await _relay_pair(client, respx_mock)
    calls = _relay_firewall(respx_mock, enabled=(R1,), listed=(R1,))
    auto = (await _change(client, a, kind="dhcrelay_relay", action="set", uuid=R1, fields={"agent_info": "1"}))["ha_sync"][0]["auto"]
    assert auto["status"] == "applied" and auto["effect"] is None and calls["restart"].call_count == 1


@pytest.mark.asyncio
async def test_a_plan_that_cannot_be_read_says_so_in_a_code_the_dialog_knows(client, respx_mock, applied, facts, auto_on, monkeypatch):
    """Review K3: the reason is the code of the click's answer (HOST_REQUEST_FAILED), not a bare "error"."""
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)

    async def unreadable(*args, **kwargs):
        raise svc.OpnsenseAPIError("no answer")

    monkeypatch.setattr(svc, "plan", unreadable)
    assert (await _change(client, a))["ha_sync"][0]["auto"] == {"status": "skipped", "reason": "HOST_REQUEST_FAILED"} and not calls["restart"].called


@pytest.mark.asyncio
async def test_the_approval_of_the_change_is_not_written_into_the_entries_of_the_sync(client, respx_mock, applied, facts, auto_on):
    """Review K2 (checked, not a finding in this form): `audit_service.make_event` never reads ``approval`` from the context, only the entry of the request and the
    deployment history do. The entries of the automatic sync carry nothing of the approval that covered the DNS change."""
    from app.services import audit_service
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    _arrives(facts)
    token = audit_service.context.set({"actor": "admin", "id": str(uuid.uuid4()), "approval": {"id": "x", "requested_by": "r", "approved_by": "d", "self_approved": False}})
    try:
        async with SessionLocal() as db:
            hints = await svc.auto_after_change(db, await _host("fw-a"), [{"item": "unbound", "receivers": ["fw-b"]}])
    finally:
        audit_service.context.reset(token)
    assert hints[0]["auto"]["status"] == "applied"
    assert all("approval" not in (r.details or {}) for r in await _audit(a))
