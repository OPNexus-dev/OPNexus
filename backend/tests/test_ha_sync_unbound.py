"""1.46: the sync trigger for Unbound and Dnsmasq, what the preview says is carried along, whether it arrived, and the hint after a change
(app/services/ha_sync_restart_service.py).

Saving a DNS record on the sync source starts no sync (a real finding: an A record stayed on one node for days). The firewall side is mocked from the
measurements of LIVE-K0.md (`POST core/hasync_status/restart/{service}` on the source syncs every ticked item, then restarts the named service on the partner;
the partner's list names `unbound` and `dnsmasq`). The drift check and the partner's resolver are replaced by small fakes: they are tested on their own.
"""
import asyncio
import json
import time
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import diagnostics_service, ha_sync_restart_service as svc, ha_sync_service
from tests.test_ha_sync_restart import A, B, BACKUP_B, CARRIER, SERVICES, _audit, _codes, _execute, _pair, _preview
from tests.test_ha_sync_service import _source

REAL_DNS_LOOKUP = diagnostics_service.dns_lookup      # the autouse fixture below replaces it in every test
UNBOUND = f"{A}/api/core/hasync_status/restart/unbound"
DNSMASQ = f"{A}/api/core/hasync_status/restart/dnsmasq"
LISTED = {"total": 3, "rowCount": 3, "current": 1, "rows": [{"name": n, "description": n, "status": True, "uid": n} for n in ("ntpd", "unbound", "dnsmasq")]}
NOT_LISTED = {**LISTED, "total": 1, "rows": LISTED["rows"][:1]}

# the rows of the drift check as ``network_drift_service.compute_cluster`` gives them (statuses as in evaluate())
NEW_RECORD = {"category": "dns_hosts", "key": "app.example.com|A", "status": "sync_pending", "present_on": ["fw-a"], "missing_from": ["fw-b"],
              "signatures": {"fw-a": "192.0.2.10|1"}, "sync_receivers": ["fw-b"]}
OLD_RECORD = {"category": "dns_hosts", "key": "old.example.com|A", "status": "sync_overdue", "present_on": ["fw-a"], "missing_from": ["fw-b"],
              "signatures": {"fw-a": "192.0.2.11|1"}, "sync_receivers": ["fw-b"]}
RESERVATION = {"category": "kea_reservations", "key": "192.0.2.50|aa:bb:cc:00:11:22", "status": "sync_pending", "present_on": ["fw-a"], "missing_from": ["fw-b"],
               "signatures": {"fw-a": "printer"}, "sync_receivers": ["fw-b"]}


@pytest.fixture(autouse=True)
def facts(monkeypatch):
    """What the service reads besides the firewall's own answers: the drift rows (before, after the trigger), the state of the partner's resolver, its answers."""
    state = {"rows": [], "after": [], "calls": 0, "service": "running", "answers": {}, "asked": [], "throttled": False, "sleeps": [], "triggered": False,
             "source_empty": set()}      # 1.46 H fixes: the categories whose last entries stay on the partner (``network_drift_service.source_empty``)

    async def drift(db, hosts):
        state["calls"] += 1
        rows = state["after"] if state["triggered"] else state["rows"]      # the reads before the trigger (preview, plan) see ``rows``, the check after the trigger sees ``after``
        if rows is None:
            return None
        out = svc.DriftRows(rows)
        out.source_empty = frozenset(state["source_empty"])
        return out

    real_trigger = svc.opnsense_client.hasync_restart_service

    async def trigger(*args, **kwargs):
        state["triggered"] = True
        return await real_trigger(*args, **kwargs)

    async def lookup(host, name, server, audit=True):
        state["asked"].append((host.name, name, server))
        if state["throttled"]:
            raise RuntimeError("throttled")
        return {"name": name, "records": {"A": {"answers": state["answers"].get(name, []), "query_time": "1", "server": "127.0.0.1"}}}

    async def sleep(seconds):
        state["sleeps"].append(seconds)

    async def service_state(host, item):
        return state["service"]

    monkeypatch.setattr(svc, "_drift_rows", drift)
    monkeypatch.setattr(svc.opnsense_client, "hasync_restart_service", trigger)
    monkeypatch.setattr(diagnostics_service, "dns_lookup", lookup)
    monkeypatch.setattr(svc, "_pause", sleep)
    monkeypatch.setattr(svc, "dns_service_state", service_state)
    ha_sync_service.clear_address_cache()
    return state


def _firewall(respx_mock, *, services=LISTED, backup=True, restart=None, path=UNBOUND):
    return {
        "services": respx_mock.get(SERVICES).mock(return_value=httpx.Response(200, json=services)),
        "carrier": respx_mock.post(CARRIER).mock(return_value=httpx.Response(200, json={"response": "ok", "status": "ok"})),
        "restart": respx_mock.post(path).mock(return_value=restart or httpx.Response(200, json={"response": "Service `unbound' has been restarted.", "status": "ok"})),
        "backup": respx_mock.get(BACKUP_B).mock(return_value=httpx.Response(200 if backup else 500, content=b"<opnsense/>")),
    }


async def _unbound_pair(client, respx_mock, **ticked):
    return await _pair(client, respx_mock, _source(dnsresolver=True, **ticked))


async def _go(client, host_id, item="unbound", **kw):
    plan = (await _preview(client, host_id, item=item)).json()
    return plan, await _execute(client, host_id, plan["token"], item=item, **kw)


# ── the preview ────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_preview_for_unbound_names_the_service_the_receiver_and_the_dns_wording(client, respx_mock):
    a, _b = await _unbound_pair(client, respx_mock, rules=True)
    calls = _firewall(respx_mock)
    resp = await _preview(client, a, item="unbound")
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert (plan["item"], plan["service"], plan["receivers"], plan["can_execute"]) == ("unbound", "unbound", ["fw-b"], True)
    assert _codes(plan, "risks") == ["hasync_partner_restarts_dns"] and plan["risks"][0]["params"]["service"] == "unbound"
    assert _codes(plan, "warnings") == ["hasync_copies_all_dns"] and plan["warnings"][0]["params"]["items"] == "rules"
    assert not calls["restart"].called and not calls["backup"].called, "a preview writes nothing and takes no backup"


@pytest.mark.asyncio
async def test_preview_for_dnsmasq_uses_its_own_service_and_sync_id(client, respx_mock):
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    _firewall(respx_mock)
    plan = (await _preview(client, a, item="dnsmasq")).json()
    assert (plan["item"], plan["service"], plan["receivers"], plan["ticked"]) == ("dnsmasq", "dnsmasq", ["fw-b"], ["dnsforwarder"])
    assert svc.ITEMS["unbound"].sync_id == "dnsresolver" and svc.ITEMS["dnsmasq"].sync_id == "dnsforwarder"


@pytest.mark.asyncio
async def test_preview_lists_what_is_pending_per_area_with_keys_and_counts_only(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock, kea=True, rules=True, nat=True)
    _firewall(respx_mock)
    facts["rows"] = [NEW_RECORD, OLD_RECORD, RESERVATION, {"category": "interfaces", "key": "opt1", "status": "missing"}]
    plan = (await _preview(client, a, item="unbound")).json()
    pending = plan["pending"]
    assert pending["readable"] is True
    by_item = {x["item"]: x for x in pending["areas"]}
    assert set(by_item) == {"dnsresolver", "kea"}, "only the areas the comparison knows; interfaces are no sync area"
    dns, kea = by_item["dnsresolver"], by_item["kea"]
    assert (dns["pending"], dns["overdue"], dns["other"]) == (1, 1, 0)
    assert [r["key"] for r in dns["rows"]] == ["app.example.com|A", "old.example.com|A"]
    assert kea["rows"] == [{"category": "kea_reservations", "key": "192.0.2.50", "status": "sync_pending", "removed": False}], "a reservation is named by its address, never by the hardware address"
    assert pending["unlisted"] == ["nat", "rules"], "ticked areas the comparison does not know are named, not hidden"
    text = json.dumps(plan)
    assert "192.0.2.10" not in text and "aa:bb:cc" not in text and "printer" not in text, "no value of any row leaves the preview"
    assert "_rows" not in pending and "_rows" not in plan


@pytest.mark.asyncio
async def test_preview_marks_a_row_the_sync_will_remove_so_a_removal_does_not_read_like_an_addition(client, respx_mock, facts):
    """RV18a, F-8: an entry deleted on the source is still on the partner, `sync_pending` with the reason `deleted_on_source`: the row says `removed` (key and flag only)."""
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    gone = {"category": "dns_hosts", "key": "gone.example.com|A", "status": "sync_pending", "reason": "deleted_on_source", "present_on": ["fw-b"], "missing_from": ["fw-a"], "signatures": {"fw-b": "192.0.2.9|1"}}
    facts["rows"] = [gone, NEW_RECORD]
    rows = (await _preview(client, a, item="unbound")).json()["pending"]["areas"][0]["rows"]
    assert {r["key"]: r["removed"] for r in rows} == {"app.example.com|A": False, "gone.example.com|A": True}
    assert "192.0.2.9" not in json.dumps(rows)


@pytest.mark.asyncio
async def test_preview_counts_rows_that_only_exist_or_differ_on_the_partner_as_other(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = [{"category": "dns_hosts", "key": "hand.example.com|A", "status": "missing", "present_on": ["fw-b"], "missing_from": ["fw-a"], "signatures": {"fw-b": "192.0.2.9|1"}},
                     {"category": "dns_forwards", "key": "forward:|192.0.2.53@53", "status": "different", "present_on": ["fw-a", "fw-b"], "missing_from": [], "signatures": {}}]
    area = (await _preview(client, a, item="unbound")).json()["pending"]["areas"][0]
    assert (area["pending"], area["overdue"], area["other"]) == (0, 0, 2)


@pytest.mark.asyncio
async def test_preview_caps_the_listed_rows_and_says_how_many_more(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = [{**NEW_RECORD, "key": f"h{i:02d}.example.com|A"} for i in range(svc.MAX_AREA_ROWS + 4)]
    area = (await _preview(client, a, item="unbound")).json()["pending"]["areas"][0]
    assert len(area["rows"]) == svc.MAX_AREA_ROWS and area["more"] == 4 and area["pending"] == svc.MAX_AREA_ROWS + 4


@pytest.mark.asyncio
async def test_preview_without_a_readable_comparison_says_so_and_still_works(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = None
    plan = (await _preview(client, a, item="unbound")).json()
    assert plan["can_execute"] is True and plan["pending"] == {"readable": False, "areas": [], "unlisted": []}


@pytest.mark.asyncio
async def test_the_pending_list_never_changes_the_token(client, respx_mock, facts):
    """The token binds the pair (roles, receivers, ticked items, service), not the list: it is information, and a row that appears meanwhile must not make a 409."""
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = []
    quiet = (await _preview(client, a, item="unbound")).json()["token"]
    facts["calls"] = 0
    facts["rows"] = [NEW_RECORD]
    assert (await _preview(client, a, item="unbound")).json()["token"] == quiet


@pytest.mark.asyncio
async def test_preview_on_the_receiver_is_blocked_in_the_words_of_the_item(client, respx_mock):
    a, b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    plan = (await _preview(client, b, item="unbound")).json()
    assert plan["can_execute"] is False and _codes(plan, "blocks") == ["hasync_not_source"]
    assert plan["blocks"][0]["params"] == {"role": "receiver", "source": "fw-a", "item": "unbound"}


@pytest.mark.asyncio
async def test_on_the_source_with_the_item_not_ticked_nothing_can_be_copied(client, respx_mock):
    a, _b = await _pair(client, respx_mock, _source(kea=True))
    _firewall(respx_mock)
    plan = (await _preview(client, a, item="dnsmasq")).json()
    assert plan["can_execute"] is False and _codes(plan, "blocks") == ["hasync_not_source"] and plan["blocks"][0]["params"]["item"] == "dnsmasq"


@pytest.mark.asyncio
async def test_a_service_the_partner_does_not_list_gets_the_carrier_call_first(client, respx_mock):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock, services=NOT_LISTED)
    plan, resp = await _go(client, a)
    assert _codes(plan, "warnings") == ["hasync_carrier"] and resp.status_code == 200, resp.text
    assert calls["carrier"].call_count == 1 and calls["restart"].call_count == 1
    order = [c.request.url.path.rsplit("/", 1)[1] for c in respx_mock.calls if "restart" in c.request.url.path]
    assert order == ["ntpd", "unbound"], "the sync call that carries the configuration comes before the restart of the service"


# ── the trigger and the verdict "arrived" ────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_unbound_trigger_backs_up_the_receiver_restarts_unbound_and_reports_arrival(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    facts["rows"] = [NEW_RECORD]
    facts["after"] = []
    facts["answers"] = {"app.example.com": ["app.example.com. 3600 IN A 192.0.2.10"]}
    _plan, resp = await _go(client, a)
    out = resp.json()
    assert resp.status_code == 200 and out["status"] == "applied" and out["verified"] is True and out["mismatches"] == []
    assert calls["restart"].call_count == 1 and calls["backup"].call_count == 1 and not calls["carrier"].called
    assert out["effect"]["arrived"] is True and out["effect"]["remaining_count"] == 0 and out["effect"]["reasons"] == []
    assert out["effect"]["answers"] == [{"host": "fw-b", "name": "app.example.com", "type": "A", "answered": True}]
    assert facts["asked"] == [("fw-b", "app.example.com", "127.0.0.1")], "the partner's own resolver is asked, on the partner, not the source"
    rows = await _audit(a)
    assert [r.status for r in rows] == ["started", "applied"]
    assert rows[1].details["item"] == "unbound" and rows[1].details["effect"] == {"arrived": True, "reasons": [], "remaining": 0, "asked": 1, "answered": 1, "not_asked": []}
    assert rows[1].details["backup_ids"] and "192.0.2.10" not in json.dumps(rows[1].details), "the audit entry holds no value"


@pytest.mark.asyncio
async def test_a_row_that_is_still_different_after_the_sync_is_not_arrived_and_unverified(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = [NEW_RECORD]
    facts["after"] = [NEW_RECORD]
    facts["answers"] = {"app.example.com": ["app.example.com. 3600 IN A 192.0.2.10"]}
    _plan, resp = await _go(client, a)
    out = resp.json()
    assert out["status"] == "unverified" and out["verified"] is False and out["mismatches"] == ["sync_not_arrived"]
    assert out["effect"]["arrived"] is False and out["effect"]["reasons"] == ["still_different"] and out["effect"]["remaining_count"] == 1
    assert out["effect"]["remaining"] == [{"category": "dns_hosts", "key": "app.example.com|A", "status": "sync_pending"}]
    assert [r.status for r in await _audit(a)] == ["started", "unverified"]


@pytest.mark.asyncio
async def test_a_name_the_partner_does_not_answer_is_not_arrived_even_when_the_rows_are_gone(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = [NEW_RECORD]
    facts["after"] = []
    facts["answers"] = {"app.example.com": ["app.example.com. 3600 IN A 192.0.2.99"]}       # an answer, but not the new address
    _plan, resp = await _go(client, a)
    out = resp.json()
    assert out["verified"] is False and out["mismatches"] == ["sync_not_arrived"]
    assert out["effect"]["arrived"] is False and out["effect"]["reasons"] == ["not_answered"]
    assert out["effect"]["answers"][0]["answered"] is False
    assert len(facts["asked"]) == svc.LOOKUP_ATTEMPTS, "the resolver was just restarted: asked again a few times, with a pause"
    assert facts["sleeps"] == [svc.LOOKUP_PAUSE] * (svc.LOOKUP_ATTEMPTS - 1)


@pytest.mark.asyncio
async def test_a_resolver_that_cannot_be_asked_does_not_decide(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = [NEW_RECORD]
    facts["after"] = []
    facts["throttled"] = True
    _plan, resp = await _go(client, a)
    out = resp.json()
    assert out["verified"] is True and out["effect"]["arrived"] is True and out["effect"]["answers"][0]["answered"] is None


@pytest.mark.asyncio
async def test_an_unreadable_comparison_after_the_sync_is_unknown_not_a_failure(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = [NEW_RECORD]
    facts["after"] = None
    facts["answers"] = {"app.example.com": ["app.example.com. 3600 IN A 192.0.2.10"]}
    _plan, resp = await _go(client, a)
    out = resp.json()
    assert out["verified"] is True and out["effect"]["arrived"] is None and out["effect"]["reasons"] == ["drift_unreadable"]


@pytest.mark.asyncio
async def test_a_stopped_resolver_on_the_partner_is_unverified(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["service"] = "stopped"
    _plan, resp = await _go(client, a)
    out = resp.json()
    assert out["status"] == "unverified" and out["partner_state"] == {"fw-b": "stopped"} and "unbound_stopped:fw-b" in out["mismatches"]


DNSMASQ_SETTINGS = f"{B}/api/dnsmasq/settings/get"
PC1_BEFORE = {"category": "dhcp_hosts", "key": "pc1.example.com", "status": "sync_pending", "present_on": ["fw-a"], "missing_from": ["fw-b"], "signatures": {"fw-a": "192.0.2.20|aa"}}


def _dnsmasq_port(respx_mock, port, enable="1", status=200):
    """The partner's own dnsmasq settings (`dnsmasq/settings/get`): its DNS port ("" = 53) and whether the service is switched on."""
    return respx_mock.get(DNSMASQ_SETTINGS).mock(return_value=httpx.Response(status, json={"dnsmasq": {"enable": enable, "port": port}}))


@pytest.mark.asyncio
async def test_dnsmasq_trigger_restarts_dnsmasq_and_checks_the_drift_and_says_it_could_not_ask_names_on_another_port(client, respx_mock, facts):
    """F-I2: dnsmasq next to Unbound answers on 53053; the firewall's lookup tool asks port 53 only, so nothing is asked and the result SAYS so (never an empty list that
    looks like "nothing to ask"). The verdict rests on the comparison, as before."""
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    calls = _firewall(respx_mock, path=DNSMASQ)
    _dnsmasq_port(respx_mock, "53053")
    facts["rows"] = [PC1_BEFORE]
    facts["after"] = [{"category": "dhcp_hosts", "key": "pc1.example.com", "status": "missing", "present_on": ["fw-a"], "missing_from": ["fw-b"]}]
    _plan, resp = await _go(client, a, item="dnsmasq")
    out = resp.json()
    assert calls["restart"].call_count == 1 and out["service"] == "dnsmasq" and facts["asked"] == []
    assert out["effect"]["arrived"] is False and out["effect"]["reasons"] == ["still_different"] and out["verified"] is False
    assert out["effect"]["not_asked"] == [{"host": "fw-b", "reason": "port"}]


@pytest.mark.asyncio
@pytest.mark.parametrize("port,enable,status,reason", [("53053", "1", 200, "port"), ("0", "1", 200, "dns_off"), ("53", "0", 200, "service_off"), ("", "1", 500, "unreadable"),
                                                       ("abc", "1", 200, "unreadable")])
async def test_the_names_are_not_asked_of_a_dnsmasq_that_does_not_answer_on_port_53_and_the_reason_is_told(client, respx_mock, facts, port, enable, status, reason):
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    _firewall(respx_mock, path=DNSMASQ)
    _dnsmasq_port(respx_mock, port, enable, status)
    facts["rows"], facts["after"] = [PC1_BEFORE], []
    _plan, resp = await _go(client, a, item="dnsmasq")
    out = resp.json()
    assert facts["asked"] == [] and out["effect"]["not_asked"] == [{"host": "fw-b", "reason": reason}] and out["effect"]["answers"] == []
    assert out["verified"] is True and out["effect"]["arrived"] is True, "not asking is not a mismatch: the comparison still says it arrived"


@pytest.mark.asyncio
@pytest.mark.parametrize("port", ["", "53"])
async def test_dnsmasq_on_port_53_is_asked_for_the_hosts_that_came_over(client, respx_mock, facts, port):
    """F-I2: with dnsmasq as THE resolver (port 53, an empty port means 53) the partner is asked, like for Unbound: name and address of the DHCP host of the source."""
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    calls = _firewall(respx_mock, path=DNSMASQ)
    _dnsmasq_port(respx_mock, port)
    facts["rows"], facts["after"] = [PC1_BEFORE], []
    facts["answers"] = {"pc1.example.com": ["pc1.example.com. 0 IN A 192.0.2.20"]}
    _plan, resp = await _go(client, a, item="dnsmasq")
    out = resp.json()
    assert calls["restart"].call_count == 1 and out["verified"] is True and out["effect"]["arrived"] is True and out["effect"]["not_asked"] == []
    assert out["effect"]["answers"] == [{"host": "fw-b", "name": "pc1.example.com", "type": "A", "answered": True}]
    assert facts["asked"] == [("fw-b", "pc1.example.com", "127.0.0.1")]
    rows = await _audit(a)
    assert rows[1].details["effect"]["asked"] == 1 and rows[1].details["effect"]["answered"] == 1 and "192.0.2.20" not in json.dumps(rows[1].details)


@pytest.mark.asyncio
async def test_a_dnsmasq_host_the_partner_does_not_answer_is_not_arrived(client, respx_mock, facts):
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    _firewall(respx_mock, path=DNSMASQ)
    _dnsmasq_port(respx_mock, "53")
    facts["rows"], facts["after"] = [PC1_BEFORE], []
    facts["answers"] = {"pc1.example.com": ["pc1.example.com. 0 IN A 192.0.2.99"]}
    _plan, resp = await _go(client, a, item="dnsmasq")
    out = resp.json()
    assert out["verified"] is False and out["mismatches"] == ["sync_not_arrived"] and out["effect"]["reasons"] == ["not_answered"]
    assert out["effect"]["answers"][0]["answered"] is False


def test_the_dnsmasq_names_asked_are_the_dhcp_hosts_of_the_source_with_a_domain_and_an_address():
    rows = [_row("pc1.example.com", "192.0.2.20|aa:bb", "dhcp_hosts"), _row("v6.example.com", "2001:db8::5|", "dhcp_hosts"), _row("nodomain.", "192.0.2.21|", "dhcp_hosts"),
            _row("noaddr.example.com", "|aa:bb", "dhcp_hosts"), _row("old.example.com|A", "192.0.2.22|1", "dns_hosts"),
            {"category": "dhcp_hosts", "key": "only-b.example.com", "status": "missing", "signatures": {"fw-b": "192.0.2.23|"}}]
    assert svc.lookup_targets(rows, "fw-a", "dnsmasq") == [("pc1.example.com", "A", "192.0.2.20"), ("v6.example.com", "AAAA", "2001:db8::5")]
    assert svc.lookup_targets(rows, "fw-a", "unbound") == [("old.example.com", "A", "192.0.2.22")], "each item reads its own category"


@pytest.mark.asyncio
async def test_the_checking_lookups_write_no_diagnostics_entry_each_the_sync_entry_carries_the_totals(client, respx_mock):
    """Review 1.46 K4: `dns_lookup(..., audit=False)` writes nothing; the default still writes the entry of the diagnostics page."""
    from tests.test_diagnostics import _host, _url
    host_id = await _host(client, respx_mock, "fw-k4")
    respx_mock.post(_url("/diagnostics/dns_diagnostics/set")).mock(return_value=httpx.Response(200, json={"result": "ok", "response": {"A": {"answers": ["x. 0 IN A 192.0.2.1"]}}}))
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))

    async def entries():
        async with SessionLocal() as db:
            from app.models.audit import AuditEvent
            return list((await db.scalars(select(AuditEvent).where(AuditEvent.action == "diag.dns"))).all())

    await REAL_DNS_LOOKUP(host, "x.example.com", "127.0.0.1", audit=False)
    assert await entries() == []
    await REAL_DNS_LOOKUP(host, "x.example.com", "127.0.0.1")
    assert len(await entries()) == 1


@pytest.mark.asyncio
async def test_the_effect_check_asks_without_a_diagnostics_entry_per_attempt(monkeypatch):
    """Review 1.46 K4, the other half: the effect check itself must hand ``audit=False`` on (the test above shows what that flag does)."""
    seen = []

    async def lookup(host, name, server, audit=True):
        seen.append(audit)
        return {"records": {"A": {"answers": ["x. 0 IN A 192.0.2.1"]}}}

    monkeypatch.setattr(diagnostics_service, "dns_lookup", lookup)
    assert await svc.answered(OpnsenseHost(name="fw-k4b", base_url=B, api_key="k"), "x.example.com", "A", "192.0.2.1") is True
    assert seen == [False]


REAL_DRIFT_ROWS = svc._drift_rows      # the autouse fixture replaces it in every test


@pytest.mark.asyncio
async def test_the_state_of_the_comparison_is_read_from_the_database_before_the_time_limit_starts(monkeypatch):
    """Review 1.46 K5: a timeout must never cancel a query on the session of the request (it holds the policy lock): ``load_seen`` runs OUTSIDE ``wait_for`` and the result is
    handed on, so ``compute_cluster`` (the firewall reads) is the only thing that can be cut off."""
    order = []
    hosts = [OpnsenseHost(name="fw-a", base_url=A, api_key="k", cluster_name="c1"), OpnsenseHost(name="fw-b", base_url=B, api_key="k", cluster_name="c1")]

    async def load_seen(db, cluster):
        order.append(("load", cluster))
        return {("dns_hosts", "k"): "seen"}

    async def compute(hs, db, *, notes=None, old=None, persist=False):
        order.append(("compute", old))
        await asyncio.sleep(30)

    monkeypatch.setattr(svc.network_drift_service, "load_seen", load_seen)
    monkeypatch.setattr(svc.network_drift_service, "compute_cluster", compute)
    monkeypatch.setattr(svc, "DRIFT_SECONDS", 0.2)
    assert await REAL_DRIFT_ROWS(object(), hosts) is None, "cut off by the limit: no drift rows, never a failure"
    assert order == [("load", "c1"), ("compute", {("dns_hosts", "k"): "seen"})]


# ── H-fixes F-I1 (live test I): the last entries of the source are not removed from the partner ────────────────────────────────

LAST_HOST = {"category": "dhcp_hosts", "key": "i146b.example.com", "status": "sync_pending", "reason": "deleted_on_source", "present_on": ["fw-b"], "missing_from": ["fw-a"],
             "signatures": {"fw-b": "192.0.2.161|"}, "sync_receivers": ["fw-b"]}


@pytest.mark.asyncio
async def test_the_last_dnsmasq_host_of_the_source_is_announced_before_the_sync_and_named_in_the_result(client, respx_mock, facts):
    """OPNsense merges the section and removes nothing when the source has no `<hosts>` node left: the preview says so, and the result is not green and says what to do."""
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    calls = _firewall(respx_mock, path=DNSMASQ)
    facts["rows"], facts["after"], facts["source_empty"] = [LAST_HOST], [LAST_HOST], {"dhcp_hosts"}      # still there after the sync: it is not removed
    plan = (await _preview(client, a, item="dnsmasq")).json()
    warning = next(w for w in plan["warnings"] if w["code"] == "hasync_last_entries_stay")
    assert warning["params"] == {"what": "dhcp_hosts", "count": 1} and plan["can_execute"] is True
    assert "i146b" not in str(plan["warnings"]), "counts and the name of the area only, no key and no value"
    out = (await _execute(client, a, plan["token"], item="dnsmasq")).json()
    assert calls["restart"].call_count == 1 and out["status"] == "unverified" and out["verified"] is False
    assert out["mismatches"] == ["sync_not_arrived", "last_entries_on_partner"] and out["effect"]["left_on_partner"] == 1 and out["effect"]["arrived"] is False
    rows = await _audit(a)
    assert [r.status for r in rows] == ["started", "unverified"] and "last_entries_on_partner" in rows[1].message


@pytest.mark.asyncio
async def test_with_other_entries_left_on_the_source_there_is_no_such_hint(client, respx_mock, facts):
    """The sync does remove an entry when the source still has others (measured): a row that stays is a plain `not arrived`, with no claim about OPNsense."""
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    _firewall(respx_mock, path=DNSMASQ)
    facts["rows"], facts["after"] = [LAST_HOST], [LAST_HOST]      # ``source_empty`` stays empty
    plan = (await _preview(client, a, item="dnsmasq")).json()
    assert "hasync_last_entries_stay" not in _codes(plan, "warnings")
    out = (await _execute(client, a, plan["token"], item="dnsmasq")).json()
    assert out["mismatches"] == ["sync_not_arrived"] and out["effect"]["left_on_partner"] == 0


@pytest.mark.asyncio
async def test_a_last_entry_that_does_go_away_is_green_and_the_hint_does_not_stay(client, respx_mock, facts):
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    _firewall(respx_mock, path=DNSMASQ)
    facts["rows"], facts["after"], facts["source_empty"] = [LAST_HOST], [], {"dhcp_hosts"}
    plan = (await _preview(client, a, item="dnsmasq")).json()
    assert "hasync_last_entries_stay" in _codes(plan, "warnings")
    facts["source_empty"] = set()      # after the sync nothing is left on the partner
    out = (await _execute(client, a, plan["token"], item="dnsmasq")).json()
    assert out["status"] == "applied" and out["mismatches"] == [] and out["effect"]["left_on_partner"] == 0


@pytest.mark.asyncio
async def test_the_hint_is_only_for_the_areas_of_the_item_that_is_synced(client, respx_mock, facts):
    """Unbound hosts reach the partner when they are the last ones (measured): a source-empty note of the dnsmasq areas says nothing about the Unbound item."""
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = facts["after"] = [NEW_RECORD]
    facts["source_empty"] = {"dhcp_hosts"}
    plan = (await _preview(client, a, item="unbound")).json()
    assert "hasync_last_entries_stay" not in _codes(plan, "warnings")


@pytest.mark.asyncio
async def test_a_second_area_is_named_by_its_own_row_count(client, respx_mock, facts):
    a, _b = await _pair(client, respx_mock, _source(dnsforwarder=True))
    _firewall(respx_mock, path=DNSMASQ)
    ranges = [{"category": "dhcp_ranges", "key": f"lan|198.51.100.{n}|198.51.100.{n + 9}", "status": "sync_pending", "present_on": ["fw-b"], "missing_from": ["fw-a"]} for n in (10, 30)]
    facts["rows"], facts["source_empty"] = [LAST_HOST, *ranges], {"dhcp_hosts", "dhcp_ranges"}
    plan = (await _preview(client, a, item="dnsmasq")).json()
    assert sorted((w["params"]["what"], w["params"]["count"]) for w in plan["warnings"] if w["code"] == "hasync_last_entries_stay") == [("dhcp_hosts", 1), ("dhcp_ranges", 2)]


@pytest.mark.asyncio
async def test_a_sync_that_fails_silently_is_reported_as_the_firewall_says_it(client, respx_mock, facts):
    """OPNsense answers "error": nothing is claimed to have arrived, and the audit says it was rejected."""
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock, restart=httpx.Response(200, json={"status": "error", "message": "partner not reachable"}))
    _plan, resp = await _go(client, a)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "UPSTREAM_REJECTED"
    assert [r.status for r in await _audit(a)] == ["started", "rejected"] and facts["asked"] == []


@pytest.mark.asyncio
async def test_a_partner_that_cannot_be_reached_for_the_backup_stops_everything(client, respx_mock):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock, backup=False)
    _plan, resp = await _go(client, a)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BACKUP_FAILED" and not calls["restart"].called


@pytest.mark.asyncio
async def test_a_timeout_is_uncertain_and_never_repeated_for_unbound_too(client, respx_mock):
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    calls["restart"].mock(side_effect=httpx.ReadTimeout("slow"))
    _plan, resp = await _go(client, a)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN" and calls["restart"].call_count == 1
    assert [r.status for r in await _audit(a)] == ["started", "apply_uncertain"]


@pytest.mark.asyncio
async def test_the_receiver_cannot_trigger_the_sync(client, respx_mock):
    a, b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    token = (await _preview(client, b, item="unbound")).json()["token"]
    resp = await _execute(client, b, token, item="unbound")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED"
    assert "hasync_not_source" in resp.json()["detail"]["params"]["reasons"] and not calls["restart"].called and not calls["backup"].called


@pytest.mark.asyncio
async def test_an_open_maintenance_of_the_pair_stops_the_trigger(client, respx_mock):
    import uuid
    from datetime import datetime, timedelta, timezone

    from app.models.host_operation import HostOperation
    a, _b = await _unbound_pair(client, respx_mock)
    calls = _firewall(respx_mock)
    plan = (await _preview(client, a, item="unbound")).json()
    async with SessionLocal() as db:
        db.add(HostOperation(host_id=uuid.UUID(a), host_name="fw-a", actor="admin", action="reboot", status="submitted",
                             expires_at=datetime.now(timezone.utc) + timedelta(hours=1), fingerprint="x", snapshot={}))
        await db.commit()
    resp = await _execute(client, a, plan["token"], item="unbound")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "OPEN_HOST_MAINTENANCE_BLOCKS_DEPLOY"
    assert not calls["restart"].called and not calls["backup"].called


@pytest.mark.asyncio
async def test_the_route_is_still_the_gated_one_of_the_register(client, respx_mock):
    """Unbound and Dnsmasq are items of the same route: the same right, the same approval duty, the same entry of the register (no new route)."""
    from app.route_permissions import ROUTES
    from app.services import approval_registry
    rows = [r for r in ROUTES if "/ha-sync/" in r[1]]
    assert sorted((m, p, perm) for m, p, perm, _x in rows) == [("GET", "/api/hosts/{host_id}/ha-sync/role", "hosts.read"),      # RV30: reads who the source is, writes nothing
                                                              ("POST", "/api/hosts/{host_id}/ha-sync/restart", "hosts.operate"),
                                                              ("POST", "/api/hosts/{host_id}/ha-sync/restart/preview", "hosts.prepare")]
    assert approval_registry.BY_KEY["ha_sync.restart"].body >= {"item", "preview_token"}
    a, _b = await _unbound_pair(client, respx_mock)
    bad = await client.post(f"/api/hosts/{a}/ha-sync/restart", json={"item": "radvd", "preview_token": "0" * 64})
    assert bad.status_code == 422, "radvd is not written by OPNexus: no trigger for it"


# ── lookups, units ─────────────────────────────────────────────────────────────────────────────────────────────────────────

def _row(key, signature, category="dns_hosts"):
    return {"category": category, "key": key, "status": "sync_pending", "signatures": {"fw-a": signature}}


def test_the_names_asked_are_the_enabled_a_and_aaaa_records_of_the_source():
    rows = [_row("a.example.com|A", "192.0.2.1|1"), _row("v6.example.com|AAAA", "2001:db8::1|1"),
            _row("off.example.com|A", "192.0.2.2|0"), _row("*.example.com|A", "192.0.2.3|1"), _row("txt.example.com|TXT", "x|1"),
            _row("wrong.example.com|A", "2001:db8::2|1"), _row("bad.example.com|A", "not-an-address|1"),
            {"category": "dns_hosts", "key": "only-b.example.com|A", "status": "missing", "signatures": {"fw-b": "192.0.2.4|1"}},
            _row("x", "192.0.2.5", category="dns_forwards")]
    assert svc.lookup_targets(rows, "fw-a") == [("a.example.com", "A", "192.0.2.1"), ("v6.example.com", "AAAA", "2001:db8::1")]
    assert len(svc.lookup_targets([_row(f"h{i}.example.com|A", "192.0.2.1|1") for i in range(20)], "fw-a")) == svc.LOOKUP_NAMES


@pytest.mark.asyncio
async def test_a_lookup_that_answers_late_is_found_and_one_that_never_answers_is_none(monkeypatch):
    host = OpnsenseHost(name="fw-b", base_url=B, api_key="k")
    seen = {"n": 0}

    async def late(h, name, server, audit=True):
        seen["n"] += 1
        return {"name": name, "records": {"A": {"answers": ["x. 60 IN A 192.0.2.7"] if seen["n"] == 2 else []}}}

    monkeypatch.setattr(diagnostics_service, "dns_lookup", late)
    assert await svc.answered(host, "x.example.com", "A", "192.0.2.7") is True and seen["n"] == 2

    async def boom(h, name, server, audit=True):
        raise RuntimeError("no")

    monkeypatch.setattr(diagnostics_service, "dns_lookup", boom)
    assert await svc.answered(host, "x.example.com", "A", "192.0.2.7") is None

    async def error(h, name, server, audit=True):
        return {"name": name, "records": {}, "error": "no server"}

    monkeypatch.setattr(diagnostics_service, "dns_lookup", error)
    assert await svc.answered(host, "x.example.com", "A", "192.0.2.7") is None, "an error answer is no answer"


@pytest.mark.asyncio
async def test_the_lookups_run_side_by_side_and_not_one_after_the_other(monkeypatch):
    """Review 1.46 W2: the check of the effect holds the policy lock; four lookups of 0.2 s together take about 0.2 s, not 0.8 s."""
    hosts = [OpnsenseHost(name=f"fw-{i}", base_url=B, api_key="k") for i in range(4)]

    async def slow(h, name, server, audit=True):
        await asyncio.sleep(0.2)
        return {"name": name, "records": {"A": {"answers": ["x. 60 IN A 192.0.2.7"]}}}

    monkeypatch.setattr(diagnostics_service, "dns_lookup", slow)
    started = time.monotonic()
    got = await svc._ask_all([(h, "x.example.com", "A", "192.0.2.7") for h in hosts])
    assert got == [True, True, True, True] and time.monotonic() - started < 0.7


@pytest.mark.asyncio
async def test_the_lookups_share_one_budget_and_what_is_late_is_not_asked(monkeypatch):
    """Review 1.46 W2: a partner whose diagnostics hang must not hold the lock for minutes: after the budget the answer is "could not be asked" (None)."""
    hosts = [OpnsenseHost(name=f"fw-{i}", base_url=B, api_key="k") for i in range(2)]
    seen = {"n": 0}

    async def hangs(h, name, server, audit=True):
        seen["n"] += 1
        if h.name == "fw-1":
            await asyncio.sleep(30)
        return {"name": name, "records": {"A": {"answers": ["x. 60 IN A 192.0.2.7"]}}}

    monkeypatch.setattr(diagnostics_service, "dns_lookup", hangs)
    monkeypatch.setattr(svc, "LOOKUP_BUDGET", 0.3)
    started = time.monotonic()
    got = await svc._ask_all([(h, "x.example.com", "A", "192.0.2.7") for h in hosts])
    assert got == [True, None], "the finished lookup counts, the one that hangs is cut off"
    assert time.monotonic() - started < 3 and await svc._ask_all([]) == []


@pytest.mark.asyncio
async def test_a_slow_resolver_does_not_make_the_sync_wait_for_ever_and_does_not_fail_it(client, respx_mock, facts, monkeypatch):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    facts["rows"] = [NEW_RECORD]
    facts["after"] = []

    async def hangs(host, name, server, audit=True):
        await asyncio.sleep(30)

    monkeypatch.setattr(diagnostics_service, "dns_lookup", hangs)
    monkeypatch.setattr(svc, "LOOKUP_BUDGET", 0.2)
    started = time.monotonic()
    _plan, resp = await _go(client, a)
    out = resp.json()
    assert time.monotonic() - started < 10
    assert out["verified"] is True and out["effect"]["answers"][0]["answered"] is None and out["effect"]["arrived"] is True


@pytest.mark.asyncio
async def test_at_most_two_names_per_receiver_are_asked(client, respx_mock, facts):
    a, _b = await _unbound_pair(client, respx_mock)
    _firewall(respx_mock)
    names = [f"h{i}.example.com" for i in range(5)]
    facts["rows"] = [{**NEW_RECORD, "key": f"{n}|A"} for n in names]
    facts["after"] = []
    facts["answers"] = {n: [f"{n}. 3600 IN A 192.0.2.10"] for n in names}
    _plan, resp = await _go(client, a)
    assert resp.json()["verified"] is True and len(facts["asked"]) == svc.LOOKUP_NAMES == 2 and len(resp.json()["effect"]["answers"]) == 2


def test_item_for_kind_maps_the_changes_to_the_item_they_travel_with():
    assert svc.item_for_kind("dns_host") == "unbound" and svc.item_for_kind("dns_forward") == "unbound" and svc.item_for_kind("unbound_settings") == "unbound"
    assert svc.item_for_kind("dnsmasq_settings") == "dnsmasq" and svc.item_for_kind("dhcp_host") == "dnsmasq"
    assert svc.item_for_kind("kea_subnet") == "kea" and svc.item_for_kind("kea_reservation") == "kea"
    assert svc.item_for_kind("interface") is None and svc.item_for_kind("vip") is None


# ── the hint after a change ──────────────────────────────────────────────────────────────────────────────────────────────

async def _host(name):
    async with SessionLocal() as db:
        return await db.scalar(select(OpnsenseHost).where(OpnsenseHost.name == name))


@pytest.mark.asyncio
async def test_after_a_change_on_the_source_the_hint_names_the_item_and_the_partner(client, respx_mock):
    await _unbound_pair(client, respx_mock, kea=True)
    async with SessionLocal() as db:
        host = await _host("fw-a")
        assert await svc.after_change(db, host, ["dns_host"]) == [{"item": "unbound", "receivers": ["fw-b"]}]
        assert await svc.after_change(db, host, ["dns_host", "kea_subnet", "dns_forward"]) == [{"item": "kea", "receivers": ["fw-b"]}, {"item": "unbound", "receivers": ["fw-b"]}]
        assert await svc.after_change(db, host, ["interface"]) is None, "a kind that no sync item carries needs no hint"
        assert await svc.after_change(db, host, ["dnsmasq_settings"]) is None, "dnsmasq is not synced by this pair: nothing to say"


@pytest.mark.asyncio
async def test_after_a_change_on_the_receiver_or_without_a_partner_there_is_no_hint(client, respx_mock):
    await _unbound_pair(client, respx_mock)
    async with SessionLocal() as db:
        assert await svc.after_change(db, await _host("fw-b"), ["dns_host"]) is None, "the receiver is not the source: its changes are blocked anyway"
        lonely = OpnsenseHost(name="lonely", base_url="https://192.0.2.77", api_key="k")
        assert await svc.after_change(db, lonely, ["dns_host"]) is None


@pytest.mark.asyncio
async def test_a_hint_that_cannot_be_read_never_breaks_the_answer(client, respx_mock):
    await _unbound_pair(client, respx_mock)
    respx_mock.get(f"{A}/api/core/hasync/get").mock(return_value=httpx.Response(500, json={}))
    async with SessionLocal() as db:
        assert await svc.after_change(db, await _host("fw-a"), ["dns_host"]) is None


@pytest.mark.asyncio
async def test_the_change_route_carries_the_hint_in_its_answer(client, respx_mock, monkeypatch):
    a, _b = await _unbound_pair(client, respx_mock)
    from app.services import network_change_service

    async def done(*args, **kwargs):
        return {"status": "applied", "uuid": "u1", "verified": True, "mismatches": [], "backup_id": "b.xml", "live_check": None}

    monkeypatch.setattr(network_change_service, "execute", done)
    body = {"kind": "dns_host", "action": "add", "fields": {"hostname": "app", "domain": "example.com", "server": "192.0.2.10"}, "preview_token": "t" * 64, "acknowledge": True}
    out = (await client.post(f"/api/hosts/{a}/network/changes", json=body)).json()
    assert out["ha_sync"] == [{"item": "unbound", "receivers": ["fw-b"]}]
    body["kind"] = "interface"
    assert (await client.post(f"/api/hosts/{a}/network/changes", json=body)).json()["ha_sync"] is None
