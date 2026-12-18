"""1.45 K2: a settings object as the LAST row of a batch change, saving without applying (`defer_apply`), the apply of a saved batch, and what the HA
assistant needs on top (the peers its own batch adds are what the HA switch row is judged against; the way back of such a batch).

Validation is a pure function; the rest runs through the small stateful firewall of tests/network_batch_support.py with ``settings=True`` (the three settings
objects kept as dotted paths). The protection of the Kea settings and of the HA is the real code (`kea_settings_guard`, `kea_ha_guard`); only the reads that
go to other firewalls are replaced. Every address and name is an example (192.0.2.x, 198.51.100.x).
"""
import pytest

from app.schemas.dhcp import DhcpServices, DhcpServiceState
from app.services import dhcp_service, ha_sync_service, isc_source, kea_ha_guard, network_batch_service as svc, network_kinds_dhcp
from tests.network_batch_support import FakeFirewall
from tests.test_network import _host, _mock
from tests.test_network_batch import _codes, _events, _plan, _run, change, dns, reservation, subnet
from tests.test_network_changes import MGMT, _unbound_status, opnexus_seen  # noqa: F401 - the fixture is used implicitly

KEA = {"general.enabled": "0", "general.interfaces": "", "general.valid_lifetime": "4000", "general.fwrules": "1", "general.manual_config": "0",
       "ha.enabled": "0", "ha.this_server_name": "", "ha.max_unacked_clients": "2"}
HA = "ha.enabled"


def kea_on(interfaces: str = "lan", **extra) -> dict:
    return {"kind": "kea_settings", "action": "set", "fields": {"general.enabled": "1", "general.interfaces": interfaces, **extra}}


def peer(name: str, role: str, host: str, port: int = 8001) -> dict:
    return {"kind": "kea_peer", "action": "add", "fields": {"name": name, "role": role, "url": f"http://{host}:{port}/"}}


PEER_A, PEER_B = peer("fw-a", "primary", "192.0.2.2"), peer("fw-b", "standby", "192.0.2.3")
HA_ON = {"kind": "kea_settings", "action": "set", "fields": {HA: "1"}}


@pytest.fixture(autouse=True)
def no_throttle(monkeypatch):
    monkeypatch.setattr(svc, "PREVIEW_INTERVAL", 0)
    monkeypatch.setattr(svc, "MISMATCH_INTERVAL", 0)
    monkeypatch.setattr(network_kinds_dhcp, "RECHECK_SECONDS", 0)
    svc._display_cache.clear()
    svc._mismatch_at.clear()


@pytest.fixture
def world(monkeypatch):
    """What the other DHCP services say (``state["isc"]``: ISC runs) and the reads of the HA guard that go to other firewalls."""
    state = {"isc": False, "peers": [], "ha_on": False}

    async def detect(host, *, fresh=False):
        off = DhcpServiceState(installed=False, enabled=False, running=False, interfaces=[])
        isc = DhcpServiceState(installed=True, enabled=state["isc"], running=state["isc"], interfaces=[])
        return DhcpServices(backend="none", dnsmasq=off, kea=DhcpServiceState(installed=True, enabled=False, running=False, interfaces=[]), isc=isc)

    async def live(host, **kw):
        return None, "unavailable"

    async def peers(host):
        return list(state["peers"])

    async def name(host):
        return "fw-a"

    async def ha_now(host):
        return state["ha_on"]

    async def partners(db, host):
        return []

    async def role(db, host, item):
        return ha_sync_service.SyncRole("none")

    async def ctrl(host):
        return {"port": None, "enabled": None}

    async def firmware(host):
        return "26.7.10"

    monkeypatch.setattr(dhcp_service, "detect", detect)
    monkeypatch.setattr(isc_source, "live", live)
    monkeypatch.setattr(kea_ha_guard, "_peers", peers)
    monkeypatch.setattr(kea_ha_guard, "_node_name", name)
    monkeypatch.setattr(kea_ha_guard, "_ha_now", ha_now)
    monkeypatch.setattr(kea_ha_guard, "_partners", partners)
    monkeypatch.setattr(kea_ha_guard, "_ctrl_agent", ctrl)
    monkeypatch.setattr(kea_ha_guard, "_firmware", firmware)
    monkeypatch.setattr(ha_sync_service, "sync_role", role)
    return state


async def _env(client, respx_mock, name):
    host_id = await _host(client, respx_mock, base=MGMT, name=name)
    fw = FakeFirewall(respx_mock, MGMT, settings=True)
    fw.settings["kea_settings"].update(KEA)
    _mock(respx_mock, base=MGMT)
    _unbound_status(respx_mock, MGMT)
    return host_id, fw


async def _go(client, host_id, items, **extra):
    """Preview and execute with every risk confirmed; (preview, response)."""
    plan = await _plan(client, host_id, items, **extra)
    assert plan["can_execute"], plan["blocks"]
    risks = sorted({g["code"] for g in plan["risks"]})
    return plan, await _run(client, host_id, items, plan["token"], ack=bool(risks), risks=risks or None, **extra)


def _invalid(*items, **request) -> dict:
    from app.schemas.network_batch import NetworkBatchItem, NetworkBatchRequest
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as caught:
        svc.validate_request(NetworkBatchRequest(items=[NetworkBatchItem(**i) for i in items], **request))
    assert caught.value.status_code == 422 and caught.value.detail["code"] == "NETWORK_BATCH_INVALID"
    return caught.value.detail["params"]


def _valid(*items, **request) -> None:
    from app.schemas.network_batch import NetworkBatchItem, NetworkBatchRequest
    svc.validate_request(NetworkBatchRequest(items=[NetworkBatchItem(**i) for i in items], **request))


# ── validation: what needs no read from the firewall ────────────────────────────────────────────────────────────────────────────

def test_a_settings_row_is_allowed_as_the_last_row_and_one_per_kind():
    _valid(subnet(), kea_on())
    _valid(subnet(), kea_on(), {"kind": "dnsmasq_settings", "action": "set", "fields": {"domain_needed": "0"}})
    _valid(kea_on())          # a batch of one settings row is a change like any other


def test_a_settings_row_twice_is_refused():
    assert _invalid(subnet(), kea_on(), kea_on("opt1")) == {"reason": "settings_twice", "index": 2, "other": 1, "kind": "kea_settings"}


def test_a_settings_row_before_a_table_row_is_refused():
    assert _invalid(kea_on(), subnet()) == {"reason": "settings_not_last", "index": 1, "other": 0}
    assert _invalid(subnet(), kea_on(), dns(1))["reason"] == "settings_not_last"


@pytest.mark.parametrize("item,reason", [
    ({"kind": "kea_settings", "action": "add", "fields": {"general.enabled": "1"}}, "settings_action"),
    ({"kind": "kea_settings", "action": "del", "uuid": "ffffffff-0000-4000-8000-000000000001", "fields": {}}, "settings_action"),
    ({"kind": "kea_settings", "action": "set", "uuid": "ffffffff-0000-4000-8000-000000000001", "fields": {"general.enabled": "1"}}, "settings_uuid"),
    ({"kind": "kea_settings", "action": "set", "fields": {"general.interfaces": "$ref:0"}}, "settings_ref"),
    ({"kind": "kea_settings", "action": "set", "fields": {"general.interfaces": " $ref:0"}}, "settings_ref"),
])
def test_a_settings_row_has_no_uuid_only_set_and_no_reference(item, reason):
    assert _invalid(subnet(), item)["reason"] == reason


def test_no_table_row_can_point_to_a_settings_row():
    # a settings row is the last one, so a row that points to it would have to stand after it: that is the order rule, and a backward reference to a `set` is none
    assert _invalid(kea_on(), reservation(0))["reason"] == "settings_not_last"
    assert _invalid(subnet(), kea_on(), reservation(1))["reason"] == "settings_not_last"


def test_other_kinds_stay_refused():
    assert _invalid({"kind": "vlan", "action": "set", "fields": {}})["reason"] == "kind_not_allowed"
    assert _invalid({"kind": "dns_dnsbl", "action": "set", "fields": {}})["reason"] == "kind_not_allowed"


def test_saving_without_applying_is_for_kea_rows_only():
    _valid(subnet(), kea_on(), defer_apply=True)
    _valid(PEER_A, PEER_B, HA_ON, defer_apply=True)
    assert _invalid(subnet(), dns(1), defer_apply=True) == {"reason": "defer_kea_only", "index": 1, "kind": "dns_host"}
    assert _invalid({"kind": "unbound_settings", "action": "set", "fields": {"general.dnssec": "1"}}, defer_apply=True)["reason"] == "defer_kea_only"
    assert _invalid({"kind": "vlan", "action": "add", "fields": {}}, defer_apply=True)["reason"] == "kind_not_allowed"      # an unknown kind keeps its own reason


# ── a settings row in the preview: the protection of the single change judges the row ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_row_that_switches_kea_on_is_judged_by_the_protection_of_the_settings_not_passed_over(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k201")
    world["isc"] = True                  # ISC runs: Kea would start without a socket
    plan = await _plan(client, host_id, [subnet(), kea_on()])
    assert plan["can_execute"] is False and "kea_blocked_by_isc" in _codes(plan["blocks"])
    assert [g for g in plan["blocks"] if g["code"] == "kea_blocked_by_isc"][0]["rows"] == [1], "the block is in the settings row, not in the subnet"
    assert fw.writes == [] and fw.settings_writes == []
    world["isc"] = False
    plan = await _plan(client, host_id, [subnet(), kea_on()])
    assert plan["can_execute"] is True and plan["blocks"] == []
    assert [r["kind"] for r in plan["rows"]] == ["kea_subnet", "kea_settings"] and plan["rows"][1]["verdict"] == "change"
    assert {c["field"] for c in plan["rows"][1]["changes"]} == {"general.enabled", "general.interfaces"}
    assert plan["services"] == ["kea"] and plan["deferred"] is False


# ── execute: the order, one backup, one apply ───────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_subnet_and_switch_are_one_batch_the_table_row_first_one_backup_one_apply(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k202")
    _plan_, resp = await _go(client, host_id, [subnet(), kea_on()])
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "applied" and body["apply"] == {"kea": "ok"} and body["verified"] is True
    assert [w[:2] for w in fw.writes] == [("add", "kea_subnet")] and [k for k, _ in fw.settings_writes] == ["kea_settings"]
    assert fw.settings_writes[0][1] == {"general.enabled": "1", "general.interfaces": "lan"}
    assert fw.backups == 1 and fw.reconfigured == ["kea"], "the switch is written after the subnet and Kea is reconfigured once, at the end"
    assert fw.settings["kea_settings"]["general.valid_lifetime"] == "4000", "only the paths of the row are sent"
    batch = await _events(host_id)
    assert [e.status for e in batch] == ["started", "applied"] and batch[0].details["kinds"] == {"kea_subnet.add": 1, "kea_settings.set": 1}
    rows = [e for e in await _events(host_id, "network") if e.details.get("batch_id")]
    settings_row = [e for e in rows if e.action == "kea_settings.set"][-1]
    assert settings_row.entity_id is None and settings_row.status == "applied"
    assert settings_row.details["before"]["general.enabled"] == "0" and settings_row.details["after"] == {"general.enabled": "1", "general.interfaces": "lan"}


@pytest.mark.asyncio
async def test_a_settings_row_that_the_firewall_refuses_takes_the_rows_before_it_back(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k203")
    fw.settings_hooks.append(lambda f, kind, flat: __import__("httpx").Response(200, json={"result": "failed", "validations": {"general.interfaces": "refused in the test"}}))
    _plan_, resp = await _go(client, host_id, [subnet(), kea_on()])
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK", resp.text
    assert fw.state["kea_subnet"] == {} and fw.reconfigured == [], "the subnet is gone again and nothing was applied"
    assert fw.settings["kea_settings"]["general.enabled"] == "0"


@pytest.mark.asyncio
async def test_a_settings_row_written_before_a_later_failure_is_set_back_to_its_old_values(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k204")
    fw.settings["unbound_settings"].update({"general.dnssec": "1"})
    fw.settings_hooks.append(lambda f, kind, flat: __import__("httpx").Response(200, json={"result": "failed", "validations": {"x": "refused"}}) if kind == "unbound_settings" else None)
    items = [subnet(), kea_on(), {"kind": "unbound_settings", "action": "set", "fields": {"general.dnssec": "0"}}]
    plan = await _plan(client, host_id, items)
    risks = sorted({g["code"] for g in plan["risks"]})
    resp = await _run(client, host_id, items, plan["token"], ack=bool(risks), risks=risks or None)
    assert resp.status_code == 502 and resp.json()["detail"]["code"] == "NETWORK_BATCH_ROLLED_BACK", resp.text
    assert fw.settings["kea_settings"]["general.enabled"] == "0" and fw.settings["kea_settings"]["general.interfaces"] == "", "the Kea row is set back by a write"
    assert [k for k, _ in fw.settings_writes] == ["kea_settings", "unbound_settings", "kea_settings"]
    assert fw.state["kea_subnet"] == {} and fw.reconfigured == []


# ── the way back of a batch that ended with a settings row ──────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_such_a_batch_is_taken_back_with_the_settings_row_last(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k205")
    _plan_, resp = await _go(client, host_id, [subnet(), kea_on()])
    assert resp.status_code == 200, resp.text
    entry = [e for e in await _events(host_id) if e.status == "applied"][-1]
    undo = await client.get(f"/api/hosts/{host_id}/network/undo/{entry.id}")
    assert undo.status_code == 200, undo.text
    items = undo.json()["items"]
    assert [(i["kind"], i["action"]) for i in items] == [("kea_subnet", "del"), ("kea_settings", "set")], "the counter-batch is valid: the settings row is last"
    assert items[1]["fields"] == {"general.enabled": "0", "general.interfaces": ""}
    plan = await _plan(client, host_id, items, source="undo")
    assert plan["can_execute"], plan["blocks"]
    risks = sorted({g["code"] for g in plan["risks"]})
    back = await _run(client, host_id, items, plan["token"], ack=bool(risks), risks=risks or None, source="undo", undo_of=str(entry.id))
    assert back.status_code == 200, back.text
    assert fw.state["kea_subnet"] == {} and fw.settings["kea_settings"]["general.enabled"] == "0"


# ── saving without applying, and the apply of a saved batch ─────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_deferred_batch_is_saved_not_applied_and_the_apply_is_a_call_of_its_own(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k206")
    plan, resp = await _go(client, host_id, [subnet(), kea_on()], defer_apply=True)
    assert plan["deferred"] is True and resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "saved" and body["apply"] == {"kea": "deferred"} and body["verified"] is True
    assert fw.reconfigured == [] and len(fw.writes) == 1 and len(fw.settings_writes) == 1, "written, not applied"
    events = await _events(host_id)
    assert [e.status for e in events] == ["started", "saved"] and events[1].details["deferred"] is True
    # a saved batch cannot be taken back (it is not live) until it is applied
    entry = events[1]
    refused = await client.get(f"/api/hosts/{host_id}/network/undo/{entry.id}")
    assert refused.status_code == 409 and refused.json()["detail"]["params"]["reason"] == "not_applied"
    applied = await client.post(f"/api/hosts/{host_id}/network/batches/{body['batch_id']}/apply")
    assert applied.status_code == 200, applied.text
    assert applied.json()["status"] == "applied" and applied.json()["apply"] == {"kea": "ok"} and fw.reconfigured == ["kea"]
    events = await _events(host_id)
    assert [e.status for e in events] == ["started", "saved", "applied"] and events[2].details["applied_after_save"] is True
    rows = [e for e in await _events(host_id, "network") if e.details.get("batch_id") == body["batch_id"]]
    assert [e.status for e in rows if e.action == "kea_settings.set"][-2:] == ["saved", "applied"]
    # now the batch is a finished one: it can be taken back, and a second apply is refused
    undo = await client.get(f"/api/hosts/{host_id}/network/undo/{events[2].id}")
    assert undo.status_code == 200, undo.text
    again = await client.post(f"/api/hosts/{host_id}/network/batches/{body['batch_id']}/apply")
    assert again.status_code == 409 and again.json()["detail"]["params"] == {"reason": "already_applied"}
    assert fw.reconfigured == ["kea"], "the second call applied nothing"


@pytest.mark.asyncio
async def test_the_apply_refuses_what_is_not_a_saved_batch_of_this_firewall(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k207")
    other = await _host(client, respx_mock, base="https://fw-k207b.example.test", name="fw-k207b")
    plan, resp = await _go(client, host_id, [subnet(), kea_on()])          # applied at once: nothing to apply later
    batch_id = resp.json()["batch_id"]
    answer = await client.post(f"/api/hosts/{host_id}/network/batches/{batch_id}/apply")
    assert answer.status_code == 409 and answer.json()["detail"]["params"] == {"reason": "already_applied"}
    unknown = await client.post(f"/api/hosts/{host_id}/network/batches/00000000-0000-4000-8000-0000000000aa/apply")
    assert unknown.status_code == 409 and unknown.json()["detail"]["params"] == {"reason": "not_found"}
    elsewhere = await client.post(f"/api/hosts/{other}/network/batches/{batch_id}/apply")
    assert elsewhere.status_code == 409 and elsewhere.json()["detail"]["params"] == {"reason": "not_found"}, "a batch of another firewall is not found"
    assert fw.reconfigured == ["kea"]


@pytest.mark.asyncio
async def test_a_saved_batch_whose_kea_does_not_come_up_is_apply_uncertain_and_says_so(client, respx_mock, world, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-k208")
    _plan_, resp = await _go(client, host_id, [subnet(), kea_on()], defer_apply=True)
    batch_id = resp.json()["batch_id"]
    fw.status["kea"] = "stopped"

    async def detect(host, *, fresh=False):
        on = DhcpServiceState(installed=True, enabled=True, running=False, interfaces=[])
        off = DhcpServiceState(installed=False, enabled=False, running=False, interfaces=[])
        return DhcpServices(backend="kea", dnsmasq=off, kea=on, isc=off)

    monkeypatch.setattr(dhcp_service, "detect", detect)
    answer = await client.post(f"/api/hosts/{host_id}/network/batches/{batch_id}/apply")
    assert answer.status_code == 502 and answer.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN", answer.text
    assert answer.json()["detail"]["params"]["result"]["apply"] == {"kea": "not_running"}
    assert [e.status for e in await _events(host_id)] == ["started", "saved", "apply_uncertain"]


@pytest.mark.asyncio
async def test_a_saved_batch_that_nobody_applied_is_unfinished_after_an_hour(client, respx_mock, world, monkeypatch):
    host_id, fw = await _env(client, respx_mock, "fw-k209")
    _plan_, resp = await _go(client, host_id, [subnet(), kea_on()], defer_apply=True)
    assert resp.status_code == 200
    again = await _plan(client, host_id, [dns(1)])
    assert "network_batch_unfinished" not in _codes(again["risks"]), "a fresh save is waiting for its apply, that is the way it is used"
    monkeypatch.setattr(svc, "SAVED_PENDING_S", -1)
    late = await _plan(client, host_id, [dns(1)])
    assert "network_batch_unfinished" in _codes(late["risks"])


@pytest.mark.asyncio
async def test_a_saved_batch_that_a_later_apply_put_live_does_not_warn_any_more(client, respx_mock, world, monkeypatch):
    """1.46: the warning and the HA card ask the same criterion; a saved batch overtaken by a later Kea apply is live, not "unfinished"."""
    host_id, fw = await _env(client, respx_mock, "fw-k209b")
    await _go(client, host_id, [PEER_A, PEER_B, HA_ON], defer_apply=True)
    monkeypatch.setattr(svc, "SAVED_PENDING_S", -1)
    assert "network_batch_unfinished" in _codes((await _plan(client, host_id, [dns(1)]))["risks"]), "still pending: warns"
    world["ha_on"] = True
    await _go(client, host_id, [subnet()])          # an ordinary batch that reconfigures Kea applies the whole section
    assert await _pending(host_id) is None
    assert "network_batch_unfinished" not in _codes((await _plan(client, host_id, [dns(1)]))["risks"]), "the card does not know it any more, so the preview must not warn"


# ── the HA assistant: the peers its own batch adds ──────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_ha_switch_is_judged_against_the_peers_the_same_batch_adds(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k210")
    plan = await _plan(client, host_id, [PEER_A, PEER_B, HA_ON])
    assert plan["blocks"] == [] and plan["can_execute"] is True, plan["blocks"]
    assert "kea_ha_dhcp_gap" in _codes(plan["risks"]), "the gap in DHCP is announced"
    # one peer only: the pair is not complete and HA would wait for a partner that is never there
    one = await _plan(client, host_id, [PEER_A, HA_ON])
    assert _codes(one["blocks"]) == ["kea_ha_peers_invalid"] and one["blocks"][0]["rows"] == [1]
    # a node name that is no peer name: Kea does not start
    wrong = await _plan(client, host_id, [peer("fw-x", "primary", "192.0.2.2"), peer("fw-y", "standby", "192.0.2.3"), HA_ON])
    assert _codes(wrong["blocks"]) == ["kea_ha_name_not_in_peers"]
    # the same switch without the peers in the batch is judged against the firewall's own (empty) list
    alone = await _plan(client, host_id, [HA_ON])
    assert "kea_ha_peers_invalid" in _codes(alone["blocks"])


@pytest.mark.asyncio
async def test_the_whole_assistant_batch_is_saved_without_apply_and_the_apply_makes_it_live(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k211")
    items = [PEER_A, PEER_B, HA_ON]
    _plan_, resp = await _go(client, host_id, items, defer_apply=True, label="HA setup")
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "saved" and fw.reconfigured == []
    assert [w[1] for w in fw.writes] == ["kea_peer", "kea_peer"] and fw.settings["kea_settings"][HA] == "1"
    applied = await client.post(f"/api/hosts/{host_id}/network/batches/{resp.json()['batch_id']}/apply")
    assert applied.status_code == 200 and fw.reconfigured == ["kea"]


@pytest.mark.asyncio
async def test_two_peers_with_one_name_or_one_address_are_a_block_of_the_batch(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k212")
    twice = await _plan(client, host_id, [PEER_A, peer("fw-a", "standby", "192.0.2.3")])
    assert _codes(twice["blocks"]) == ["batch_duplicate_peer"] and twice["blocks"][0]["params"]["field"] == "name" and twice["blocks"][0]["rows"] == [0, 1]
    same_url = await _plan(client, host_id, [PEER_A, peer("fw-b", "standby", "192.0.2.2")])
    assert _codes(same_url["blocks"]) == ["batch_duplicate_peer"] and same_url["blocks"][0]["params"]["field"] == "url"
    assert (await _plan(client, host_id, [PEER_A, PEER_B]))["blocks"] == []


@pytest.mark.asyncio
async def test_peers_go_with_the_switch_that_turns_ha_off_in_the_same_batch_and_not_without_it(client, respx_mock, world):
    """The way back of the assistant: the batch is applied as a whole, so peers may be deleted when the same batch ends with HA off."""
    host_id, fw = await _env(client, respx_mock, "fw-k213")
    fw.seed("kea_peer", "11111111-0000-4000-8000-000000000001", name="fw-a", role="primary", url="http://192.0.2.2:8001/")
    fw.seed("kea_peer", "11111111-0000-4000-8000-000000000002", name="fw-b", role="standby", url="http://192.0.2.3:8001/")
    fw.settings["kea_settings"][HA] = "1"
    world["ha_on"] = True
    world["peers"] = [{"uuid": "11111111-0000-4000-8000-000000000001", "name": "fw-a", "role": "primary", "url_host": "192.0.2.2", "port": 8001},
                      {"uuid": "11111111-0000-4000-8000-000000000002", "name": "fw-b", "role": "standby", "url_host": "192.0.2.3", "port": 8001}]
    dels = [change("kea_peer", "del", "11111111-0000-4000-8000-000000000001"), change("kea_peer", "del", "11111111-0000-4000-8000-000000000002")]
    without = await _plan(client, host_id, dels)
    assert _codes(without["blocks"]) == ["kea_ha_delete_peer_while_on"], "HA stays on: a peer cannot go"
    with_off = await _plan(client, host_id, [*dels, {"kind": "kea_settings", "action": "set", "fields": {HA: "0"}}])
    assert with_off["blocks"] == [] and with_off["can_execute"] is True


# ── 1.45 rc2 (F-A): a batch that was saved and not applied is told to the HA card ────────────────────────────────────────────────────

async def _pending(host_id):
    import uuid as _uuid
    from app.database import SessionLocal
    from app.models.host import OpnsenseHost
    async with SessionLocal() as db:
        return await svc.saved_pending(db, await db.get(OpnsenseHost, _uuid.UUID(host_id)))


@pytest.mark.asyncio
async def test_a_saved_batch_is_pending_until_it_is_applied(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k230")
    assert await _pending(host_id) is None
    _plan_, resp = await _go(client, host_id, [PEER_A, PEER_B, HA_ON], defer_apply=True, label="HA setup")
    pending = await _pending(host_id)
    assert resp.json()["status"] == "saved" and pending and pending["batch_id"] == resp.json()["batch_id"] and pending["label"] == "HA setup"
    applied = await client.post(f"/api/hosts/{host_id}/network/batches/{pending['batch_id']}/apply")
    assert applied.status_code == 200
    assert await _pending(host_id) is None, "applied: nothing is pending any more"


@pytest.mark.asyncio
async def test_a_later_apply_of_kea_puts_the_saved_rows_live_so_nothing_is_pending(client, respx_mock, world):
    host_id, fw = await _env(client, respx_mock, "fw-k231")
    await _go(client, host_id, [PEER_A, PEER_B, HA_ON], defer_apply=True)
    assert await _pending(host_id) is not None
    world["ha_on"] = True
    await _go(client, host_id, [subnet()])          # an ordinary batch that reconfigures Kea applies the whole section
    assert await _pending(host_id) is None


@pytest.mark.asyncio
async def test_the_ha_card_answer_carries_the_saved_batch(client, respx_mock, world, monkeypatch):
    from app.schemas.dhcp import KeaHa
    from app.services import kea_ha_service

    async def read_cached(host, **kw):          # the card's own read of the firewall has its tests; here only the saved batch matters
        return kea_ha_service.KeaHaRead("ok", KeaHa(enabled=True, this_server_name_effective="fw-a", explicit_name=False))
    monkeypatch.setattr(kea_ha_service, "read_cached", read_cached)
    host_id, fw = await _env(client, respx_mock, "fw-k232")
    first = await client.get(f"/api/hosts/{host_id}/dhcp/ha")
    assert first.status_code == 200 and first.json()["saved_batch"] is None
    await _go(client, host_id, [PEER_A, PEER_B, HA_ON], defer_apply=True, label="HA setup")
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha")).json()
    assert body["saved_batch"]["label"] == "HA setup" and body["saved_batch"]["batch_id"] and body["saved_batch"]["saved_at"]


@pytest.mark.asyncio
async def test_the_cluster_answer_carries_the_saved_batch_of_each_node(client, respx_mock, world, monkeypatch):
    """1.46: the state card in the cluster row is marked "not current" for a node with a saved, not applied setup."""
    import uuid as _uuid
    from app.database import SessionLocal
    from app.models.host import OpnsenseHost
    from app.schemas.dhcp import KeaHa
    from app.services import kea_ha_cluster, kea_ha_service

    async def read(host, **kw):
        return kea_ha_service.KeaHaRead("ok", KeaHa(enabled=True, this_server_name_effective="fw-a", explicit_name=False))
    monkeypatch.setattr(kea_ha_service, "read", read)
    host_id, fw = await _env(client, respx_mock, "fw-k233")

    async def nodes():
        async with SessionLocal() as db:
            host = await db.get(OpnsenseHost, _uuid.UUID(host_id))
            return (await kea_ha_cluster.compare(db, "c", [host])).nodes
    assert [n.saved_batch for n in await nodes()] == [None]
    await _go(client, host_id, [PEER_A, PEER_B, HA_ON], defer_apply=True, label="HA setup")
    (node,) = await nodes()
    assert node.saved_batch is not None and node.saved_batch.label == "HA setup"
