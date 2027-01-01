"""Re-check of the review 4 fixes (REVIEW-6, 2026-12-28): D1 "Confirm" is not proof that an expired address left a firewall,
D2 only numbers and ranges prove a port harmless, D3 a block that can hit a VPN port is never kept without a click."""
import asyncio

import httpx
import pytest

from app.database import SessionLocal
from app.errors import ErrorCode
from app.models.governance import GovernanceSettings
from tests import test_blocklist as bl
from tests.test_blocklist import _no_wait  # noqa: F401
from tests.test_review3 import APPLY_URL, OTHER, SET_URL, _break, _one_firewall, _settings, _sweep
from tests.test_review4 import BLOCK, _codes, _pair, _rounds, _row, _rule_change


def _dies(request):
    raise asyncio.CancelledError()      # the backend stops here: nothing after this call runs


async def _interrupted_lift(client, respx_mock, url=SET_URL):
    """A lift during which the backend stops at the first call of ``url``; ``calls``: every call of it from then on."""
    fw, alias_id = await _one_firewall(client, respx_mock)
    await bl._make_due(bl.BAD)
    after = fw._write(None) if url == SET_URL else lambda request: httpx.Response(200, json={"status": "ok"})
    calls = []

    def stops_once(request):
        calls.append(request)
        if len(calls) == 1:
            _dies(request)
        return after(request)
    respx_mock.post(url).mock(side_effect=stops_once)
    with pytest.raises(asyncio.CancelledError):
        await bl._run_job()
    assert (await _row()).status == "pending"
    return fw, alias_id, calls


async def _end(fw):
    await _rounds()
    await _sweep()
    await _rounds()
    assert bl.BAD not in fw.writes[-1], fw.writes[-1]
    settings = await _settings()
    assert settings.expired == [] and settings.failures == {}


# ── D1: whoever clicks "Confirm" and whenever the backend stops ─────────────────────────────────────────────────────────

async def test_an_interrupted_lift_that_somebody_confirms(client, respx_mock):
    fw, alias_id, _calls = await _interrupted_lift(client, respx_mock)
    assert bl.BAD in fw.writes[-1]                                   # the write never arrived
    assert (await client.post(f"/api/aliases/{alias_id}/confirm")).status_code == 200
    assert (await _row()).status == "success"
    await _end(fw)
    assert fw.writes[-1] == OTHER and (await _row()).previous_payload is None


async def test_a_refused_rollout_after_such_a_confirm_keeps_the_address_in_mind(client, respx_mock):
    fw, alias_id, _calls = await _interrupted_lift(client, respx_mock)
    assert (await client.post(f"/api/aliases/{alias_id}/confirm")).status_code == 200
    await bl._block(client, "198.51.100.77", hours=None)
    _break(respx_mock, "refused")
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    assert (await _row()).status == "error" and bl.BAD in fw.writes[-1]
    fw.set = respx_mock.post(SET_URL).mock(side_effect=fw._write(None))
    await _end(fw)


async def test_a_lift_that_was_written_but_never_applied_is_applied(client, respx_mock):
    fw, alias_id, applies = await _interrupted_lift(client, respx_mock, url=APPLY_URL)
    assert bl.BAD not in fw.writes[-1]                               # in the configuration, not in the running filter
    assert (await client.post(f"/api/aliases/{alias_id}/confirm")).status_code == 200
    assert len(applies) == 1
    await _end(fw)
    assert len(applies) > 1


async def test_an_interrupted_rollout_of_a_person_that_somebody_confirms(client, respx_mock):
    """The job could not lift, a person rolls the list out, the backend stops before the write, somebody confirms."""
    fw, alias_id = await _one_firewall(client, respx_mock)
    _break(respx_mock, "http500")
    await bl._make_due(bl.BAD)
    await bl._run_job()
    respx_mock.post(SET_URL).mock(side_effect=_dies)
    with pytest.raises(BaseException):
        await client.post(f"/api/aliases/{alias_id}/deploy")
    row = await _row()
    assert row.status == "pending" and row.last_payload["content"] == OTHER and bl.BAD in fw.writes[-1]
    fw.set = respx_mock.post(SET_URL).mock(side_effect=fw._write(None))
    assert (await client.post(f"/api/aliases/{alias_id}/confirm")).status_code == 200
    await _end(fw)


async def test_a_lift_the_job_has_read_back_is_not_written_again(client, respx_mock):
    fw, _alias_id = await _one_firewall(client, respx_mock)
    await bl._make_due(bl.BAD)
    await bl._run_job()
    row = await _row()
    assert row.status == "success" and row.previous_payload is None and (await _settings()).expired == []
    writes = len(fw.writes)
    await _rounds()
    assert len(fw.writes) == writes


# ── D2: a name proves nothing ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("word", ["HTTP", "WWW", "DNS", "rdp", "smtp", "domain", "25,HTTP", "30-20"])
def test_only_numbers_prove_a_port_harmless(word):
    assert _codes({"op": "add", "rule": {**BLOCK, "destination_port": word}}) == ["management_port"]


async def test_a_port_alias_named_like_a_service_gets_no_auto_keep(client, respx_mock):
    r = await client.post("/api/aliases", json={"name": "HTTP", "type": "port", "content": "80\n443", "description": "web", "host_ids": []})
    assert r.status_code in (200, 201), r.text
    await _refused(client, respx_mock, destination_port="HTTP")


# ── D3: the VPN an administrator comes through ──────────────────────────────────────────────────────────────────────────

async def _refused(client, respx_mock, **fields):
    h1, h2 = await _pair(respx_mock)
    steps = [{"level": "basic", "host_id": str(h.id), "window_seconds": 120, "change": _rule_change(**fields)} for h in (h1, h2)]
    r = await client.post("/api/guarded-change/rollouts", json={"steps": steps, "auto_keep": True})
    assert r.status_code == 422 and r.json()["detail"]["code"] == ErrorCode.GUARDED_CHANGE_AUTO_KEEP_MANAGEMENT, r.text


@pytest.mark.parametrize("fields", [
    {"destination_port": "500"}, {"destination_port": "4500"}, {"destination_port": "1194"}, {"destination_port": "51820"},
    {"destination_port": ""}, {"destination_port": "1000-2000"}, {"destination_port": "openvpn"},
    {"protocol": "TCP/UDP", "destination_port": "51820"},
])
def test_a_block_that_can_hit_a_vpn_port(fields):
    assert _codes({"op": "add", "rule": {**BLOCK, "protocol": "UDP", **fields}}) == ["management_port"]


@pytest.mark.parametrize("fields", [
    {"destination_port": "53"}, {"destination_port": "123,5060"}, {"destination_port": "51820", "protocol": "TCP"},
    {"destination_port": "51820", "direction": "out"}, {"destination_port": "51820", "action": "pass"},
])
def test_a_udp_rule_beside_the_vpn_ports(fields):
    assert _codes({"op": "add", "rule": {**BLOCK, "protocol": "UDP", **fields}}) == []


@pytest.mark.parametrize("protocol", ["UDP", "TCP/UDP"])
def test_a_moved_vpn_port_of_the_settings_counts_for_udp(protocol):
    change = {"op": "add", "rule": {**BLOCK, "protocol": protocol, "destination_port": "1195"}}
    assert _codes(change) == [] and _codes(change, ports=[1195]) == ["management_port"]


def test_taking_the_rule_that_lets_the_vpn_in_away_is_not_harmless():
    u = "11111111-2222-3333-4444-555555555555"
    vpn = {**BLOCK, "action": "pass", "protocol": "UDP", "destination_port": "51820"}
    assert _codes({"op": "delete", "uuid": u}, deployed={u: vpn}) == ["management_port"]


@pytest.mark.parametrize("port", ["51820", ""])
async def test_the_server_refuses_auto_keep_for_a_block_on_the_vpn(client, respx_mock, port):
    await _refused(client, respx_mock, protocol="UDP", destination_port=port, interface="wan")


async def test_the_server_refuses_auto_keep_for_a_moved_vpn_port(client, respx_mock):
    async with SessionLocal() as db:
        db.add(GovernanceSettings(id=1, operators_may_deploy=True, cleanup_management_ports=[1195]))
        await db.commit()
    await _refused(client, respx_mock, protocol="UDP", destination_port="1195", interface="wan")
