"""1.47 UI acceptance U2, backend part: a second undo is refused (the way back goes one step), the read-only IDS calls do not hold the policy lock (the review dialog
waited for the live check), user rule addresses and watch check addresses are validated when the draft is saved, the fields of a change row are pinned (the web
interface needs a text for each), and the partner of an HA source in the same roll-out is told about the next sync."""
import copy
from types import SimpleNamespace

import pytest
from sqlalchemy import select, text as sql

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.ids_profile import IdsProfile
from app.services import ha_sync_service, ids_profile_checked, ids_profile_deploy_service as deploy, ids_profile_service
from tests.test_ids_deploy import expire, pass_the_check, picture, roll_out, row, settle, sweep, undo, world
from tests.test_ids_profiles import BASE, _profile


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    async def none_down(host):
        return []
    monkeypatch.setattr(deploy, "_gateways_down", none_down)


# ── B2: Undo goes one step back, a second one is refused ─────────────────────────────────────────────────────────────────────────

async def _second_state(client, host, profile) -> dict:
    """The profile edited (one more adjustment): a second roll-out, so that the undo has a state to go back to and the deployment is not a first one."""
    edit = {**_profile([host["id"]], overrides=[{"sid": 2000001, "action": "drop"}, {"sid": 2000002, "action": "alert"}]), "expected_updated_at": profile["updated_at"]}
    done = await client.put(f"/api/ids/profiles/{profile['id']}", json=edit)
    assert done.status_code == 200, done.text
    return done.json()


@pytest.mark.asyncio
async def test_a_second_undo_is_refused_and_the_row_says_the_state_is_the_result_of_an_undo(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    profile = await _second_state(client, host, profile)
    deployed_twice = await settle(client, profile, host)
    assert deployed_twice["deployments"][0]["undone"] is False
    first = await undo(client, profile, host)
    assert first.status_code == 200, first.text
    await pass_the_check()
    confirmed = await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})
    assert confirmed.status_code == 200 and confirmed.json()["deployments"][0]["status"] == "success"
    assert confirmed.json()["deployments"][0]["undone"] is True
    state_after_undo = picture(fake)
    fake.calls.clear()
    again = await undo(client, profile, host)
    assert again.status_code == 409 and again.json()["detail"]["code"] == "IDS_UNDO_USED", again.text
    assert fake.calls == [] and picture(fake) == state_after_undo and (await row()).status == "success"


@pytest.mark.asyncio
async def test_a_new_rollout_makes_the_undo_possible_again(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    profile = await _second_state(client, host, profile)
    await settle(client, profile, host)
    assert (await undo(client, profile, host)).status_code == 200
    await pass_the_check()
    assert (await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})).json()["deployments"][0]["undone"] is True
    done = await settle(client, profile, host)                                           # the profile is rolled out again (the undone state differs from it)
    assert done["deployments"][0]["undone"] is False
    assert (await undo(client, profile, host)).status_code == 200


@pytest.mark.asyncio
async def test_an_undo_that_failed_its_check_is_no_used_undo(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    profile = await _second_state(client, host, profile)
    await settle(client, profile, host)
    assert (await undo(client, profile, host)).status_code == 200
    await expire()
    await sweep()
    saved = await row()
    assert saved.status == "reverted" and "undo" not in (saved.observe or {})


# ── U29: the review dialog must not wait for the live check ───────────────────────────────────────────────────────────────────────

async def _lock_is_free() -> bool:
    async with SessionLocal() as db:
        return bool(await db.scalar(sql("SELECT pg_try_advisory_xact_lock(728194031)")))


@pytest.mark.asyncio
async def test_the_live_target_check_does_not_hold_the_policy_lock(client, respx_mock, monkeypatch):
    """The check reads the firewalls for seconds; with the lock held every other IDS call, the preview of the SAME dialog included, waited for it."""
    fake, host, profile = await world(client, respx_mock)
    seen: list[bool] = []
    real = ids_profile_service.check_host

    async def watched(*args, **kwargs):
        seen.append(await _lock_is_free())
        return await real(*args, **kwargs)
    monkeypatch.setattr(ids_profile_service, "check_host", watched)
    answer = await client.get(f"/api/ids/profiles/{profile['id']}/target-check")
    assert answer.status_code == 200 and seen == [True], "the policy lock was held while the firewall was read"


@pytest.mark.asyncio
async def test_preview_and_history_take_no_policy_lock_but_a_change_does(client, respx_mock, monkeypatch):
    fake, host, profile = await world(client, respx_mock)
    taken: list[str] = []
    real = ids_profile_checked.policy_lock

    async def counting(db):
        taken.append("lock")
        await real(db)
    monkeypatch.setattr(ids_profile_checked, "policy_lock", counting)
    for path in ("preview", "revisions", "target-check"):
        assert (await client.get(f"/api/ids/profiles/{profile['id']}/{path}")).status_code == 200
    assert taken == []
    edit = {**_profile([host["id"]]), "expected_updated_at": profile["updated_at"]}
    assert (await client.put(f"/api/ids/profiles/{profile['id']}", json=edit)).status_code == 200
    assert taken, "an edit must still take the lock"


# ── U11: bad addresses are refused when the draft is saved ──────────────────────────────────────────────────────────────────────

def _rule(**over) -> dict:
    return {"key": "r1", "description": "alert", "source": "192.0.2.10", "destination": "203.0.113.20", "action": "alert", **over}


@pytest.mark.asyncio
@pytest.mark.parametrize("field,value", [("source", "999.1.1.1/99"), ("destination", "192.0.2.0/33"), ("source", "192.0.2.1 999.0.0.1"), ("destination", "2001:db8::/129"), ("source", "bad host!!")])
async def test_a_user_rule_address_that_is_none_is_refused_with_its_place(client, respx_mock, field, value):
    host = await _host(client, respx_mock)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], user_rules=[_rule(**{field: value})]))
    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "IDS_PROFILE_INVALID" and detail["params"]["field"] == f"user_rules[0].{field}" and detail["params"]["reason"] == "address"


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["", "any", "192.0.2.1", "192.0.2.0/24", "2001:db8::/32", "192.0.2.1, 198.51.100.0/24", "LAN_hosts", "$HOME_NET"])
async def test_the_usual_rule_addresses_are_accepted(client, respx_mock, value):
    host = await _host(client, respx_mock)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], user_rules=[_rule(source=value)]))
    assert resp.status_code == 201, resp.text


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["bad host!!", "999.1.1.1", "-x.example.org", "a..b", "1.2.3"])
async def test_a_watch_check_needs_an_address_or_a_host_name(client, respx_mock, target):
    host = await _host(client, respx_mock)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], probes=[{"type": "ping", "target": target}]))
    assert resp.status_code == 422 and resp.json()["detail"]["params"] == {"field": "probes[0].target", "reason": "address"}, resp.text


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["192.0.2.1", "2001:db8::1", "gateway.example.org", "fw-1"])
async def test_a_watch_check_with_an_address_or_a_host_name_is_accepted(client, respx_mock, target):
    host = await _host(client, respx_mock)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], probes=[{"type": "ping", "target": target}]))
    assert resp.status_code == 201, resp.text


@pytest.mark.asyncio
@pytest.mark.parametrize("port", [70000, 0, -1, "x", 443, ""])
async def test_a_ping_check_carries_no_port_a_stale_one_is_dropped_not_validated(client, respx_mock, port):
    """1.47 R-C C1: the port of a check that was switched from tcp to ping stayed in the form and was refused for a field nobody could see."""
    host = await _host(client, respx_mock)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], probes=[{"type": "ping", "target": "192.0.2.1", "port": port}]))
    assert resp.status_code == 201, resp.text
    assert resp.json()["probes"] == [{"type": "ping", "target": "192.0.2.1", "port": None}]


@pytest.mark.asyncio
@pytest.mark.parametrize("port,field_reason", [(70000, "out_of_range"), (0, "out_of_range"), (None, "required"), ("", "required")])
async def test_a_tcp_check_still_needs_a_valid_port(client, respx_mock, port, field_reason):
    host = await _host(client, respx_mock)
    resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], probes=[{"type": "tcp", "target": "192.0.2.1", "port": port}]))
    assert resp.status_code == 422 and resp.json()["detail"]["params"] == {"field": "probes[0].port", "reason": field_reason}, resp.text
    ok = await client.post("/api/ids/profiles", json=_profile([host["id"]], probes=[{"type": "tcp", "target": "192.0.2.1", "port": 443}]))
    assert ok.status_code == 201 and ok.json()["probes"][0]["port"] == 443


@pytest.mark.asyncio
async def test_the_watch_time_range_is_what_the_web_interface_says(client, respx_mock):
    host = await _host(client, respx_mock)
    for seconds in (1, 59, 901):
        resp = await client.post("/api/ids/profiles", json=_profile([host["id"]], observe_seconds=seconds))
        assert resp.status_code == 422 and resp.json()["detail"]["params"] == {"field": "observe_seconds", "reason": "out_of_range"}
    assert (await client.post("/api/ids/profiles", json=_profile([host["id"]], observe_seconds=60))).status_code == 201


async def _host(client, respx_mock) -> dict:
    from tests.ids_support import FakeIds
    from tests.test_rules import _create_host
    FakeIds(BASE).install(respx_mock)
    return await _create_host(client, "fw1", BASE)


# ── B1: the change rows ─────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_fields_of_a_change_row_are_the_ones_the_web_interface_has_texts_for():
    """frontend/lib/__tests__/idsU2.test.ts and scripts/check_i18n.py hold a text `ids.field.<field>` for each of these: a new field needs one in both catalogs."""
    profile = SimpleNamespace(enabled=True, mode="ids", ips_engine="netmap", interfaces=["lan"], promisc=False, homenet=[], mpm_algo="", detect_profile="", logging={}, rulesets=[],
                              policies=[], user_rules=[], overrides=[], schedule={"enabled": True, "hour": 3, "minute": 0})
    keys = set(deploy._base_payload(profile)) | {"schedule"}
    assert keys == {"enabled", "mode", "ips_engine", "interfaces", "promisc", "homenet", "mpm_algo", "detect_profile", "logging", "rulesets", "policies", "user_rules", "overrides", "schedule"}


# ── U6: the partner of an HA source that is part of the same roll-out ────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_partner_in_the_same_rollout_is_told_about_the_next_sync(client, respx_mock, monkeypatch):
    fake, host, profile = await world(client, respx_mock)
    async with SessionLocal() as db:
        fw = (await db.execute(select(OpnsenseHost))).scalar_one()
        fw.cluster_name = "lab-ha"
        await db.commit()
        stored = await db.get(IdsProfile, __import__("uuid").UUID(profile["id"]))

        async def role(db_, host_, item):
            return SimpleNamespace(role="source", source_host=host_.name, unreadable=[])

        async def received(nodes):
            return {"fw-partner": {ha_sync_service.SURICATA}}
        monkeypatch.setattr(ha_sync_service, "sync_role", role)
        monkeypatch.setattr(ha_sync_service, "receiver_items", received)
        inside = await ids_profile_service.check_host(db, stored, fw, {"fw1", "fw-partner"})
        outside = await ids_profile_service.check_host(db, stored, fw, {"fw1"})
    assert "ids_sync_partner_in_rollout" in {w["code"] for w in inside["warnings"]} and "ids_sync_copies_to_partner" not in {w["code"] for w in inside["warnings"]}
    assert "ids_sync_copies_to_partner" in {w["code"] for w in outside["warnings"]} and "ids_sync_partner_in_rollout" not in {w["code"] for w in outside["warnings"]}


# ── review L3: the mark of an undo does not outlive a call that is no undo; a used undo is refused BEFORE the approval gate ──────────

@pytest.mark.asyncio
async def test_a_second_undo_is_refused_before_an_approval_is_asked_for(client, respx_mock):
    from tests import approval_support
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    profile = await _second_state(client, host, profile)
    await settle(client, profile, host)
    assert (await undo(client, profile, host)).status_code == 200
    await pass_the_check()
    assert (await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})).json()["deployments"][0]["undone"] is True
    await approval_support.set_mode("all")
    again = await undo(client, profile, host)
    assert again.status_code == 409 and again.json()["detail"]["code"] == "IDS_UNDO_USED", again.text      # not APPROVAL_REQUIRED: no request that is refused whenever it is approved


@pytest.mark.asyncio
async def test_a_redeploy_that_finds_nothing_to_write_after_an_undo_is_no_undone_state(client, respx_mock):
    fake, host, profile = await world(client, respx_mock)
    await settle(client, profile, host)
    profile = await _second_state(client, host, profile)
    await settle(client, profile, host)
    state = {name: copy.deepcopy(getattr(fake, name)) for name in ("mode", "interfaces", "rulesets", "general", "policies", "user_rules", "overrides")}
    assert (await undo(client, profile, host)).status_code == 200
    await pass_the_check()
    assert (await client.post(f"/api/ids/profiles/{profile['id']}/confirm", json={"host_id": host["id"]})).json()["deployments"][0]["undone"] is True
    for name, value in state.items():                                                    # somebody put the firewall back to what the profile says by hand
        setattr(fake, name, copy.deepcopy(value))
    fake.calls.clear()
    done = await roll_out(client, profile, host)
    assert done.status_code == 200, done.text
    assert done.json()["deployments"][0]["status"] == "success" and done.json()["deployments"][0]["undone"] is False
    assert (await undo(client, profile, host)).status_code == 200                       # and the way back is open again (no IDS_UNDO_USED)
