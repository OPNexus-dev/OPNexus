"""1.46 A5: acknowledge open alarms and mute the messages about one firewall for a limited time.

What is checked: the messages (a mocked ntfy server counts them), the state of the problem rows, the audit trail, the API limits, the
alarm types that are never held back, and that a mute that ends announces a still open problem exactly once."""
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select, update

from app import permissions
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.notification import NotificationChannel, NotificationMute, NotificationProblem
from app.services import notification_mute_service, notification_service
from app.services.notification_dedup import Problems
from tests.test_notifications import _create_host

NTFY = "https://ntfy.mute.test/"


def _now():
    return datetime.now(timezone.utc)


@pytest.fixture(autouse=True)
def _firewalls_answer(respx_mock):
    """Adding a firewall asks it for its CARP state."""
    respx_mock.get(url__regex=r"https://fw[^/]*\.test/api/diagnostics/interface/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


@pytest.fixture
def world(monkeypatch):
    """What the three fake checks report this cycle: {problem_type: {dedup_key: context}}."""
    state = {"host_offline": {}, "gateway_down": {}, "revert_failed": {}}

    def make(kind):
        async def check(db):
            found = Problems()
            found.update(state[kind])
            return found
        return check

    monkeypatch.setattr(notification_service, "_CHECKS", [
        ("host_offline", "host_offline_enabled", make("host_offline")),
        ("gateway_down", "gateway_down_enabled", make("gateway_down")),
        ("revert_failed", "revert_failed_enabled", make("revert_failed")),
    ])
    return state


@pytest_asyncio.fixture
async def ntfy(respx_mock):
    async with SessionLocal() as db:
        db.add(NotificationChannel(id=uuid.uuid4(), name="ops", channel_type="ntfy", enabled=True,
                                   config={"server_url": "https://ntfy.mute.test", "topic": "alerts", "priority": 4}, secret_set=False))
        await db.commit()
    return respx_mock.post(NTFY).mock(return_value=httpx.Response(200, json={"id": "x"}))


async def _cycle():
    async with SessionLocal() as db:
        return await notification_service.run_notification_checks(db)


async def _row(problem_type, key) -> NotificationProblem:
    async with SessionLocal() as db:
        return (await db.scalars(select(NotificationProblem).where(
            NotificationProblem.problem_type == problem_type, NotificationProblem.dedup_key == key))).one()


def _sent(route) -> list[dict]:
    return [httpx.Response(200, content=c.request.content).json() for c in route.calls]


async def _host(client, name):
    return (await _create_host(client, name, f"https://{name}.test"))["id"]


async def _mute(client, host_id, hours=2, types=None, reason=None):
    return await client.post("/api/notifications/mutes", json={"host_id": host_id, "hours": hours, "problem_types": types or [], "reason": reason})


async def _expire_mutes():
    async with SessionLocal() as db:
        await db.execute(update(NotificationMute).values(until=_now() - timedelta(minutes=1)))
        await db.commit()


# ── Mute: the messages stop, the problem stays ────────────────────────────────────

@pytest.mark.asyncio
async def test_a_muted_firewall_sends_no_message_but_the_problem_is_listed_as_muted(client, world, ntfy):
    muted, other = await _host(client, "fw-muted"), await _host(client, "fw-other")
    assert (await _mute(client, muted, 2, reason="maintenance")).status_code == 201
    world["host_offline"] = {muted: {"host_id": muted, "host_name": "fw-muted"}, other: {"host_id": other, "host_name": "fw-other"}}
    await _cycle()
    assert len(ntfy.calls) == 1
    assert "fw-other" in _sent(ntfy)[0]["message"] and "fw-muted" not in _sent(ntfy)[0]["message"]

    problems = {p["host_id"]: p for p in (await client.get("/api/notifications/problems")).json()}
    assert problems[muted]["status"] == "open" and problems[muted]["muted_until"] is not None     # still in the list, marked
    assert problems[other]["muted_until"] is None
    row = await _row("host_offline", muted)
    assert row.last_notified_at is None and row.suppressed_at is not None

    await _cycle()
    assert len(ntfy.calls) == 1                                          # and nothing on the next cycle either


@pytest.mark.asyncio
async def test_when_the_mute_ends_a_still_open_problem_is_announced_once(client, world, ntfy):
    host = await _host(client, "fw1")
    await _mute(client, host, 1)
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    assert len(ntfy.calls) == 0
    await _expire_mutes()
    await _cycle()
    assert len(ntfy.calls) == 1
    assert "mute has ended" in _sent(ntfy)[0]["message"]
    async with SessionLocal() as db:
        assert (await db.scalars(select(NotificationMute))).all() == []     # the ended mute is gone
    for _ in range(3):
        await _cycle()
    assert len(ntfy.calls) == 1                                          # no repetition, ever


@pytest.mark.asyncio
async def test_a_problem_that_was_announced_before_the_mute_is_announced_again_once_at_the_end(client, world, ntfy):
    host = await _host(client, "fw1")
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    assert len(ntfy.calls) == 1
    await _mute(client, host, 1)
    await _cycle()
    assert len(ntfy.calls) == 1                                          # muted: nothing
    await _expire_mutes()
    await _cycle()
    assert len(ntfy.calls) == 2                                          # "still open", once
    await _cycle()
    assert len(ntfy.calls) == 2


@pytest.mark.asyncio
async def test_a_problem_that_is_fixed_during_the_mute_causes_no_message_at_all(client, world, ntfy):
    host = await _host(client, "fw1")
    await _mute(client, host, 1)
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    world["host_offline"] = {}
    await _cycle()
    await _expire_mutes()
    await _cycle()
    assert len(ntfy.calls) == 0                                          # neither "opened" nor "resolved": nobody was told about it
    assert (await _row("host_offline", host)).status == "resolved"


@pytest.mark.asyncio
async def test_a_problem_announced_before_the_mute_still_gets_its_resolved_message_during_the_mute(client, world, ntfy):
    """P12 N1: a ticket system at the webhook has to close its incident; only a problem nobody was told about stays silent (the test above)."""
    host = await _host(client, "fw1")
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    assert len(ntfy.calls) == 1
    await _mute(client, host, 1)
    world["host_offline"] = {}
    await _cycle()
    assert len(ntfy.calls) == 2 and "resolved" in _sent(ntfy)[1]["title"].lower() + _sent(ntfy)[1]["message"].lower()
    assert (await _row("host_offline", host)).resolved_notified_at is not None
    await _cycle()
    assert len(ntfy.calls) == 2


@pytest.mark.asyncio
async def test_a_mute_covers_only_the_chosen_alarm_types(client, world, ntfy):
    host = await _host(client, "fw1")
    await _mute(client, host, 1, ["gateway_down"])
    world["gateway_down"] = {f"{host}:WAN": {"host_id": host, "host_name": "fw1", "gateway": "WAN"}}
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    assert len(ntfy.calls) == 1 and "fw1" in _sent(ntfy)[0]["message"] and "WAN" not in _sent(ntfy)[0]["message"]
    assert (await _row("gateway_down", f"{host}:WAN")).last_notified_at is None


@pytest.mark.asyncio
async def test_the_alarm_types_that_must_get_through_are_never_muted(client, world, ntfy):
    host = await _host(client, "fw1")
    assert (await _mute(client, host, 1)).status_code == 201             # an all-types mute ...
    world["revert_failed"] = {"k": {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    assert len(ntfy.calls) == 1                                          # ... does not hold back a failed rollback
    assert (await _row("revert_failed", "k")).last_notified_at is not None
    refused = await _mute(client, host, 1, ["revert_failed", "host_offline"])
    assert refused.status_code == 422 and refused.json()["detail"]["code"] == "NOTIFICATION_MUTE_TYPES_FORBIDDEN"
    listed = (await client.get("/api/notifications/problems")).json()
    assert [p for p in listed if p["problem_type"] == "revert_failed"][0]["mutable"] is False
    assert [p for p in listed if p["problem_type"] == "revert_failed"][0]["muted_until"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("never", ["network_batch_partial", "maintenance_unknown", "alarm_muted", "revert_failed", "approvals_disabled"])
async def test_more_alarm_types_are_never_muted(client, never):
    """P12 N-1: a batch that stopped half way and a firmware step in an unknown state get through like a failed rollback."""
    host = await _host(client, "fw1")
    refused = await _mute(client, host, 1, [never])
    assert refused.status_code == 422 and refused.json()["detail"]["code"] == "NOTIFICATION_MUTE_TYPES_FORBIDDEN"
    assert never in notification_mute_service.NEVER_MUTED and notification_mute_service.may_be_muted(never) is False


@pytest.mark.asyncio
async def test_the_kea_ha_partner_alarm_stays_mutable_and_is_held_back(client, world, ntfy):
    assert notification_mute_service.may_be_muted("kea_ha_partner")
    host = await _host(client, "fw1")
    assert (await _mute(client, host, 1, ["kea_ha_partner"])).status_code == 201
    assert notification_mute_service.hold_back(_problem("kea_ha_partner", host=host), "opened", list(await _active())) is True


async def _active():
    async with SessionLocal() as db:
        return await notification_mute_service.active_mutes(db)


@pytest.mark.asyncio
async def test_a_problem_without_a_firewall_cannot_be_muted(client, world, ntfy):
    host = await _host(client, "fw1")
    await _mute(client, host, 1)
    world["host_offline"] = {"cluster-wide": {"cluster_name": "ha1"}}   # names no firewall
    await _cycle()
    assert len(ntfy.calls) == 1


# ── Acknowledge ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_acknowledging_records_who_when_and_a_note_and_is_audited(client, world, ntfy):
    host = await _host(client, "fw1")
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    problem = (await client.get("/api/notifications/problems")).json()[0]
    resp = await client.post(f"/api/notifications/problems/{problem['id']}/ack", json={"note": "  power cut,\n  Hans on site "})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["acknowledged_by"] and body["acknowledged_at"] and body["ack_note"] == "power cut, Hans on site"
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "alarm_ack"))).all()
    assert len(events) == 1 and events[0].entity_id == problem["id"] and events[0].host_id == host and events[0].actor
    assert "power cut" in events[0].message
    # withdraw
    assert (await client.delete(f"/api/notifications/problems/{problem['id']}/ack")).json()["acknowledged_by"] is None
    async with SessionLocal() as db:
        assert (await db.scalars(select(AuditEvent).where(AuditEvent.action == "alarm_unack"))).one()


@pytest.mark.asyncio
async def test_the_acknowledgement_ends_with_the_problem(client, world, ntfy):
    host = await _host(client, "fw1")
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    pid = (await client.get("/api/notifications/problems")).json()[0]["id"]
    await client.post(f"/api/notifications/problems/{pid}/ack", json={})
    world["host_offline"] = {}
    await _cycle()
    gone = await _row("host_offline", host)
    assert gone.status == "resolved" and gone.acknowledged_by is None and gone.ack_note is None
    assert (await client.post(f"/api/notifications/problems/{pid}/ack", json={})).status_code == 409   # not open any more
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    back = await _row("host_offline", host)
    assert back.status == "open" and back.acknowledged_at is None            # a returning problem starts unacknowledged


@pytest.mark.asyncio
async def test_acknowledging_does_not_silence_the_resolved_message(client, world, ntfy):
    host = await _host(client, "fw1")
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    pid = (await client.get("/api/notifications/problems")).json()[0]["id"]
    await client.post(f"/api/notifications/problems/{pid}/ack", json={})
    await _cycle()
    assert len(ntfy.calls) == 1                                          # no message about the open problem again
    world["host_offline"] = {}
    await _cycle()
    assert len(ntfy.calls) == 2 and _sent(ntfy)[1]["title"].endswith("resolved")


@pytest.mark.asyncio
async def test_a_problem_acknowledged_before_its_first_message_is_not_announced(client, world, ntfy):
    """The one case where an acknowledgement holds a message back: nobody was told yet (e.g. the first delivery did not happen)."""
    host = await _host(client, "fw1")
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _mute(client, host, 1)
    await _cycle()
    pid = (await client.get("/api/notifications/problems")).json()[0]["id"]
    await client.post(f"/api/notifications/problems/{pid}/ack", json={})
    await _expire_mutes()
    await _cycle()
    assert len(ntfy.calls) == 0                                          # acknowledged: the end of the mute does not announce it
    world["host_offline"] = {}
    await _cycle()
    assert len(ntfy.calls) == 0                                          # and no "resolved" for something nobody was told about


@pytest.mark.asyncio
async def test_a_never_muted_type_is_delivered_even_when_acknowledged(client, world, ntfy):
    host = await _host(client, "fw1")
    async with SessionLocal() as db:
        db.add(NotificationProblem(problem_type="revert_failed", dedup_key="k", status="open", context={"host_id": host},
                                   acknowledged_by="x", acknowledged_at=_now()))
        await db.commit()
    world["revert_failed"] = {"k": {"host_id": host}}
    await _cycle()
    assert len(ntfy.calls) == 1


# ── API: limits, permissions, lifting ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_mute_always_has_an_end_of_at_most_seven_days(client):
    host = await _host(client, "fw1")
    for hours in (0, -1, 24 * 7 + 1):
        assert (await _mute(client, host, hours)).status_code == 422, hours
    assert (await client.post("/api/notifications/mutes", json={"host_id": host, "problem_types": []})).status_code == 422   # "until further notice" does not exist
    ok = await _mute(client, host, 24 * 7)
    assert ok.status_code == 201
    until = datetime.fromisoformat(ok.json()["until"])
    assert timedelta(days=6, hours=23) < until - _now() <= timedelta(days=7, seconds=5)
    assert (await _mute(client, str(uuid.uuid4()), 1)).status_code == 404
    assert (await _mute(client, host, 1, ["no_such_type"])).status_code == 422


@pytest.mark.asyncio
async def test_muting_the_same_scope_again_moves_the_end_instead_of_adding_a_row(client):
    host = await _host(client, "fw1")
    first = (await _mute(client, host, 1, ["host_offline", "gateway_down"], "a")).json()
    second = (await _mute(client, host, 5, ["gateway_down", "host_offline"], "b")).json()
    assert first["id"] == second["id"] and second["reason"] == "b"
    other_scope = (await _mute(client, host, 1)).json()
    assert other_scope["id"] != first["id"]
    listed = (await client.get("/api/notifications/mutes")).json()
    assert len(listed) == 2 and {m["host_name"] for m in listed} == {"fw1"}


@pytest.mark.asyncio
async def test_a_deploy_token_cannot_mute_but_can_acknowledge_and_an_admin_token_can_mute(client, world, ntfy):
    """P12 M-2: a pipeline token must not be able to silence a firewall; one alarm acknowledged by it is a different thing."""
    from tests.approval_flow_support import login_with_token, make_user
    host = await _host(client, "fw1")
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    problem = (await client.get("/api/notifications/problems")).json()[0]
    await make_user(client, "mute-op", "operator")
    browser, deploy, _ = await login_with_token("mute-op", "deploy")
    try:
        assert "notifications.ack" in permissions.scope_permissions("deploy"), "the token HOLDS the right: the refusal below is the extra rule, not a missing right"
        refused = await _mute(deploy, host, 1)
        assert refused.status_code == 403 and refused.json()["detail"]["code"] == "API_TOKEN_SCOPE_FORBIDDEN" and refused.json()["detail"]["params"]["scope"] == "deploy"
        assert (await client.get("/api/notifications/mutes")).json() == []
        assert (await _mute(browser, host, 1)).status_code == 201, "the same person in a session may"
        assert (await deploy.post(f"/api/notifications/problems/{problem['id']}/ack", json={"note": "on it"})).status_code == 200
    finally:
        await browser.aclose()
        await deploy.aclose()
    await make_user(client, "mute-admin", "admin")
    browser, admin_token, _ = await login_with_token("mute-admin", "admin")
    try:
        assert (await _mute(admin_token, host, 1, ["gateway_down"])).status_code == 201
    finally:
        await browser.aclose()
        await admin_token.aclose()


async def _age_mute(mute_id, *, started_days_ago, ends_in_hours):
    async with SessionLocal() as db:
        await db.execute(update(NotificationMute).where(NotificationMute.id == uuid.UUID(mute_id)).values(
            created_at=_now() - timedelta(days=started_days_ago), until=_now() + timedelta(hours=ends_in_hours)))
        await db.commit()


@pytest.mark.asyncio
async def test_a_mute_that_is_renewed_again_and_again_stops_after_thirty_days_from_its_first_start(client):
    """P12 M-2: the chain is counted from the first start; a new one after the end starts from now."""
    host = await _host(client, "fw1")
    first = (await _mute(client, host, 24 * 7)).json()
    await _age_mute(first["id"], started_days_ago=28, ends_in_hours=2)
    renewed = await _mute(client, host, 24 * 7)                      # asks for 7 days: only the 2 days up to day 30 are left
    assert renewed.status_code == 201 and renewed.json()["id"] == first["id"]
    until = datetime.fromisoformat(renewed.json()["until"])
    assert timedelta(days=1, hours=23) < until - _now() <= timedelta(days=2, seconds=5), until - _now()
    assert (await _mute(client, host, 1)).status_code == 201         # shortening it is no extension: allowed (and the next call moves it back to the limit)
    again = await _mute(client, host, 24 * 7)
    until = datetime.fromisoformat(again.json()["until"])
    assert again.status_code == 201 and timedelta(days=1, hours=23) < until - _now() <= timedelta(days=2, seconds=5)
    refused = await _mute(client, host, 24 * 7)                      # at the end of the chain: no more
    assert refused.status_code == 422 and refused.json()["detail"]["code"] == "NOTIFICATION_MUTE_CHAIN_LIMIT" and refused.json()["detail"]["params"]["days"] == "30"
    assert datetime.fromisoformat((await client.get("/api/notifications/mutes")).json()[0]["until"]) == until, "a refused renewal changes nothing"
    # once it has ended (even if the sweep has not removed it yet) a mute is a new chain
    await _age_mute(first["id"], started_days_ago=31, ends_in_hours=-1)
    fresh = await _mute(client, host, 5)
    assert fresh.status_code == 201 and fresh.json()["id"] == first["id"]
    assert timedelta(hours=4, minutes=59) < datetime.fromisoformat(fresh.json()["until"]) - _now() <= timedelta(hours=5, seconds=5)
    async with SessionLocal() as db:
        started = (await db.get(NotificationMute, uuid.UUID(first["id"]))).created_at
    assert _now() - started < timedelta(minutes=1)
    assert (await _mute(client, host, 5)).status_code == 201         # and can be renewed again


async def _mute_by_id(mute_id):
    async with SessionLocal() as db:
        return await db.get(NotificationMute, uuid.UUID(mute_id))


@pytest.mark.asyncio
async def test_changing_the_scope_does_not_start_a_new_chain(client):
    """Live test B F6: the 30 days count per firewall and overlapping alarm types, not per exact scope. 'All' -> 'only one type' -> 'all' on day 29
    must stay inside the chain that began with the first mute."""
    host = await _host(client, "fw1")
    first = (await _mute(client, host, 24 * 7)).json()
    await _age_mute(first["id"], started_days_ago=29, ends_in_hours=20)
    narrow = await _mute(client, host, 24 * 7, ["host_offline"])
    assert narrow.status_code == 201 and narrow.json()["id"] != first["id"]
    left = datetime.fromisoformat(narrow.json()["until"]) - _now()
    assert timedelta(hours=23) < left <= timedelta(days=1, seconds=5), left          # one day to day 30, not seven days
    assert _now() - (await _mute_by_id(narrow.json()["id"])).created_at > timedelta(days=28, hours=23), "the new row inherits the start of the chain"
    wide = await _mute(client, host, 24 * 7, ["host_offline", "gateway_down"])       # overlaps both: still the same chain
    assert wide.status_code == 201
    assert datetime.fromisoformat(wide.json()["until"]) - _now() <= timedelta(days=1, seconds=5)
    back = await _mute(client, host, 24 * 7)                                          # the first scope again
    assert back.status_code == 201 and back.json()["id"] == first["id"]
    assert datetime.fromisoformat(back.json()["until"]) - _now() <= timedelta(days=1, seconds=5)


@pytest.mark.asyncio
async def test_the_chain_survives_the_end_of_the_row_it_came_from(client):
    """The new row carries the start of the chain, so the limit still holds after the first row has ended."""
    host = await _host(client, "fw1")
    first = (await _mute(client, host, 24 * 7)).json()
    await _age_mute(first["id"], started_days_ago=29, ends_in_hours=20)
    narrow = (await _mute(client, host, 24 * 7, ["gateway_down"])).json()
    await _age_mute(first["id"], started_days_ago=29, ends_in_hours=-1)               # the first row ends
    again = await _mute(client, host, 24 * 7, ["gateway_down"])                       # the row that runs to day 30 may not grow
    assert again.status_code == 422 and again.json()["detail"]["code"] == "NOTIFICATION_MUTE_CHAIN_LIMIT"
    other_type = await _mute(client, host, 24 * 7, ["gateway_down", "host_offline"])  # a new row overlapping it: same chain, same limit
    assert other_type.status_code == 201 and other_type.json()["id"] not in (first["id"], narrow["id"])
    assert datetime.fromisoformat(other_type.json()["until"]) - _now() <= timedelta(days=1, seconds=5)


@pytest.mark.asyncio
async def test_mutes_of_different_alarm_types_are_independent_chains(client):
    """Two scopes that share no alarm type do not limit each other, and another firewall is untouched."""
    host, other = await _host(client, "fw1"), await _host(client, "fw2")
    first = (await _mute(client, host, 24 * 7, ["host_offline"])).json()
    await _age_mute(first["id"], started_days_ago=29, ends_in_hours=20)
    disjoint = await _mute(client, host, 24 * 7, ["gateway_down"])
    assert disjoint.status_code == 201
    assert datetime.fromisoformat(disjoint.json()["until"]) - _now() > timedelta(days=6, hours=23)
    elsewhere = await _mute(client, other, 24 * 7)
    assert datetime.fromisoformat(elsewhere.json()["until"]) - _now() > timedelta(days=6, hours=23)


@pytest.mark.asyncio
async def test_renewing_a_mute_works_at_the_limit_of_running_mutes(client, monkeypatch):
    """P12 N8: the limit is for new mutes; moving the end of one that exists adds none."""
    monkeypatch.setattr(notification_mute_service, "MAX_ACTIVE_MUTES", 1)
    first, second = await _host(client, "fw1"), await _host(client, "fw2")
    assert (await _mute(client, first, 1)).status_code == 201
    assert (await _mute(client, first, 2)).status_code == 201
    over = await _mute(client, second, 1)
    assert over.status_code == 422 and over.json()["detail"]["code"] == "NOTIFICATION_MUTE_LIMIT"


@pytest.mark.asyncio
async def test_setting_and_lifting_a_mute_is_announced_on_the_channels_and_a_mute_cannot_hold_that_back(client, ntfy, monkeypatch):
    """P12 M-2: who muted which firewall, until when and why goes out like every other alarm; even an all-types mute of that firewall does not hold it back."""
    from app.services import notification_checks
    host = await _host(client, "fw-announce")
    monkeypatch.setattr(notification_service, "_CHECKS", [("alarm_muted", notification_service.ALWAYS, notification_checks.check_alarm_mutes)])
    await _cycle()
    assert len(ntfy.calls) == 0
    mute = (await _mute(client, host, 2, ["host_offline"], "window\x1b[31m of maintenance")).json()
    await _cycle()
    assert len(ntfy.calls) == 1
    text = _sent(ntfy)[0]["title"] + " " + _sent(ntfy)[0]["message"]
    assert "fw-announce" in text and "admin" in text and "Mute" in text and "window" in text and "\x1b" not in text
    await _cycle()
    assert len(ntfy.calls) == 1                                          # once
    assert (await _mute(client, host, 1)).status_code == 201             # an all-types mute now covers the firewall ...
    await _cycle()
    assert len(ntfy.calls) == 2                                          # ... and does not hold the announcement back
    assert (await client.delete(f"/api/notifications/mutes/{mute['id']}")).status_code == 204
    await _cycle()
    assert len(ntfy.calls) == 3 and "lifted" in (_sent(ntfy)[2]["title"] + _sent(ntfy)[2]["message"]).lower()
    await _cycle()
    assert len(ntfy.calls) == 3
    async with SessionLocal() as db:
        row = (await db.scalars(select(NotificationProblem).where(NotificationProblem.problem_type == "alarm_muted"))).first()
    assert row is not None and "host_id" not in row.context and not notification_mute_service.may_be_muted("alarm_muted")


@pytest.mark.asyncio
async def test_the_notes_of_acknowledgements_and_mutes_carry_no_control_characters(client, world, ntfy):
    host = await _host(client, "fw1")
    mute = await _mute(client, host, 1, reason="a\x1b[31mred\x07 bell \u202egnp.exe")
    assert mute.json()["reason"] == "a[31mred bell gnp.exe"
    async with SessionLocal() as db:
        event = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "alarm_mute"))).first()
    assert "\x1b" not in event.message and "\u202e" not in event.message and "\x07" not in event.message


def test_clean_note_removes_control_characters_but_keeps_words_and_umlauts():
    clean = notification_mute_service.clean_note
    assert clean("ESC \x1b[0m BEL \x07 NUL \x00 DEL \x7f CSI \x9b", 100) == "ESC [0m BEL NUL DEL CSI"
    assert clean("bidi \u202e\u2066x\u2069 zero\u200bwidth \ufeffbom", 100) == "bidi x zerowidth bom"
    assert clean("  line one\nline\ttwo \r\n ", 100) == "line one line two"       # white space is folded, not removed
    assert clean("Wartung für Größe – Ärger", 100) == "Wartung für Größe – Ärger"
    assert clean("\x1b\x07", 100) is None and clean(None, 10) is None and clean("abcdef", 3) == "abc"


@pytest.mark.asyncio
async def test_lifting_a_mute_is_audited_and_the_messages_resume(client, world, ntfy):
    host = await _host(client, "fw1")
    mute = (await _mute(client, host, 2)).json()
    world["host_offline"] = {host: {"host_id": host, "host_name": "fw1"}}
    await _cycle()
    assert len(ntfy.calls) == 0
    assert (await client.delete(f"/api/notifications/mutes/{mute['id']}")).status_code == 204
    assert (await client.delete(f"/api/notifications/mutes/{mute['id']}")).status_code == 404
    await _cycle()
    assert len(ntfy.calls) == 1                                          # it was never announced: it is now
    async with SessionLocal() as db:
        actions = [e.action for e in (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "notification").order_by(AuditEvent.created_at))).all()]
    assert "alarm_mute" in actions and "alarm_unmute" in actions


@pytest.mark.asyncio
async def test_the_mutes_go_with_their_firewall(client):
    host = await _host(client, "fw1")
    await _mute(client, host, 1)
    assert (await client.delete(f"/api/hosts/{host}?confirm_name=fw1")).status_code == 204
    assert (await client.get("/api/notifications/mutes")).json() == []


def test_the_new_right_is_for_operators_but_not_for_read_only():
    assert permissions.BY_NAME["notifications.ack"].tier == "prepare" and not permissions.BY_NAME["notifications.ack"].secret
    for deploy in (True, False):
        assert "notifications.ack" in permissions.builtin_permissions("operator", operators_may_deploy=deploy)
    assert "notifications.ack" not in permissions.builtin_permissions("read_only", operators_may_deploy=True)
    assert "notifications.ack" in permissions.builtin_permissions("admin", operators_may_deploy=True)


# ── The decision itself (pure) ─────────────────────────────────────────────────────

def _problem(kind="host_offline", host="h1", **fields):
    return NotificationProblem(problem_type=kind, dedup_key="k", context={"host_id": host}, **fields)


def _mute_row(host="h1", types=(), minutes=60):
    return NotificationMute(id=uuid.uuid4(), host_id=uuid.UUID(int=1) if host == "h1" else host, problem_types=list(types),
                            until=_now() + timedelta(minutes=minutes), created_by="x", created_at=_now())


def test_hold_back_decisions():
    hold = notification_mute_service.hold_back
    host = str(uuid.UUID(int=1))
    mute = _mute_row()
    p = _problem(host=host)
    assert hold(p, "opened", [mute]) is True and p.suppressed_at is not None
    assert hold(_problem(host=str(uuid.UUID(int=2))), "opened", [mute]) is False          # another firewall
    assert hold(_problem(host=host), "opened", []) is False                                # no mute
    assert hold(_problem(host=host, acknowledged_at=_now()), "opened", []) is True         # acknowledged, nothing announced yet
    assert hold(_problem("revert_failed", host=host), "opened", [mute]) is False           # never muted
    assert hold(_problem("revert_failed", host=host, acknowledged_at=_now()), "opened", []) is False
    assert hold(_problem(host=host), "resolved", [mute]) is True                           # muted and never announced: no "resolved" either
    assert hold(_problem(host=host, last_notified_at=_now()), "resolved", [mute]) is False  # announced before the mute: its "resolved" goes out (P12 N1)
    assert hold(_problem(host=host, last_notified_at=_now()), "resolved", []) is False     # announced: closing it is announced
    assert hold(_problem(host=host, suppressed_at=_now()), "resolved", []) is True         # never announced: nothing to close
    assert hold(_problem(host=host, suppressed_at=_now(), last_notified_at=_now()), "resolved", []) is False
    typed = _mute_row(types=("gateway_down",))
    assert hold(_problem(host=host), "opened", [typed]) is False
    assert hold(_problem("gateway_down", host=host), "opened", [typed]) is True
    assert notification_mute_service.muted_until([mute], _problem(host=host)) == mute.until
    assert notification_mute_service.muted_until([mute], NotificationProblem(problem_type="host_offline", dedup_key="k", context={})) is None
