"""R22 rule lifecycle (docs/DESIGN-CAPACITY-LIFECYCLE.md B3, B8, B11, B12, B13 2-4 and 8): the data, the routes, the rights, the version
mark, the audit trail and the report. The expiry job (R22-3) has its own tests."""
import asyncio
import csv
import io
import uuid
from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app import permissions, route_index
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.governance import GovernanceSettings
from app.models.host import OpnsenseHost
from app.models.rule_deployment import RuleDeployment
from app.models.rule import FirewallRule
from app.models.rule_lifecycle import RuleLifecycle
from app.main import app
from tests import access
from tests.test_api_tokens import PASSWORD, _bearer, _login

PW = "lifecycle-password-1"


def _code(resp):
    return resp.json()["detail"]["code"]


def _soon(**delta) -> str:
    return (datetime.now(timezone.utc) + timedelta(**(delta or {"hours": 2}))).isoformat()


async def _enable(client, **extra):
    resp = await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": True, **extra})
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _rule(client, description="Allow DNS", **extra) -> str:
    resp = await client.post("/api/rules", json={"description": description, "interface": "lan", "destination_port": "53", "protocol": "tcp", **extra})
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _put(client, rule_id, **fields):
    return await client.put(f"/api/rules/{rule_id}/lifecycle", json=fields)


async def _expiry(client, rule_id, expires_at=None, auto_disable=False, **extra):
    """Sets the expiry with the version mark the way an editor does: the one it just read."""
    stamp = (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()["updated_at"]
    return await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": expires_at, "auto_disable": auto_disable, "expected_updated_at": stamp, **extra})


async def _row(rule_id) -> RuleLifecycle | None:
    async with SessionLocal() as db:
        return await db.get(RuleLifecycle, uuid.UUID(rule_id))


async def _set_row(rule_id, **values):
    async with SessionLocal() as db:
        row = await db.get(RuleLifecycle, uuid.UUID(rule_id))
        for key, value in values.items():
            setattr(row, key, value)
        await db.commit()


async def _audit(kind="rule_lifecycle"):
    async with SessionLocal() as db:
        return list((await db.scalars(select(AuditEvent).where(AuditEvent.kind == kind).order_by(AuditEvent.created_at))).all())


async def _account(client, username, role):
    resp = await client.post("/api/users", json={"username": username, "password": PW, "role": role})
    assert resp.status_code == 201, resp.text
    return await _login(username, PW)


ALL_ROUTES = [
    ("GET", "/api/rules/lifecycle", None),
    ("GET", "/api/rules/{id}/lifecycle", None),
    ("PUT", "/api/rules/{id}/lifecycle", {"owner": "x"}),
    ("POST", "/api/rules/{id}/lifecycle/clear", None),
    ("PUT", "/api/rules/{id}/lifecycle/expiry", {"expires_at": None}),
    ("POST", "/api/rules/{id}/lifecycle/recertify", None),
    ("POST", "/api/rules/{id}/lifecycle/retry-expiry", None),
]


# ── Switched off (the default): nothing is visible, nothing can be done ───────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,body", ALL_ROUTES)
async def test_with_the_feature_off_every_route_answers_409(client, method, path, body):
    rule_id = await _rule(client)
    resp = await client.request(method, path.replace("{id}", rule_id), json=body)
    assert resp.status_code == 409 and _code(resp) == "RULE_LIFECYCLE_DISABLED", resp.text
    assert await _row(rule_id) is None


@pytest.mark.asyncio
async def test_the_feature_is_off_by_default_and_the_rule_carries_nothing(client):
    settings = (await client.get("/api/settings/governance")).json()
    assert settings["rule_lifecycle_enabled"] is False
    assert (settings["rule_review_interval_days"], settings["rule_review_warn_days"], settings["rule_expiry_warn_days"]) == (365, 14, 7)
    await _rule(client)
    rules = (await client.get("/api/rules")).json()
    assert rules and all(r["lifecycle"] is None for r in rules)


@pytest.mark.asyncio
async def test_switching_off_hides_what_was_stored_and_switching_on_shows_it_again(client):
    rule_id = await _rule(client)
    await _enable(client)
    assert (await _put(client, rule_id, owner="net-team", ticket="CHG-1")).status_code == 200
    assert (await client.get("/api/rules")).json()[0]["lifecycle"]["owner"] == "net-team"
    assert (await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": False})).status_code == 200
    assert (await client.get("/api/rules")).json()[0]["lifecycle"] is None
    assert (await client.get(f"/api/rules/{rule_id}/lifecycle")).status_code == 409
    assert (await _row(rule_id)).owner == "net-team"          # off hides the data, it does not delete it
    await _enable(client)
    assert (await client.get("/api/rules")).json()[0]["lifecycle"]["owner"] == "net-team"


# ── The switch and its numbers (governance settings, B12) ─────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_settings_are_validated_stored_audited_and_versioned(client):
    before = (await client.get("/api/settings/governance")).json()
    for field, bad in (("rule_review_interval_days", 29), ("rule_review_interval_days", 1096), ("rule_review_warn_days", -1),
                       ("rule_review_warn_days", 91), ("rule_expiry_warn_days", 31)):
        resp = await client.put("/api/settings/governance", json={field: bad})
        assert resp.status_code == 422 and _code(resp) == "RULE_LIFECYCLE_SETTING_INVALID" and resp.json()["detail"]["params"]["field"] == field
    assert (await client.get("/api/settings/governance")).json() == before        # a refused save changed nothing
    saved = await _enable(client, rule_review_interval_days=90, rule_review_warn_days=0, rule_expiry_warn_days=30)
    assert (saved["rule_lifecycle_enabled"], saved["rule_review_interval_days"], saved["rule_review_warn_days"], saved["rule_expiry_warn_days"]) == (True, 90, 0, 30)
    assert saved["version"] != before["version"]
    async with SessionLocal() as db:
        row = await db.get(GovernanceSettings, 1)
    assert row.rule_lifecycle_enabled_at is not None
    events = [e for e in await _audit() if e.action == "settings"]
    assert len(events) == 1 and events[0].details["changes"]["rule_lifecycle_enabled"] == {"old": False, "new": True}
    # unchanged values write no further entry; switching on again after off stamps the time anew
    await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": True})
    assert len([e for e in await _audit() if e.action == "settings"]) == 1
    first = row.rule_lifecycle_enabled_at
    await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": False})
    await _enable(client)
    async with SessionLocal() as db:
        assert (await db.get(GovernanceSettings, 1)).rule_lifecycle_enabled_at > first


@pytest.mark.asyncio
async def test_only_an_administrator_changes_the_switch_but_everybody_reads_it(client):
    op = await _account(client, "op-switch", "operator")
    try:
        assert (await op.get("/api/settings/governance")).json()["rule_lifecycle_enabled"] is False
        assert (await op.put("/api/settings/governance", json={"rule_lifecycle_enabled": True})).status_code == 403
    finally:
        await op.aclose()


@pytest.mark.asyncio
async def test_the_notification_switch_exists_defaults_on_and_can_be_changed(client):
    settings = (await client.get("/api/notifications/settings")).json()
    assert settings["rule_lifecycle_enabled"] is True
    saved = await client.put("/api/notifications/settings", json={"rule_lifecycle_enabled": False, "expected_version": settings["version"]})
    assert saved.status_code == 200 and saved.json()["rule_lifecycle_enabled"] is False


# ── Owner, ticket, review date ────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_set_read_and_list_the_lifecycle(client):
    rule_id = await _rule(client)
    await _enable(client)
    empty = (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()
    assert empty["owner"] is None and empty["updated_at"] is None and empty["expiry_state"] == "none" and empty["auto_disable"] is False
    review = (date.today() + timedelta(days=30)).isoformat()
    resp = await _put(client, rule_id, owner="  Net Team  ", ticket="CHG-4711", review_on=review)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["owner"], body["ticket"], body["review_on"], body["updated_by"]) == ("Net Team", "CHG-4711", review, "admin")
    assert body["updated_at"] is not None and body["rule_id"] == rule_id
    assert (await client.get(f"/api/rules/{rule_id}/lifecycle")).json() == body
    listed = (await client.get("/api/rules")).json()[0]
    assert listed["lifecycle"] == body
    assert "owner" not in listed and "ticket" not in listed                    # nothing was added to the rule itself


@pytest.mark.asyncio
async def test_blank_values_count_as_not_set_and_an_unchanged_save_changes_nothing(client):
    rule_id = await _rule(client)
    await _enable(client)
    first = (await _put(client, rule_id, owner="a", ticket="   ")).json()
    assert first["ticket"] is None
    again = await _put(client, rule_id, owner="a", expected_updated_at=first["updated_at"])
    assert again.status_code == 200 and again.json()["updated_at"] == first["updated_at"]                    # no new version mark
    assert len([e for e in await _audit() if e.action == "update"]) == 1                                        # and no second audit entry
    nothing = await client.put(f"/api/rules/{await _rule(client, 'Other')}/lifecycle", json={})
    assert nothing.status_code == 200 and nothing.json()["updated_at"] is None                                    # nothing to store: no row


@pytest.mark.asyncio
async def test_unknown_rule_is_404(client):
    await _enable(client)
    assert (await client.get(f"/api/rules/{uuid.uuid4()}/lifecycle")).status_code == 404
    assert (await _put(client, str(uuid.uuid4()), owner="x")).status_code == 404
    assert (await client.post(f"/api/rules/{uuid.uuid4()}/lifecycle/recertify")).status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize("fields", [
    {"owner": "x" * 151}, {"ticket": "y" * 101}, {"owner": "two\nlines"}, {"ticket": "nul\x00byte"}, {"owner": "tab\there"},
    {"review_on": (date.today() + timedelta(days=4000)).isoformat()}, {"review_on": "not-a-date"},
])
async def test_bad_values_are_refused(client, fields):
    rule_id = await _rule(client)
    await _enable(client)
    resp = await _put(client, rule_id, **fields)
    assert resp.status_code == 422, resp.text
    assert await _row(rule_id) is None


@pytest.mark.asyncio
async def test_the_longest_allowed_values_are_stored(client):
    rule_id = await _rule(client)
    await _enable(client)
    resp = await _put(client, rule_id, owner="ö" * 150, ticket="t" * 100)
    assert resp.status_code == 200 and len(resp.json()["owner"]) == 150 and len(resp.json()["ticket"]) == 100


@pytest.mark.asyncio
async def test_a_new_review_date_must_not_lie_in_the_past_but_an_old_one_may_stay(client):
    rule_id = await _rule(client)
    await _enable(client)
    yesterday = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
    resp = await _put(client, rule_id, review_on=yesterday)
    assert resp.status_code == 422 and _code(resp) == "RULE_REVIEW_IN_PAST"
    today = datetime.now(timezone.utc).date().isoformat()
    assert (await _put(client, rule_id, review_on=today)).status_code == 200                                         # today is fine
    stamp = (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()["updated_at"]
    await _set_row(rule_id, review_on=date.today() - timedelta(days=40))                                             # it became overdue meanwhile
    overdue = (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()
    assert overdue["review_on"] != today
    resp = await _put(client, rule_id, owner="somebody", review_on=overdue["review_on"], expected_updated_at=stamp)
    assert resp.status_code == 200, resp.text                                                                         # editing the owner must not force a new date
    assert resp.json()["review_on"] == overdue["review_on"]


# ── Version mark (B13 4) ──────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_second_of_two_saves_with_the_same_version_is_refused_with_who_and_when(client):
    rule_id = await _rule(client)
    await _enable(client)
    first = (await _put(client, rule_id, owner="first")).json()
    ok = await _put(client, rule_id, owner="second", expected_updated_at=first["updated_at"])
    assert ok.status_code == 200
    stale = await _put(client, rule_id, owner="third", expected_updated_at=first["updated_at"])
    assert stale.status_code == 409 and _code(stale) == "RULE_LIFECYCLE_CHANGED"
    params = stale.json()["detail"]["params"]
    assert params["by"] == "admin" and datetime.fromisoformat(params["at"]) == datetime.fromisoformat(ok.json()["updated_at"])
    assert (await _row(rule_id)).owner == "second"
    # nothing known yet (None) while a row exists = somebody was first
    again = await _put(client, rule_id, owner="fourth")
    assert again.status_code == 409 and _code(again) == "RULE_LIFECYCLE_CHANGED"
    assert (await _row(rule_id)).owner == "second"


@pytest.mark.asyncio
async def test_a_save_waits_for_a_save_in_flight_and_then_sees_its_version(client):
    """Two changes of the same rule run one after the other: while the first one holds the rule, the second one waits, and when it gets
    its turn it finds the first one's row and is refused (not an error, not a silent overwrite)."""
    rule_id = await _rule(client)
    await _enable(client)
    async with SessionLocal() as first:
        await first.execute(select(FirewallRule.id).where(FirewallRule.id == uuid.UUID(rule_id)).with_for_update())     # the first request holds the rule ...
        first.add(RuleLifecycle(rule_id=uuid.UUID(rule_id), owner="first", updated_at=datetime.now(timezone.utc), updated_by="other"))
        await first.flush()                                                                                                # ... and has written its row, not yet committed
        second = asyncio.create_task(_put(client, rule_id, owner="second"))
        done, _ = await asyncio.wait({second}, timeout=1.0)
        assert not done, "the second save did not wait for the first one"
        await first.commit()
    resp = await second
    assert resp.status_code == 409 and _code(resp) == "RULE_LIFECYCLE_CHANGED", resp.text
    assert (await _row(rule_id)).owner == "first"


@pytest.mark.asyncio
async def test_a_lifecycle_change_does_not_touch_the_rule_version(client):
    rule_id = await _rule(client)
    await _enable(client)
    rule = next(r for r in (await client.get("/api/rules")).json() if r["id"] == rule_id)
    assert (await _put(client, rule_id, owner="x", ticket="y")).status_code == 200
    assert (await _expiry(client, rule_id, _soon(), True)).status_code == 200
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/recertify")).status_code == 200
    after = next(r for r in (await client.get("/api/rules")).json() if r["id"] == rule_id)
    assert after["updated_at"] == rule["updated_at"]
    # an editor of the draft who opened it BEFORE the lifecycle change still saves without a conflict
    edit = {k: rule[k] for k in ("description", "interface", "direction", "ipprotocol", "protocol", "action", "source_net", "source_port",
                                 "destination_net", "destination_port", "enabled", "log", "placement", "target_host_ids", "target_group_ids")}
    saved = await client.put(f"/api/rules/{rule_id}", json={**edit, "description": "edited", "expected_updated_at": rule["updated_at"]})
    assert saved.status_code == 200, saved.text
    assert saved.json()["lifecycle"]["owner"] == "x"                                                                  # the rule answer carries it too
    assert (await _row(rule_id)).owner == "x"                                                                         # and an edit of the draft leaves it alone


@pytest.mark.asyncio
async def test_the_lifecycle_can_be_changed_while_a_deployment_waits_for_confirmation(client):
    rule_id = await _rule(client)
    await _enable(client)
    async with SessionLocal() as db:
        host = OpnsenseHost(name="fw-pending", base_url="https://fw-pending.test", api_key="k")
        db.add(host)
        await db.flush()
        db.add(RuleDeployment(rule_id=uuid.UUID(rule_id), host_id=host.id, status="pending", opnsense_rule_uuid="u-1",
                              revert_deadline=datetime.now(timezone.utc) + timedelta(minutes=3)))
        await db.commit()
    rule = next(r for r in (await client.get("/api/rules")).json() if r["id"] == rule_id)
    edit = {k: rule[k] for k in ("description", "interface", "direction", "ipprotocol", "protocol", "action", "source_net", "source_port",
                                 "destination_net", "destination_port", "enabled", "log", "placement", "target_host_ids", "target_group_ids")}
    blocked = await client.put(f"/api/rules/{rule_id}", json={**edit, "expected_updated_at": rule["updated_at"]})
    assert blocked.status_code == 409                                                  # the draft is frozen ...
    assert (await _put(client, rule_id, owner="still allowed")).status_code == 200      # ... the lifecycle data is not
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/recertify")).status_code == 200
    assert (await _expiry(client, rule_id, _soon(), False)).status_code == 200


@pytest.mark.asyncio
async def test_deleting_the_rule_takes_its_lifecycle_with_it(client):
    rule_id = await _rule(client)
    await _enable(client)
    await _put(client, rule_id, owner="x")
    assert await _row(rule_id) is not None
    assert (await client.delete(f"/api/rules/{rule_id}")).status_code == 204
    assert await _row(rule_id) is None


# ── Expiry ────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_setting_an_automatic_expiry_schedules_it_and_removing_it_clears_it(client):
    rule_id = await _rule(client)
    await _enable(client)
    when = datetime.now(timezone.utc) + timedelta(hours=3)
    resp = await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": when.isoformat(), "auto_disable": True})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["auto_disable"] is True and body["expiry_state"] == "scheduled"
    assert datetime.fromisoformat(body["expires_at"]) == when
    row = await _row(rule_id)
    assert row.expiry_next_try == row.expires_at and row.expiry_attempts == 0 and row.expiry_since is None   # due at the expiry, never earlier
    # an offset other than UTC is the same instant
    plus2 = when.astimezone(timezone(timedelta(hours=2)))
    assert (await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": plus2.isoformat(), "auto_disable": True,
                                                                             "expected_updated_at": body["updated_at"]})).json()["updated_at"] == body["updated_at"]
    gone = await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": None, "expected_updated_at": body["updated_at"]})
    assert gone.status_code == 200 and gone.json()["expires_at"] is None and gone.json()["expiry_state"] == "none" and gone.json()["auto_disable"] is False
    assert (await _row(rule_id)).expiry_next_try is None
    events = [e for e in await _audit() if e.action == "expiry_update"]
    assert [e.details["new"]["auto_disable"] for e in events] == [True, False]


@pytest.mark.asyncio
async def test_a_reminder_expiry_is_not_scheduled(client):
    rule_id = await _rule(client)
    await _enable(client)
    body = (await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": _soon(), "auto_disable": False})).json()
    assert body["expiry_state"] == "none" and body["auto_disable"] is False and body["expires_at"] is not None
    assert (await _row(rule_id)).expiry_next_try is None


@pytest.mark.asyncio
async def test_the_expiry_has_to_lie_ahead_and_carry_a_time_zone(client):
    rule_id = await _rule(client)
    await _enable(client)
    url = f"/api/rules/{rule_id}/lifecycle/expiry"
    for when in (datetime.now(timezone.utc) - timedelta(days=1), datetime.now(timezone.utc) + timedelta(minutes=4)):
        resp = await client.put(url, json={"expires_at": when.isoformat(), "auto_disable": True})
        assert resp.status_code == 422 and _code(resp) == "RULE_EXPIRY_IN_PAST", when
    assert (await client.put(url, json={"expires_at": _soon(minutes=6), "auto_disable": True})).status_code == 200
    naive = (datetime.now(timezone.utc) + timedelta(days=2)).replace(tzinfo=None).isoformat()
    for bad in ({"expires_at": naive, "auto_disable": True},                                          # no offset: which instant?
                {"expires_at": None, "auto_disable": True},                                         # automatic needs a date
                {"expires_at": (datetime.now(timezone.utc) + timedelta(days=4000)).isoformat()},    # a typo, not a plan
                {"expires_at": "yesterday"}):
        assert (await client.put(url, json=bad)).status_code == 422, bad


@pytest.mark.asyncio
async def test_the_expiry_cannot_be_changed_while_the_job_works_on_it(client):
    rule_id = await _rule(client)
    await _enable(client)
    await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": _soon(), "auto_disable": True})
    for state in ("running", "verifying"):
        await _set_row(rule_id, expiry_state=state)
        resp = await _expiry(client, rule_id, None)
        assert resp.status_code == 409 and _code(resp) == "RULE_EXPIRY_RUNNING"
        assert (await client.post(f"/api/rules/{rule_id}/lifecycle/clear")).status_code == 409
    assert (await _row(rule_id)).expires_at is not None


@pytest.mark.asyncio
async def test_a_new_date_starts_the_expiry_over(client):
    rule_id = await _rule(client)
    await _enable(client)
    first = (await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": _soon(), "auto_disable": True})).json()
    await _set_row(rule_id, expiry_state="failed", expiry_attempts=3, expiry_since=datetime.now(timezone.utc), expiry_detail={"code": "management_path"})
    later = datetime.now(timezone.utc) + timedelta(days=2)
    body = (await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": later.isoformat(), "auto_disable": True,
                                                                             "expected_updated_at": first["updated_at"]})).json()
    assert body["expiry_state"] == "scheduled" and body["expiry_detail"] is None
    row = await _row(rule_id)
    assert (row.expiry_attempts, row.expiry_since) == (0, None) and row.expiry_next_try == row.expires_at


@pytest.mark.asyncio
@pytest.mark.parametrize("state,allowed", [("failed", True), ("skipped", True), ("none", False), ("scheduled", False), ("running", False),
                                           ("verifying", False), ("done", False), ("missed", False)])
async def test_retrying_the_expiry_only_for_a_skipped_or_failed_one(client, state, allowed):
    rule_id = await _rule(client)
    await _enable(client)
    await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": _soon(), "auto_disable": True})
    await _set_row(rule_id, expiry_state=state, expiry_attempts=5, expiry_since=datetime.now(timezone.utc) - timedelta(hours=30),
                   expiry_detail={"code": "management_path"})
    resp = await client.post(f"/api/rules/{rule_id}/lifecycle/retry-expiry")
    if not allowed:
        assert resp.status_code == 409 and _code(resp) == "RULE_EXPIRY_NOT_RETRYABLE"
        return
    assert resp.status_code == 200, resp.text
    row = await _row(rule_id)
    assert row.expiry_state == "scheduled" and row.expiry_attempts == 0 and row.expiry_detail is None
    assert abs((row.expiry_next_try - datetime.now(timezone.utc)).total_seconds()) < 30                      # due now
    assert abs((row.expiry_since - datetime.now(timezone.utc)).total_seconds()) < 30                         # the 24 hours count from the decision to retry
    event = [e for e in await _audit() if e.action == "expiry_update"][-1]
    assert event.details["retry"] is True and event.details["previous_state"] == state


@pytest.mark.asyncio
async def test_retry_needs_an_automatic_expiry_to_retry(client):
    rule_id = await _rule(client)
    await _enable(client)
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/retry-expiry")).status_code == 409           # no row at all
    await _put(client, rule_id, owner="x")
    await _set_row(rule_id, expiry_state="failed")                                                         # a state without expiry date or automatic mark
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/retry-expiry")).status_code == 409


# ── Recertify ─────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_recertifying_records_who_and_moves_the_review_date_by_the_interval(client):
    rule_id = await _rule(client)
    await _enable(client, rule_review_interval_days=90)
    resp = await client.post(f"/api/rules/{rule_id}/lifecycle/recertify", json={"comment": "  still needed for the DNS relay  "})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["review_on"] == (datetime.now(timezone.utc).date() + timedelta(days=90)).isoformat()
    assert body["reviewed_by"] == "admin" and body["reviewed_at"] is not None
    event = [e for e in await _audit() if e.action == "recertify"][0]
    assert event.details["comment"] == "still needed for the DNS relay" and event.details["review_on"] == body["review_on"]
    assert event.entity_id == rule_id and event.entity_name == "Allow DNS"
    # an explicit date wins; the past is refused; both answer without a body
    day = (date.today() + timedelta(days=10)).isoformat()
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/recertify", json={"review_on": day})).json()["review_on"] == day
    refused = await client.post(f"/api/rules/{rule_id}/lifecycle/recertify", json={"review_on": (date.today() - timedelta(days=2)).isoformat()})
    assert refused.status_code == 422 and _code(refused) == "RULE_REVIEW_IN_PAST"
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/recertify", json={"comment": "c" * 501})).status_code == 422


@pytest.mark.asyncio
async def test_recertify_keeps_owner_and_expiry_and_checks_the_version_only_when_sent(client):
    rule_id = await _rule(client)
    await _enable(client)
    first = (await _put(client, rule_id, owner="keeper", ticket="T-1")).json()
    await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": _soon(), "auto_disable": True, "expected_updated_at": first["updated_at"]})
    body = (await client.post(f"/api/rules/{rule_id}/lifecycle/recertify")).json()                              # no version sent: allowed
    assert (body["owner"], body["ticket"], body["auto_disable"], body["expiry_state"]) == ("keeper", "T-1", True, "scheduled")
    stale = await client.post(f"/api/rules/{rule_id}/lifecycle/recertify", json={"expected_updated_at": first["updated_at"]})
    assert stale.status_code == 409 and _code(stale) == "RULE_LIFECYCLE_CHANGED"


# ── Clear ─────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_clearing_forgets_everything_and_is_audited(client):
    rule_id = await _rule(client)
    await _enable(client)
    first = (await _put(client, rule_id, owner="gone", ticket="T-9")).json()
    resp = await client.post(f"/api/rules/{rule_id}/lifecycle/clear", json={"expected_updated_at": first["updated_at"]})
    assert resp.status_code == 200 and resp.json()["owner"] is None and resp.json()["updated_at"] is None
    assert await _row(rule_id) is None
    event = [e for e in await _audit() if e.action == "update"][-1]
    assert event.details["cleared"] is True and event.details["changes"]["owner"] == {"old": "gone", "new": None}
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/clear")).status_code == 200                       # nothing left: still fine
    again = await _put(client, rule_id, owner="again")
    assert again.status_code == 200                                                                               # a stale mark of a cleared row would conflict, None does not
    assert (await client.post(f"/api/rules/{rule_id}/lifecycle/clear", json={"expected_updated_at": first["updated_at"]})).status_code == 409


# ── Rights (B13 3) ────────────────────────────────────────────────────────────────────────────────────────

def test_the_new_permission_is_in_the_catalogue_and_in_the_built_in_roles_by_its_tier():
    perm = permissions.BY_NAME["policy.recertify"]
    assert (perm.tier, perm.area, perm.admin_only, perm.secret) == ("prepare", "policy", False, False)
    for may_deploy in (True, False):
        assert "policy.recertify" in permissions.builtin_permissions("operator", operators_may_deploy=may_deploy)
    assert "policy.recertify" in permissions.builtin_permissions("admin", operators_may_deploy=True)
    assert "policy.recertify" not in permissions.builtin_permissions("read_only", operators_may_deploy=True)
    # a token of scope read cannot hold a prepare permission; deploy and admin can
    assert "policy.recertify" not in permissions.scope_permissions("read")
    assert "policy.recertify" in permissions.scope_permissions("deploy") and "policy.recertify" in permissions.scope_permissions("admin")


@pytest.mark.parametrize("method,path,needs", [
    ("GET", "/api/rules/lifecycle", "policy.read"), ("GET", "/api/rules/x/lifecycle", "policy.read"),
    ("PUT", "/api/rules/x/lifecycle", "policy.write"), ("POST", "/api/rules/x/lifecycle/clear", "policy.write"),
    ("PUT", "/api/rules/x/lifecycle/expiry", "policy.deploy"), ("POST", "/api/rules/x/lifecycle/retry-expiry", "policy.deploy"),
    ("POST", "/api/rules/x/lifecycle/recertify", "policy.recertify"),
])
def test_every_route_is_in_the_table_with_its_permission(method, path, needs):
    entry = route_index.resolve(app, method, path)
    assert entry is not None and entry.permission == needs and entry.flags == ""


@pytest.mark.parametrize("method,path,read_only,operator,operator_no_deploy", [
    ("GET", "/api/rules/lifecycle", False, False, False),
    ("PUT", "/api/rules/x/lifecycle", True, False, False),
    ("POST", "/api/rules/x/lifecycle/clear", True, False, False),
    ("POST", "/api/rules/x/lifecycle/recertify", True, False, False),
    ("PUT", "/api/rules/x/lifecycle/expiry", True, False, True),
    ("POST", "/api/rules/x/lifecycle/retry-expiry", True, False, True),
])
def test_what_the_built_in_roles_may_call(method, path, read_only, operator, operator_no_deploy):
    permission = route_index.resolve(app, method, path).permission
    entry_denied = lambda role, may: not permissions.decide(permissions.builtin_permissions(role, operators_may_deploy=may), None, method, permission).allowed
    assert entry_denied("read_only", True) is read_only
    assert entry_denied("operator", True) is operator
    assert entry_denied("operator", False) is operator_no_deploy
    assert entry_denied("admin", True) is False


@pytest.mark.asyncio
async def test_a_reader_reads_but_cannot_write_anything(client):
    rule_id = await _rule(client)
    await _enable(client)
    await _put(client, rule_id, owner="x")
    reader = await _account(client, "lc-reader", "read_only")
    try:
        assert (await reader.get(f"/api/rules/{rule_id}/lifecycle")).status_code == 200
        assert (await reader.get("/api/rules/lifecycle")).status_code == 200
        assert (await reader.get("/api/rules")).json()[0]["lifecycle"]["owner"] == "x"
        for method, path, body in (("PUT", "", {"owner": "y"}), ("POST", "/clear", None), ("POST", "/recertify", None),
                                   ("PUT", "/expiry", {"expires_at": None}), ("POST", "/retry-expiry", None)):
            resp = await reader.request(method, f"/api/rules/{rule_id}/lifecycle{path}", json=body)
            assert resp.status_code == 403, (method, path, resp.text)
    finally:
        await reader.aclose()
    assert (await _row(rule_id)).owner == "x"
    denied = [e for e in await _audit("rule") if e.status == "denied"]
    assert denied                                                                                                   # the refused writes stay attributable


@pytest.mark.asyncio
async def test_an_operator_who_may_not_deploy_cannot_touch_the_expiry_but_prepares_and_recertifies(client):
    rule_id = await _rule(client)
    await _enable(client)
    op = await _account(client, "lc-operator", "operator")
    try:
        assert (await op.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": _soon(), "auto_disable": True})).status_code == 200   # may deploy: yes
        assert (await client.put("/api/settings/governance", json={"operators_may_deploy": False})).status_code == 200
        denied = await op.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": None})
        assert denied.status_code == 403 and _code(denied) == "DEPLOY_NEEDS_ADMIN"
        assert (await op.post(f"/api/rules/{rule_id}/lifecycle/retry-expiry")).status_code == 403
        stamp = (await op.get(f"/api/rules/{rule_id}/lifecycle")).json()["updated_at"]
        assert (await op.put(f"/api/rules/{rule_id}/lifecycle", json={"owner": "op", "expected_updated_at": stamp})).status_code == 200
        assert (await op.post(f"/api/rules/{rule_id}/lifecycle/recertify")).status_code == 200
        # removing an automatic expiry is as much a decision about the firewall as setting it was
        cleared = await op.post(f"/api/rules/{rule_id}/lifecycle/clear")
        assert cleared.status_code == 403 and _code(cleared) == "DEPLOY_NEEDS_ADMIN"
        assert (await _row(rule_id)).expires_at is not None
        assert (await client.post(f"/api/rules/{rule_id}/lifecycle/clear")).status_code == 200                       # the administrator may
    finally:
        await client.put("/api/settings/governance", json={"operators_may_deploy": True})
        await op.aclose()


@pytest.mark.asyncio
async def test_an_operator_clears_plain_data_without_the_right_to_deploy(client):
    rule_id = await _rule(client)
    await _enable(client)
    await _put(client, rule_id, owner="o")
    await client.put(f"/api/rules/{rule_id}/lifecycle/expiry", json={"expires_at": _soon(), "auto_disable": False, "expected_updated_at": (await client.get(f"/api/rules/{rule_id}/lifecycle")).json()["updated_at"]})
    op = await _account(client, "lc-op2", "operator")
    try:
        await client.put("/api/settings/governance", json={"operators_may_deploy": False})
        assert (await op.post(f"/api/rules/{rule_id}/lifecycle/clear")).status_code == 200                              # a reminder is no firewall decision
    finally:
        await client.put("/api/settings/governance", json={"operators_may_deploy": True})
        await op.aclose()
    assert await _row(rule_id) is None


@pytest.mark.asyncio
async def test_a_reviewer_role_can_recertify_without_being_able_to_edit(client):
    rule_id = await _rule(client)
    await _enable(client)
    role = await client.post("/api/roles", json={"name": "Rule Reviewer", "permissions": ["policy.read", "policy.recertify"]})
    assert role.status_code == 201, role.text
    reviewer = await _account(client, "lc-reviewer", role.json()["key"])
    try:
        assert (await reviewer.post(f"/api/rules/{rule_id}/lifecycle/recertify", json={"comment": "checked"})).status_code == 200
        assert (await reviewer.get(f"/api/rules/{rule_id}/lifecycle")).json()["reviewed_by"] == "lc-reviewer"
        assert (await reviewer.put(f"/api/rules/{rule_id}/lifecycle", json={"owner": "x"})).status_code == 403
        assert (await reviewer.put(f"/api/rules/{rule_id}", json={"description": "x"})).status_code == 403
    finally:
        await reviewer.aclose()


@pytest.mark.asyncio
async def test_a_read_token_reads_and_a_deploy_token_recertifies_with_the_name_of_the_token(client):
    rule_id = await _rule(client)
    await _enable(client)
    tokens = {}
    for scope in ("read", "deploy"):
        resp = await client.post("/api/tokens", json={"name": f"lc-{scope}", "scope": scope, "current_password": PASSWORD})
        assert resp.status_code == 201, resp.text
        tokens[scope] = resp.json()["token"]
    reader, deployer = _bearer(tokens["read"]), _bearer(tokens["deploy"])
    try:
        assert (await reader.get(f"/api/rules/{rule_id}/lifecycle")).status_code == 200
        assert (await reader.post(f"/api/rules/{rule_id}/lifecycle/recertify")).status_code == 403
        assert (await reader.put(f"/api/rules/{rule_id}/lifecycle", json={"owner": "x"})).status_code == 403
        resp = await deployer.post(f"/api/rules/{rule_id}/lifecycle/recertify")
        assert resp.status_code == 200 and resp.json()["reviewed_by"] == "admin (API: lc-deploy)"
    finally:
        await reader.aclose()
        await deployer.aclose()
    assert access.denies("read", "PUT", "/api/rules/x/lifecycle") and not access.denies("deploy", "POST", "/api/rules/x/lifecycle/recertify")
    assert not access.denies("deploy", "PUT", "/api/rules/x/lifecycle/expiry")


# ── Audit (B11) ───────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_every_change_is_audited_with_old_and_new_values_in_the_operation_of_the_request(client):
    rule_id = await _rule(client, "Audited rule")
    await _enable(client)
    first = (await _put(client, rule_id, owner="one", ticket="T-1")).json()
    await _put(client, rule_id, owner="two", ticket="T-1", expected_updated_at=first["updated_at"])
    events = [e for e in await _audit() if e.action == "update"]
    assert [e.status for e in events] == ["success", "success"] and all(e.entity_id == rule_id and e.entity_name == "Audited rule" and e.actor == "admin" for e in events)
    assert events[0].details["changes"] == {"owner": {"old": None, "new": "one"}, "ticket": {"old": None, "new": "T-1"}}
    assert events[1].details["changes"] == {"owner": {"old": "one", "new": "two"}}                                       # only what changed
    # the same correlation id as the request entry, so the audit list shows one operation
    requests = [e for e in await _audit("rule") if e.action == "lifecycle" and e.status == "requested"]
    assert {e.correlation_id for e in events} <= {e.correlation_id for e in requests}


# ── Report (B13 8) ────────────────────────────────────────────────────────────────────────────────────────

async def _seed_report(client) -> dict:
    """Rules covering every filter: overdue, due soon, fine, expiring, expired, problem, ownerless, no data at all."""
    await _enable(client, rule_review_warn_days=14, rule_expiry_warn_days=7)
    ids = {}
    for name in ("overdue", "due", "fine", "expiring", "expired", "problem", "bare"):
        ids[name] = await _rule(client, f"rule {name}")
    today = datetime.now(timezone.utc).date()
    now = datetime.now(timezone.utc)
    for name, review, owner in (("overdue", today - timedelta(days=3), "ann"), ("due", today + timedelta(days=5), "bob"), ("fine", today + timedelta(days=60), "cy"),
                                ("expiring", None, "dee"), ("expired", None, "eve"), ("problem", None, None)):
        assert (await _put(client, ids[name], owner=owner, ticket=f"T-{name}")).status_code == 200
        await _set_row(ids[name], review_on=review)
    await _set_row(ids["expiring"], expires_at=now + timedelta(days=3), auto_disable=True, expiry_state="scheduled")
    await _set_row(ids["expired"], expires_at=now - timedelta(days=1), auto_disable=True, expiry_state="done")
    await _set_row(ids["problem"], expires_at=now - timedelta(hours=2), auto_disable=True, expiry_state="failed", expiry_detail={"code": "management_path"})
    return ids


@pytest.mark.asyncio
@pytest.mark.parametrize("flt,expected", [
    ("all", {"overdue", "due", "fine", "expiring", "expired", "problem", "bare"}),
    ("review_due", {"overdue", "due"}), ("review_overdue", {"overdue"}), ("expiring", {"expiring"}), ("expired", {"expired", "problem"}),
    ("problem", {"problem"}), ("no_owner", {"problem", "bare"}),
])
async def test_the_report_filters(client, flt, expected):
    ids = await _seed_report(client)
    report = (await client.get("/api/rules/lifecycle", params={"filter": flt})).json()
    names = {i["description"].removeprefix("rule ") for i in report["items"]}
    assert names == expected and report["total"] == len(expected) and report["filter"] == flt
    assert {i["rule_id"] for i in report["items"]} == {ids[n] for n in expected}


@pytest.mark.asyncio
async def test_the_report_rows_counts_and_order(client):
    await _seed_report(client)
    report = (await client.get("/api/rules/lifecycle")).json()
    assert report["counts"] == {"all": 7, "review_due": 2, "review_overdue": 1, "expiring": 1, "expired": 2, "problem": 1, "no_owner": 2}
    rows = {i["description"].removeprefix("rule "): i for i in report["items"]}
    assert [i["description"] for i in report["items"]][:3] == ["rule overdue", "rule due", "rule fine"]            # soonest review date first, undated last
    assert rows["overdue"]["review_state"] == "overdue" and rows["due"]["review_state"] == "due" and rows["fine"]["review_state"] == "ok" and rows["bare"]["review_state"] == "none"
    assert rows["problem"]["reason"] == "management_path" and rows["problem"]["expiry_state"] == "failed" and rows["expiring"]["expiring"] and rows["expired"]["expired"]
    assert rows["bare"]["updated_at"] is None and rows["bare"]["owner"] is None                                    # a rule without data is listed too
    assert rows["overdue"]["owner"] == "ann" and rows["overdue"]["ticket"] == "T-overdue" and rows["overdue"]["interface"] == "lan"


@pytest.mark.asyncio
async def test_the_warning_days_decide_what_is_due_and_expiring(client):
    ids = await _seed_report(client)
    await _enable(client, rule_review_warn_days=0, rule_expiry_warn_days=0)
    counts = (await client.get("/api/rules/lifecycle")).json()["counts"]
    assert counts["review_due"] == 1 and counts["expiring"] == 0                                                   # only the overdue one; nothing "soon"
    await _enable(client, rule_review_warn_days=90, rule_expiry_warn_days=30)
    counts = (await client.get("/api/rules/lifecycle")).json()["counts"]
    assert counts["review_due"] == 3 and counts["expiring"] == 1
    assert ids


@pytest.mark.asyncio
async def test_the_report_names_the_targets(client):
    await _enable(client)
    async with SessionLocal() as db:
        host = OpnsenseHost(name="fw-north", base_url="https://north.test", api_key="k")
        db.add(host)
        await db.commit()
        host_id = str(host.id)
    await _rule(client, "with target", target_host_ids=[host_id])
    assert (await client.get("/api/rules/lifecycle")).json()["items"][0]["targets"] == ["fw-north"]


@pytest.mark.asyncio
async def test_a_bad_filter_or_format_is_a_422(client):
    await _enable(client)
    assert (await client.get("/api/rules/lifecycle", params={"filter": "everything"})).status_code == 422
    assert (await client.get("/api/rules/lifecycle", params={"format": "xml"})).status_code == 422


@pytest.mark.asyncio
async def test_the_csv_has_a_fixed_header_the_byte_order_mark_and_safe_cells(client):
    rule_id = await _rule(client, "=cmd|' /C calc'!A0")
    other = await _rule(client, "Plain, with \"quotes\" and ümlaut")
    await _enable(client)
    await _put(client, rule_id, owner="@evil", ticket="+1+1")
    await _put(client, other, owner="-dash", ticket="ok")
    resp = await client.get("/api/rules/lifecycle", params={"format": "csv"})
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("text/csv")
    assert resp.headers["content-disposition"] == 'attachment; filename="opnexus-rule-lifecycle.csv"'
    raw = resp.content.decode("utf-8")
    assert raw.startswith("﻿") and "\r\n" in raw
    rows = list(csv.reader(io.StringIO(raw.lstrip("﻿"))))
    assert rows[0] == ["rule", "interface", "action", "targets", "owner", "ticket", "review_on", "reviewed_at", "reviewed_by", "expires_at",
                       "auto_disable", "expiry_state", "reason", "rule_id"]
    by_id = {r[-1]: r for r in rows[1:]}
    assert by_id[rule_id][0] == "'=cmd|' /C calc'!A0" and by_id[rule_id][4] == "'@evil" and by_id[rule_id][5] == "'+1+1"           # a spreadsheet would run these
    assert by_id[other][0] == 'Plain, with "quotes" and ümlaut' and by_id[other][4] == "'-dash" and by_id[other][10] == "no"
    filtered = await client.get("/api/rules/lifecycle", params={"format": "csv", "filter": "no_owner"})
    assert len(list(csv.reader(io.StringIO(filtered.text.lstrip("﻿"))))) == 1                                                  # header only: both have an owner


@pytest.mark.asyncio
async def test_the_report_needs_the_feature_to_be_on(client):
    assert (await client.get("/api/rules/lifecycle")).status_code == 409
    assert (await client.get("/api/rules/lifecycle", params={"format": "csv"})).status_code == 409


def test_the_review_state_around_the_edges():
    from app.services.rule_lifecycle_store import review_state
    today = date(2026, 12, 5)
    assert review_state(None, 14, today) == "none"
    assert review_state(today - timedelta(days=1), 14, today) == "overdue"
    assert review_state(today, 14, today) == "due"                                  # due today is due, not yet overdue
    assert review_state(today + timedelta(days=14), 14, today) == "due"
    assert review_state(today + timedelta(days=15), 14, today) == "ok"
    assert review_state(today, 0, today) == "due" and review_state(today + timedelta(days=1), 0, today) == "ok"
