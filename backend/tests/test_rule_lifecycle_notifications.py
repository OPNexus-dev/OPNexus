"""R22-3 (docs/DESIGN-CAPACITY-LIFECYCLE.md B6, B13 7): the three notification checks of the rule lifecycle - review due (one message for all
rules), expiry near (one per rule) and expiry problem (one per rule) - open and close as the data changes, say nothing while the
feature is off, and are rendered in both languages from codes."""
import json
import uuid
from datetime import date, datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.notification import NotificationProblem
from app.models.rule_lifecycle import RuleLifecycle
from app.services import notification_checks, notification_delivery, notification_i18n, notification_service, rule_lifecycle_service as job
from app.services.notification_service import run_notification_checks

TYPES = ("rule_review_due", "rule_expiring", "rule_expiry_problem")


@pytest.fixture(autouse=True)
def _only_lifecycle_checks(monkeypatch):
    monkeypatch.setattr(notification_service, "_CHECKS", [c for c in notification_service._CHECKS if c[0] in TYPES])


async def _rule(client, description="Allow DNS") -> uuid.UUID:
    resp = await client.post("/api/rules", json={"description": description, "interface": "lan", "destination_port": "53", "protocol": "tcp"})
    assert resp.status_code == 201, resp.text
    return uuid.UUID(resp.json()["id"])


async def _on(client, **extra):
    assert (await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": True, **extra})).status_code == 200


async def _row(rule_id, **values) -> None:
    """Writes lifecycle data directly (what the routes of R22-2 would have stored)."""
    async with SessionLocal() as db:
        row = await db.get(RuleLifecycle, rule_id)
        if row is None:
            row = RuleLifecycle(rule_id=rule_id, auto_disable=False, expiry_state="none", expiry_attempts=0, updated_at=datetime.now(timezone.utc), updated_by="t")
            db.add(row)
        for key, value in values.items():
            setattr(row, key, value)
        await db.commit()


async def _cycle() -> dict:
    async with SessionLocal() as db:
        return await run_notification_checks(db)


async def _open(kind) -> dict[str, dict]:
    async with SessionLocal() as db:
        rows = (await db.scalars(select(NotificationProblem).where(NotificationProblem.problem_type == kind, NotificationProblem.status == "open"))).all()
        return {r.dedup_key: r.context for r in rows}


def _in(**delta) -> datetime:
    return datetime.now(timezone.utc) + timedelta(**delta)


YESTERDAY = date.today() - timedelta(days=1)


# ── the wiring ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_three_checks_hang_on_the_switch_of_the_notification_settings():
    wired = {t: (flag, fn) for t, flag, fn in notification_service._CHECKS}
    assert wired == {"rule_review_due": ("rule_lifecycle_enabled", notification_checks.check_rule_review_due),
                     "rule_expiring": ("rule_lifecycle_enabled", notification_checks.check_rule_expiring),
                     "rule_expiry_problem": ("rule_lifecycle_enabled", notification_checks.check_rule_expiry_problem)}


# ── off means off ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_with_the_feature_off_the_checks_find_nothing_even_with_data(client):
    rule_id = await _rule(client)
    await _row(rule_id, review_on=YESTERDAY, expires_at=_in(days=1), auto_disable=True, expiry_state="failed", expiry_detail={"code": "write_failed"})
    async with SessionLocal() as db:
        assert [await check(db) for check in (notification_checks.check_rule_review_due, notification_checks.check_rule_expiring,
                                              notification_checks.check_rule_expiry_problem)] == [{}, {}, {}]
    assert await _cycle() == {"opened": 0, "resolved": 0}


@pytest.mark.asyncio
async def test_with_the_switch_of_the_notification_settings_off_nothing_new_is_opened(client):
    rule_id = await _rule(client)
    await _on(client)
    await _row(rule_id, review_on=YESTERDAY)
    assert (await client.put("/api/notifications/settings", json={"rule_lifecycle_enabled": False})).status_code == 200
    assert await _cycle() == {"opened": 0, "resolved": 0}
    assert (await client.put("/api/notifications/settings", json={"rule_lifecycle_enabled": True})).status_code == 200
    assert (await _cycle())["opened"] == 1


# ── rule_review_due: one message for all ─────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_many_rules_due_on_the_same_day_are_one_problem_that_shrinks_and_closes(client):
    await _on(client)
    ids = [await _rule(client, f"Rule {i:02d}") for i in range(13)]
    for rule_id in ids:
        await _row(rule_id, review_on=YESTERDAY, owner="Ops")
    assert await _cycle() == {"opened": 1, "resolved": 0}
    opened = await _open("rule_review_due")
    assert list(opened) == ["review"]
    ctx = opened["review"]
    assert ctx["count"] == 13 and len(ctx["rules"]) == 10 and ctx["more"] == 3 and ctx["rules"][0]["owner"] == "Ops"
    # a rule is recertified: same problem, new number, no new message
    await _row(ids[0], review_on=date.today() + timedelta(days=365))
    assert await _cycle() == {"opened": 0, "resolved": 0}
    assert (await _open("rule_review_due"))["review"]["count"] == 12
    for rule_id in ids[1:]:
        await _row(rule_id, review_on=date.today() + timedelta(days=30))
    assert await _cycle() == {"opened": 0, "resolved": 1}
    assert await _open("rule_review_due") == {}


@pytest.mark.asyncio
async def test_a_review_date_in_the_future_or_today_plus_one_is_not_due(client):
    await _on(client)
    rule_id = await _rule(client)
    await _row(rule_id, review_on=date.today() + timedelta(days=1))
    assert await _cycle() == {"opened": 0, "resolved": 0}
    await _row(rule_id, review_on=date.today())                       # "on or before today"
    assert await _cycle() == {"opened": 1, "resolved": 0}


# ── rule_expiring ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_expiry_inside_the_warning_days_opens_and_closes_when_moved_removed_or_done(client):
    await _on(client, rule_expiry_warn_days=7)
    near, far, moved = await _rule(client, "near"), await _rule(client, "far"), await _rule(client, "moved")
    await _row(near, expires_at=_in(days=3), auto_disable=True, expiry_state="scheduled", owner="Anna", ticket="CHG-1")
    await _row(far, expires_at=_in(days=10), auto_disable=True, expiry_state="scheduled")
    await _row(moved, expires_at=_in(days=2), auto_disable=False, expiry_state="none")
    assert await _cycle() == {"opened": 2, "resolved": 0}
    opened = await _open("rule_expiring")
    assert set(opened) == {str(near), str(moved)}
    assert opened[str(near)]["name"] == "near" and opened[str(near)]["owner"] == "Anna" and opened[str(near)]["auto_disable"] is True and opened[str(near)]["expired"] is False
    await _row(moved, expires_at=_in(days=30))                                              # moved out of the window
    assert await _cycle() == {"opened": 0, "resolved": 1}
    await _row(near, expires_at=None, auto_disable=False, expiry_state="none")               # removed
    assert await _cycle() == {"opened": 0, "resolved": 1}
    assert await _open("rule_expiring") == {}


@pytest.mark.asyncio
async def test_an_expiry_carried_out_closes_the_warning_and_a_failed_one_is_a_problem_not_a_warning(client):
    await _on(client)
    done, failed = await _rule(client, "done"), await _rule(client, "failed")
    await _row(done, expires_at=_in(hours=-1), auto_disable=True, expiry_state="scheduled")
    await _row(failed, expires_at=_in(hours=-1), auto_disable=True, expiry_state="scheduled")
    assert (await _cycle())["opened"] == 2 and set(await _open("rule_expiring")) == {str(done), str(failed)}      # past, not yet carried out: still a warning
    await _row(done, expiry_state="done")
    await _row(failed, expiry_state="failed", expiry_detail={"code": "write_failed", "hosts": ["fw1"]})
    result = await _cycle()
    assert result == {"opened": 1, "resolved": 2}                                            # both warnings closed, the problem opened
    assert await _open("rule_expiring") == {} and set(await _open("rule_expiry_problem")) == {str(failed)}


@pytest.mark.asyncio
async def test_a_reminder_that_has_passed_stays_open_until_somebody_moves_or_removes_it(client):
    await _on(client)
    rule_id = await _rule(client)
    await _row(rule_id, expires_at=_in(days=-3), auto_disable=False, expiry_state="none")
    await _cycle()
    assert (await _open("rule_expiring"))[str(rule_id)]["expired"] is True
    assert await _cycle() == {"opened": 0, "resolved": 0}                                    # once, not every cycle


# ── rule_expiry_problem ──────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_skipped_failed_and_missed_open_a_problem_each_and_done_or_a_new_expiry_closes_it(client):
    await _on(client)
    skipped, failed, missed, quiet = await _rule(client, "s"), await _rule(client, "f"), await _rule(client, "m"), await _rule(client, "q")
    await _row(skipped, expires_at=_in(days=-1), auto_disable=True, expiry_state="skipped", expiry_since=_in(hours=-3),
               expiry_detail={"code": "management_path", "hosts": ["fw1", "fw2"], "findings": [{"host": "fw1", "port": 443}]}, expiry_attempts=5)
    await _row(failed, expires_at=_in(days=-1), auto_disable=True, expiry_state="failed", expiry_detail={"code": "verify_failed", "hosts": ["fw2"]})
    await _row(missed, expires_at=_in(days=-1), auto_disable=True, expiry_state="missed", expiry_detail={"code": "missed"})
    await _row(quiet, expires_at=_in(days=-1), auto_disable=True, expiry_state="done")
    result = await _cycle()
    assert result["opened"] >= 3
    problems = await _open("rule_expiry_problem")
    assert set(problems) == {str(skipped), str(failed), str(missed)}
    assert problems[str(skipped)]["reason"] == "management_path" and problems[str(skipped)]["hosts"] == ["fw1", "fw2"] and problems[str(skipped)]["state"] == "skipped"
    assert "findings" not in problems[str(skipped)] and problems[str(failed)]["reason"] == "verify_failed"
    await _row(skipped, expiry_state="scheduled", expiry_detail=None)                        # "try again" pressed
    await _row(failed, expiry_state="done", expiry_detail=None)
    await _row(missed, expires_at=_in(days=2), expiry_state="scheduled", expiry_detail=None)  # moved to a new date
    assert (await _cycle())["resolved"] >= 3
    assert await _open("rule_expiry_problem") == {}


@pytest.mark.asyncio
async def test_a_skip_for_a_reason_that_passes_by_itself_alarms_only_after_an_hour(client):
    await _on(client)
    fresh, old, hard = await _rule(client, "fresh"), await _rule(client, "old"), await _rule(client, "hard")
    await _row(fresh, expires_at=_in(minutes=-20), auto_disable=True, expiry_state="skipped", expiry_since=_in(minutes=-20), expiry_detail={"code": "maintenance"})
    await _row(old, expires_at=_in(hours=-3), auto_disable=True, expiry_state="skipped", expiry_since=_in(hours=-2), expiry_detail={"code": "unreachable"})
    await _row(hard, expires_at=_in(minutes=-20), auto_disable=True, expiry_state="skipped", expiry_since=_in(minutes=-20), expiry_detail={"code": "draft_differs"})
    await _cycle()
    assert set(await _open("rule_expiry_problem")) == {str(old), str(hard)}


@pytest.mark.asyncio
async def test_a_removed_expiry_or_a_deleted_rule_closes_the_problem(client):
    await _on(client)
    kept, gone = await _rule(client, "kept"), await _rule(client, "gone")
    for rule_id in (kept, gone):
        await _row(rule_id, expires_at=_in(days=-1), auto_disable=True, expiry_state="failed", expiry_detail={"code": "write_failed"})
    await _cycle()
    assert len(await _open("rule_expiry_problem")) == 2
    assert (await client.post(f"/api/rules/{kept}/lifecycle/clear")).status_code == 200      # the expiry is removed
    assert (await client.delete(f"/api/rules/{gone}")).status_code == 204                    # the rule is deleted (the row goes with it)
    assert (await _cycle())["resolved"] == 2
    assert await _open("rule_expiry_problem") == {}


# ── the messages ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _problem(kind, **context) -> NotificationProblem:
    return NotificationProblem(problem_type=kind, dedup_key="k", context=context)


def test_every_reason_code_of_the_job_has_a_german_and_an_english_text():
    for code in (*job.REASONS, *job.OUTCOME_REASONS):
        de, en = notification_i18n._LIFECYCLE_REASON[code]
        assert de and en and de != en, code


@pytest.mark.parametrize("language", ["de", "en"])
def test_the_three_messages_name_what_matters_and_nothing_else(language):
    review = notification_delivery.render_message(_problem("rule_review_due", count=12, more=2, rules=[
        {"name": "Allow DNS", "owner": "Ops", "review_on": "2026-12-01"}, {"name": "Allow NTP", "owner": None, "review_on": "2026-12-02"}]), "opened", language)
    assert "12" in review[1] and "Allow DNS" in review[1] and "Ops" in review[1] and "2026-12-01" in review[1] and "2" in review[1]
    assert review[0] == ("OPNexus: Regel-Prüfung fällig" if language == "de" else "OPNexus: Rule review due")
    expiring = notification_delivery.render_message(_problem("rule_expiring", name="Temp VPN", expires_at="2026-12-10T08:00:00+00:00", auto_disable=True,
                                                             expired=False, owner="Anna"), "opened", language)
    assert "Temp VPN" in expiring[1] and "2026-12-10 08:00 UTC" in expiring[1] and "Anna" in expiring[1]
    problem = notification_delivery.render_message(_problem("rule_expiry_problem", name="Temp VPN", state="skipped", reason="management_path", hosts=["fw1"],
                                                            gave_up=True), "opened", language)
    de, en = notification_i18n._LIFECYCLE_REASON["management_path"]
    assert (de if language == "de" else en) in problem[1] and "fw1" in problem[1] and "Temp VPN" in problem[1] and "24" in problem[1]
    for _, body in (review, expiring, problem):
        assert "10.9.9.0" not in body and "None" not in body


@pytest.mark.parametrize("kind", TYPES)
@pytest.mark.parametrize("language", ["de", "en"])
def test_a_closed_problem_says_resolved(kind, language):
    subject, body = notification_delivery.render_message(_problem(kind, name="Allow DNS"), "resolved", language)
    assert subject.endswith("behoben" if language == "de" else "resolved") and "Allow DNS" in body


def test_a_reason_the_table_does_not_know_is_shown_as_it_is_and_never_lost():
    _s, body = notification_delivery.render_message(_problem("rule_expiry_problem", name="x", state="failed", reason="something_new"), "opened", "en")
    assert "something_new" in body


@pytest.mark.asyncio
async def test_the_message_goes_out_once_over_the_webhook_with_the_context(client, respx_mock):
    await _on(client)
    rule_id = await _rule(client, "Temp VPN")
    await _row(rule_id, expires_at=_in(days=-1), auto_disable=True, expiry_state="failed", expiry_detail={"code": "verify_failed", "hosts": ["fw1"]})
    assert (await client.put("/api/notifications/settings", json={"webhook_enabled": True, "webhook_url": "https://hooks.test/n", "language": "en"})).status_code == 200
    route = respx_mock.post("https://hooks.test/n").mock(return_value=httpx.Response(200))
    await _cycle()
    await _cycle()
    sent = [json.loads(c.request.content) for c in route.calls]
    assert len(sent) == 1 and sent[0]["problem_type"] == "rule_expiry_problem" and sent[0]["context"]["reason"] == "verify_failed"
    assert "Temp VPN" in sent[0]["message"] and "not clean" in sent[0]["message"]


@pytest.mark.asyncio
async def test_the_problem_list_api_accepts_the_new_types(client):
    await _on(client)
    rule_id = await _rule(client)
    await _row(rule_id, review_on=YESTERDAY)
    await _cycle()
    resp = await client.get("/api/notifications/problems")
    assert resp.status_code == 200, resp.text
    assert [p["problem_type"] for p in resp.json()] == ["rule_review_due"]
