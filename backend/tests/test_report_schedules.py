"""1.47 A-8: scheduled reports by e-mail.

A local SMTP server (plain, on 127.0.0.1) receives the real messages; nothing leaves the test. Marker strings in names must never appear where they do not belong
(audit details, the row of the schedule, the alarm); the rights of the planning account are judged again at every send; a restart cannot send a slot twice."""
import asyncio
import email
import inspect
import re
import uuid
from datetime import datetime, timedelta, timezone
from email import policy

import pytest
import pytest_asyncio
from sqlalchemy import select, update

from app import main, permissions
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.compliance_result import ComplianceResult
from app.models.notification import NotificationProblem
from app.models.report_schedule import ReportSchedule
from app.models.host import OpnsenseHost
from app.services import (audit_report_service, notification_delivery, notification_i18n, notification_service, notification_settings_service, report_content_service as content,
                          report_schedule_service as service, report_texts)
from tests.test_api_tokens import _bearer, _make
from tests.test_dhcp_leases import _account
from tests.test_notifications import _create_host

KNOWN = "ops@example.com"
OUTSIDE = "auditor@example.org"
MARK = "markzz41report"


# ── a small SMTP server that keeps what it was sent ─────────────────────────────────────────────────────────────────────────────

class Mailbox:
    def __init__(self):
        self.messages: list[dict] = []
        self.refuse = False

    async def handle(self, reader, writer):
        envelope = {"from": None, "to": [], "data": b""}
        try:
            writer.write(b"220 test ESMTP\r\n")
            data_mode, lines = False, []
            while True:
                line = await reader.readline()
                if not line:
                    break
                if data_mode:
                    if line == b".\r\n":
                        data_mode = False
                        envelope["data"] = b"".join(lines).replace(b"\r\n..", b"\r\n.")
                        self.messages.append(dict(envelope))
                        writer.write(b"250 queued\r\n")
                        await writer.drain()
                        envelope, lines = {"from": None, "to": [], "data": b""}, []
                    else:
                        lines.append(line)
                    continue
                cmd = line.decode().strip()
                upper = cmd.upper()
                if upper.startswith("MAIL FROM"):
                    envelope["from"] = cmd.split(":", 1)[1].strip(" <>")
                elif upper.startswith("RCPT TO"):
                    envelope["to"].append(cmd.split(":", 1)[1].strip(" <>"))
                if upper.startswith("DATA"):
                    if self.refuse:
                        writer.write(b"554 refused\r\n")
                    else:
                        data_mode = True
                        writer.write(b"354 go\r\n")
                elif upper.startswith("QUIT"):
                    writer.write(b"221 bye\r\n")
                    await writer.drain()
                    break
                elif upper.startswith("EHLO"):
                    writer.write(b"250 test\r\n")
                else:
                    writer.write(b"250 ok\r\n")
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    def parsed(self, index: int = -1):
        return email.message_from_bytes(self.messages[index]["data"], policy=policy.default)


@pytest_asyncio.fixture
async def mailbox():
    box = Mailbox()
    server = await asyncio.start_server(box.handle, "127.0.0.1", 0)
    box.port = server.sockets[0].getsockname()[1]
    yield box
    server.close()
    await server.wait_closed()


async def _smtp(port, *, to=(KNOWN,), host="127.0.0.1"):
    async with SessionLocal() as db:
        row = await notification_settings_service.get_settings(db)
        row.smtp_host, row.smtp_port, row.smtp_security = host, port, "none"
        row.smtp_username, row.smtp_password_set = None, False
        row.smtp_from_address, row.smtp_to_addresses = "opnexus@example.com", list(to)
        await db.commit()


async def _role(client, names):
    key = f"rep-{uuid.uuid4().hex[:8]}"
    assert (await client.post("/api/roles", json={"name": key, "permissions": names})).status_code == 201
    return key


async def _planner(client, names):
    """(role key, a logged-in client of a new account with that role, its user name)."""
    key = await _role(client, names)
    api = await _account(client, "planner", key)
    me = (await api.get("/api/auth/me")).json()
    return key, api, me["username"]


def _body(**over):
    body = {"name": "Weekly changes", "kind": "changes", "cadence": "weekly", "weekday": 0, "hour_utc": 6, "recipients": [KNOWN], "language": "en"}
    body.update(over)
    return body


async def _row(sched_id) -> ReportSchedule:
    async with SessionLocal() as db:
        return await db.get(ReportSchedule, uuid.UUID(sched_id))


async def _make_due(sched_id):
    async with SessionLocal() as db:
        await db.execute(update(ReportSchedule).where(ReportSchedule.id == uuid.UUID(sched_id)).values(next_run_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
        await db.commit()


async def _run_due():
    async with SessionLocal() as db:
        return await service.run_due(db)


async def _send_audit(sched_id):
    async with SessionLocal() as db:
        return (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "report_schedule", AuditEvent.action == "send", AuditEvent.entity_id == sched_id)
                                 .order_by(AuditEvent.created_at))).all()


async def _admin_schedule(client, mailbox, **over):
    await _smtp(mailbox.port)
    resp = await client.post("/api/report-schedules", json=_body(**over))
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


# ── the rhythm (pure) ───────────────────────────────────────────────────────────────────────────────────────────────────────

def _at(*args):
    return datetime(*args, tzinfo=timezone.utc)


def test_a_daily_slot_is_the_next_time_of_day_strictly_after_now():
    assert service.slot_after("daily", None, None, 6, _at(2026, 12, 19, 5, 59)) == _at(2026, 12, 19, 6)
    assert service.slot_after("daily", None, None, 6, _at(2026, 12, 19, 6, 0)) == _at(2026, 12, 20, 6)
    assert service.slot_after("daily", None, None, 6, _at(2026, 12, 31, 23)) == _at(2027, 1, 1, 6)


def test_a_weekly_slot_is_the_next_weekday_and_a_monthly_one_the_next_day_of_the_month():
    friday = _at(2026, 12, 18, 12)                       # a Friday
    assert friday.weekday() == 4
    assert service.slot_after("weekly", 4, None, 13, friday) == _at(2026, 12, 18, 13)
    assert service.slot_after("weekly", 4, None, 11, friday) == _at(2026, 12, 25, 11)
    assert service.slot_after("weekly", 0, None, 6, friday) == _at(2026, 12, 21, 6)
    assert service.slot_after("monthly", None, 28, 6, _at(2026, 12, 19)) == _at(2026, 12, 28, 6)
    assert service.slot_after("monthly", None, 1, 6, _at(2026, 12, 19)) == _at(2027, 1, 1, 6)
    assert service.slot_after("monthly", None, 15, 6, _at(2026, 1, 15, 6)) == _at(2026, 2, 15, 6)


def test_the_period_ends_one_step_before_the_next_slot():
    assert content.period_start("daily", _at(2026, 12, 20, 6)) == _at(2026, 12, 19, 6)
    assert content.period_start("weekly", _at(2026, 12, 21, 6)) == _at(2026, 12, 14, 6)
    assert content.period_start("monthly", _at(2027, 1, 15, 6)) == _at(2026, 12, 15, 6)
    assert content.period_start("monthly", _at(2026, 3, 28, 6)) == _at(2026, 2, 28, 6)


@pytest.mark.parametrize("values,ok", [
    (["a@example.com"], True), (["A@Example.COM", "a@example.com"], True), (["a@example.com, b@example.com"], False), (["a@example.com\r\nBcc: x@example.org"], False),
    (["a b@example.com"], False), (["a@example"], False), (["<a@example.com>"], False), ([], False), ([f"u{i}@example.com" for i in range(11)], False),
    (["a@@example.com"], False), (["a@exa..mple.com"], False)])
def test_recipients_are_plain_addresses(values, ok):
    result = service.normalize_recipients(values)
    assert (result is not None) is ok
    if ok:
        assert result == sorted(set(result), key=result.index) and all(r == r.lower() for r in result)


def test_the_german_table_has_the_keys_of_the_english_one_and_the_same_placeholders():
    assert set(report_texts.EN) == set(report_texts.TEXT_DE)
    for key, text in report_texts.EN.items():
        assert re.findall(r"{(\w+)}", text) == re.findall(r"{(\w+)}", report_texts.TEXT_DE[key]), key
    assert report_texts.tr("nope", "de") == "nope" and report_texts.tr("title.changes", "fr") == "Change report"


# ── the e-mail itself ──────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_send_email_keeps_its_old_shape_and_gains_html_attachments_and_recipients(mailbox):
    await _smtp(mailbox.port, to=("alarms@example.com",))
    async with SessionLocal() as db:
        row = await notification_settings_service.get_settings(db)
        await notification_delivery.send_email(row, "alarm", "plain body")
        await notification_delivery.send_email(row, "report", "text part", to=["x@example.com", "y@example.org"], html="<p>hello</p>", attachments=[("r.csv", b"a,b\r\n1,2\r\n", "text/csv")])
    first, second = mailbox.parsed(0), mailbox.parsed(1)
    assert mailbox.messages[0]["to"] == ["alarms@example.com"] and first.get_content_type() == "text/plain" and first.get_content().strip() == "plain body"
    assert mailbox.messages[1]["to"] == ["x@example.com", "y@example.org"]
    assert second.get_content_type() == "multipart/mixed"
    kinds = [(p.get_content_type(), p.get_filename()) for p in second.walk() if not p.is_multipart()]
    assert kinds == [("text/plain", None), ("text/html", None), ("text/csv", "r.csv")]
    assert second.get_body(preferencelist=("plain",)).get_content().strip() == "text part"
    assert [p for p in second.iter_attachments()][0].get_content() == "a,b\r\n1,2\r\n"


@pytest.mark.asyncio
async def test_send_email_without_any_recipient_is_refused():
    async with SessionLocal() as db:
        row = await notification_settings_service.get_settings(db)
        row.smtp_host, row.smtp_from_address, row.smtp_to_addresses = "127.0.0.1", "opnexus@example.com", []
        with pytest.raises(notification_delivery.NotificationDeliveryError):
            await notification_delivery.send_email(row, "s", "b", to=[])
        with pytest.raises(notification_delivery.NotificationDeliveryError):
            await notification_delivery.send_email(row, "s", "b")


# ── planning: who may plan what ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_admin_plans_lists_changes_and_deletes_a_schedule(client, mailbox):
    await _smtp(mailbox.port)
    created = await client.post("/api/report-schedules", json=_body(recipients=["Ops@Example.com", KNOWN, OUTSIDE], cadence="monthly", day_of_month=15, hour_utc=7, language="de"))
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["recipients"] == [KNOWN, OUTSIDE] and body["cadence"] == "monthly" and body["weekday"] is None and body["day_of_month"] == 15 and body["last_status"] is None
    assert datetime.fromisoformat(body["next_run_at"]) > datetime.now(timezone.utc) and body["hour_utc"] == 7 and body["planned_by"] == "admin"
    listing = (await client.get("/api/report-schedules")).json()
    assert [i["id"] for i in listing["items"]] == [body["id"]] and listing["smtp_configured"] is True and listing["may_enter_recipients"] is True
    assert KNOWN in listing["known_recipients"] and {k["kind"]: k["allowed"] for k in listing["kinds"]} == {"changes": True, "security": True, "recertification": True, "baselines": True}
    changed = await client.put(f"/api/report-schedules/{body['id']}", json=_body(name="Renamed", recipients=[KNOWN], cadence="daily", expected_version=body["version"]))
    assert changed.status_code == 200 and changed.json()["name"] == "Renamed" and changed.json()["weekday"] is None and changed.json()["day_of_month"] is None
    stale = await client.put(f"/api/report-schedules/{body['id']}", json=_body(name="Again", expected_version=body["version"]))
    assert stale.status_code == 409
    assert (await client.delete(f"/api/report-schedules/{body['id']}")).status_code == 204
    assert (await client.delete(f"/api/report-schedules/{body['id']}")).status_code == 404
    assert (await client.get("/api/report-schedules")).json()["items"] == []


@pytest.mark.asyncio
async def test_the_shape_of_a_schedule_is_checked(client, mailbox):
    await _smtp(mailbox.port)
    bad = [_body(cadence="weekly", weekday=None), _body(cadence="monthly", day_of_month=None), _body(cadence="monthly", day_of_month=29), _body(hour_utc=24), _body(kind="nothing"),
           _body(recipients=[]), _body(recipients=["no-address"]), _body(recipients=[f"u{i}@example.com" for i in range(11)]), _body(name="  "), _body(language="fr"),
           _body(recipients=[KNOWN + ", bcc@example.org"]), _body(cadence="yearly")]
    for body in bad:
        assert (await client.post("/api/report-schedules", json=body)).status_code in (400, 422), body
    assert (await client.get("/api/report-schedules")).json()["items"] == []


@pytest.mark.asyncio
async def test_a_planner_without_the_read_right_of_the_kind_cannot_plan_it(client, mailbox):
    await _smtp(mailbox.port)
    _, api, _ = await _planner(client, ["reports.read", "reports.plan", "audit.read"])
    try:
        assert (await api.post("/api/report-schedules", json=_body())).status_code == 201
        denied = await api.post("/api/report-schedules", json=_body(kind="security"))
        assert denied.status_code == 403 and denied.json()["detail"]["code"] == "REPORT_KIND_NOT_READABLE" and denied.json()["detail"]["params"]["permission"] == "security.read"
        assert {k["kind"]: k["allowed"] for k in (await api.get("/api/report-schedules")).json()["kinds"]}["security"] is False
    finally:
        await api.aclose()


@pytest.mark.asyncio
async def test_recipients_outside_the_known_ones_and_a_group_filter_need_settings_write(client, mailbox):
    await _smtp(mailbox.port)
    group = (await client.post("/api/groups", json={"name": "g-" + uuid.uuid4().hex[:6], "description": "", "host_ids": []})).json()["id"]
    _, api, _ = await _planner(client, ["reports.read", "reports.plan", "audit.read"])
    try:
        outside = await api.post("/api/report-schedules", json=_body(recipients=[KNOWN, OUTSIDE]))
        assert outside.status_code == 403 and outside.json()["detail"]["code"] == "REPORT_RECIPIENT_NOT_ALLOWED"
        filtered = await api.post("/api/report-schedules", json=_body(group_id=group))
        assert filtered.status_code == 403 and filtered.json()["detail"]["code"] == "REPORT_GROUP_FILTER_ADMIN"
        assert (await api.get("/api/report-schedules")).json()["known_recipients"] == [] and (await api.get("/api/report-schedules")).json()["groups"] == []     # no notifications.read, no settings.write
        ok = await api.post("/api/report-schedules", json=_body())
        assert ok.status_code == 201
        # an administrator's schedule with an outside address and a group: the planner may not keep either by editing it
        mine = (await client.post("/api/report-schedules", json=_body(name="admin one", recipients=[KNOWN, OUTSIDE], group_id=group))).json()
        edit = await api.put(f"/api/report-schedules/{mine['id']}", json=_body(name="admin one", recipients=[KNOWN, OUTSIDE], group_id=group))
        assert edit.status_code == 403 and edit.json()["detail"]["code"] == "REPORT_RECIPIENT_NOT_ALLOWED"
        edit = await api.put(f"/api/report-schedules/{mine['id']}", json=_body(name="admin one", recipients=[KNOWN], group_id=group))
        assert edit.status_code == 200 and edit.json()["group_id"] == group and edit.json()["planned_by"] != "admin"
        removing = await api.put(f"/api/report-schedules/{mine['id']}", json=_body(name="admin one", recipients=[KNOWN]))
        assert removing.status_code == 403 and removing.json()["detail"]["code"] == "REPORT_GROUP_FILTER_ADMIN"
    finally:
        await api.aclose()
    assert (await client.post("/api/report-schedules", json=_body(group_id=str(uuid.uuid4())))).json()["detail"]["code"] == "REPORT_GROUP_NOT_FOUND"


@pytest.mark.asyncio
async def test_a_group_that_a_schedule_uses_cannot_be_deleted(client, mailbox):
    await _smtp(mailbox.port)
    group = (await client.post("/api/groups", json={"name": "g-" + uuid.uuid4().hex[:6], "description": "", "host_ids": []})).json()["id"]
    sched = (await client.post("/api/report-schedules", json=_body(group_id=group))).json()["id"]
    refused = await client.delete(f"/api/groups/{group}")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "GROUP_USED_BY_REPORT"
    assert (await client.delete(f"/api/report-schedules/{sched}")).status_code == 204
    assert (await client.delete(f"/api/groups/{group}")).status_code == 204


@pytest.mark.asyncio
async def test_reading_needs_reports_read_and_writing_reports_plan(client):
    reader = await _planner(client, ["audit.read"])
    viewer = await _planner(client, ["reports.read"])
    try:
        assert (await reader[1].get("/api/report-schedules")).status_code == 403
        assert (await reader[1].get("/api/report-schedules/summary")).status_code == 403
        assert (await viewer[1].get("/api/report-schedules")).status_code == 200
        denied = await viewer[1].post("/api/report-schedules", json=_body())
        assert denied.status_code == 403 and denied.json()["detail"]["params"]["permission"] == "reports.plan"
    finally:
        await reader[1].aclose()
        await viewer[1].aclose()


@pytest.mark.asyncio
async def test_tokens_follow_the_tier_of_the_rights_and_reports_read_is_never_in_a_low_token(client, mailbox):
    await _smtp(mailbox.port)
    for scope in ("read", "deploy"):
        token = await _make(client, scope=scope, name=f"rep-{scope}")
        async with _bearer(token["token"]) as api:
            assert (await api.get("/api/report-schedules")).status_code == 403, scope      # reports.read is "secret": no token below scope admin holds it
    admin = await _make(client, scope="admin", name="rep-admin")
    async with _bearer(admin["token"]) as api:
        assert (await api.get("/api/report-schedules")).status_code == 200
        assert (await api.post("/api/report-schedules", json=_body())).status_code == 201


@pytest.mark.asyncio
async def test_the_number_of_schedules_is_limited(client, mailbox, monkeypatch):
    await _smtp(mailbox.port)
    monkeypatch.setattr(service, "MAX_SCHEDULES", 2)
    for n in range(2):
        assert (await client.post("/api/report-schedules", json=_body(name=f"s{n}"))).status_code == 201
    over = await client.post("/api/report-schedules", json=_body(name="s3"))
    assert over.status_code == 409 and over.json()["detail"]["code"] == "REPORT_LIMIT_REACHED"


# ── sending ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _firewall(client, name):
    return (await _create_host(client, name, f"https://{name}.test"))["id"]


@pytest.mark.asyncio
async def test_a_due_report_is_sent_once_with_html_text_and_csv_and_audited_without_content(client, mailbox, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").respond(200, json={"rows": []})
    host = await _firewall(client, f"fw-{MARK}")
    async with SessionLocal() as db:
        db.add(AuditEvent(correlation_id=str(uuid.uuid4()), actor="alice", kind="rule", action="create", status="success", entity_name=f"rule-{MARK}", host_id=host, host_name=f"fw-{MARK}",
                          created_at=datetime.now(timezone.utc) - timedelta(hours=2)))
        await db.commit()
    # the report covers the day up to the last time of day that has passed; with the hour of "now" that is within the last hour, so the event of two hours ago is in it at any time of day
    sched_id = await _admin_schedule(client, mailbox, cadence="daily", hour_utc=datetime.now(timezone.utc).hour, recipients=[KNOWN, OUTSIDE])
    await _make_due(sched_id)
    assert await _run_due() == {"due": 1, "sent": 1, "skipped": 0, "failed": 0}
    assert len(mailbox.messages) == 1 and mailbox.messages[0]["to"] == [KNOWN, OUTSIDE]
    message = mailbox.parsed()
    assert message["Subject"] == "OPNexus report: Change report" and message["To"] == f"{KNOWN}, {OUTSIDE}"
    text, html = message.get_body(preferencelist=("plain",)).get_content(), message.get_body(preferencelist=("html",)).get_content()
    assert "Change report" in text and "All firewalls" in text and "Operations: 1" in text and "Weekly changes" in text
    assert f"rule-{MARK}" in html and "<table" in html and "<script" not in html
    attachment = next(message.iter_attachments())
    assert attachment.get_filename().startswith("opnexus-changes-") and attachment.get_filename().endswith(".csv") and attachment.get_content_type() == "text/csv"
    raw = attachment.get_payload(decode=True)
    assert raw.startswith(b"\xef\xbb\xbf")                    # UTF-8 with a byte order mark, so Excel reads umlauts
    csv_text = raw.decode("utf-8-sig")
    assert f"rule-{MARK}" in csv_text and "alice" in csv_text
    # nothing is sent a second time: the slot moved on in the claim
    assert await _run_due() == {"due": 0, "sent": 0, "skipped": 0, "failed": 0} and len(mailbox.messages) == 1
    row = await _row(sched_id)
    assert row.last_status == "sent" and row.next_run_at > datetime.now(timezone.utc) and row.last_detail == {"reason": None, "recipients": 2}
    events = await _send_audit(sched_id)
    assert [(e.status, e.actor) for e in events] == [("success", "admin (geplant)")]
    assert events[0].details["recipients"] == [KNOWN, OUTSIDE] and events[0].details["report"] == "changes" and events[0].message == "Bericht gesendet"
    stored = f"{events[0].details} {events[0].message} {row.last_detail} {row.name}"
    assert MARK not in stored and "alice" not in stored, "no content in the audit entry or in the row"


@pytest.mark.asyncio
async def test_two_workers_never_send_the_same_slot_twice(client, mailbox):
    sched_id = await _admin_schedule(client, mailbox, cadence="daily")
    await _make_due(sched_id)

    async def worker():
        async with SessionLocal() as db:
            return await service.run_due(db)

    results = await asyncio.gather(worker(), worker(), worker())
    assert sum(r["sent"] for r in results) == 1 and len(mailbox.messages) == 1


@pytest.mark.asyncio
async def test_a_slot_that_was_claimed_but_never_finished_is_not_sent_again_and_is_reported_after_a_while(client, mailbox):
    sched_id = await _admin_schedule(client, mailbox, cadence="daily")
    async with SessionLocal() as db:                      # the state a process that died right after the claim leaves behind
        await db.execute(update(ReportSchedule).where(ReportSchedule.id == uuid.UUID(sched_id)).values(
            last_status="sending", last_run_at=datetime.now(timezone.utc) - timedelta(minutes=1), next_run_at=datetime.now(timezone.utc) + timedelta(hours=20)))
        await db.commit()
        assert await service.recover_interrupted(db) == 0          # too young: it may still be running
        await db.execute(update(ReportSchedule).values(last_run_at=datetime.now(timezone.utc) - timedelta(hours=1)))
        await db.commit()
        assert await service.recover_interrupted(db) == 1
    row = await _row(sched_id)
    assert row.last_status == "failed" and row.last_detail["reason"] == "interrupted" and mailbox.messages == []
    assert [p.dedup_key for p in await _problems()] == []          # the alarm is raised by the notification round, below
    async with SessionLocal() as db:
        await notification_service.run_notification_checks(db)
    problems = await _problems()
    assert [p.dedup_key for p in problems] == [sched_id] and problems[0].context["reason"] == "interrupted"


async def _problems():
    async with SessionLocal() as db:
        return (await db.scalars(select(NotificationProblem).where(NotificationProblem.problem_type == "report_not_sent", NotificationProblem.status == "open"))).all()


@pytest.fixture
def only_reports(monkeypatch):
    monkeypatch.setattr(notification_service, "_CHECKS", [c for c in notification_service._CHECKS if c[0] == "report_not_sent"])


@pytest.mark.asyncio
async def test_a_planner_who_lost_the_read_right_is_skipped_audited_and_reported_and_nothing_is_sent(client, mailbox, only_reports):
    await _smtp(mailbox.port)
    key, api, username = await _planner(client, ["reports.read", "reports.plan", "audit.read"])
    try:
        sched_id = (await api.post("/api/report-schedules", json=_body(cadence="daily"))).json()["id"]
    finally:
        await api.aclose()
    assert (await client.put(f"/api/roles/{key}", json={"name": key, "description": "", "permissions": ["reports.read", "reports.plan"]})).status_code == 200      # audit.read taken away
    await _make_due(sched_id)
    assert await _run_due() == {"due": 1, "sent": 0, "skipped": 1, "failed": 0}
    assert mailbox.messages == []
    row = await _row(sched_id)
    assert row.last_status == "skipped" and row.last_detail["reason"] == "creator_no_permission"
    events = await _send_audit(sched_id)
    assert [(e.status, e.details["reason"], e.actor) for e in events] == [("denied", "creator_no_permission", f"{username} (geplant)")]
    async with SessionLocal() as db:
        await notification_service.run_notification_checks(db)
    problems = await _problems()
    assert [p.dedup_key for p in problems] == [sched_id]
    assert problems[0].context == {"schedule_id": sched_id, "name": "Weekly changes", "report_kind": "changes", "status": "skipped", "reason": "creator_no_permission", "at": problems[0].context["at"]}
    subject, body = notification_delivery.render_message(problems[0], "opened", "en")
    assert subject == "OPNexus: Scheduled report not sent" and "Weekly changes (Change report)" in body and "may no longer read or plan" in body and KNOWN not in body
    subject, body = notification_delivery.render_message(problems[0], "opened", "de")
    assert subject == "OPNexus: Geplanter Bericht nicht versendet" and "Änderungsbericht" in body
    # a later successful send closes it without a "resolved" message
    assert (await client.put(f"/api/roles/{key}", json={"name": key, "description": "", "permissions": ["reports.read", "reports.plan", "audit.read"]})).status_code == 200
    await _make_due(sched_id)
    assert (await _run_due())["sent"] == 1 and len(mailbox.messages) == 1
    async with SessionLocal() as db:
        await notification_service.run_notification_checks(db)
    assert await _problems() == []


@pytest.mark.asyncio
async def test_a_deleted_planner_a_lost_plan_right_and_a_vanished_known_recipient_are_each_skipped(client, mailbox):
    await _smtp(mailbox.port)
    # the account is gone
    _, api, username = await _planner(client, ["reports.read", "reports.plan", "audit.read"])
    first = (await api.post("/api/report-schedules", json=_body(name="gone", cadence="daily"))).json()["id"]
    await api.aclose()
    users = (await client.get("/api/users")).json()
    assert (await client.delete(f"/api/users/{next(u['id'] for u in users if u['username'] == username)}")).status_code in (200, 204)
    # the plan right is gone
    key, api2, _ = await _planner(client, ["reports.read", "reports.plan", "audit.read"])
    second = (await api2.post("/api/report-schedules", json=_body(name="noplan", cadence="daily"))).json()["id"]
    await api2.aclose()
    await client.put(f"/api/roles/{key}", json={"name": key, "description": "", "permissions": ["reports.read", "audit.read"]})
    # a recipient that is no longer known, planned by an account without settings.write
    key3, api3, _ = await _planner(client, ["reports.read", "reports.plan", "audit.read"])
    third = (await api3.post("/api/report-schedules", json=_body(name="unknown", cadence="daily"))).json()["id"]
    await api3.aclose()
    await _smtp(mailbox.port, to=("someone-else@example.com",))
    for sched in (first, second, third):
        await _make_due(sched)
    assert await _run_due() == {"due": 3, "sent": 0, "skipped": 3, "failed": 0} and mailbox.messages == []
    assert [(await _row(s)).last_detail["reason"] for s in (first, second, third)] == ["creator_gone", "creator_no_permission", "recipient_not_allowed"]
    for sched in (first, second, third):
        assert [e.status for e in await _send_audit(sched)] == ["denied"]
    # an administrator may send to any address, so the same schedule planned by one is not skipped
    admin_one = (await client.post("/api/report-schedules", json=_body(name="admin", cadence="daily", recipients=[OUTSIDE]))).json()["id"]
    await _make_due(admin_one)
    assert (await _run_due())["sent"] == 1 and mailbox.messages[0]["to"] == [OUTSIDE]


@pytest.mark.asyncio
async def test_a_failing_mail_server_marks_the_schedule_failed_and_says_nothing_about_it_in_the_row(client, mailbox, only_reports):
    sched_id = await _admin_schedule(client, mailbox, cadence="daily")
    mailbox.refuse = True
    await _make_due(sched_id)
    assert await _run_due() == {"due": 1, "sent": 0, "skipped": 0, "failed": 1}
    row = await _row(sched_id)
    assert row.last_status == "failed" and row.last_detail == {"reason": "send_failed", "recipients": 1}
    assert [(e.status, e.details["reason"]) for e in await _send_audit(sched_id)] == [("error", "send_failed")]
    mailbox.refuse = False
    await _make_due(sched_id)
    assert (await _run_due())["sent"] == 1 and (await _row(sched_id)).last_status == "sent"


@pytest.mark.asyncio
async def test_without_a_mail_server_nothing_is_attempted_and_the_reason_is_recorded(client, mailbox):
    sched_id = await _admin_schedule(client, mailbox, cadence="daily")
    async with SessionLocal() as db:
        row = await notification_settings_service.get_settings(db)
        row.smtp_host = None
        await db.commit()
    await _make_due(sched_id)
    assert await _run_due() == {"due": 1, "sent": 0, "skipped": 0, "failed": 1}
    assert (await _row(sched_id)).last_detail["reason"] == "smtp_not_configured" and mailbox.messages == []
    assert (await client.post(f"/api/report-schedules/{sched_id}/send")).json()["detail"]["code"] == "REPORT_SMTP_NOT_CONFIGURED"
    assert (await client.get("/api/report-schedules")).json()["smtp_configured"] is False


@pytest.mark.asyncio
async def test_a_switched_off_schedule_and_one_that_is_not_due_are_left_alone(client, mailbox):
    off = await _admin_schedule(client, mailbox, name="off", cadence="daily", enabled=False)
    later = await _admin_schedule(client, mailbox, name="later", cadence="daily")
    await _make_due(off)
    assert await _run_due() == {"due": 0, "sent": 0, "skipped": 0, "failed": 0} and mailbox.messages == []
    assert (await _row(later)).next_run_at > datetime.now(timezone.utc)


@pytest.mark.asyncio
async def test_send_now_sends_with_the_same_checks_and_does_not_move_the_next_slot(client, mailbox):
    sched_id = await _admin_schedule(client, mailbox, cadence="weekly")
    before = (await _row(sched_id)).next_run_at
    done = await client.post(f"/api/report-schedules/{sched_id}/send")
    assert done.status_code == 200 and done.json()["outcome"] == "sent" and done.json()["last_status"] == "sent"
    assert len(mailbox.messages) == 1 and (await _row(sched_id)).next_run_at == before
    events = await _send_audit(sched_id)
    sends = [e for e in events if (e.details or {}).get("manual")]                 # besides the request frame every write route gets
    assert len(sends) == 1 and sends[0].actor == "admin" and sends[0].status == "success"
    async with SessionLocal() as db:
        await db.execute(update(ReportSchedule).values(last_status="sending", last_run_at=datetime.now(timezone.utc)))
        await db.commit()
    busy = await client.post(f"/api/report-schedules/{sched_id}/send")
    assert busy.status_code == 409 and busy.json()["detail"]["code"] == "REPORT_BUSY" and len(mailbox.messages) == 1
    assert (await client.post(f"/api/report-schedules/{uuid.uuid4()}/send")).status_code == 404


@pytest.mark.asyncio
async def test_send_now_of_somebody_elses_schedule_is_for_an_administrator_only(client, mailbox):
    """1.47 review L5: ``reports.plan`` let any operator send ANOTHER person's schedule (their recipients, their rights) because only the planner's rights were checked."""
    from tests.approval_flow_support import login, make_user
    sched_id = await _admin_schedule(client, mailbox, cadence="daily")
    await make_user(client, "rep-op", "operator")
    operator = await login("rep-op")
    try:
        refused = await operator.post(f"/api/report-schedules/{sched_id}/send")
        assert refused.status_code == 403 and refused.json()["detail"]["code"] == "REPORT_SEND_NOT_OWN" and mailbox.messages == []
        assert (await _row(sched_id)).last_status is None
        async with SessionLocal() as db:
            await db.execute(update(ReportSchedule).where(ReportSchedule.id == uuid.UUID(sched_id)).values(planned_by="rep-op"))
            await db.commit()
        own = await operator.post(f"/api/report-schedules/{sched_id}/send")
        assert own.status_code == 200 and own.json()["outcome"] in ("sent", "skipped")                      # the planner is the caller: the usual checks decide, not the ownership
    finally:
        await operator.aclose()
    assert (await client.post(f"/api/report-schedules/{sched_id}/send")).status_code == 200                 # an administrator may send any schedule


@pytest.mark.asyncio
async def test_a_change_of_the_schedule_clears_the_old_outcome_and_the_alarm(client, mailbox, only_reports):
    sched_id = await _admin_schedule(client, mailbox, cadence="daily")
    async with SessionLocal() as db:
        await db.execute(update(ReportSchedule).values(last_status="skipped", last_detail={"reason": "group_gone", "recipients": 1}, last_run_at=datetime.now(timezone.utc)))
        await db.commit()
        await notification_service.run_notification_checks(db)
    assert len(await _problems()) == 1
    version = next(i for i in (await client.get("/api/report-schedules")).json()["items"] if i["id"] == sched_id)["version"]
    assert (await client.put(f"/api/report-schedules/{sched_id}", json=_body(name="fixed", cadence="daily", expected_version=version))).status_code == 200
    async with SessionLocal() as db:
        await notification_service.run_notification_checks(db)
    assert await _problems() == []
    assert (await client.get("/api/notifications/settings")).json()["report_problems_enabled"] is True


@pytest.mark.asyncio
async def test_the_alarm_has_its_own_switch(client, mailbox, only_reports):
    sched_id = await _admin_schedule(client, mailbox, cadence="daily")
    async with SessionLocal() as db:
        await db.execute(update(ReportSchedule).values(last_status="failed", last_detail={"reason": "send_failed", "recipients": 1}, last_run_at=datetime.now(timezone.utc)))
        row = await notification_settings_service.get_settings(db)
        row.report_problems_enabled = False
        await db.commit()
        await notification_service.run_notification_checks(db)
    assert await _problems() == []
    async with SessionLocal() as db:
        row = await notification_settings_service.get_settings(db)
        row.report_problems_enabled = True
        await db.commit()
        await notification_service.run_notification_checks(db)
    assert [p.dedup_key for p in await _problems()] == [sched_id]


# ── the content of each kind ───────────────────────────────────────────────────────────────────────────────────────────────

async def _build(kind, language="en", group_id=None, cadence="daily"):
    async with SessionLocal() as db:
        return await content.build(db, kind, language, slot=datetime.now(timezone.utc), cadence=cadence, group_id=group_id)


@pytest.mark.asyncio
async def test_the_security_report_lists_the_firewalls_of_the_group_only_and_escapes_what_it_shows(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").respond(200, json={"rows": []})
    inside = await _firewall(client, "fw-sec-in")
    evil = await _create_host(client, "fw-<script>alert(1)</script>", "https://fw-evil.test")
    group = (await client.post("/api/groups", json={"name": "g-" + uuid.uuid4().hex[:6], "description": "", "host_ids": [inside]})).json()["id"]
    async with SessionLocal() as db:
        for host_id, score in ((inside, 80), (evil["id"], 55)):
            db.add(ComplianceResult(host_id=uuid.UUID(host_id), checked_at=datetime.now(timezone.utc), score=score,
                                    findings=[{"id": "x", "severity": "high", "passed": False, "params": {}}], error=None))
        await db.commit()
    everything = await _build("security")
    assert [r[0] for r in everything.rows][0].startswith("fw-<script>") and len(everything.rows) == 2        # worst score first
    only = await _build("security", group_id=uuid.UUID(group))
    assert [r[0] for r in only.rows] == ["fw-sec-in"] and only.rows[0][1:5] == ["80", "fair", "0", "1"] and only.scope.startswith("Device group: g-")
    html = content.to_html(everything, "en", name="n", planned_by="p")
    assert "<script>" not in html and "&lt;script&gt;" in html
    de = await _build("security", "de")
    assert de.title == "Sicherheitsbericht" and de.columns[1] == "Punkte" and de.scope == "Alle Firewalls"
    assert "Gerätegruppe: " in (await _build("security", "de", group_id=uuid.UUID(group))).scope


@pytest.mark.asyncio
async def test_the_change_report_cuts_at_the_period_and_the_group(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").respond(200, json={"rows": []})
    a, b = await _firewall(client, "fw-ch-a"), await _firewall(client, "fw-ch-b")
    group = (await client.post("/api/groups", json={"name": "g-" + uuid.uuid4().hex[:6], "description": "", "host_ids": [a]})).json()["id"]
    now = datetime.now(timezone.utc)
    async with SessionLocal() as db:
        for host, name, age in ((a, "in-group", 2), (b, "other", 2), (a, "too-old", 30)):
            db.add(AuditEvent(correlation_id=str(uuid.uuid4()), actor="bob", kind="rule", action="edit", status="success", entity_name=name, host_id=host, host_name="x",
                              created_at=now - timedelta(hours=age)))
        await db.commit()
    report = await _build("changes")
    assert sorted(r[4] for r in report.rows if r[4] in ("in-group", "other", "too-old")) == ["in-group", "other"] and "too-old" not in str(report.rows)
    grouped = await _build("changes", group_id=uuid.UUID(group))
    assert [r[4] for r in grouped.rows] == ["in-group"] and grouped.summary == [("Operations", "1")]
    assert grouped.period.startswith("Period: ") and grouped.period.endswith("(UTC)")


@pytest.mark.asyncio
async def test_the_csv_protects_every_cell_against_spreadsheet_formulas():
    data = content.ReportData(kind="changes", title="t", scope="s", period=None, columns=["a", "b"], rows=[["=1+1", "@x"], ["-cmd", "plain"]])
    text = content.to_csv(data).decode("utf-8")
    assert text.startswith("﻿") and "'=1+1" in text and "'@x" in text and "'-cmd" in text and "plain" in text


@pytest.mark.asyncio
async def test_the_baseline_report_has_a_row_per_firewall_with_levels_and_areas_but_no_value(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").respond(200, json={"rows": []})
    await _firewall(client, "fw-bl-none")
    report = await _build("baselines")
    row = next(r for r in report.rows if r[0] == "fw-bl-none")
    assert row[1] == "No baseline" and dict(report.summary)["Without baseline"] == "1"
    de = await _build("baselines", "de")
    assert next(r for r in de.rows if r[0] == "fw-bl-none")[1] == "Keine Basislinie"


@pytest.mark.asyncio
async def test_the_recertification_report_says_so_when_the_function_is_off_and_filters_by_group_when_on(client, respx_mock):
    with pytest.raises(content.FeatureOff):
        await _build("recertification")
    assert (await client.put("/api/settings/governance", json={"rule_lifecycle_enabled": True})).status_code == 200
    report = await _build("recertification")
    assert report.title == "Rule recertification" and report.rows == [] and dict(report.summary)["Rules"] == "0"
    with pytest.raises(content.GroupGone):
        await _build("recertification", group_id=uuid.uuid4())


@pytest.mark.asyncio
async def test_a_group_that_vanished_skips_the_send_instead_of_widening_it(client, mailbox):
    sched_id = await _admin_schedule(client, mailbox, cadence="daily")
    async with SessionLocal() as db:
        await db.execute(update(ReportSchedule).values(group_id=uuid.uuid4()))
        await db.commit()
    await _make_due(sched_id)
    assert (await _run_due())["skipped"] == 1 and mailbox.messages == [] and (await _row(sched_id)).last_detail["reason"] == "group_gone"


@pytest.mark.asyncio
async def test_a_report_of_a_switched_off_function_is_skipped_with_its_reason(client, mailbox):
    sched_id = await _admin_schedule(client, mailbox, cadence="daily", kind="recertification")
    await _make_due(sched_id)
    assert (await _run_due())["skipped"] == 1 and (await _row(sched_id)).last_detail["reason"] == "feature_off"


# ── wiring ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_loop_runs_behind_the_leader_gate_and_the_check_is_registered():
    assert '"report-schedules": _report_schedule_loop' in inspect.getsource(main.lifespan)
    assert any(c[0] == "report_not_sent" and c[1] == "report_problems_enabled" for c in notification_service._CHECKS)
    assert "report_not_sent" in notification_service._NO_RESOLVED_NOTICE


def test_the_new_rights_are_in_the_catalogue_with_their_tiers():
    assert permissions.BY_NAME["reports.read"].tier == "read" and permissions.BY_NAME["reports.read"].secret and permissions.BY_NAME["reports.plan"].tier == "prepare"
    operator = permissions.builtin_permissions("operator", operators_may_deploy=False)
    reader = permissions.builtin_permissions("read_only", operators_may_deploy=False)
    assert {"reports.read", "reports.plan"} <= operator and "reports.read" in reader and "reports.plan" not in reader


def test_every_route_of_the_router_is_in_the_route_table():
    from app.route_permissions import ROUTES
    table = {(m, p) for m, p, _perm, _flags in ROUTES if p.startswith("/api/report-schedules")}
    assert table == {("GET", "/api/report-schedules"), ("POST", "/api/report-schedules"), ("GET", "/api/report-schedules/summary"), ("PUT", "/api/report-schedules/{schedule_id}"),
                     ("DELETE", "/api/report-schedules/{schedule_id}"), ("POST", "/api/report-schedules/{schedule_id}/send")}


@pytest.mark.asyncio
async def test_the_summary_for_the_dashboard_card_holds_counts_and_names_only(client, mailbox):
    sched_id = await _admin_schedule(client, mailbox, name=f"daily-{MARK}", cadence="daily")
    await _admin_schedule(client, mailbox, name="off", cadence="daily", enabled=False)
    async with SessionLocal() as db:
        await db.execute(update(ReportSchedule).where(ReportSchedule.id == uuid.UUID(sched_id)).values(last_status="failed", last_detail={"reason": "send_failed", "recipients": 1}))
        await db.commit()
    data = (await client.get("/api/report-schedules/summary")).json()
    assert data["total"] == 2 and data["enabled"] == 1 and data["problems"] == 1
    assert [n["name"] for n in data["next"]] == [f"daily-{MARK}"] and data["problem_items"][0]["last_reason"] == "send_failed"
    assert KNOWN not in str(data) and "recipients" not in str(data)
