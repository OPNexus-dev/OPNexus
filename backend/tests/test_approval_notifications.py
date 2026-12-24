"""R18 (A5): the notifications of the four-eyes approval. A new request and what became of it go out over the webhook (and the
other channels) once, in the language of the notification settings; the switch ``approval_requests_enabled`` and the duty itself
decide whether anything is sent; "approval duty switched off" is an event; nothing of the stored call ends up in a message."""
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.approval import ApprovalItem, ApprovalRequest
from app.models.notification import NotificationProblem
from app.services import notification_channels, notification_checks, notification_delivery, notification_service
from app.services.notification_service import run_notification_checks
from tests.approval_support import set_mode
from tests.test_rules import _create_host

HOOK = "https://hooks.test/notify"
SECRET = "S3CRET-api-value-4711"


async def _fw(client, respx_mock, name):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    return await _create_host(client, name, f"https://{name}.test")


async def _only_approval_checks(monkeypatch):
    """The other checks need firewalls that answer; this test is about the two approval checks, so only they run."""
    monkeypatch.setattr(notification_service, "_CHECKS", [c for c in notification_service._CHECKS if c[0] in ("approval_pending", "approvals_disabled")])


async def _webhook(client, respx_mock, **extra):
    payload = {"webhook_enabled": True, "webhook_url": HOOK, **extra}
    assert (await client.put("/api/notifications/settings", json=payload)).status_code == 200
    return respx_mock.post(HOOK).mock(return_value=httpx.Response(200))


async def _request(host_ids=(), *, status="open", name="Web rule", kind="rule", action="deploy", requested_by="olivia", comment="please roll out",
                   expires_in_hours=72, call_body=None, preview=None, items=1) -> uuid.UUID:
    now = datetime.now(timezone.utc)
    async with SessionLocal() as db:
        row = ApprovalRequest(
            status=status, route_key="rules.deploy", call_method="POST", call_path="/api/rules/x/deploy", call_query={"token": SECRET},
            call_body=call_body, host_ids=[str(h) for h in host_ids], summary={"code": "approvals.summary.rules.deploy", "params": {"name": name, "action": action}},
            preview=preview or {}, comment=comment, requested_by_name=requested_by, requested_at=now, expires_at=now + timedelta(hours=expires_in_hours),
            result={}, correlation_id=str(uuid.uuid4()))
        db.add(row)
        await db.flush()
        for position in range(items):
            db.add(ApprovalItem(request_id=row.id, position=position, object_kind=kind, object_id=str(uuid.uuid4()), action=action, fingerprint=f"fp{position}"))
        await db.commit()
        return row.id


async def _close(request_id, status, *, by=None, comment=None, close_reason=None):
    async with SessionLocal() as db:
        row = await db.get(ApprovalRequest, request_id)
        row.status, row.decided_by_name, row.decision_comment, row.close_reason = status, by, comment, close_reason
        row.decided_at = datetime.now(timezone.utc) if by else None
        await db.commit()


async def _cycle():
    async with SessionLocal() as db:
        return await run_notification_checks(db)


def _sent(route) -> list[dict]:
    return [json.loads(call.request.content) for call in route.calls]


def _pending(route):
    return [p for p in _sent(route) if p["problem_type"] == "approval_pending"]


# ── The register: the checks are wired to the switch of the settings API ─────────────────────────────────────────────

def test_the_two_checks_are_wired_to_the_switch():
    wired = {t: (flag, fn) for t, flag, fn in notification_service._CHECKS if t in ("approval_pending", "approvals_disabled")}
    assert wired["approval_pending"] == ("approval_requests_enabled", notification_checks.check_approval_pending)
    assert wired["approvals_disabled"] == (notification_service.ALWAYS, notification_checks.check_approvals_disabled)      # no switch can mute it (F2)
    assert "approvals_disabled" in notification_service._NO_RESOLVED_NOTICE and "approval_pending" not in notification_service._NO_RESOLVED_NOTICE


@pytest.mark.asyncio
async def test_the_switch_is_in_the_settings_api_and_on_by_default(client):
    body = (await client.get("/api/notifications/settings")).json()
    assert body["approval_requests_enabled"] is True
    resp = await client.put("/api/notifications/settings", json={"approval_requests_enabled": False, "expected_version": body["version"]})
    assert resp.status_code == 200 and resp.json()["approval_requests_enabled"] is False
    assert (await client.get("/api/notifications/settings")).json()["approval_requests_enabled"] is False
    assert (await client.put("/api/notifications/settings", json={"approval_requests_enabled": True})).json()["approval_requests_enabled"] is True


# ── New request, then what became of it ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_webhook_gets_new_and_finished_with_the_outcome(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    fw = await _fw(client, respx_mock, "fw1")
    await set_mode("all")
    route = await _webhook(client, respx_mock, language="en")
    request_id = await _request([fw["id"]])

    assert (await _cycle())["opened"] == 1
    new = _pending(route)
    assert len(new) == 1 and new[0]["transition"] == "opened"
    assert new[0]["subject"] == "OPNexus: New approval request"
    assert 'Rule "Web rule": deploy on fw1' in new[0]["message"] and "from olivia" in new[0]["message"] and "expires " in new[0]["message"]
    assert "Comment: please roll out" in new[0]["message"]
    assert new[0]["context"]["request_id"] == str(request_id) and new[0]["context"]["firewalls"] == ["fw1"]

    await _close(request_id, "executed", by="alice", comment="looks fine")
    assert (await _cycle())["resolved"] == 1
    done = _pending(route)
    assert len(done) == 2 and done[1]["transition"] == "resolved"
    assert done[1]["subject"] == "OPNexus: Approval request executed"
    assert "executed by alice" in done[1]["message"] and "Decision comment: looks fine" in done[1]["message"] and "Requested by: olivia" in done[1]["message"]
    assert done[1]["context"]["outcome"] == "executed" and done[1]["context"]["decided_by"] == "alice"


@pytest.mark.asyncio
@pytest.mark.parametrize("status,by,reason,subject_en,subject_de,line_en", [
    ("executed", "alice", None, "executed", "ausgeführt", "executed by alice"),
    ("failed", "alice", None, "executed, but failed", "ausgeführt, aber fehlgeschlagen", "executed by alice"),
    ("rejected", "alice", None, "rejected", "abgelehnt", "rejected by alice"),
    ("withdrawn", "olivia", None, "withdrawn", "zurückgezogen", "withdrawn by olivia"),
    ("stale", None, None, "superseded", "überholt", "changed after the request"),
    ("expired", None, None, "expired", "abgelaufen", None),
])
async def test_every_outcome_has_its_own_text_in_both_languages(client, respx_mock, monkeypatch, status, by, reason, subject_en, subject_de, line_en):
    await _only_approval_checks(monkeypatch)
    await set_mode("all")
    for language, expected in (("en", subject_en), ("de", subject_de)):
        route = await _webhook(client, respx_mock, language=language)
        request_id = await _request()
        await _cycle()
        await _close(request_id, status, by=by, close_reason=reason)
        await _cycle()
        resolved = [p for p in _pending(route) if p["transition"] == "resolved"]
        assert resolved[-1]["subject"] == f"OPNexus: {'Approval request' if language == 'en' else 'Freigabe-Antrag'} {expected}"
        assert resolved[-1]["context"]["outcome"] == status
        if language == "en" and line_en:
            assert line_en in resolved[-1]["message"]
        respx_mock.reset()
        async with SessionLocal() as db:
            for row in (await db.scalars(select(NotificationProblem))).all():
                await db.delete(row)
            await db.commit()


@pytest.mark.asyncio
async def test_german_text_of_a_new_request(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    fw = await _fw(client, respx_mock, "fw1")
    await set_mode("all")
    route = await _webhook(client, respx_mock, language="de")
    await _request([fw["id"]], items=3)
    await _cycle()
    (message,) = _pending(route)
    assert message["subject"] == "OPNexus: Neuer Freigabe-Antrag"
    assert "Neuer Antrag: Regel „Web rule“ (+2 weitere): ausrollen auf fw1, von olivia, läuft ab " in message["message"]
    assert "Kommentar: please roll out" in message["message"]


@pytest.mark.asyncio
async def test_no_duplicates_when_the_check_runs_again(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    await set_mode("all")
    route = await _webhook(client, respx_mock)
    request_id = await _request()
    for _ in range(4):
        await _cycle()
    assert len(_pending(route)) == 1
    await _close(request_id, "rejected", by="alice")
    for _ in range(3):
        await _cycle()
    assert [p["transition"] for p in _pending(route)] == ["opened", "resolved"]
    async with SessionLocal() as db:
        assert len((await db.scalars(select(NotificationProblem).where(NotificationProblem.problem_type == "approval_pending"))).all()) == 1


@pytest.mark.asyncio
async def test_a_request_that_is_being_executed_still_counts_as_waiting(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    await set_mode("all")
    route = await _webhook(client, respx_mock)
    request_id = await _request(status="approved")
    await _cycle()
    await _cycle()
    assert [p["transition"] for p in _pending(route)] == ["opened"]
    await _close(request_id, "executed", by="alice")
    await _cycle()
    assert [p["transition"] for p in _pending(route)] == ["opened", "resolved"]


# ── Off means off ────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_switch_off_sends_nothing(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    await set_mode("all")
    route = await _webhook(client, respx_mock, approval_requests_enabled=False)
    await _request()
    assert (await _cycle()) == {"opened": 0, "resolved": 0}
    assert route.call_count == 0
    async with SessionLocal() as db:
        assert (await db.scalars(select(NotificationProblem))).all() == []


@pytest.mark.asyncio
async def test_duty_off_sends_nothing_even_with_a_request_row_left_behind(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    route = await _webhook(client, respx_mock)
    await _request()
    assert (await _cycle()) == {"opened": 0, "resolved": 0}      # no settings row at all: the duty is off
    await set_mode("off")
    assert (await _cycle()) == {"opened": 0, "resolved": 0}
    assert route.call_count == 0


@pytest.mark.asyncio
async def test_switching_the_duty_off_closes_the_waiting_ones_and_announces_it_once(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    route = await _webhook(client, respx_mock, language="en")
    assert (await client.put("/api/settings/approvals", json={"mode": "all"})).status_code == 200
    await _request()
    await _cycle()
    picked = await _fw(client, respx_mock, "fw-picked")
    assert (await client.put("/api/settings/approvals", json={"mode": "selected", "host_ids": [picked["id"]]})).status_code == 200
    await _cycle()
    # all -> selected is no "switched off" (the request stays), but it is a weakening and is announced as one
    assert [(p["problem_type"], p["subject"]) for p in _sent(route)] == [("approval_pending", "OPNexus: New approval request"),
                                                                           ("approvals_disabled", "OPNexus: Approval duty weakened")]

    assert (await client.put("/api/settings/approvals", json={"mode": "off"})).status_code == 200    # withdraws the open request
    for _ in range(3):
        await _cycle()
    kinds = [(p["problem_type"], p["transition"]) for p in _sent(route) if p["subject"] != "OPNexus: Approval duty weakened"]
    assert kinds.count(("approvals_disabled", "opened")) == 1 and ("approvals_disabled", "resolved") not in kinds
    assert kinds.count(("approval_pending", "resolved")) == 1
    disabled = next(p for p in _sent(route) if p["problem_type"] == "approvals_disabled" and p["subject"] != "OPNexus: Approval duty weakened")
    assert disabled["subject"] == "OPNexus: Approval duty switched off"
    assert "switched off by" in disabled["message"] and "Open requests withdrawn: 1" in disabled["message"]
    assert disabled["context"]["previous_mode"] == "selected"
    finished = [p for p in _sent(route) if p["transition"] == "resolved"][0]
    assert finished["subject"] == "OPNexus: Approval request withdrawn" and "the approval duty was switched off" in finished["message"]


@pytest.mark.asyncio
async def test_the_disabled_event_is_closed_silently_after_its_window(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    route = await _webhook(client, respx_mock)
    await client.put("/api/settings/approvals", json={"mode": "all"})
    await client.put("/api/settings/approvals", json={"mode": "off"})
    await _cycle()
    assert route.call_count == 1
    monkeypatch.setattr(notification_checks, "APPROVALS_DISABLED_WINDOW", timedelta(0))
    assert (await _cycle())["resolved"] == 1
    assert route.call_count == 1                                   # no "resolved" message for an event
    async with SessionLocal() as db:
        problem = (await db.scalars(select(NotificationProblem).where(NotificationProblem.problem_type == "approvals_disabled"))).one()
        assert problem.status == "resolved"


# ── What is allowed into a message ───────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_no_secret_and_no_call_data_in_any_message(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    fw = await _fw(client, respx_mock, "fw1")
    await set_mode("all")
    route = await _webhook(client, respx_mock)
    request_id = await _request([fw["id"]], call_body={"api_secret": SECRET, "psk": SECRET, "source_net": "10.9.8.7"},
                                preview={"diff": SECRET, "hosts": ["fw1"]}, comment="roll it out")
    await _cycle()
    await _close(request_id, "executed", by="alice", comment="ok")
    await _cycle()
    sent = _sent(route)
    assert len(sent) == 2
    for payload in sent:
        text = json.dumps(payload, ensure_ascii=False)
        assert SECRET not in text and "10.9.8.7" not in text and "/api/rules/x/deploy" not in text and "call_" not in text and "preview" not in text
    assert set(sent[0]["context"]) <= {"request_id", "object_kind", "object_name", "action", "objects", "firewalls", "requested_by", "comment",
                                       "expires_at", "status"}


def test_comments_are_plain_text_one_line_and_at_most_200_characters():
    assert notification_checks.clean_comment("a\n\nb\tc\x00d") == "a b c d"
    assert notification_checks.clean_comment("  \n ") is None and notification_checks.clean_comment(None) is None
    long = notification_checks.clean_comment("x" * 500)
    assert len(long) == 200 and long.endswith("…")
    assert notification_checks.clean_comment("y" * 200) == "y" * 200


@pytest.mark.asyncio
async def test_the_comment_is_clipped_in_the_message(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    await set_mode("all")
    route = await _webhook(client, respx_mock)
    await _request(comment="line one\nline two " + "z" * 400)
    await _cycle()
    (message,) = _pending(route)
    assert len(message["context"]["comment"]) == 200 and "\n" not in message["context"]["comment"]
    assert "z" * 201 not in message["message"]


@pytest.mark.asyncio
async def test_other_channels_get_the_same_text(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    await set_mode("all")
    await _request(name="DMZ rule")
    async with SessionLocal() as db:
        await _cycle()
        problem = (await db.scalars(select(NotificationProblem).where(NotificationProblem.problem_type == "approval_pending"))).one()
    token = __import__("app.services.notification_i18n", fromlist=["x"]).set_current("en")
    try:
        gotify = notification_channels.format_gotify({"priority": 5}, problem, "opened")
        ntfy = notification_channels.format_ntfy({"topic": "t", "priority": 3}, problem, "opened")
    finally:
        __import__("app.services.notification_i18n", fromlist=["x"]).reset_current(token)
    assert gotify["title"] == "OPNexus: New approval request" and 'Rule "DMZ rule": deploy' in gotify["message"]
    assert "New approval request" in json.dumps(ntfy)
    subject, body = notification_delivery.render_message(problem, "opened", "en")
    assert subject.startswith("OPNexus:") and body.startswith(subject + "\n\n")


# ── Q-1: an area taken out of the duty is announced with the names of the areas, in both languages, on a channel nobody can mute ───

@pytest.mark.parametrize("language,subject,text", [
    ("en", "OPNexus: Approval duty weakened", "Change: kinds of change were taken out of the duty: Network: interfaces, DNS, DHCP, Firewall accounts and groups, System: tunables, syslog, cron, Plugins"),
    ("de", "OPNexus: Freigabepflicht abgeschwächt", "Änderung: Arten von Änderungen wurden aus der Pflicht genommen: Netzwerk: Schnittstellen, DNS, DHCP, Benutzer und Gruppen der Firewalls, System: Tunables, Syslog, Cron, Plugins, IDS/IPS"),
])
@pytest.mark.asyncio
async def test_an_area_taken_out_of_the_duty_raises_the_weakened_alarm_with_the_area_names(client, respx_mock, monkeypatch, language, subject, text):
    await _only_approval_checks(monkeypatch)
    route = await _webhook(client, respx_mock, language=language, approval_requests_enabled=False)         # the approval messages are muted: this one cannot be
    assert (await client.put("/api/settings/approvals", json={"mode": "all"})).status_code == 200
    assert (await _cycle()) == {"opened": 0, "resolved": 0}                                                  # switching ON is no weakening
    assert (await client.put("/api/settings/approvals", json={"areas": ["policy", "vpn", "certificates"]})).status_code == 200
    assert (await _cycle())["opened"] == 1
    (message,) = _sent(route)
    assert message["problem_type"] == "approvals_disabled" and message["subject"] == subject
    assert text in message["message"], message["message"]
    assert message["context"]["weakened"] == ["areas_removed"] and message["context"]["areas_removed"] == ["network", "accounts", "system", "plugins", "ids"]
    assert message["context"]["switched_off"] is False


@pytest.mark.asyncio
async def test_taking_an_area_back_in_announces_nothing(client, respx_mock, monkeypatch):
    await _only_approval_checks(monkeypatch)
    route = await _webhook(client, respx_mock)
    await client.put("/api/settings/approvals", json={"mode": "all", "areas": ["policy", "vpn"]})
    await _cycle()
    assert route.call_count == 0
    await client.put("/api/settings/approvals", json={"areas": ["policy", "vpn", "network"]})
    await _cycle()
    assert route.call_count == 0


def test_every_area_and_every_weakening_code_has_a_text():
    from app.services import approval_policy, approval_registry, notification_i18n
    assert set(notification_i18n._AREA_NAMES) == set(approval_registry.APPROVAL_AREAS)
    for pair in (*notification_i18n._AREA_NAMES.values(), *notification_i18n._WEAKENED.values()):
        assert len(pair) == 2 and all(isinstance(t, str) and t for t in pair)
    states = {"all": {"mode": "all", "applies_to": "everyone", "allow_self_approval": False, "hosts": [], "exempt_areas": []},
              "off": {"mode": "off", "applies_to": "everyone", "allow_self_approval": False, "hosts": [], "exempt_areas": []}}
    produced = set()
    for old, new in (
            ({**states["all"]}, {**states["all"], "exempt_areas": ["vpn"]}),
            ({**states["all"]}, {**states["all"], "mode": "selected", "hosts": ["h"], "applies_to": "non_approvers", "allow_self_approval": True}),
            ({**states["all"], "mode": "selected", "hosts": ["a", "b"]}, {**states["all"], "mode": "selected", "hosts": ["a"]}),
            ({**states["all"]}, {**states["off"]})):
        produced |= set(approval_policy.weakenings(old, new))
    assert produced == {"areas_removed", "mode_lowered", "non_approvers", "self_approval", "hosts_removed", "switched_off"}
    assert produced - {"switched_off"} <= set(notification_i18n._WEAKENED)           # every code but the one with its own subject has a line of text
