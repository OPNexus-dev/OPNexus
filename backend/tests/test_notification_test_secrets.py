"""RV2-1/2: the test of a notification channel never hands a STORED secret to another target, the mail test has the address guard, does not tell
transport failures apart for a changed target, is rate limited, validates its recipients and names its target in the audit entry."""
import ipaddress
import smtplib
from unittest.mock import MagicMock, patch

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import dns_diagnostics, notification_secret_store, url_guard


@pytest.fixture(autouse=True)
def _names(monkeypatch):
    async def resolve(host, port=None):
        if host == "metadata.example.org":
            return ["169.254.169.254"]
        bare = host.strip("[]")
        try:
            ipaddress.ip_address(bare)
            return [bare]
        except ValueError:
            return ["203.0.113.10"]
    monkeypatch.setattr(url_guard, "resolve_host", resolve)
    dns_diagnostics.reset()
    yield
    dns_diagnostics.reset()
    notification_secret_store.delete_secret("smtp_password")
    notification_secret_store.delete_secret("webhook_signing_secret")


def _detail(resp):
    return resp.json()["detail"]


SAVED_MAIL = {"smtp_host": "smtp.saved.example.org", "smtp_port": 587, "smtp_security": "starttls", "smtp_username": "opnexus", "smtp_password": "stored-pw-1",
              "smtp_from_address": "ops@example.com", "smtp_to_addresses": ["admin@example.com"]}


async def _save_mail(client):
    assert (await client.put("/api/notifications/settings", json=SAVED_MAIL)).status_code == 200


def _login_args(smtp_cls):
    return smtp_cls.return_value.login.call_args


@pytest.mark.asyncio
async def test_the_saved_password_is_used_only_for_exactly_the_saved_target(client):
    await _save_mail(client)
    with patch("app.services.notification_delivery.smtplib.SMTP") as smtp_cls:
        smtp_cls.return_value = MagicMock()
        same = await client.post("/api/notifications/test", json={"channel": "email"})
        assert same.status_code == 200, same.text
        assert _login_args(smtp_cls).args == ("opnexus", "stored-pw-1")
        # the same values typed into the form are still the saved target
        smtp_cls.reset_mock()
        again = await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": "SMTP.saved.example.org", "smtp_port": 587, "smtp_security": "starttls", "smtp_username": "opnexus"})
        assert again.status_code == 200
        assert _login_args(smtp_cls).args == ("opnexus", "stored-pw-1")


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    {"smtp_host": "smtp.other.example.org"},
    {"smtp_port": 2525},
    {"smtp_username": "someone-else"},
    {"smtp_security": "ssl"},
])
async def test_a_changed_target_without_a_typed_password_never_reaches_the_server(client, change):
    await _save_mail(client)
    with patch("app.services.notification_delivery.smtplib.SMTP") as smtp_cls, patch("app.services.notification_delivery.smtplib.SMTP_SSL") as ssl_cls:
        resp = await client.post("/api/notifications/test", json={"channel": "email", **change})
    assert resp.status_code == 502 and _detail(resp)["code"] == "NOTIFICATION_TEST_FAILED"
    assert _detail(resp)["params"]["reason"] == "needs_secret"
    assert not smtp_cls.called and not ssl_cls.called
    assert "stored-pw-1" not in resp.text


@pytest.mark.asyncio
async def test_a_changed_target_with_a_typed_password_logs_in_with_the_typed_one(client):
    await _save_mail(client)
    with patch("app.services.notification_delivery.smtplib.SMTP") as smtp_cls:
        smtp_cls.return_value = MagicMock()
        resp = await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": "smtp.other.example.org", "smtp_password": "typed-pw-2"})
    assert resp.status_code == 200, resp.text
    assert _login_args(smtp_cls).args == ("opnexus", "typed-pw-2")


@pytest.mark.asyncio
async def test_a_changed_target_without_a_login_needs_no_password(client):
    await _save_mail(client)
    with patch("app.services.notification_delivery.smtplib.SMTP") as smtp_cls:
        smtp_cls.return_value = MagicMock()
        resp = await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": "smtp.other.example.org", "smtp_username": ""})
    assert resp.status_code == 200, resp.text
    assert not smtp_cls.return_value.login.called


@pytest.mark.asyncio
async def test_the_webhook_signing_key_signs_only_for_the_saved_address(client, respx_mock):
    await client.put("/api/notifications/settings", json={"webhook_url": "https://saved.example.org/hook", "webhook_signing_secret": "stored-key-1"})
    saved = respx_mock.post("https://saved.example.org/hook").mock(return_value=httpx.Response(200))
    other = respx_mock.post("https://other.example.org/hook").mock(return_value=httpx.Response(200))
    ok = await client.post("/api/notifications/test", json={"channel": "webhook"})
    assert ok.status_code == 200 and saved.calls.last.request.headers["X-OPNexus-Signature"].startswith("sha256=")
    refused = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://other.example.org/hook"})
    assert refused.status_code == 502 and _detail(refused)["params"]["reason"] == "needs_secret" and not other.called
    typed = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://other.example.org/hook", "webhook_signing_secret": "typed-key-2"})
    assert typed.status_code == 200 and other.calls.last.request.headers["X-OPNexus-Signature"].startswith("sha256=")


@pytest.mark.asyncio
async def test_a_new_webhook_address_without_any_saved_key_is_sent_unsigned(client, respx_mock):
    route = respx_mock.post("https://other.example.org/hook").mock(return_value=httpx.Response(200))
    assert (await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://other.example.org/hook"})).status_code == 200
    assert "X-OPNexus-Signature" not in route.calls.last.request.headers


@pytest.mark.asyncio
async def test_the_audit_entry_of_a_test_names_the_target_host_but_no_path_or_secret(client, respx_mock):
    respx_mock.post("https://other.example.org/hook/SECRET-TOKEN").mock(return_value=httpx.Response(200))
    await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://other.example.org/hook/SECRET-TOKEN", "webhook_signing_secret": "typed-key-2"})
    with patch("app.services.notification_delivery.smtplib.SMTP") as smtp_cls:
        smtp_cls.return_value = MagicMock()
        await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": "smtp.other.example.org", "smtp_port": 2525, "smtp_security": "none",
                                                         "smtp_username": "", "smtp_from_address": "ops@example.com", "smtp_to_addresses": ["admin@example.com"]})
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "notification", AuditEvent.action == "test", AuditEvent.status == "accepted"))).all()
    targets = sorted(r.details.get("test_target") for r in rows)
    assert targets == ["other.example.org", "smtp.other.example.org:2525"]
    dump = " ".join(str(r.details) for r in rows)
    assert "SECRET-TOKEN" not in dump and "typed-key-2" not in dump


@pytest.mark.asyncio
@pytest.mark.parametrize("host", ["127.0.0.1", "169.254.169.254", "localhost", "metadata.example.org", "[::1]"])
async def test_the_mail_test_refuses_forbidden_targets_like_the_webhook(client, host):
    with patch("app.services.notification_delivery.smtplib.SMTP") as smtp_cls:
        resp = await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": host, "smtp_port": 25, "smtp_security": "none",
                                                                 "smtp_from_address": "ops@example.com", "smtp_to_addresses": ["admin@example.com"]})
    assert resp.status_code == 502 and _detail(resp)["params"]["reason"] == "blocked"
    assert not smtp_cls.called


@pytest.mark.asyncio
async def test_the_saved_host_is_not_guarded_again(client):
    await client.put("/api/notifications/settings", json={**SAVED_MAIL, "smtp_host": "127.0.0.1", "smtp_username": "", "smtp_security": "none", "smtp_port": 25})
    with patch("app.services.notification_delivery.smtplib.SMTP") as smtp_cls:
        smtp_cls.return_value = MagicMock()
        resp = await client.post("/api/notifications/test", json={"channel": "email"})
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ConnectionRefusedError(), TimeoutError(), OSError("unreachable"), smtplib.SMTPAuthenticationError(535, b"no"), smtplib.SMTPServerDisconnected("x")])
async def test_a_failure_towards_a_changed_host_is_told_generically(client, error):
    with patch("app.services.notification_delivery.smtplib.SMTP", side_effect=error):
        resp = await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": "smtp.other.example.org", "smtp_port": 25, "smtp_security": "none",
                                                                 "smtp_from_address": "ops@example.com", "smtp_to_addresses": ["admin@example.com"]})
    assert resp.status_code == 502 and _detail(resp)["params"]["reason"] == "generic"


@pytest.mark.asyncio
async def test_a_name_that_does_not_resolve_is_told_generically_for_a_changed_host(client, monkeypatch):
    async def nothing(host, port=None):
        raise OSError("no such name")
    monkeypatch.setattr(url_guard, "resolve_host", nothing)
    resp = await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": "smtp.other.example.org", "smtp_port": 25, "smtp_security": "none",
                                                             "smtp_from_address": "ops@example.com", "smtp_to_addresses": ["admin@example.com"]})
    assert resp.status_code == 502 and _detail(resp)["params"]["reason"] == "generic"


@pytest.mark.asyncio
async def test_a_failure_towards_the_saved_target_still_names_its_cause(client):
    await client.put("/api/notifications/settings", json={**SAVED_MAIL, "smtp_username": "", "smtp_security": "none", "smtp_port": 25})
    with patch("app.services.notification_delivery.smtplib.SMTP", side_effect=ConnectionRefusedError()):
        resp = await client.post("/api/notifications/test", json={"channel": "email"})
    assert _detail(resp)["params"]["reason"] == "refused"


@pytest.mark.asyncio
@pytest.mark.parametrize("recipients, reason", [(["a@example.com"] * 6, "recipients_many"), (["not-an-address"], "recipients"), (["a@example.com\nBcc: x@example.org"], "recipients"),
                                                (["a@example.com, b@example.org"], "recipients"), (["not-an-address"] + ["a@example.com"] * 5, "recipients_many")])
async def test_the_test_recipients_are_validated_and_capped(client, recipients, reason):      # RV3: too many and invalid have their own text
    with patch("app.services.notification_delivery.smtplib.SMTP") as smtp_cls:
        resp = await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": "smtp.other.example.org", "smtp_port": 25, "smtp_security": "none",
                                                                 "smtp_from_address": "ops@example.com", "smtp_to_addresses": recipients})
    assert resp.status_code == 502 and _detail(resp)["params"]["reason"] == reason and not smtp_cls.called


@pytest.mark.asyncio
async def test_the_test_endpoint_is_limited_per_account_and_minute(client):
    codes = []
    for _ in range(12):
        resp = await client.post("/api/notifications/test", json={"channel": "webhook"})
        codes.append(resp.status_code)
    assert codes[:10] == [502] * 10 and codes[10:] == [429, 429]
    detail = _detail(resp)
    assert detail["code"] == "NOTIFICATION_TEST_THROTTLED" and int(detail["params"]["wait"]) >= 1
