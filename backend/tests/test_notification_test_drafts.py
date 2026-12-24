"""U3b B4: "Test webhook" / "Test email" test what is in the form (unsaved), and a failure names its cause class instead of "request failed"."""
import json
import smtplib
import socket
import ssl
from unittest.mock import MagicMock, patch

import httpx
import pytest

from app.services import notification_secret_store


@pytest.fixture(autouse=True)
def _mail_names_resolve(monkeypatch):
    """The address guard of the mail test resolves the host (RV2-2): the invented test names resolve to a documentation address."""
    from app.services import url_guard

    async def resolve(host, port=None):
        return [host] if host.replace(".", "").isdigit() else ["203.0.113.10"]
    monkeypatch.setattr(url_guard, "resolve_host", resolve)


def _detail(resp):
    return resp.json()["detail"]


@pytest.mark.asyncio
async def test_the_webhook_test_sends_to_the_form_address_not_the_saved_one(client, respx_mock):
    await client.put("/api/notifications/settings", json={"webhook_url": "https://saved.test/hook"})
    saved = respx_mock.post("https://saved.test/hook").mock(return_value=httpx.Response(200))
    draft = respx_mock.post("https://draft.test/hook").mock(return_value=httpx.Response(200))
    resp = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://draft.test/hook"})
    assert resp.status_code == 200 and resp.json() == {"success": True}
    assert draft.called and not saved.called
    # nothing was saved by testing
    assert (await client.get("/api/notifications/settings")).json()["webhook_url"] == "https://saved.test/hook"


@pytest.mark.asyncio
async def test_the_webhook_test_without_a_form_value_still_tests_the_saved_one(client, respx_mock):
    await client.put("/api/notifications/settings", json={"webhook_url": "https://saved.test/hook"})
    saved = respx_mock.post("https://saved.test/hook").mock(return_value=httpx.Response(200))
    assert (await client.post("/api/notifications/test", json={"channel": "webhook"})).status_code == 200
    assert saved.called


@pytest.mark.asyncio
async def test_a_typed_signing_secret_signs_the_test_but_is_never_stored_or_echoed(client, respx_mock):
    route = respx_mock.post("https://draft.test/hook").mock(return_value=httpx.Response(200))
    resp = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://draft.test/hook", "webhook_signing_secret": "typed-secret-1"})
    assert resp.status_code == 200 and "typed-secret-1" not in resp.text
    assert route.calls.last.request.headers["X-OPNexus-Signature"].startswith("sha256=")
    assert notification_secret_store.read_secret("webhook_signing_secret") is None
    assert (await client.get("/api/notifications/settings")).json()["webhook_signing_secret_set"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("effect,reason", [
    (httpx.ConnectTimeout("slow"), "timeout"),
    (httpx.ReadTimeout("slow"), "timeout"),
    (httpx.ConnectError("no route"), "unreachable"),
])
async def test_a_failed_webhook_test_names_the_cause_class(client, respx_mock, effect, reason):
    await client.put("/api/notifications/settings", json={"webhook_url": "https://draft.test/hook"})      # late review L3: only the SAVED address is told apart (see below for a new one)
    respx_mock.post("https://draft.test/hook").mock(side_effect=effect)
    resp = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://draft.test/hook"})
    assert resp.status_code == 502
    assert _detail(resp)["code"] == "NOTIFICATION_TEST_FAILED"
    assert _detail(resp)["params"]["reason"] == reason and _detail(resp)["params"]["channel"] == "webhook"
    assert "draft.test" not in resp.text            # the address often is the credential


@pytest.mark.asyncio
async def test_a_new_unsaved_webhook_address_is_not_diagnosed_in_detail(client, respx_mock):
    """Late review L3: a failure for an address that is not the saved one is told only as "could not be delivered" (generic), like the mail test, so the test
    cannot be used to find out which internal service answers how."""
    respx_mock.post("https://draft.test/hook").mock(side_effect=httpx.ConnectError("no route"))
    resp = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://draft.test/hook"})
    assert resp.status_code == 502 and _detail(resp)["params"]["reason"] == "generic"


def _chained(outer, cause):
    """The error as httpx raises it: the connection error with the OS error as its cause."""
    try:
        try:
            raise cause
        except BaseException as inner:
            raise outer("failed", request=httpx.Request("POST", "https://draft.test/hook")) from inner
    except BaseException as err:
        return err


def test_the_cause_class_of_a_failed_request_is_told_apart():
    from app.services import url_guard
    assert url_guard.failure_kind(_chained(httpx.ConnectError, ConnectionRefusedError())) == "refused"
    assert url_guard.failure_kind(_chained(httpx.ConnectError, socket.gaierror(-2, "Name or service not known"))) == "dns"
    assert url_guard.failure_kind(_chained(httpx.ConnectError, ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED"))) == "tls"
    assert url_guard.failure_kind(_chained(httpx.ConnectTimeout, TimeoutError())) == "timeout"
    assert url_guard.failure_kind(_chained(httpx.ConnectError, OSError("no route"))) == "unreachable"
    reason = url_guard.failure_reason(_chained(httpx.ConnectError, ConnectionRefusedError()))
    assert reason == "Verbindung abgelehnt" and "ConnectError" not in reason


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["refused", "dns", "tls", "timeout"])
async def test_the_cause_class_reaches_the_interface_as_a_code(client, kind):
    from app.services import notification_delivery
    await client.put("/api/notifications/settings", json={"webhook_url": "https://draft.test/hook"})
    err = notification_delivery.NotificationDeliveryError("Webhook-Zustellung fehlgeschlagen (x)", kind=kind)
    with patch.object(notification_delivery, "send_webhook", side_effect=err):
        resp = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://draft.test/hook"})
    assert resp.status_code == 502 and _detail(resp)["code"] == "NOTIFICATION_TEST_FAILED"
    assert _detail(resp)["params"]["reason"] == kind and "draft.test" not in resp.text


@pytest.mark.asyncio
async def test_an_http_answer_is_named_with_its_status(client, respx_mock):
    await client.put("/api/notifications/settings", json={"webhook_url": "https://draft.test/hook"})
    respx_mock.post("https://draft.test/hook").mock(return_value=httpx.Response(503))
    resp = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "https://draft.test/hook"})
    assert _detail(resp)["params"]["reason"] == "http" and json.loads(_detail(resp)["params"]["reason_details"]) == {"http": "503"}


@pytest.mark.asyncio
async def test_a_malformed_or_missing_address_is_named_not_called_a_request_failure(client):
    resp = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": "ftp://x.test/y"})
    assert resp.status_code in (422, 502)
    assert _detail(resp)["code"] in ("NOTIFICATION_TEST_FAILED", "VALIDATION_ERROR") or resp.status_code == 422
    if _detail(resp).get("code") == "NOTIFICATION_TEST_FAILED":
        assert _detail(resp)["params"]["reason"] == "address"
    none = await client.post("/api/notifications/test", json={"channel": "webhook"})
    assert none.status_code == 502 and _detail(none)["params"]["reason"] == "not_configured"


EMAIL = {"channel": "email", "smtp_host": "smtp.draft.test", "smtp_port": 2525, "smtp_security": "none",
         "smtp_from_address": "ops@example.com", "smtp_to_addresses": ["admin@example.com"]}


@pytest.mark.asyncio
async def test_the_email_test_uses_the_form_values(client):
    with patch("app.services.notification_delivery.smtplib.SMTP") as smtp_cls:
        smtp_cls.return_value = MagicMock()
        resp = await client.post("/api/notifications/test", json=EMAIL)
    assert resp.status_code == 200, resp.text
    assert smtp_cls.call_args.args[:2] == ("smtp.draft.test", 2525)
    sent = smtp_cls.return_value.send_message.call_args.args[0]
    assert sent["From"] == "ops@example.com" and sent["To"] == "admin@example.com"
    assert (await client.get("/api/notifications/settings")).json()["smtp_host"] in (None, "")   # not saved


@pytest.mark.asyncio
@pytest.mark.parametrize("error,reason", [
    (ConnectionRefusedError(), "refused"),
    (TimeoutError(), "timeout"),
    (socket.gaierror(-2, "unknown"), "dns"),
    (ssl.SSLError("handshake"), "tls"),
    (smtplib.SMTPAuthenticationError(535, b"no"), "auth"),
    (smtplib.SMTPRecipientsRefused({"a@example.com": (550, b"no")}), "rejected"),
    (OSError("Network is unreachable"), "unreachable"),
])
async def test_a_failed_email_test_names_the_cause_class(client, error, reason):
    # the saved target: its failure is told as it is (for a changed host every transport failure reads the same, test_notification_test_secrets.py)
    await client.put("/api/notifications/settings", json={"smtp_host": "smtp.draft.test", "smtp_port": 2525, "smtp_security": "none",
                                                          "smtp_from_address": "ops@example.com", "smtp_to_addresses": ["admin@example.com"]})
    with patch("app.services.notification_delivery.smtplib.SMTP", side_effect=error):
        resp = await client.post("/api/notifications/test", json=EMAIL)
    assert resp.status_code == 502 and _detail(resp)["code"] == "NOTIFICATION_TEST_FAILED"
    assert _detail(resp)["params"]["reason"] == reason and _detail(resp)["params"]["channel"] == "email"


@pytest.mark.asyncio
async def test_an_incomplete_email_form_is_named(client):
    resp = await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": "smtp.draft.test"})
    assert resp.status_code == 502 and _detail(resp)["params"]["reason"] == "not_configured"


@pytest.mark.asyncio
async def test_a_failed_channel_test_names_the_cause_class_and_the_channel(client, respx_mock):
    created = await client.post("/api/notifications/channels", json={"name": "ntfy ops", "channel_type": "ntfy", "config": {"server_url": "https://ntfy.draft.test", "topic": "ops"}})
    cid = created.json()["id"]
    respx_mock.post("https://ntfy.draft.test/").mock(side_effect=httpx.ConnectTimeout("slow"))
    resp = await client.post(f"/api/notifications/channels/{cid}/test")
    assert resp.status_code == 502 and _detail(resp)["code"] == "NOTIFICATION_CHANNEL_TEST_FAILED"
    assert _detail(resp)["params"]["reason"] == "timeout" and "ntfy ops" in _detail(resp)["params"]["channel"]
    # the line under the channel in the list is readable German source prose without a Python class name
    listed = (await client.get("/api/notifications/channels")).json()
    assert "ConnectTimeout" not in listed[0]["last_error"] and "Zeitüberschreitung" in listed[0]["last_error"]
    respx_mock.post("https://ntfy.draft.test/").mock(side_effect=httpx.ConnectError("down"))
    await client.post(f"/api/notifications/channels/{cid}/test")
    assert "ConnectError" not in (await client.get("/api/notifications/channels")).json()[0]["last_error"]
