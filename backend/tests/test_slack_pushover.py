"""1.46 A4: the Slack and Pushover channels (formats checked against the vendors' documentation, see the module docstring of
services/notification_channels.py). No real service is contacted: respx answers."""
import logging
import ssl
import uuid

import httpx
import pytest

from app.database import SessionLocal
from app.models.notification import NotificationChannel, NotificationProblem
from app.services import notification_channels, notification_secret_store
from app.services.notification_delivery import NotificationDeliveryError

PROBLEM = NotificationProblem(problem_type="gateway_down", dedup_key="k", context={"host_name": "fw1", "gateway": "WAN_GW", "grund": "Gateway offline"})
SLACK_URL = "https://hooks.slack.com/services/T0000/B0000/SECRETSLACKPART"
TOKEN, USER = "azGDORePK8gMaC0QOYAMyEEuzJnyUi", "uQiRzpo4DXghDmr9QzzfQu27cmVRsG"
PUSHOVER = "https://api.pushover.net/1/messages.json"


def _channel(kind: str, config: dict, secret: str | None, name: str = "c1") -> NotificationChannel:
    ch = NotificationChannel(id=uuid.uuid4(), name=name, channel_type=kind, enabled=True, config=config, secret_set=secret is not None)
    if secret is not None:
        notification_secret_store.save_secret(notification_channels.secret_name(ch.id), secret)
    return ch


def _body(call) -> dict:
    return httpx.Response(200, content=call.request.content).json()


# ── Slack ──────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_slack_posts_text_and_blocks_to_the_webhook_url(respx_mock):
    ch = _channel("slack", {}, SLACK_URL)
    route = respx_mock.post(SLACK_URL).mock(return_value=httpx.Response(200, text="ok"))
    await notification_channels.send(ch, PROBLEM, "opened")
    request = route.calls.last.request
    assert request.headers["content-type"] == "application/json"
    body = _body(route.calls.last)
    assert body["text"].startswith("OPNexus: Gateway gestört")          # Slack requires `text` (no_text otherwise)
    header, section = body["blocks"]
    assert header["type"] == "header" and header["text"]["type"] == "plain_text" and "OPNexus: Gateway gestört" in header["text"]["text"]
    assert section["type"] == "section" and section["text"]["type"] == "mrkdwn" and "gateway: WAN_GW" in section["text"]["text"]
    await notification_channels.send(ch, PROBLEM, "resolved")
    resolved = _body(route.calls.last)
    assert resolved["blocks"][0]["text"]["text"].startswith("✅") and resolved["blocks"][0]["text"]["text"].endswith("behoben")


def test_slack_escapes_the_three_control_characters_and_keeps_every_limit():
    tricky = NotificationProblem(problem_type="gateway_down", dedup_key="k", context={"x": "<!channel> a & b <https://evil.test|click>"})
    body = notification_channels.format_slack({}, tricky, "opened")
    text = body["blocks"][1]["text"]["text"]
    assert "&lt;!channel&gt; a &amp; b &lt;https://evil.test|click&gt;" in text and "<" not in text and "<" not in body["text"]
    big = NotificationProblem(problem_type="gateway_down", dedup_key="k", context={"x": "&" * 9000})
    body = notification_channels.format_slack({}, big, "opened")
    assert len(body["blocks"][1]["text"]["text"]) <= 3000 and len(body["text"]) <= 3000
    assert body["blocks"][1]["text"]["text"].endswith("&amp;…")           # never cut inside an entity
    assert len(body["blocks"][0]["text"]["text"]) <= 150


@pytest.mark.asyncio
async def test_slack_failure_names_the_status_but_never_the_url(respx_mock, caplog):
    ch = _channel("slack", {}, SLACK_URL)
    respx_mock.post(SLACK_URL).mock(return_value=httpx.Response(404, text="no_service"))
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(NotificationDeliveryError) as err:
            await notification_channels.send(ch, PROBLEM, "opened")
    assert "HTTP 404" in str(err.value) and "SECRETSLACKPART" not in str(err.value) and "SECRETSLACKPART" not in caplog.text
    respx_mock.post(SLACK_URL).mock(side_effect=httpx.ConnectError("boom " + SLACK_URL))
    with pytest.raises(NotificationDeliveryError) as err:
        await notification_channels.send(ch, PROBLEM, "opened")
    assert "SECRETSLACKPART" not in str(err.value)


def _verify_failure(text: str = "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1006)", chain: bool = True) -> httpx.ConnectError:
    """What httpx raises for a certificate the client does not trust: a ConnectError whose cause is the ssl error (live test B F4)."""
    error = httpx.ConnectError(text)
    if chain:
        error.__cause__ = ssl.SSLCertVerificationError(1, text)
    return error


@pytest.mark.asyncio
@pytest.mark.parametrize("chain", [True, False])
async def test_an_untrusted_certificate_is_named_not_shown_as_connect_error(respx_mock, chain):
    ch = _channel("slack", {}, SLACK_URL)
    respx_mock.post(SLACK_URL).mock(side_effect=_verify_failure(chain=chain))
    with pytest.raises(NotificationDeliveryError) as err:
        await notification_channels.send(ch, PROBLEM, "opened")
    assert "Zertifikat nicht vertraut (öffentliche CA nötig)" in str(err.value) and "ConnectError" not in str(err.value) and "SECRETSLACKPART" not in str(err.value)


@pytest.mark.asyncio
async def test_other_connection_errors_are_named_by_their_cause(respx_mock):
    ch = _channel("slack", {}, SLACK_URL)
    respx_mock.post(SLACK_URL).mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(NotificationDeliveryError) as err:
        await notification_channels.send(ch, PROBLEM, "opened")
    assert "Verbindung fehlgeschlagen" in str(err.value) and "ConnectError" not in str(err.value) and "Zertifikat" not in str(err.value)   # U3b: the cause in words, no Python class


def test_slack_secret_must_be_an_https_webhook_address_the_guard_accepts():
    assert notification_channels.clean_secret("slack", f" {SLACK_URL} ") == SLACK_URL
    for bad in ("http://hooks.slack.com/services/T/B/x", "hooks.slack.com/services/T/B/x", "https://user:pw@hooks.slack.com/x",
                "https://169.254.169.254/latest", "https://127.0.0.1/hook", "https://localhost/hook", "https://a b.test/x", ""):
        with pytest.raises(ValueError):
            notification_channels.clean_secret("slack", bad)
    assert notification_channels.clean_config("slack", {"anything": "dropped"}) == {}


# ── Pushover ───────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_pushover_posts_json_to_the_fixed_api_host(respx_mock):
    ch = _channel("pushover", {"priority": 1, "device": "iphone,pixel-7"}, f"{TOKEN}:{USER}")
    route = respx_mock.post(PUSHOVER).mock(return_value=httpx.Response(200, json={"status": 1, "request": "647d2300"}))
    await notification_channels.send(ch, PROBLEM, "opened")
    request = route.calls.last.request
    assert request.headers["content-type"] == "application/json" and str(request.url) == PUSHOVER
    body = _body(route.calls.last)
    assert body["token"] == TOKEN and body["user"] == USER and body["device"] == "iphone,pixel-7"
    assert body["title"] == "OPNexus: Gateway gestört" and "gateway: WAN_GW" in body["message"] and body["priority"] == 1
    await notification_channels.send(ch, PROBLEM, "resolved")
    resolved = _body(route.calls.last)
    assert resolved["priority"] == 0 and resolved["title"].endswith("behoben")      # "resolved" is never urgent


@pytest.mark.asyncio
async def test_pushover_priority_two_is_never_sent_and_a_quiet_channel_stays_quiet(respx_mock):
    with pytest.raises(ValueError):
        notification_channels.clean_config("pushover", {"priority": 2})              # emergency needs retry/expire: not offered
    with pytest.raises(ValueError):
        notification_channels.clean_config("pushover", {"priority": -2})
    assert notification_channels.clean_config("pushover", {}) == {"priority": 1}
    quiet = _channel("pushover", {"priority": -1}, f"{TOKEN}:{USER}")
    route = respx_mock.post(PUSHOVER).mock(return_value=httpx.Response(200, json={"status": 1}))
    for transition in ("opened", "resolved"):
        await notification_channels.send(quiet, PROBLEM, transition)
        assert _body(route.calls.last)["priority"] == -1 and "device" not in _body(route.calls.last)


def test_pushover_limits_and_device_names():
    big = NotificationProblem(problem_type="gateway_down", dedup_key="k", context={"x": "y" * 5000, "z": "t"})
    body = notification_channels.format_pushover({"priority": 0}, big, "opened", TOKEN, USER)
    assert len(body["message"]) == 1024 and body["message"].endswith("…") and len(body["title"]) <= 250
    assert notification_channels.clean_config("pushover", {"device": " a , b_2 "}) == {"priority": 1, "device": "a,b_2"}
    for bad in ("a" * 26, "bad name!", "a,,b", ",a", ",".join(["d"] * 11)):
        with pytest.raises(ValueError):
            notification_channels.clean_config("pushover", {"device": bad})
    # a Slack-style address or an API base cannot point Pushover anywhere else
    assert "api_base" not in notification_channels.clean_config("pushover", {"api_base": "https://evil.test"})


def test_pushover_secret_holds_the_token_and_the_user_key_together():
    assert notification_channels.clean_secret("pushover", f"{TOKEN}:{USER}") == f"{TOKEN}:{USER}"
    for bad in (TOKEN, f"{TOKEN}:", f":{USER}", f"{TOKEN}:{USER}:x", f"{TOKEN} {USER}", f"{TOKEN}:{USER}\n\n", "a:b c"):
        if bad.strip() == f"{TOKEN}:{USER}":
            continue
        with pytest.raises(ValueError):
            notification_channels.clean_secret("pushover", bad)
    assert notification_channels.split_pushover_secret(f"{TOKEN}:{USER}") == (TOKEN, USER)


@pytest.mark.asyncio
async def test_pushover_refusal_and_failures_do_not_leak_the_credentials(respx_mock, caplog):
    ch = _channel("pushover", {"priority": 1}, f"{TOKEN}:{USER}")
    route = respx_mock.post(PUSHOVER).mock(return_value=httpx.Response(200, json={"status": 0, "errors": ["user identifier is not a valid user"]}))
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(NotificationDeliveryError) as err:       # HTTP 200 with status 0 is a refusal, not a delivery
            await notification_channels.send(ch, PROBLEM, "opened")
        route.mock(return_value=httpx.Response(400, json={"status": 0, "token": "invalid", "errors": ["application token is invalid"]}))
        with pytest.raises(NotificationDeliveryError) as err400:
            await notification_channels.send(ch, PROBLEM, "opened")
    assert "HTTP 400" in str(err400.value)
    for text in (str(err.value), str(err400.value), caplog.text):
        assert TOKEN not in text and USER not in text


@pytest.mark.asyncio
async def test_a_pushover_channel_without_credentials_is_refused_before_any_request(respx_mock):
    ch = _channel("pushover", {"priority": 1}, None)
    route = respx_mock.post(PUSHOVER).mock(return_value=httpx.Response(200, json={"status": 1}))
    with pytest.raises(NotificationDeliveryError):
        await notification_channels.send(ch, PROBLEM, "opened")
    assert route.call_count == 0


# ── API: create, never show the credential, test button, audit ────────────────────

@pytest.mark.asyncio
async def test_slack_and_pushover_channels_through_the_api(client, respx_mock):
    slack = await client.post("/api/notifications/channels", json={"name": "Slack Ops", "channel_type": "slack", "config": {}, "secret": SLACK_URL})
    assert slack.status_code == 201, slack.text
    assert slack.json()["secret_set"] is True and "SECRETSLACKPART" not in slack.text
    push = await client.post("/api/notifications/channels", json={
        "name": "Pushover Julian", "channel_type": "pushover", "config": {"priority": 1}, "secret": f"{TOKEN}:{USER}"})
    assert push.status_code == 201, push.text
    assert TOKEN not in push.text and USER not in push.text and push.json()["config"] == {"priority": 1}
    listed = (await client.get("/api/notifications/channels")).text
    assert "SECRETSLACKPART" not in listed and TOKEN not in listed and USER not in listed
    async with SessionLocal() as db:
        for row in (await db.execute(NotificationChannel.__table__.select())).all():
            assert "SECRETSLACKPART" not in repr(tuple(row)) and TOKEN not in repr(tuple(row))
    # the secret is mandatory and checked
    assert (await client.post("/api/notifications/channels", json={"name": "s2", "channel_type": "slack", "config": {}})).status_code == 422
    assert (await client.post("/api/notifications/channels", json={"name": "p2", "channel_type": "pushover", "config": {}, "secret": TOKEN})).status_code == 422
    bad = await client.post("/api/notifications/channels", json={"name": "s3", "channel_type": "slack", "config": {}, "secret": "http://169.254.169.254/x"})
    assert bad.status_code == 422

    s_route = respx_mock.post(SLACK_URL).mock(return_value=httpx.Response(200, text="ok"))
    p_route = respx_mock.post(PUSHOVER).mock(return_value=httpx.Response(200, json={"status": 1}))
    assert (await client.post(f"/api/notifications/channels/{slack.json()['id']}/test")).json() == {"success": True}
    assert (await client.post(f"/api/notifications/channels/{push.json()['id']}/test")).json() == {"success": True}
    assert "test notification" in _body(s_route.calls.last)["text"].lower() and "test notification" in _body(p_route.calls.last)["message"].lower()
    p_route.mock(return_value=httpx.Response(400, json={"status": 0}))
    failed = await client.post(f"/api/notifications/channels/{push.json()['id']}/test")
    assert failed.status_code == 502 and TOKEN not in failed.text and USER not in failed.text

    # the failed test shows on the channel until a later one works (live test B F5); the reason never carries the credentials
    shown = {c["name"]: c for c in (await client.get("/api/notifications/channels")).json()}
    assert shown["Pushover Julian"]["last_error"] == "Zustellung fehlgeschlagen (HTTP 400)" and shown["Pushover Julian"]["last_error_at"]
    assert shown["Slack Ops"]["last_error"] is None and TOKEN not in str(shown) and USER not in str(shown)
    p_route.mock(return_value=httpx.Response(200, json={"status": 1}))
    assert (await client.post(f"/api/notifications/channels/{push.json()['id']}/test")).status_code == 200
    assert {c["name"]: c["last_error"] for c in (await client.get("/api/notifications/channels")).json()}["Pushover Julian"] is None

    # rotating the pushover credentials replaces both halves; the response still never carries them
    new = f"{'b' * 30}:{'c' * 30}"
    upd = await client.put(f"/api/notifications/channels/{push.json()['id']}", json={"secret": new})
    assert upd.status_code == 200 and new not in upd.text
    assert notification_secret_store.read_secret(f"channel_{push.json()['id']}") == new
