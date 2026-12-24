"""1.47 late review (backend items): a stored secret is not kept for a changed target (M1), name patterns end at the end of the text (L1), alias names that start with a
digit work in rule fields (L2), the webhook test does not tell failure kinds apart for an unsaved address (L3), AI readers do not get account approvals (L5),
the audit hides firewall account names without hosts.accounts, a sender address with a line break is a named 422 (L6)."""
import ipaddress
import uuid

import httpx
import pytest
from pydantic import ValidationError

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import dns_diagnostics, notification_secret_store, url_guard
from tests.test_api_tokens import _bearer, _make


@pytest.fixture(autouse=True)
def _names(monkeypatch):
    async def resolve(host, port=None):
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
    for name in ("smtp_password", "webhook_signing_secret", "audit_webhook_signing_secret", "oidc_client_secret", "backup_s3_secret"):
        notification_secret_store.delete_secret(name)


def _code(resp):
    return resp.json()["detail"]["code"], resp.json()["detail"].get("params")


NEEDED = "SECRET_NEEDED_FOR_NEW_TARGET"
MAIL = {"smtp_host": "smtp.saved.example.org", "smtp_port": 587, "smtp_security": "starttls", "smtp_username": "opnexus", "smtp_password": "stored-pw-1",
        "smtp_from_address": "ops@example.com", "smtp_to_addresses": ["admin@example.com"]}


# ── M1: the stored secret is not kept for a changed target ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("change", [{"smtp_host": "smtp.attacker.example.net"}, {"smtp_port": 2525}, {"smtp_security": "ssl"}, {"smtp_username": "someone"}])
async def test_saving_a_new_mail_server_without_typing_the_password_is_refused_and_changes_nothing(client, change):
    assert (await client.put("/api/notifications/settings", json=MAIL)).status_code == 200
    resp = await client.put("/api/notifications/settings", json=change)
    assert resp.status_code == 422 and _code(resp) == (NEEDED, {"kind": "smtp"}), resp.text
    now = (await client.get("/api/notifications/settings")).json()
    assert now["smtp_host"] == MAIL["smtp_host"] and now["smtp_port"] == 587 and now["smtp_username"] == "opnexus" and now["smtp_password_set"] is True
    assert notification_secret_store.read_secret("smtp_password") == "stored-pw-1"


@pytest.mark.asyncio
async def test_a_new_mail_server_is_saved_with_a_typed_password_or_a_cleared_one_and_the_same_server_needs_nothing(client):
    assert (await client.put("/api/notifications/settings", json=MAIL)).status_code == 200
    same = await client.put("/api/notifications/settings", json={**MAIL, "smtp_password": None, "smtp_host": "SMTP.Saved.example.org"})
    assert same.status_code == 200 and notification_secret_store.read_secret("smtp_password") == "stored-pw-1"       # the form sends every field again: no change, no demand
    typed = await client.put("/api/notifications/settings", json={"smtp_host": "smtp.new.example.org", "smtp_password": "typed-pw-2"})
    assert typed.status_code == 200 and notification_secret_store.read_secret("smtp_password") == "typed-pw-2"
    cleared = await client.put("/api/notifications/settings", json={"smtp_host": "smtp.third.example.org", "clear_smtp_password": True})
    assert cleared.status_code == 200 and cleared.json()["smtp_password_set"] is False
    assert (await client.put("/api/notifications/settings", json={"smtp_host": "smtp.fourth.example.org"})).status_code == 200      # nothing stored, nothing to keep


@pytest.mark.asyncio
async def test_saving_a_new_webhook_address_without_the_signing_key_is_refused(client):
    assert (await client.put("/api/notifications/settings", json={"webhook_url": "https://saved.example.org/hook", "webhook_signing_secret": "stored-key-1"})).status_code == 200
    for other in ("https://other.example.org/hook", "https://saved.example.org/HOOK"):         # another host, and the same host with another path (the path is case sensitive)
        resp = await client.put("/api/notifications/settings", json={"webhook_url": other})
        assert resp.status_code == 422 and _code(resp) == (NEEDED, {"kind": "webhook"}), other
    assert (await client.get("/api/notifications/settings")).json()["webhook_url"] == "https://saved.example.org/hook"
    assert (await client.put("/api/notifications/settings", json={"webhook_url": "https://SAVED.example.org/hook"})).status_code == 200        # host case only: the same address
    assert (await client.put("/api/notifications/settings", json={"webhook_url": "https://other.example.org/hook", "webhook_signing_secret": "typed-2"})).status_code == 200
    assert notification_secret_store.read_secret("webhook_signing_secret") == "typed-2"


@pytest.mark.asyncio
async def test_the_audit_export_webhook_has_the_same_rule(client):
    assert (await client.put("/api/settings/audit-export", json={"webhook_url": "https://siem.example.org/in", "webhook_signing_secret": "key-1"})).status_code == 200
    resp = await client.put("/api/settings/audit-export", json={"webhook_url": "https://evil.example.org/in"})
    assert resp.status_code == 422 and _code(resp) == (NEEDED, {"kind": "webhook"})
    assert (await client.put("/api/settings/audit-export", json={"webhook_url": "https://evil.example.org/in", "webhook_signing_secret": "key-2"})).status_code == 200


@pytest.mark.asyncio
async def test_the_oidc_client_secret_is_not_kept_for_another_issuer(client):
    first = await client.put("/api/settings/oidc", json={"issuer": "https://idp.example.org", "client_id": "opnexus", "client_secret": "s3cret"})
    assert first.status_code == 200, first.text
    resp = await client.put("/api/settings/oidc", json={"issuer": "https://idp2.example.org"})
    assert resp.status_code == 422 and _code(resp) == (NEEDED, {"kind": "oidc"})
    assert (await client.get("/api/settings/oidc")).json()["issuer"] == "https://idp.example.org"
    assert (await client.put("/api/settings/oidc", json={"issuer": "https://idp.example.org/", "display_name": "SSO"})).status_code == 200      # the same issuer
    assert (await client.put("/api/settings/oidc", json={"issuer": "https://idp2.example.org", "client_secret": "new"})).status_code == 200


@pytest.mark.asyncio
async def test_the_s3_secret_is_not_kept_for_another_endpoint(client):
    first = await client.put("/api/settings/backups", json={"s3_endpoint": "https://s3.a.example.org", "s3_secret_key": "k" * 20})
    assert first.status_code == 200, first.text
    resp = await client.put("/api/settings/backups", json={"s3_endpoint": "https://s3.b.example.org"})
    assert resp.status_code == 422 and _code(resp) == (NEEDED, {"kind": "s3"})
    assert (await client.put("/api/settings/backups", json={"s3_endpoint": "https://s3.a.example.org/", "s3_bucket": "b"})).status_code == 200
    assert (await client.put("/api/settings/backups", json={"s3_endpoint": "https://s3.b.example.org", "clear_s3_secret": True})).status_code == 200


@pytest.mark.asyncio
async def test_a_channel_credential_is_not_kept_for_another_server(client):
    created = await client.post("/api/notifications/channels", json={"name": "gotify ops", "channel_type": "gotify", "config": {"server_url": "https://gotify.a.example.org"}, "secret": "app-token"})
    assert created.status_code == 201, created.text
    cid = created.json()["id"]
    resp = await client.put(f"/api/notifications/channels/{cid}", json={"config": {"server_url": "https://gotify.b.example.org"}})
    assert resp.status_code == 422 and _code(resp) == (NEEDED, {"kind": "channel"})
    assert (await client.put(f"/api/notifications/channels/{cid}", json={"config": {"server_url": "https://gotify.a.example.org", "priority": 7}})).status_code == 200
    assert (await client.put(f"/api/notifications/channels/{cid}", json={"config": {"server_url": "https://gotify.b.example.org"}, "secret": "other-token"})).status_code == 200
    notification_secret_store.delete_secret(f"channel_{cid}")


# ── L1: a name ends at the end of the text, not before a trailing line break ───────────────────────────────────────────────────────────

def test_a_user_name_with_a_trailing_line_break_is_refused():
    from app.schemas.user import UserCreate
    assert UserCreate(username="admin", password="a-long-enough-pass").username == "admin"
    with pytest.raises(ValidationError):
        UserCreate(username="admin\n", password="a-long-enough-pass")


@pytest.mark.asyncio
async def test_the_user_route_refuses_a_name_with_a_trailing_line_break(client):
    resp = await client.post("/api/users", json={"username": "newline-user\n", "password": "a-long-enough-pass", "role": "read_only"})
    assert resp.status_code == 422


def test_no_validation_pattern_of_a_name_accepts_a_trailing_line_break():
    from app.models import config_key
    from app.schemas import _checks, category, openvpn, wireguard
    from app.services import fw_account_wire, variables_service
    assert not _checks.is_hostname("host\n") and not _checks.is_name("web\n") and not _checks._BASE64_KEY.match("A" * 43 + "=\n")
    for pattern, good in ((wireguard._NAME_RE, "wg0"), (wireguard._PORT_RE, "51820"), (openvpn._PORT_RE, "1194"), (category._COLOR, "a1b2c3"),
                          (fw_account_wire.USERNAME, "alice"), (fw_account_wire.GROUPNAME, "ops"), (variables_service.NAME_RE, "SITE_NET"),
                          (config_key.CONFIG_KEY_RE, "a.b")):
        assert pattern.match(good) and not pattern.match(good + "\n"), pattern.pattern


# ── L2: a name that starts with a digit is accepted in every rule field (RV18b N1: but never as the name of a NEW alias, OPNsense refuses it) ──────────────────

def test_an_alias_name_that_starts_with_a_digit_is_accepted_as_source_destination_and_port():
    from app.schemas import _checks
    from app.schemas.alias import AliasCreate
    # the alias form refuses what OPNsense refuses (a leading digit, more than 32 characters); a rule field cannot know which aliases exist, so it stays lenient
    with pytest.raises(ValidationError):
        AliasCreate(name="1web")
    with pytest.raises(ValidationError):
        AliasCreate(name="a" * 33)
    assert AliasCreate(name="_1web").name == "_1web" and AliasCreate(name="a" * 32).name == "a" * 32
    assert _checks.net_field_ok("1web") and _checks.net_field_ok("!1web") and _checks.port_field_ok("1web") and _checks.alias_line_ok("host", "1web")
    assert not _checks.net_field_ok("123") and not _checks.is_name("1web\n")            # a bare number is no alias name
    assert not _checks.port_field_ok("80-") and not _checks.port_field_ok("1-2-3") and not _checks.port_field_ok("9000-8000")      # nor is a half or broken range
    assert _checks.port_field_ok("443") and _checks.port_field_ok("8000-8010")
    with pytest.raises(ValidationError):
        AliasCreate(name="1-web")                                                              # the alias form keeps its stricter rule (OPNsense judges hyphens)


# ── L3: the webhook test of an unsaved address is as quiet as the mail test ──────────────────────────────────────────────────────────

def test_the_same_address_ignores_the_case_of_scheme_and_host_but_not_of_the_path():
    from app.services.secret_target_guard import same_url
    assert same_url("HTTPS://Hook.Example.org/ABC?x=1", "https://hook.example.org/ABC?x=1")
    assert not same_url("https://hook.example.org/ABC", "https://hook.example.org/abc")
    assert not same_url("https://hook.example.org/a?x=1", "https://hook.example.org/a?x=2")
    assert not same_url("https://hook.example.org:8443/a", "https://hook.example.org/a") and not same_url("https://u@hook.example.org/a", "https://hook.example.org/a")


@pytest.mark.asyncio
async def test_the_webhook_test_of_an_unsaved_address_does_not_tell_the_kinds_of_failure_apart(client, respx_mock):
    await client.put("/api/notifications/settings", json={"webhook_url": "https://saved.example.org/hook"})
    respx_mock.post("https://saved.example.org/hook").mock(return_value=httpx.Response(404))
    respx_mock.post("https://closed.example.org/hook").mock(side_effect=httpx.ConnectError("refused"))
    respx_mock.post("https://slow.example.org/hook").mock(side_effect=httpx.ReadTimeout("slow"))
    respx_mock.post("https://missing.example.org/hook").mock(return_value=httpx.Response(404))
    reasons = set()
    for url in ("https://closed.example.org/hook", "https://slow.example.org/hook", "https://missing.example.org/hook"):
        resp = await client.post("/api/notifications/test", json={"channel": "webhook", "webhook_url": url})
        assert resp.status_code == 502, resp.text
        reasons.add(resp.json()["detail"]["params"]["reason"])
    assert reasons == {"generic"}
    saved = await client.post("/api/notifications/test", json={"channel": "webhook"})
    assert saved.json()["detail"]["params"]["reason"] == "http"            # the saved address may still be diagnosed


# ── L5: MCP does not read account approvals; the audit hides account names ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_mcp_reader_cannot_open_an_approval_or_the_list(client):
    from tests.test_mcp import _call
    token = await _make(client, "admin")
    async with _bearer(token["token"]) as api:
        for path in ("/api/approvals", f"/api/approvals/{uuid.uuid4()}"):
            result = await _call(api, "api_get", path=path)
            assert result["isError"] is True and "cannot be read through MCP" in result["content"][0]["text"], (path, result)


async def _reader(client, permissions):
    from tests.test_dhcp_leases import _account
    role = f"viewer-{uuid.uuid4().hex[:8]}"
    assert (await client.post("/api/roles", json={"name": role, "permissions": permissions})).status_code == 201
    return await _account(client, f"viewer-{uuid.uuid4().hex[:6]}", role)


@pytest.mark.asyncio
async def test_the_audit_names_firewall_accounts_only_to_whoever_holds_hosts_accounts(client):
    name = f"jdoe-{uuid.uuid4().hex[:6]}"
    async with SessionLocal() as db:
        db.add(AuditEvent(correlation_id=str(uuid.uuid4()), actor="admin", kind="fw_account", action="adopt", status="accepted", entity_id=str(uuid.uuid4()), entity_name=name, details={}))
        db.add(AuditEvent(correlation_id=str(uuid.uuid4()), actor="admin", kind="rule", action="deploy", status="accepted", entity_id=str(uuid.uuid4()), entity_name=f"rule-{name}", details={}))
        await db.commit()
    plain = await _reader(client, ["hosts.read", "audit.read"])
    seeing = await _reader(client, ["hosts.read", "audit.read", "hosts.accounts"])
    try:
        for who, expected in ((client, True), (seeing, True), (plain, False)):
            items = (await who.get("/api/audit", params={"limit": 200})).json()["items"]
            names = {i["entity_name"] for i in items}
            assert (name in names) is expected and f"rule-{name}" in names                 # other kinds keep their names
            found = (await who.get("/api/audit", params={"q": name})).json()["items"]
            assert (any(i["kind"] == "fw_account" for i in found)) is expected             # the search does not find what the list hides
            grouped = (await who.get("/api/audit", params={"group": "operation", "limit": 200})).json()["items"]
            assert (name in {i["entity_name"] for i in grouped}) is expected
            report = (await who.get("/api/audit/changes", params={"since": "2020-01-01T00:00:00Z"})).json()["items"]
            assert (name in {i["entity_name"] for i in report}) is expected
    finally:
        await plain.aclose()
        await seeing.aclose()


# ── L6: a sender address with a line break is a named 422, not a 500 ────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_sender_address_with_a_line_break_is_refused_with_a_named_text(client):
    bad = "a@b.example\r\nBcc: x@y.example"
    test = await client.post("/api/notifications/test", json={"channel": "email", "smtp_host": "smtp.example.org", "smtp_port": 25, "smtp_security": "none",
                                                              "smtp_from_address": bad, "smtp_to_addresses": ["admin@example.com"]})
    assert test.status_code == 422 and _code(test) == ("NOTIFICATION_SENDER_INVALID", {}), test.text
    saved = await client.put("/api/notifications/settings", json={"smtp_from_address": bad})
    assert saved.status_code == 422 and _code(saved) == ("NOTIFICATION_SENDER_INVALID", {})
    assert (await client.put("/api/notifications/settings", json={"smtp_from_address": "OPNexus <ops@example.com>"})).status_code == 200      # a display name has always been fine


# ── RV17b: the recipients of the mail alarms are plain addresses too ───────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_recipient_that_is_not_a_plain_address_is_refused_when_the_settings_are_saved(client):
    for bad in (["not an address"], ["a@b@c"], ["ops@example.com Bcc: evil@example.com"], ["<>"], [f"u{i}@example.com" for i in range(51)]):
        saved = await client.put("/api/notifications/settings", json={"smtp_to_addresses": bad})
        assert saved.status_code == 422 and _code(saved) == ("NOTIFICATION_RECIPIENT_INVALID", {}), (bad[:1], saved.text)
    ok = await client.put("/api/notifications/settings", json={"smtp_to_addresses": ["ops@example.com", "admin@example.org"]})
    assert ok.status_code == 200, ok.text
