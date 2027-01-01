"""Two optional sign-in rules, both off by default: the idle timeout of browser sessions and the mandatory second factor of
local accounts. Plus the hint about an untrusted proxy on Settings > Sign-in."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, update

from app import auth_middleware, reset_2fa, route_index, runtime_settings
from app.config import settings
from app.database import SessionLocal
from app.main import app
from app.models.audit import AuditEvent
from app.models.user import AdminUser, Session
from app.services import auth_service, standby_session, totp_service

PASSWORD = "correct-horse-battery"
ACTIVE = {"X-OPNexus-Activity": "1"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def _user(admin: AsyncClient, name: str, role: str = "admin") -> None:
    resp = await admin.post("/api/users", json={"username": name, "password": PASSWORD, "role": role})
    assert resp.status_code == 201, resp.text


async def _login(name: str, **extra) -> AsyncClient:
    ac = _client()
    resp = await ac.post("/api/auth/login", json={"username": name, "password": PASSWORD, **extra})
    assert resp.status_code == 200, resp.text
    return ac


async def _enrol(ac: AsyncClient) -> str:
    setup = await ac.post("/api/auth/2fa/setup", json={"password": PASSWORD})
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    enable = await ac.post("/api/auth/2fa/enable", json={"code": totp_service.code_at(secret)})
    assert enable.status_code == 200, enable.text
    return secret


async def _admin_with_2fa(client: AsyncClient, name: str = "secure-admin") -> AsyncClient:
    await _user(client, name)
    ac = await _login(name)
    await _enrol(ac)
    return ac


async def _token(ac: AsyncClient, scope: str, password: str = PASSWORD) -> str:
    resp = await ac.post("/api/tokens", json={"name": "t", "scope": scope, "current_password": password})
    assert resp.status_code == 201, resp.text
    return resp.json()["token"]


async def _save(ac: AsyncClient, **values):
    return await ac.put("/api/settings/system", json={"values": values})


async def _age(minutes: float, username: str | None = None) -> None:
    """Move the last recorded activity of the sessions (of one account) into the past."""
    async with SessionLocal() as db:
        query = update(Session).values(last_used_at=_now() - timedelta(minutes=minutes))
        if username is not None:
            query = query.where(Session.user_id == select(AdminUser.id).where(AdminUser.username == username).scalar_subquery())
        await db.execute(query)
        await db.commit()


async def _last_used(username: str) -> datetime:
    async with SessionLocal() as db:
        return await db.scalar(select(Session.last_used_at).join(AdminUser, AdminUser.id == Session.user_id)
                               .where(AdminUser.username == username))


# ── both off: as before ───────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_both_off_by_default_nothing_changes(client):
    assert runtime_settings.value("session_idle_timeout_minutes") == 0
    assert runtime_settings.value("require_second_factor") is False
    await _user(client, "plain")
    ac = await _login("plain")
    await _age(60 * 24 * 20, "plain")
    before = await _last_used("plain")
    resp = await ac.get("/api/hosts", headers=ACTIVE)
    assert resp.status_code == 200 and "x-opnexus-idle-timeout" not in resp.headers
    assert (await ac.post("/api/groups", json={"name": "g1"})).status_code < 400
    assert await _last_used("plain") == before          # nothing is recorded while the timeout is off
    me = await ac.get("/api/auth/me")
    assert me.json()["authenticated"] is True and "second_factor_setup_required" not in me.json()
    assert "x-opnexus-idle-timeout" not in me.headers
    assert (await ac.get("/api/auth/2fa")).json() == {"enabled": False, "recovery_codes_left": 0}
    await ac.aclose()


# ── idle timeout ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_polling_does_not_extend_input_and_writes_do(client):
    await _user(client, "idle")
    ac = await _login("idle")
    assert (await _save(client, session_idle_timeout_minutes=15)).status_code == 200
    await _age(10, "idle")
    before = await _last_used("idle")
    resp = await ac.get("/api/hosts")                    # a page polling by itself
    assert resp.status_code == 200 and resp.headers["x-opnexus-idle-timeout"] == "900"
    assert (await ac.get("/api/auth/me")).headers["x-opnexus-idle-timeout"] == "900"
    assert await _last_used("idle") == before
    assert (await ac.get("/api/hosts", headers=ACTIVE)).status_code == 200
    assert await _last_used("idle") > before + timedelta(minutes=9)
    await _age(10, "idle")
    before = await _last_used("idle")
    assert (await ac.get("/api/auth/me", headers=ACTIVE)).json()["authenticated"] is True     # the small report of a quiet page
    assert await _last_used("idle") > before + timedelta(minutes=9)
    await _age(10, "idle")
    before = await _last_used("idle")
    assert (await ac.post("/api/groups", json={"name": "g1"})).status_code < 400
    assert await _last_used("idle") > before + timedelta(minutes=9)
    # at most one write a minute
    await _age(0.5, "idle")
    before = await _last_used("idle")
    await ac.get("/api/hosts", headers=ACTIVE)
    assert await _last_used("idle") == before
    await ac.aclose()


@pytest.mark.asyncio
async def test_idle_session_ends_and_stays_ended(client):
    await _user(client, "idle")
    ac = await _login("idle")
    assert (await _save(client, session_idle_timeout_minutes=15)).status_code == 200
    await _age(16, "idle")                                # within the allowance for the delayed report: still alive
    assert (await ac.get("/api/hosts")).status_code == 200
    await _age(18, "idle")
    assert (await ac.get("/api/hosts")).status_code == 401
    assert (await ac.get("/api/hosts", headers=ACTIVE)).status_code == 401      # input after the fact revives nothing
    assert (await ac.post("/api/groups", json={"name": "g2"})).status_code == 401
    assert (await ac.get("/api/auth/me", headers=ACTIVE)).json() == {"authenticated": False}
    # neither a longer timeout nor switching it off brings it back
    assert (await _save(client, session_idle_timeout_minutes=600)).status_code == 200
    assert (await ac.get("/api/hosts")).status_code == 401
    assert (await _save(client, session_idle_timeout_minutes=0)).status_code == 200
    assert (await ac.get("/api/hosts")).status_code == 401
    assert (await client.get("/api/hosts")).status_code == 200
    await ac.aclose()


@pytest.mark.asyncio
async def test_switching_on_starts_the_count_for_open_sessions(client):
    await _user(client, "old")
    ac = await _login("old")
    await _age(60 * 24 * 3, "old")                        # signed in three days ago, never recorded since
    assert (await _save(client, session_idle_timeout_minutes=5)).status_code == 200
    assert (await ac.get("/api/hosts")).status_code == 200
    assert await _last_used("old") > _now() - timedelta(minutes=1)
    await ac.aclose()


@pytest.mark.asyncio
async def test_reset_to_default_switches_off(client):
    assert (await _save(client, session_idle_timeout_minutes=15)).status_code == 200
    assert (await _save(client, session_idle_timeout_minutes=None)).status_code == 200
    assert runtime_settings.value("session_idle_timeout_minutes") == 0
    assert "x-opnexus-idle-timeout" not in (await client.get("/api/hosts")).headers


@pytest.mark.asyncio
async def test_a_blank_reset_does_not_bring_an_ended_session_back(client):
    await _user(client, "idle")
    ac = await _login("idle")
    assert (await _save(client, session_idle_timeout_minutes=15)).status_code == 200
    await _age(30, "idle")
    assert (await _save(client, session_idle_timeout_minutes="  ")).status_code == 200
    assert runtime_settings.value("session_idle_timeout_minutes") == 0
    assert (await ac.get("/api/auth/me")).json() == {"authenticated": False}


@pytest.mark.asyncio
async def test_timeout_values(client):
    for bad in (1, 4, -1, 1441, "15", True):
        resp = await _save(client, session_idle_timeout_minutes=bad)
        assert resp.status_code == 422, (bad, resp.text)
    assert runtime_settings.value("session_idle_timeout_minutes") == 0
    assert (await _save(client, session_idle_timeout_minutes=5)).status_code == 200
    # a value that did not pass this check (a server variable) never gets below the minimum
    assert auth_service.idle_timeout(1) == timedelta(minutes=5)
    assert auth_service.idle_timeout(0) is None


@pytest.mark.asyncio
async def test_api_tokens_are_not_affected(client):
    token = await _token(client, "admin", settings.admin_password)
    assert (await _save(client, session_idle_timeout_minutes=5)).status_code == 200
    await _age(60)
    async with _client() as ac:
        resp = await ac.get("/api/hosts", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200 and "x-opnexus-idle-timeout" not in resp.headers


# ── mandatory second factor ───────────────────────────────────────────────

@pytest.mark.asyncio
async def test_only_an_admin_with_a_second_factor_switches_it_on(client):
    await _user(client, "no2fa")
    ac = await _login("no2fa")
    resp = await _save(ac, require_second_factor=True)
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "SECOND_FACTOR_SWITCH_NEEDS_OWN"
    assert runtime_settings.value("require_second_factor") is False
    # together with another value: nothing of the call is saved
    assert (await _save(ac, require_second_factor=True, login_max_attempts=7)).status_code == 409
    assert runtime_settings.value("login_max_attempts") == settings.login_max_attempts

    secure = await _admin_with_2fa(client)
    token = await _token(secure, "admin")
    async with _client() as bot:
        resp = await bot.put("/api/settings/system", json={"values": {"require_second_factor": True}},
                             headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "SECOND_FACTOR_SWITCH_NEEDS_OWN"
    assert (await _save(secure, require_second_factor=True)).status_code == 200
    assert runtime_settings.value("require_second_factor") is True
    async with _client() as bot:                           # nor does a token switch it off
        for off in (False, None):
            resp = await bot.put("/api/settings/system", json={"values": {"require_second_factor": off}},
                                 headers={"Authorization": f"Bearer {token}"})
            assert resp.status_code == 409
    assert runtime_settings.value("require_second_factor") is True
    assert (await _save(secure, require_second_factor=False)).status_code == 200
    await ac.aclose()
    await secure.aclose()


async def _restricted(client: AsyncClient, role: str = "admin") -> tuple[AsyncClient, AsyncClient]:
    """(an account without a second factor with an open session, the admin who then made it mandatory)"""
    await _user(client, "late", role)
    late = await _login("late")
    secure = await _admin_with_2fa(client)
    assert (await _save(secure, require_second_factor=True)).status_code == 200
    return late, secure


@pytest.mark.asyncio
async def test_no_route_past_the_set_up(client):
    late, secure = await _restricted(client)
    reachable = auth_middleware._SECOND_FACTOR_SETUP
    checked = 0
    for entry in route_index.build(app):
        path = entry.template
        if path in auth_middleware._PUBLIC_PATHS or path.startswith(("/api/ha/standby/", "/internal/gui/")):
            continue          # no sign-in at all, or a sign-in of their own
        method = next(iter(entry.methods))
        if (method, path) in reachable or method == "HEAD":
            continue
        url = "/".join(str(uuid.uuid4()) if part.startswith("{") else part for part in path.split("/"))
        resp = await late.request(method, url, json={} if method in ("POST", "PUT", "PATCH") else None)
        assert resp.status_code == 403 and resp.json()["detail"]["code"] == "SECOND_FACTOR_SETUP_REQUIRED", (method, path, resp.status_code)
        checked += 1
    assert checked > 300
    for path in ("/api/openapi.json", "/api/auth/2fa/", "/api/nothing"):
        assert (await late.get(path)).status_code == 403, path
    # status and the own door of the set-up
    me = (await late.get("/api/auth/me")).json()
    assert me["authenticated"] is True and me["second_factor_setup_required"] is True
    assert (await late.get("/api/auth/2fa")).json() == {"enabled": False, "recovery_codes_left": 0, "mandatory": True}
    assert (await late.get("/api/health")).status_code == 200
    await late.aclose()
    await secure.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["admin", "operator", "read_only"])
async def test_setting_up_opens_everything_and_cannot_be_undone_while_mandatory(client, role):
    late, secure = await _restricted(client, role)
    assert (await late.get("/api/hosts")).status_code == 403
    secret = await _enrol(late)
    assert (await late.get("/api/hosts")).status_code == 200
    assert "second_factor_setup_required" not in (await late.get("/api/auth/me")).json()
    import time
    from unittest.mock import patch
    with patch("time.time", return_value=time.time() + 30):
        resp = await late.post("/api/auth/2fa/disable", json={"password": PASSWORD, "code": totp_service.code_at(secret)})
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "SECOND_FACTOR_MANDATORY"
    # optional again: it can be switched off like before
    assert (await _save(secure, require_second_factor=False)).status_code == 200
    with patch("time.time", return_value=time.time() + 60):
        resp = await late.post("/api/auth/2fa/disable", json={"password": PASSWORD, "code": totp_service.code_at(secret)})
    assert resp.status_code == 200, resp.text
    await late.aclose()
    await secure.aclose()


@pytest.mark.asyncio
async def test_password_change_and_sign_out_work_without_a_second_factor(client):
    late, secure = await _restricted(client)
    resp = await late.post("/api/auth/change-password", json={"current_password": PASSWORD, "new_password": "another-long-secret"})
    assert resp.status_code == 200, resp.text
    assert (await late.get("/api/hosts")).status_code == 403
    assert (await late.post("/api/auth/logout")).status_code == 200
    assert (await late.get("/api/auth/me")).json() == {"authenticated": False}
    await late.aclose()
    await secure.aclose()


@pytest.mark.asyncio
async def test_reset_of_the_second_factor_leads_back_to_the_set_up(client):
    late, secure = await _restricted(client)
    await _enrol(late)
    async with SessionLocal() as db:
        user_id = await db.scalar(select(AdminUser.id).where(AdminUser.username == "late"))
    assert (await secure.post(f"/api/users/{user_id}/reset-2fa")).status_code == 200
    await late.aclose()
    again = await _login("late")                          # the password alone signs in, to the set-up and nothing else
    assert (await again.get("/api/hosts")).status_code == 403
    await _enrol(again)
    assert (await again.get("/api/hosts")).status_code == 200
    await again.aclose()
    await secure.aclose()


@pytest.mark.asyncio
async def test_the_command_line_reset_stays_the_way_out(client, capsys):
    late, secure = await _restricted(client)
    assert await reset_2fa.main("secure-admin") == 0
    assert "mandatory" in capsys.readouterr().out
    await secure.aclose()
    again = await _login("secure-admin")                  # no code any more, only the set-up
    assert (await again.get("/api/settings/system")).status_code == 403
    await _enrol(again)
    assert (await _save(again, require_second_factor=False)).status_code == 200
    await again.aclose()
    await late.aclose()


@pytest.mark.asyncio
async def test_tokens_and_single_sign_on_accounts_are_not_affected(client):
    await _user(client, "late")
    late = await _login("late")
    token = await _token(late, "read")
    await _user(client, "sso")
    sso = await _login("sso")
    async with SessionLocal() as db:
        await db.execute(update(AdminUser).where(AdminUser.username == "sso").values(auth_source="oidc"))
        await db.commit()
    secure = await _admin_with_2fa(client)
    assert (await _save(secure, require_second_factor=True)).status_code == 200
    async with _client() as bot:
        headers = {"Authorization": f"Bearer {token}"}
        assert (await bot.get("/api/hosts", headers=headers)).status_code == 200
        assert "second_factor_setup_required" not in (await bot.get("/api/auth/me", headers=headers)).json()
        # a session cookie next to a bad token does not help: the token wins, as before
        resp = await late.get("/api/hosts", headers={"Authorization": "Bearer opx_wrong"})
        assert resp.status_code == 401
    assert (await sso.get("/api/hosts")).status_code == 200
    assert "second_factor_setup_required" not in (await sso.get("/api/auth/me")).json()
    assert (await late.get("/api/hosts")).status_code == 403
    for ac in (late, sso, secure):
        await ac.aclose()


@pytest.mark.asyncio
async def test_standby_sign_in_is_unchanged(client):
    late, secure = await _restricted(client)
    async with SessionLocal() as db:
        assert await standby_session.authenticate(db, "late", PASSWORD, None, "192.0.2.9") == "late"
    await late.aclose()
    await secure.aclose()


# ── the hint about the proxy ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_hint_when_a_proxy_is_not_trusted(client, monkeypatch):
    assert "proxy_untrusted" not in (await client.get("/api/settings/system")).json()
    forwarded = {"X-Forwarded-For": "203.0.113.7"}
    assert (await client.get("/api/settings/system", headers=forwarded)).json()["proxy_untrusted"] is True
    resp = await client.put("/api/settings/system", json={"values": {"login_max_attempts": 6}}, headers=forwarded)
    assert resp.json()["proxy_untrusted"] is True
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    assert "proxy_untrusted" not in (await client.get("/api/settings/system", headers=forwarded)).json()


# ── from the security review ──────────────────────────────────────────────

async def _sessions_of(username: str) -> int:
    async with SessionLocal() as db:
        query = select(func.count()).select_from(Session).join(AdminUser, AdminUser.id == Session.user_id).where(AdminUser.username == username)
        return await db.scalar(query)


@pytest.mark.asyncio
async def test_the_command_line_lifts_the_requirement(client, capsys):
    secure = await _admin_with_2fa(client)
    assert (await _save(secure, require_second_factor=True)).status_code == 200
    assert await reset_2fa.main("secure-admin", lift=True) == 0
    assert "switched off for this installation" in capsys.readouterr().out
    await runtime_settings.refresh()
    assert runtime_settings.value("require_second_factor") is False
    async with SessionLocal() as db:
        event = (await db.scalars(select(AuditEvent).where(AuditEvent.actor == "cli"))).one()
    assert (event.kind, event.action, event.status) == ("settings", "system_settings", "accepted")
    assert event.details["changes"]["require_second_factor"] == {"old": True, "new": False}
    # nothing to lift any more: no second entry
    assert await reset_2fa.main("secure-admin", lift=True) == 0
    async with SessionLocal() as db:
        assert len((await db.scalars(select(AuditEvent).where(AuditEvent.actor == "cli"))).all()) == 1
    await secure.aclose()


@pytest.mark.asyncio
async def test_the_requirement_is_lifted_even_if_the_account_reset_fails(client, monkeypatch):
    secure = await _admin_with_2fa(client)
    assert (await _save(secure, require_second_factor=True)).status_code == 200

    def broken(user_id):
        raise PermissionError("secret directory not writable")

    monkeypatch.setattr(totp_service, "delete_secrets", broken)
    with pytest.raises(PermissionError):
        await reset_2fa.main("secure-admin", lift=True)
    await runtime_settings.refresh()
    assert runtime_settings.value("require_second_factor") is False
    await secure.aclose()


def test_command_line_arguments():
    assert reset_2fa.parse(["julian"]) == ("julian", False)
    assert reset_2fa.parse(["julian", "--lift-requirement"]) == ("julian", True)
    assert reset_2fa.parse(["--lift-requirement", "julian"]) == ("julian", True)
    for bad in ([], ["--lift-requirement"], ["a", "b"], ["--lift"]):
        assert reset_2fa.parse(bad) is None


@pytest.mark.asyncio
async def test_the_read_before_serving_is_tried_again(monkeypatch):
    calls = []

    async def flaky():
        calls.append(1)
        if len(calls) < 3:
            raise OSError("database not there yet")

    monkeypatch.setattr(runtime_settings, "refresh", flaky)
    assert await runtime_settings.first_read(pause=0) is True and len(calls) == 3

    async def down():
        calls.append(1)
        raise OSError("database gone")

    calls.clear()
    monkeypatch.setattr(runtime_settings, "refresh", down)
    assert await runtime_settings.first_read(pause=0) is False and len(calls) == 5      # and the start goes on


@pytest.mark.asyncio
async def test_a_session_refused_for_idling_is_removed(client):
    await _user(client, "idle")
    ac = await _login("idle")
    assert (await _save(client, session_idle_timeout_minutes=15)).status_code == 200
    # a delete that raced with new activity leaves the row
    async with SessionLocal() as db:
        token_hash = await db.scalar(select(Session.token_hash).join(AdminUser, AdminUser.id == Session.user_id).where(AdminUser.username == "idle"))
        await auth_service.end_idle_session(db, token_hash)
    assert await _sessions_of("idle") == 1
    await _age(18, "idle")
    assert (await ac.get("/api/hosts")).status_code == 401
    assert await _sessions_of("idle") == 0
    await ac.aclose()


@pytest.mark.asyncio
async def test_a_new_sign_in_removes_the_sessions_that_ran_idle(client):
    await _user(client, "idle")
    old = await _login("idle")
    assert (await _save(client, session_idle_timeout_minutes=15)).status_code == 200
    await _age(18, "idle")
    new = await _login("idle")
    assert await _sessions_of("idle") == 1
    await old.aclose()
    await new.aclose()


@pytest.mark.asyncio
async def test_no_proxy_hint_on_a_default_installation(client, monkeypatch):
    """The bundled proxy sends X-Forwarded-For too: under localhost that is no reason for a hint."""
    monkeypatch.setattr(settings, "trust_proxy_headers", False)
    for host in ("localhost", "localhost:8443", "127.0.0.1", "[::1]:443"):
        resp = await client.get("/api/settings/system", headers={"X-Forwarded-For": "192.0.2.1", "X-Forwarded-Host": host})
        assert "proxy_untrusted" not in resp.json(), host
    for host in ("10.0.0.5", "opnexus.lan:8443", "localhost.example.com", "[broken"):
        resp = await client.get("/api/settings/system", headers={"X-Forwarded-For": "10.0.0.9", "X-Forwarded-Host": host})
        assert resp.json()["proxy_untrusted"] is True, host
