"""Sign-in limits under parallel requests: an attempt takes its place in the budget before it is checked, and always gives it back."""
import asyncio
import time
from collections import Counter
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from argon2 import PasswordHasher
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient

from app import leader
from app.config import settings
from app.database import SessionLocal
from app import reset_2fa, reset_password
from app.main import app
from app.models.user import AdminUser
from app.routers import auth as auth_router
from app.routers import ha_manage
from app.services import auth_service, fw_account_secret_service, standby_session, totp_service

PASSWORD = "burst-test-password-1"
BURST = 50


def _throttles():
    found = [auth_service.throttle, auth_service.account_throttle, standby_session.throttle]
    found += [t for t in (getattr(auth_service, "code_throttle", None), getattr(standby_session, "code_throttle", None)) if t]
    return found


@pytest.fixture(autouse=True)
def _clean_throttles():
    for throttle in _throttles():
        throttle._records.clear()
    yield
    for throttle in _throttles():
        assert getattr(throttle, "_in_flight", {}) == {}, "a reservation was left behind"
        throttle._records.clear()


@pytest_asyncio.fixture
async def door():
    async with AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test") as ac:
        yield ac


async def _user(name, *, totp=True, role="admin"):
    async with SessionLocal() as db:
        user = AdminUser(username=name, password_hash=auth_service.hash_password(PASSWORD), role=role, totp_enabled=totp, totp_last_step=0)
        db.add(user)
        await db.commit()
        await db.refresh(user)
    secret = None
    if totp:
        secret = totp_service.generate_secret()
        totp_service.save_secret(user.id, secret)
    return user, secret


def _bad_code(secret):
    good = {totp_service.code_at(secret, time.time() + d) for d in (-60, -30, 0, 30, 60, 90)}
    return next(c for c in ("000000", "111111", "222222", "333333", "444444", "555555", "666666") if c not in good)


def _login(door, name, password=PASSWORD, code=None, path="/api/auth/login", ip=None):
    body = {"username": name, "password": password}
    if code is not None:
        body["totp_code"] = code
    return door.post(path, json=body, headers={"X-Forwarded-For": ip} if ip else {})


def _tally(responses):
    return Counter((r.status_code, r.json()["detail"]["code"] if r.status_code >= 400 else "ok") for r in responses)


def _assert_limited(responses, code):
    tally = _tally(responses)
    limit = settings.login_max_attempts
    assert 1 <= tally[(401, code)] <= limit, tally
    assert tally[(401, code)] + tally[(429, "TOO_MANY_LOGIN_ATTEMPTS")] == len(responses), tally


# ── Every place that checks a password or a code ─────────────────────────

@pytest.mark.asyncio
async def test_parallel_wrong_codes_stay_within_the_limit(door):
    _, secret = await _user("burst-code")
    _assert_limited(await asyncio.gather(*[_login(door, "burst-code", code=_bad_code(secret)) for _ in range(BURST)]), "TOTP_INVALID")
    assert (await _login(door, "burst-code", code=totp_service.code_at(secret))).status_code == 429      # real failures lock as before


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["burst-pw", "burst-nobody"])
async def test_parallel_wrong_passwords_stay_within_the_limit(door, name):
    await _user("burst-pw", totp=False)
    _assert_limited(await asyncio.gather(*[_login(door, name, password="wrong") for _ in range(BURST)]),
                    "UNGUELTIGER_BENUTZERNAME_ODER_PASSWORT")


@pytest.mark.asyncio
@pytest.mark.parametrize("wrong", ["code", "password"])
async def test_parallel_disable_of_the_second_factor_stays_within_the_limit(door, wrong):
    _, secret = await _user("burst-disable")
    assert (await _login(door, "burst-disable", code=totp_service.code_at(secret))).status_code == 200
    body = {"password": PASSWORD if wrong == "code" else "wrong", "code": _bad_code(secret)}
    _assert_limited(await asyncio.gather(*[door.post("/api/auth/2fa/disable", json=body) for _ in range(BURST)]),
                    "TOTP_INVALID" if wrong == "code" else "AKTUELLES_PASSWORT_IST_FALSCH")


@pytest.mark.asyncio
@pytest.mark.parametrize("path,body", [
    ("/api/auth/change-password", {"current_password": "wrong", "new_password": "another-password-1"}),
    ("/api/auth/2fa/setup", {"password": "wrong"}),
    ("/api/tokens", {"name": "t", "scope": "read", "current_password": "wrong"}),
])
async def test_parallel_password_confirmations_stay_within_the_limit(door, path, body):
    await _user("burst-self", totp=False)
    assert (await _login(door, "burst-self")).status_code == 200
    _assert_limited(await asyncio.gather(*[door.post(path, json=body) for _ in range(BURST)]), "AKTUELLES_PASSWORT_IST_FALSCH")


@pytest.mark.asyncio
@pytest.mark.parametrize("confirm", [
    lambda user: ha_manage._reauth(user, "wrong", "ha-sync"),
    lambda user: fw_account_secret_service.reauth(None, user, "wrong", ""),
], ids=["ha", "firewall-account-secret"])
async def test_parallel_confirmations_in_services_stay_within_the_limit(confirm):
    user = SimpleNamespace(id=uuid4(), auth_source="local", password_hash=auth_service.hash_password(PASSWORD))
    results = await asyncio.gather(*[confirm(user) for _ in range(BURST)], return_exceptions=True)
    assert all(isinstance(r, HTTPException) for r in results)
    tally = Counter(r.status_code for r in results)
    assert 1 <= tally[401] <= settings.login_max_attempts and tally[401] + tally[429] == BURST, tally


@pytest.fixture
def standby(monkeypatch):
    monkeypatch.setattr(settings, "ha_node", "b")
    monkeypatch.setattr(settings, "ha_peer_ip", "192.168.2.20")
    monkeypatch.setattr(settings, "ha_vip", "192.168.2.22/24")
    monkeypatch.setattr(leader, "current_role", lambda: leader.REPLICA)
    standby_session._last_step.clear()


@pytest.mark.asyncio
@pytest.mark.parametrize("wrong", ["code", "password"])
async def test_parallel_standby_sign_ins_stay_within_the_limit(door, standby, wrong):
    _, secret = await _user("burst-standby")
    password = PASSWORD if wrong == "code" else "wrong"
    _assert_limited(
        await asyncio.gather(*[_login(door, "burst-standby", password, _bad_code(secret), "/api/ha/standby/login") for _ in range(BURST)]),
        "TOTP_INVALID" if wrong == "code" else "UNGUELTIGER_BENUTZERNAME_ODER_PASSWORT")


# ── Wrong codes per account ──────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/api/auth/login", "/api/ha/standby/login"])
async def test_wrong_codes_count_per_account_across_addresses(door, monkeypatch, request, path):
    if "standby" in path:
        request.getfixturevalue("standby")
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    _, secret = await _user("burst-many")
    _assert_limited(await asyncio.gather(*[_login(door, "burst-many", code=_bad_code(secret), path=path, ip=f"192.0.2.{i + 1}")
                                           for i in range(BURST)]), "TOTP_INVALID")
    fresh = await _login(door, "burst-many", code=totp_service.code_at(secret), path=path, ip="198.51.100.1")
    assert fresh.status_code == 429


@pytest.mark.asyncio
async def test_strangers_without_the_password_cannot_use_up_the_code_budget(door, monkeypatch):
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    _, secret = await _user("burst-owner")
    for i in range(settings.login_max_attempts * 2):
        assert (await _login(door, "burst-owner", "wrong", _bad_code(secret), ip=f"192.0.2.{i + 1}")).status_code == 401
    assert (await _login(door, "burst-owner", code=totp_service.code_at(secret), ip="198.51.100.1")).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("ip_limit", [20, 5])
@pytest.mark.parametrize("how", ["web", "command", "second-factor"])
async def test_a_reset_lifts_the_code_lock_of_the_account(door, monkeypatch, capsys, how, ip_limit):
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    monkeypatch.setattr(settings, "login_ip_max_attempts", ip_limit)
    user, secret = await _user("burst-reset")
    for i in range(settings.login_max_attempts):
        assert (await _login(door, "burst-reset", code=_bad_code(secret), ip=f"192.0.2.{i + 1}")).status_code == 401
    assert (await _login(door, "burst-reset", code=totp_service.code_at(secret), ip="198.51.100.1")).status_code == 429
    password = PASSWORD
    if how == "web":
        await _user("burst-boss", totp=False)
        assert (await _login(door, "burst-boss", ip="198.51.100.2")).status_code == 200
        password = "brand-new-password-2"
        assert (await door.post(f"/api/users/{user.id}/reset-password", json={"new_password": password})).status_code == 200
    elif how == "command":
        assert await reset_password.main("burst-reset") == 0
        password = capsys.readouterr().out.split("Password: ")[1].strip()
    else:
        assert await reset_2fa.main("burst-reset") == 0
        assert (await _login(door, "burst-reset", ip="198.51.100.3")).status_code == 200
        secret = (await door.post("/api/auth/2fa/setup", json={"password": PASSWORD})).json()["secret"]
        assert (await door.post("/api/auth/2fa/enable", json={"code": totp_service.code_at(secret)})).status_code == 200
    door.cookies.clear()
    code = totp_service.code_at(secret, time.time() + 30)      # the next one: the current one was used for the enrolment
    assert (await _login(door, "burst-reset", password, code, ip="198.51.100.4")).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/api/auth/login", "/api/ha/standby/login"])
async def test_digits_of_another_script_are_a_normal_wrong_code(door, request, path):
    if "standby" in path:
        request.getfixturevalue("standby")
    await _user("burst-script")
    for _ in range(settings.login_max_attempts):
        assert _tally([await _login(door, "burst-script", code="\uff11\uff12\uff13\uff14\uff15\uff16", path=path)]) == {(401, "TOTP_INVALID"): 1}
    assert (await _login(door, "burst-script", code="\uff11" * 6, path=path)).status_code == 429


async def _outdate_hash(user) -> str:
    """A hash stored with other cost settings than today's: the sign-in replaces it."""
    old = PasswordHasher(time_cost=2).hash(PASSWORD)
    assert auth_service.needs_rehash(old)
    async with SessionLocal() as db:
        (await db.get(AdminUser, user.id)).password_hash = old
        await db.commit()
    return old


async def _stored_hash(user) -> str:
    async with SessionLocal() as db:
        return (await db.get(AdminUser, user.id)).password_hash


@pytest.mark.asyncio
async def test_an_outdated_password_hash_does_not_split_the_code_budget(door, monkeypatch):
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    user, secret = await _user("burst-old")
    old = await _outdate_hash(user)
    _assert_limited(await asyncio.gather(*[_login(door, "burst-old", code=_bad_code(secret), ip=f"192.0.2.{i + 1}") for i in range(30)]),
                    "TOTP_INVALID")
    assert await _stored_hash(user) == old      # only a complete sign-in replaces it


@pytest.mark.asyncio
@pytest.mark.parametrize("totp", [True, False])
async def test_a_sign_in_still_replaces_an_outdated_password_hash(door, totp):
    user, secret = await _user("burst-upgrade", totp=totp)
    old = await _outdate_hash(user)
    assert (await _login(door, "burst-upgrade", code=totp_service.code_at(secret) if totp else None)).status_code == 200
    new = await _stored_hash(user)
    assert new != old and not auth_service.needs_rehash(new) and auth_service.verify_password(new, PASSWORD)
    assert (await door.get("/api/auth/me")).json()["authenticated"] is True


@pytest.mark.asyncio
async def test_parallel_sign_ins_with_an_outdated_hash_all_succeed(door):
    user, _ = await _user("burst-pair", totp=False)
    await _outdate_hash(user)
    assert [r.status_code for r in await asyncio.gather(*[_login(door, "burst-pair") for _ in range(4)])] == [200] * 4


@pytest.mark.asyncio
async def test_replacing_an_outdated_hash_does_not_undo_a_password_reset(door, monkeypatch):
    user, _ = await _user("burst-race", totp=False)
    await _outdate_hash(user)
    reset_to, real = auth_service.hash_password("brand-new-password-2"), auth_service.hash_password_async

    async def reset_meanwhile(password):
        async with SessionLocal() as db:
            (await db.get(AdminUser, user.id)).password_hash = reset_to
            await db.commit()
        return await real(password)

    monkeypatch.setattr(auth_service, "hash_password_async", reset_meanwhile)
    assert (await _login(door, "burst-race")).status_code == 401
    assert await _stored_hash(user) == reset_to


# ── What must stay as it was ─────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_missing_code_is_no_failed_attempt(door):
    _, secret = await _user("burst-ask")
    for _ in range(settings.login_max_attempts * 2):
        assert _tally([await _login(door, "burst-ask")]) == {(401, "TOTP_REQUIRED"): 1}
    await asyncio.gather(*[_login(door, "burst-ask") for _ in range(BURST)])      # not even many at once lock the account
    assert (await _login(door, "burst-ask", code=totp_service.code_at(secret))).status_code == 200


@pytest.mark.asyncio
async def test_a_burst_does_not_keep_others_behind_the_same_address_out(door):
    _, secret = await _user("burst-noisy")
    await _user("burst-neighbour", totp=False)
    burst = [_login(door, "burst-noisy", code=_bad_code(secret)) for _ in range(BURST)]
    *_, during = await asyncio.gather(*burst, _login(door, "burst-neighbour"))
    assert during.status_code == 200
    assert (await _login(door, "burst-neighbour")).status_code == 200


@pytest.mark.asyncio
async def test_a_success_forgets_the_failures_before_it(door):
    _, secret = await _user("burst-typo")
    for _ in range(settings.login_max_attempts - 1):
        assert (await _login(door, "burst-typo", code=_bad_code(secret))).status_code == 401
    good = await _login(door, "burst-typo", code=totp_service.code_at(secret))
    assert good.status_code == 200 and good.json()["failed_attempts_since_last_login"] == settings.login_max_attempts - 1
    for _ in range(settings.login_max_attempts - 1):
        assert (await _login(door, "burst-typo", code=_bad_code(secret))).status_code == 401


# ── Reservations come back ───────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/api/auth/login", "/api/ha/standby/login"])
@pytest.mark.parametrize("where", ["password", "code"])
async def test_an_error_during_the_check_gives_the_place_back(door, monkeypatch, request, path, where):
    if "standby" in path:
        request.getfixturevalue("standby")
    _, secret = await _user("burst-error")

    def broken(*args, **kwargs):
        raise RuntimeError("synthetic")

    with monkeypatch.context() as patch:
        if where == "password":
            patch.setattr(auth_service, "verify_password", broken)
        else:
            patch.setattr(totp_service, "verify_code", broken)
        for _ in range(settings.login_max_attempts * 2):
            assert (await _login(door, "burst-error", code="123456", path=path)).status_code == 500
    assert (await _login(door, "burst-error", code=totp_service.code_at(secret), path=path)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("where", ["password", "code"])
async def test_a_cancelled_sign_in_gives_the_place_back(door, monkeypatch, where):
    _, secret = await _user("burst-cancel")
    started = asyncio.Event()

    async def hang(*args, **kwargs):
        started.set()
        await asyncio.Event().wait()

    with monkeypatch.context() as patch:
        if where == "password":
            patch.setattr(auth_service, "verify_password_async", hang)
        else:
            patch.setattr(auth_router, "_accept_second_factor", hang)
        for _ in range(settings.login_max_attempts * 2):
            started.clear()
            task = asyncio.create_task(_login(door, "burst-cancel", code="123456"))
            await asyncio.wait_for(started.wait(), 10)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
    assert (await _login(door, "burst-cancel", code=totp_service.code_at(secret))).status_code == 200


def test_reservations_alone_never_start_a_lockout():
    throttle = auth_service._LoginThrottle()
    held = [throttle.reserve("192.0.2.1", f"user{i}") for i in range(settings.login_ip_max_attempts)]
    with pytest.raises(HTTPException) as full:
        throttle.reserve("192.0.2.1", "bystander")
    assert full.value.status_code == 429
    assert throttle.retry_after("192.0.2.1", "bystander") == 0        # refused for now, not locked
    for attempt in held:
        attempt.release()
        attempt.release()                                             # giving back twice counts once
    assert throttle._in_flight == {} and throttle._records == {}
    throttle.reserve("192.0.2.1", "bystander").release()


def test_a_success_keeps_the_places_of_attempts_still_running():
    throttle = auth_service._LoginThrottle()
    held = [throttle.reserve("192.0.2.1", "user") for _ in range(settings.login_max_attempts)]
    held.pop().succeed()
    held.append(throttle.reserve("192.0.2.1", "user"))
    with pytest.raises(HTTPException):
        throttle.reserve("192.0.2.1", "user")
    for attempt in held:
        attempt.fail()
    assert throttle._in_flight == {} and throttle.retry_after("192.0.2.1", "user") > 0
