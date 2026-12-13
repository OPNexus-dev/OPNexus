"""GUI access (1.27): settings, one-time tickets and the gateway's internal redeem/revalidate/end API."""
import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, update

from app.config import settings
from app.database import SessionLocal
from app.main import app
from app.models.audit import AuditEvent
from app.models.gui_access import GuiSession, GuiTicket
from app.models.host import OpnsenseHost
from app.routers.auth import SECURE_COOKIE_NAME

GW_TOKEN = "gateway-token-" + "x" * 40
SITES = "https://opnexus.example:9441,https://opnexus.example:9442,https://opnexus.example:9443"
PW = "gui-user-password-1"


def sha(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


@pytest.fixture
def gui_env(monkeypatch):
    monkeypatch.setattr(settings, "cookie_secure", True)
    monkeypatch.setattr(settings, "gui_gateway_token", GW_TOKEN)
    monkeypatch.setattr(settings, "opnexus_gui_sites", SITES)


async def _https_login(username: str, password: str) -> AsyncClient:
    ac = AsyncClient(transport=ASGITransport(app=app), base_url="https://opnexus.example")
    resp = await ac.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    assert ac.cookies.get(SECURE_COOKIE_NAME)
    return ac


@pytest_asyncio.fixture
async def admin(gui_env):
    ac = await _https_login(settings.admin_username, settings.admin_password)
    yield ac
    await ac.aclose()


async def _user(admin: AsyncClient, name: str, role: str) -> AsyncClient:
    resp = await admin.post("/api/users", json={"username": name, "password": PW, "role": role})
    if resp.status_code == 409 or (resp.status_code == 400 and "BENUTZERNAME" in resp.text):
        users = (await admin.get("/api/users")).json()
        uid = next(u["id"] for u in users if u["username"] == name)
        await admin.patch(f"/api/users/{uid}/role", json={"role": role})
    else:
        assert resp.status_code == 201, resp.text
    return await _https_login(name, PW)


async def _host(name="fw-gui", base_url="https://fw-gui.test", verify_tls=True, enabled=True) -> uuid.UUID:
    async with SessionLocal() as db:
        host = OpnsenseHost(name=name, base_url=base_url, api_key="apikey-must-not-leak", verify_tls=verify_tls,
                            enabled=enabled, tls_ca_pem="-----BEGIN CERTIFICATE-----\nPIN\n-----END CERTIFICATE-----\n")
        db.add(host)
        await db.commit()
        return host.id


async def _enable(admin: AsyncClient, **over) -> dict:
    body = {"enabled": True, "idle_timeout_minutes": 15, "absolute_timeout_minutes": 60, "slot_count": 4, **over}
    resp = await admin.put("/api/settings/gui-access", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _ticket_from(url: str) -> str:
    return url.split("?t=", 1)[1]


async def _internal(path: str, body: dict, token: str = GW_TOKEN):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://backend:8000") as ac:
        return await ac.post(f"/internal/gui/{path}", json=body, headers={"X-Onx-Gateway-Token": token})


async def _redeem(admin: AsyncClient, url: str, slot: int | None = None, session_hash: str | None = None):
    return await _internal("redeem", {
        "ticket_hash": sha(_ticket_from(url)), "slot": slot or int(url.split(":")[2].split("/")[0]),
        "session_hash": session_hash or sha(admin.cookies.get(SECURE_COOKIE_NAME)), "client_ip": "192.0.2.10",
    })


# ── settings ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_settings_default_off_and_switchable(admin):
    data = (await admin.get("/api/settings/gui-access")).json()
    assert data["enabled"] is False and data["available"] is True and data["slots"] == [9441, 9442, 9443]
    assert (await _enable(admin, slot_count=2))["slots"] == [9441, 9442]
    bad = await admin.put("/api/settings/gui-access", json={"enabled": True, "idle_timeout_minutes": 90,
                                                              "absolute_timeout_minutes": 60, "slot_count": 2})
    assert bad.status_code == 422


@pytest.mark.asyncio
async def test_cannot_enable_without_https_cookies(admin, monkeypatch):
    monkeypatch.setattr(settings, "cookie_secure", False)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as plain:
        await plain.post("/api/auth/login", json={"username": settings.admin_username, "password": settings.admin_password})
        resp = await plain.put("/api/settings/gui-access", json={"enabled": True, "idle_timeout_minutes": 15,
                                                                  "absolute_timeout_minutes": 60, "slot_count": 4})
        assert resp.status_code == 409 and resp.json()["detail"]["code"] == "GUI_GATEWAY_NOT_CONFIGURED"
        assert "cookie_secure" in (await plain.get("/api/settings/gui-access")).json()["unavailable_reasons"]


@pytest.mark.asyncio
async def test_settings_admin_only(admin):
    op = await _user(admin, "gui-op-settings", "operator")
    assert (await op.get("/api/settings/gui-access")).status_code == 403
    assert (await op.put("/api/settings/gui-access", json={"enabled": False, "idle_timeout_minutes": 15,
                                                             "absolute_timeout_minutes": 60, "slot_count": 4})).status_code == 403


# ── tickets ───────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ticket_issued_and_only_hash_stored(admin):
    host_id = await _host()
    await _enable(admin)
    resp = await admin.post(f"/api/hosts/{host_id}/gui-ticket")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["url"].startswith("https://opnexus.example:9441/__onx/redeem?t=") and data["expires_in"] == 30
    raw = _ticket_from(data["url"])
    async with SessionLocal() as db:
        ticket = (await db.scalars(select(GuiTicket))).one()
        assert ticket.ticket_hash == sha(raw) and raw not in repr(ticket.__dict__)
        assert ticket.session_hash == sha(admin.cookies.get(SECURE_COOKIE_NAME))
        assert (ticket.expires_at - ticket.created_at) == timedelta(seconds=30)
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "gui_access"))).all()
        assert [e.action for e in events] == ["ticket"]


@pytest.mark.asyncio
@pytest.mark.parametrize("role,code", [("operator", "ADMIN_REQUIRED"), ("read_only", "READ_ONLY_ACCESS")])
async def test_ticket_refused_for_non_admins(admin, role, code):
    host_id = await _host()
    await _enable(admin)
    other = await _user(admin, f"gui-{role}", role)
    resp = await other.post(f"/api/hosts/{host_id}/gui-ticket")
    assert resp.status_code == 403 and resp.json()["detail"]["code"] == code


@pytest.mark.asyncio
async def test_ticket_refused_for_api_tokens(admin, anon_client):
    host_id = await _host()
    await _enable(admin)
    token = (await admin.post("/api/tokens", json={"name": "gui", "scope": "admin", "current_password": settings.admin_password})).json()["token"]
    resp = await anon_client.post(f"/api/hosts/{host_id}/gui-ticket", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_ticket_refused_when_switch_off_or_not_configured(admin, monkeypatch):
    host_id = await _host()
    resp = await admin.post(f"/api/hosts/{host_id}/gui-ticket")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "GUI_ACCESS_DISABLED"
    await _enable(admin)
    monkeypatch.setattr(settings, "gui_gateway_token", "short")
    resp = await admin.post(f"/api/hosts/{host_id}/gui-ticket")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] == "GUI_GATEWAY_NOT_CONFIGURED"


@pytest.mark.asyncio
async def test_ticket_refused_without_secure_cookie(admin, monkeypatch):
    host_id = await _host()
    await _enable(admin)
    monkeypatch.setattr(settings, "cookie_secure", False)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as plain:
        await plain.post("/api/auth/login", json={"username": settings.admin_username, "password": settings.admin_password})
        resp = await plain.post(f"/api/hosts/{host_id}/gui-ticket")
    assert resp.status_code == 409 and resp.json()["detail"]["code"] in ("GUI_REQUIRES_HTTPS", "GUI_GATEWAY_NOT_CONFIGURED")
    monkeypatch.setattr(settings, "cookie_secure", True)
    # A legacy plain-name cookie is not a session on an HTTPS deployment any more (1.29): not authenticated at all.
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://opnexus.example") as legacy:
        legacy.cookies.set("opnexus-session", admin.cookies.get(SECURE_COOKIE_NAME))
        resp = await legacy.post(f"/api/hosts/{host_id}/gui-ticket")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_the_ticket_route_itself_never_takes_the_legacy_cookie_name(gui_env):
    """Defence in depth: the authentication already refuses a plain-name cookie on an HTTPS deployment (the test above), but the ticket route must not
    take that name as the session either, whoever called it. Called directly with ONLY the legacy cookie it says "needs the secure cookie"."""
    from fastapi import HTTPException
    from starlette.requests import Request
    from app.routers import gui_access
    host_id = await _host()
    request = Request({"type": "http", "method": "POST", "path": f"/api/hosts/{host_id}/gui-ticket", "query_string": b"",
                       "headers": [(b"cookie", b"opnexus-session=legacy-session-token"), (b"host", b"opnexus.example")]})
    async with SessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await gui_access.create_ticket(host_id, request, db, user=None)
    assert refused.value.status_code == 409 and refused.value.detail["code"] == "GUI_REQUIRES_HTTPS"


@pytest.mark.asyncio
@pytest.mark.parametrize("kwargs,reason", [
    ({"verify_tls": False}, "tls"), ({"base_url": "http://fw-plain.test"}, "https"), ({"enabled": False}, "disabled"),
])
async def test_ticket_refused_for_ineligible_host(admin, kwargs, reason):
    host_id = await _host(**kwargs)
    await _enable(admin)
    resp = await admin.post(f"/api/hosts/{host_id}/gui-ticket")
    assert resp.status_code == 409 and resp.json()["detail"] == {"code": "GUI_HOST_NOT_ELIGIBLE", "params": {"reason": reason}}


@pytest.mark.asyncio
async def test_slots_fixed_per_firewall_and_limited(admin):
    a, b, c = await _host("fw-a"), await _host("fw-b", "https://fw-b.test"), await _host("fw-c", "https://fw-c.test")
    await _enable(admin, slot_count=2)
    slot_a = (await admin.post(f"/api/hosts/{a}/gui-ticket")).json()["slot"]
    slot_b = (await admin.post(f"/api/hosts/{b}/gui-ticket")).json()["slot"]
    assert slot_a != slot_b and {slot_a, slot_b} == {9441, 9442}
    assert (await admin.post(f"/api/hosts/{a}/gui-ticket")).json()["slot"] == slot_a
    full = await admin.post(f"/api/hosts/{c}/gui-ticket")
    assert full.status_code == 409 and full.json()["detail"]["code"] == "GUI_NO_FREE_SLOT"


# ── internal API ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_internal_api_needs_gateway_token(admin, monkeypatch):
    body = {"gui_session_id": str(uuid.uuid4()), "session_hash": "0" * 64}
    assert (await _internal("revalidate", body, token="wrong")).status_code == 401
    assert (await _internal("revalidate", body, token="")).status_code == 401
    monkeypatch.setattr(settings, "gui_gateway_token", "")
    assert (await _internal("revalidate", body, token="")).status_code == 404
    # Not part of the public API surface.
    assert "/internal/gui/redeem" not in (await admin.get("/api/openapi.json")).text


@pytest.mark.asyncio
async def test_redeem_returns_no_credentials_and_is_single_use(admin):
    host_id = await _host()
    await _enable(admin)
    url = (await admin.post(f"/api/hosts/{host_id}/gui-ticket")).json()["url"]
    resp = await _redeem(admin, url)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["upstream_origin"] == "https://fw-gui.test" and "PIN" in data["ca_pem"]
    assert data["idle_timeout_seconds"] == 900 and data["revalidate_seconds"] == 20
    assert "apikey-must-not-leak" not in resp.text and "secret" not in resp.text.lower() and "api_key" not in resp.text
    again = await _redeem(admin, url)
    assert again.status_code == 403 and again.json()["detail"]["reason"] == "replayed"
    async with SessionLocal() as db:
        actions = [e.action for e in (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "gui_access")
                                                        .order_by(AuditEvent.created_at))).all()]
    assert actions[:2] == ["ticket", "redeem"] and actions.count("redeem") == 2


@pytest.mark.asyncio
async def test_redeem_bound_to_session_slot_and_time(admin):
    host_id = await _host()
    await _enable(admin)
    url = (await admin.post(f"/api/hosts/{host_id}/gui-ticket")).json()["url"]
    wrong = await _redeem(admin, url, session_hash=sha("another-browser-session"))
    assert wrong.status_code == 403 and wrong.json()["detail"]["reason"] == "session"
    assert (await _redeem(admin, url)).json()["detail"]["reason"] == "replayed"  # burned by the failed attempt

    url = (await admin.post(f"/api/hosts/{host_id}/gui-ticket")).json()["url"]
    assert (await _redeem(admin, url, slot=9443)).json()["detail"]["reason"] == "slot"

    url = (await admin.post(f"/api/hosts/{host_id}/gui-ticket")).json()["url"]
    async with SessionLocal() as db:
        await db.execute(update(GuiTicket).where(GuiTicket.ticket_hash == sha(_ticket_from(url)))
                         .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        await db.commit()
    assert (await _redeem(admin, url)).json()["detail"]["reason"] == "expired"
    unknown = await _internal("redeem", {"ticket_hash": sha("nope"), "session_hash": sha("x"), "slot": 9441})
    assert unknown.status_code == 403 and unknown.json()["detail"]["reason"] == "unknown"


async def _open(admin: AsyncClient, host_id) -> dict:
    url = (await admin.post(f"/api/hosts/{host_id}/gui-ticket")).json()["url"]
    data = (await _redeem(admin, url)).json()
    return {"gui_session_id": data["gui_session_id"], "session_hash": sha(admin.cookies.get(SECURE_COOKIE_NAME))}


@pytest.mark.asyncio
async def test_revalidate_ok_then_logout_ends_it(admin):
    host_id = await _host()
    await _enable(admin)
    ref = await _open(admin, host_id)
    ok = (await _internal("revalidate", ref)).json()
    assert ok["ok"] is True and ok["revalidate_seconds"] == 20
    await admin.post("/api/auth/logout")
    assert (await _internal("revalidate", ref)).json() == {"ok": False, "reason": "session"}
    assert (await _internal("revalidate", ref)).json()["ok"] is False
    async with SessionLocal() as db:
        ends = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "gui_access", AuditEvent.action == "end"))).all()
        assert len(ends) == 1 and ends[0].details["reason"] == "session" and "duration_seconds" in ends[0].details


@pytest.mark.asyncio
async def test_revalidate_fails_after_demotion(admin):
    host_id = await _host()
    await _enable(admin)
    second = await _user(admin, "gui-second-admin", "admin")
    ref = await _open(second, host_id)
    users = (await admin.get("/api/users")).json()
    uid = next(u["id"] for u in users if u["username"] == "gui-second-admin")
    assert (await admin.patch(f"/api/users/{uid}/role", json={"role": "operator"})).status_code == 200
    assert (await _internal("revalidate", ref)).json()["ok"] is False


@pytest.mark.asyncio
async def test_revalidate_fails_when_switched_off(admin):
    host_id = await _host()
    await _enable(admin)
    ref = await _open(admin, host_id)
    await _enable(admin, enabled=False)
    assert (await _internal("revalidate", ref)).json()["ok"] is False
    # The live re-check alone (switch flipped without the end-all sweep) also ends it.
    await _enable(admin)
    ref = await _open(admin, host_id)
    from app.models.gui_access import GuiAccessSettings
    async with SessionLocal() as db:
        await db.execute(update(GuiAccessSettings).values(enabled=False))
        await db.commit()
    assert (await _internal("revalidate", ref)).json() == {"ok": False, "reason": "disabled"}


@pytest.mark.asyncio
async def test_revalidate_enforces_absolute_limit_and_end(admin):
    host_id = await _host()
    await _enable(admin)
    ref = await _open(admin, host_id)
    async with SessionLocal() as db:
        await db.execute(update(GuiSession).values(started_at=datetime.now(timezone.utc) - timedelta(minutes=61)))
        await db.commit()
    assert (await _internal("revalidate", ref)).json() == {"ok": False, "reason": "absolute"}
    ref2 = await _open(admin, host_id)
    assert (await _internal("end", {**ref2, "reason": "idle"})).json() == {"ok": True}
    assert (await _internal("revalidate", ref2)).json() == {"ok": False, "reason": "idle"}
    assert (await _internal("end", {**ref2, "session_hash": sha("x"), "reason": "idle"})).json() == {"ok": False}


# ── S1: slot cooldown ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_slot_cooldown_for_another_firewall_but_not_for_the_same(admin):
    a, b = await _host("fw-cool-a"), await _host("fw-cool-b", "https://fw-cool-b.test")
    await _enable(admin, slot_count=1)
    ref = await _open(admin, a)
    # Session of firewall A still open (any browser session of the user): B must not get the slot.
    other_browser = await _https_login(settings.admin_username, settings.admin_password)
    blocked = await other_browser.post(f"/api/hosts/{b}/gui-ticket")
    assert blocked.status_code == 409 and blocked.json()["detail"]["code"] == "GUI_SLOT_COOLING_DOWN"
    # Just ended: still cooling down for B, free again at once for A.
    assert (await _internal("end", {**ref, "reason": "logout"})).json() == {"ok": True}
    blocked = await admin.post(f"/api/hosts/{b}/gui-ticket")
    assert blocked.status_code == 409 and blocked.json()["detail"] == {
        "code": "GUI_SLOT_COOLING_DOWN", "params": {"minutes": "5"}}
    assert (await admin.post(f"/api/hosts/{a}/gui-ticket")).status_code == 200
    # After the cooldown B takes the slot (the pending ticket for A is gone).
    async with SessionLocal() as db:
        await db.execute(delete(GuiTicket))
        await db.execute(update(GuiSession).values(ended_at=datetime.now(timezone.utc) - timedelta(minutes=4)))
        await db.commit()
    still = await admin.post(f"/api/hosts/{b}/gui-ticket")
    assert still.status_code == 409 and still.json()["detail"] == {
        "code": "GUI_SLOT_COOLING_DOWN", "params": {"minutes": "1"}}
    async with SessionLocal() as db:
        await db.execute(update(GuiSession).values(ended_at=datetime.now(timezone.utc) - timedelta(minutes=5, seconds=5)))
        await db.commit()
    assert (await admin.post(f"/api/hosts/{b}/gui-ticket")).status_code == 200
    await other_browser.aclose()


@pytest.mark.asyncio
async def test_cooling_slot_skipped_when_another_slot_is_free(admin):
    a, b = await _host("fw-cool-a"), await _host("fw-cool-b", "https://fw-cool-b.test")
    await _enable(admin, slot_count=2)
    ref = await _open(admin, a)
    slot_a = (await admin.post(f"/api/hosts/{a}/gui-ticket")).json()["slot"]
    await _internal("end", {**ref, "reason": "logout"})
    slot_b = (await admin.post(f"/api/hosts/{b}/gui-ticket")).json()["slot"]
    assert slot_b != slot_a  # A's slot cools down although it is the least recently used


@pytest.mark.asyncio
async def test_cooldown_is_per_user(admin):
    a, b = await _host("fw-cool-a"), await _host("fw-cool-b", "https://fw-cool-b.test")
    await _enable(admin, slot_count=1)
    ref = await _open(admin, a)
    await _internal("end", {**ref, "reason": "logout"})
    second = await _user(admin, "gui-cool-admin-2", "admin")  # another person, another browser
    assert (await second.post(f"/api/hosts/{b}/gui-ticket")).status_code == 200


# ── S4: target change, session cap ────────────────────────────────────────

async def _open_with_fp(admin: AsyncClient, host_id) -> dict:
    url = (await admin.post(f"/api/hosts/{host_id}/gui-ticket")).json()["url"]
    data = (await _redeem(admin, url)).json()
    assert len(data["target_fp"]) == 64
    return {"gui_session_id": data["gui_session_id"], "session_hash": sha(admin.cookies.get(SECURE_COOKIE_NAME)),
            "target_fp": data["target_fp"]}


@pytest.mark.asyncio
@pytest.mark.parametrize("field,value", [
    ("base_url", "https://fw-moved.test"),
    ("tls_ca_pem", "-----BEGIN CERTIFICATE-----\nOTHER\n-----END CERTIFICATE-----\n"),
])
async def test_session_ends_when_target_changes(admin, field, value):
    host_id = await _host()
    await _enable(admin)
    ref = await _open_with_fp(admin, host_id)
    assert (await _internal("revalidate", ref)).json()["ok"] is True
    async with SessionLocal() as db:
        await db.execute(update(OpnsenseHost).where(OpnsenseHost.id == host_id).values(**{field: value}))
        await db.commit()
    assert (await _internal("revalidate", ref)).json() == {"ok": False, "reason": "target"}
    async with SessionLocal() as db:
        assert (await db.scalars(select(GuiSession.end_reason))).one() == "target"


@pytest.mark.asyncio
async def test_session_ends_when_overlay_route_changes(admin, monkeypatch):
    from app.services import overlay_service
    host_id = await _host()
    await _enable(admin)
    ref = await _open_with_fp(admin, host_id)
    monkeypatch.setattr(overlay_service, "proxy_for", lambda base_url: "http://wg-hub:8888")
    assert (await _internal("revalidate", ref)).json() == {"ok": False, "reason": "target"}


@pytest.mark.asyncio
async def test_revalidate_without_fingerprint_still_works(admin):
    host_id = await _host()
    await _enable(admin)
    ref = await _open_with_fp(admin, host_id)
    ref.pop("target_fp")  # older gateway image
    assert (await _internal("revalidate", ref)).json()["ok"] is True


@pytest.mark.asyncio
async def test_session_cap_rejects_new_ticket_and_keeps_running_ones(admin, monkeypatch):
    from app.services import gui_ticket_service
    monkeypatch.setattr(gui_ticket_service, "MAX_GATEWAY_SESSIONS", 2)
    a, b, c = await _host("fw-a"), await _host("fw-b", "https://fw-b.test"), await _host("fw-c", "https://fw-c.test")
    await _enable(admin)
    ref_a, ref_b = await _open(admin, a), await _open(admin, b)
    full = await admin.post(f"/api/hosts/{c}/gui-ticket")
    assert full.status_code == 409 and full.json()["detail"]["code"] == "GUI_TOO_MANY_SESSIONS"
    assert full.json()["detail"]["params"] == {"max": "2"}
    # The same firewall again replaces its own session and does not count twice.
    assert (await admin.post(f"/api/hosts/{a}/gui-ticket")).status_code == 200
    assert (await _internal("revalidate", ref_a)).json()["ok"] and (await _internal("revalidate", ref_b)).json()["ok"]
    # Ended sessions free room again.
    await _internal("end", {**ref_b, "reason": "logout"})
    assert (await admin.post(f"/api/hosts/{c}/gui-ticket")).status_code == 200


def test_session_cap_equal_in_gateway_and_backend():
    from app import gui_gateway
    from app.services import gui_ticket_service
    assert gui_gateway.MAX_SESSIONS == gui_ticket_service.MAX_GATEWAY_SESSIONS


# ── Review findings 1.29 (S1 follow-up) ───────────────────────────────────

@pytest.mark.asyncio
async def test_redeem_refuses_to_take_over_a_slot_that_holds_another_firewall(admin):
    """Two quick tickets both saw the slot free: the second redeem must not supersede A's session for B."""
    a, b = await _host("fw-race-a"), await _host("fw-race-b", "https://fw-race-b.test")
    await _enable(admin, slot_count=1)
    ref = await _open(admin, a)
    async with SessionLocal() as db:
        gs = await db.get(GuiSession, uuid.UUID(ref["gui_session_id"]))
        slot, user_id = gs.slot, gs.user_id
        now = datetime.now(timezone.utc)
        db.add(GuiTicket(ticket_hash=sha("race-ticket"), session_hash=ref["session_hash"], user_id=user_id, host_id=b,
                         slot=slot, created_at=now, expires_at=now + timedelta(seconds=30)))
        await db.commit()
    denied = await _internal("redeem", {"ticket_hash": sha("race-ticket"), "slot": slot, "session_hash": ref["session_hash"],
                                        "client_ip": "192.0.2.10"})
    assert denied.status_code != 200 and "slot" in str(denied.json())  # the same refusal as a slot conflict at redeem
    assert (await _internal("revalidate", ref)).json()["ok"] is True  # A's session was left alone


@pytest.mark.asyncio
async def test_session_nobody_re_checked_counts_as_ended_for_the_cooldown(admin):
    a, b = await _host("fw-zombie-a"), await _host("fw-zombie-b", "https://fw-zombie-b.test")
    await _enable(admin, slot_count=1)
    await _open(admin, a)
    other_browser = await _https_login(settings.admin_username, settings.admin_password)  # another browser of the same user
    async with SessionLocal() as db:  # the gateway died: no /end, no re-check for 2 minutes
        await db.execute(update(GuiSession).values(last_checked_at=datetime.now(timezone.utc) - timedelta(minutes=2)))
        await db.commit()
    blocked = await other_browser.post(f"/api/hosts/{b}/gui-ticket")
    assert blocked.status_code == 409 and blocked.json()["detail"] == {"code": "GUI_SLOT_COOLING_DOWN", "params": {"minutes": "3"}}
    async with SessionLocal() as db:  # silent for longer than the cooldown: free again, also past the absolute limit
        await db.execute(update(GuiSession).values(last_checked_at=datetime.now(timezone.utc) - timedelta(minutes=6)))
        await db.commit()
    assert (await other_browser.post(f"/api/hosts/{b}/gui-ticket")).status_code == 200
    await other_browser.aclose()
