import pytest
from starlette.requests import Request

from app.config import settings
from app.routers.auth import client_ip


def _make_request(headers: dict, client_host: str = "9.9.9.9") -> Request:
    raw_headers = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
    return Request({"type": "http", "headers": raw_headers, "client": (client_host, 12345)})


@pytest.mark.asyncio
async def test_login_success(anon_client):
    resp = await anon_client.post(
        "/api/auth/login",
        json={"username": settings.admin_username, "password": settings.admin_password},
    )
    assert resp.status_code == 200
    assert resp.json()["authenticated"] is True
    assert "opnexus-session" in resp.cookies


@pytest.mark.asyncio
async def test_login_wrong_password(anon_client):
    resp = await anon_client.post(
        "/api/auth/login",
        json={"username": settings.admin_username, "password": "definitely-wrong"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_login_lockout_after_repeated_failures(anon_client):
    for _ in range(settings.login_max_attempts):
        resp = await anon_client.post(
            "/api/auth/login",
            json={"username": settings.admin_username, "password": "wrong"},
        )
        assert resp.status_code == 401

    resp = await anon_client.post(
        "/api/auth/login",
        json={"username": settings.admin_username, "password": settings.admin_password},
    )
    assert resp.status_code == 429


def test_client_ip_ignores_forwarded_header_by_default(monkeypatch):
    monkeypatch.setattr(settings, "trust_proxy_headers", False)
    req = _make_request({"x-forwarded-for": "1.2.3.4"}, client_host="9.9.9.9")
    assert client_ip(req) == "9.9.9.9"


@pytest.mark.parametrize("header,expected", [
    ("1.2.3.4", "1.2.3.4"),                             # the bundled proxy: one entry
    ("203.0.113.66, 1.2.3.4", "1.2.3.4"),               # an appending proxy: the left entry is what the client sent
    ("2001:db8::5", "2001:db8::5"),
    ("203.0.113.66, [2001:db8::5]:4711", "2001:db8::5"),
    ("203.0.113.66, 1.2.3.4:4711", "1.2.3.4"),
    ("1.2.3.4, not-an-address", "10.0.0.5"),            # nothing usable: the peer
])
def test_client_ip_uses_the_entry_the_proxy_appended(monkeypatch, header, expected):
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    assert client_ip(_make_request({"x-forwarded-for": header}, client_host="10.0.0.5")) == expected


def test_client_ip_takes_the_last_header_line(monkeypatch):
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    request = Request({"type": "http", "client": ("10.0.0.5", 1),
                       "headers": [(b"x-forwarded-for", b"203.0.113.66"), (b"x-forwarded-for", b"1.2.3.4")]})
    assert client_ip(request) == "1.2.3.4"


@pytest.mark.asyncio
async def test_a_made_up_forwarded_entry_does_not_escape_the_lockout(anon_client, monkeypatch):
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    answers = []
    for i in range(settings.login_max_attempts + 1):
        resp = await anon_client.post("/api/auth/login", json={"username": settings.admin_username, "password": "wrong"},
                                      headers={"X-Forwarded-For": f"198.51.100.{i}, 192.0.2.7"})
        answers.append(resp.status_code)
    assert answers == [401] * settings.login_max_attempts + [429]


@pytest.mark.asyncio
async def test_unauthenticated_request_rejected(anon_client):
    resp = await anon_client.get("/api/hosts")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_me_reports_authenticated_state(anon_client, client):
    resp = await anon_client.get("/api/auth/me")
    assert resp.json()["authenticated"] is False

    resp = await client.get("/api/auth/me")
    body = resp.json()
    assert (body["authenticated"], body["username"], body["role"]) == (True, settings.admin_username, "admin")
    assert "users.manage" in body["permissions"] and "policy.deploy" in body["permissions"]       # what the account may do (R29)


@pytest.mark.asyncio
async def test_logout_invalidates_session(client):
    resp = await client.get("/api/hosts")
    assert resp.status_code == 200

    await client.post("/api/auth/logout")

    resp = await client.get("/api/hosts")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_health_stays_public_but_docs_require_auth(anon_client):
    resp = await anon_client.get("/api/health")
    assert resp.status_code == 200

    # /docs/redoc/openapi.json used to be public — now require a session
    # like any other endpoint, since fully documenting a firewall-fleet
    # API surface to an anonymous caller is free recon for an attacker.
    for path in ("/docs", "/redoc", "/openapi.json", "/api/openapi.json"):
        resp = await anon_client.get(path)
        assert resp.status_code == 401


@pytest.mark.asyncio
async def test_openapi_schema_reachable_once_logged_in(client):
    # The schema lives under /api (the proxy only routes /api to the backend); the
    # interactive Swagger/ReDoc pages are gone (their CDN scripts violate the CSP).
    assert (await client.get("/api/openapi.json")).status_code == 200
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert (await client.get(path)).status_code == 404
