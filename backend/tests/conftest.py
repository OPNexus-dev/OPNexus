import os
import sys
from pathlib import Path

# Point at a dedicated *_test database (created by postgres-init/001-create-
# test-db.sh) instead of whatever DATABASE_URL the backend service was
# started with, so tests never touch real data. Must happen before any
# `app.*` import, since app.config.settings is a module-level singleton.
_raw_url = os.environ.get(
    "DATABASE_URL",
    "postgresql+asyncpg://opnexus:opnexus@postgres:5432/opnexus",
)
if not _raw_url.rsplit("/", 1)[-1].endswith("_test"):
    _raw_url += "_test"
os.environ["DATABASE_URL"] = _raw_url
os.environ["OPNSENSE_SECRET_DIR"] = "/tmp/opnexus-test-secrets"
os.environ["OPNSENSE_BACKUP_DIR"] = "/tmp/opnexus-test-backups"
os.environ["NOTIFICATION_SECRET_DIR"] = "/tmp/opnexus-test-notification-secrets"
os.environ["IPSEC_PSK_SECRET_DIR"] = "/tmp/opnexus-test-ipsec-secrets"
os.environ["OPENVPN_KEY_SECRET_DIR"] = "/tmp/opnexus-test-openvpn-secrets"
os.environ["WIREGUARD_KEY_SECRET_DIR"] = "/tmp/opnexus-test-wireguard-secrets"
os.environ["CERT_KEY_SECRET_DIR"] = "/tmp/opnexus-test-cert-key-secrets"
os.environ["ACME_SECRET_DIR"] = "/tmp/opnexus-test-acme-secrets"
os.environ["TOTP_SECRET_DIR"] = "/tmp/opnexus-test-totp-secrets"
os.environ["OVERLAY_DIR"] = "/tmp/opnexus-test-overlay"
os.environ.setdefault("ADMIN_USERNAME", "admin")
# Force-set rather than setdefault: docker-compose's backend service sets
# ADMIN_PASSWORD="" (present-but-empty) by default, which setdefault would
# leave alone since the key already exists — but an empty password fails
# LoginRequest's min_length validation, breaking every test.
os.environ["ADMIN_PASSWORD"] = "test-admin-password-123"
# Tests talk plain http to an in-process app: never inherit the production
# transport settings from .env (a Secure cookie would never be sent back).
os.environ["COOKIE_SECURE"] = "false"
os.environ["FRONTEND_ORIGIN"] = ""
os.environ["TRUST_PROXY_HEADERS"] = "false"

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.database import Base, SessionLocal, engine, side_engine  # noqa: E402
from app.main import app  # noqa: E402
from app.services import auth_service  # noqa: E402

# admin_users must survive _clean_tables (see below) — the bootstrap admin
# is created once for the whole test session, not re-created per test.
_PRESERVE_TABLES = {"admin_users"}
# ... but the accounts a test adds are taken away after it: a user one file made ("reader") used to collide with the same
# name in another file, depending on which files shared a run (flaky full runs)
_BOOTSTRAP_USERS: set[str] = set()


@pytest_asyncio.fixture(scope="session", autouse=True)
async def _setup_database():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    async with SessionLocal() as db:
        await auth_service.bootstrap_admin(db)
    from sqlalchemy import text
    async with engine.begin() as conn:
        _BOOTSTRAP_USERS.update(r[0] for r in (await conn.execute(text("SELECT username FROM admin_users"))).fetchall())
    yield
    await side_engine.dispose()
    await engine.dispose()


@pytest_asyncio.fixture(autouse=True)
async def _clean_tables():
    yield
    async with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            if table.name not in _PRESERVE_TABLES:
                if table.name == "audit_events":
                    from sqlalchemy import text
                    await conn.execute(text("TRUNCATE TABLE audit_events"))
                else:
                    await conn.execute(table.delete())
        if _BOOTSTRAP_USERS:
            from app.models.user import AdminUser
            await conn.execute(AdminUser.__table__.delete().where(AdminUser.__table__.c.username.not_in(sorted(_BOOTSTRAP_USERS))))
        support = sys.modules.get("tests.approval_flow_support")
        if support is not None:
            support.MADE_USERS.clear()      # removed with all other added accounts just now


@pytest.fixture(autouse=True)
def _no_leftover_notification_secrets():
    # The notification secrets are stored under FIXED names (webhook signing key, SMTP password), not per object: one a test saved
    # stayed in /tmp and a later test (or run) found it already there. Only ever the test directory set at the top of this file.
    def wipe():
        for leftover in Path("/tmp/opnexus-test-notification-secrets").glob("*.secret"):
            leftover.unlink(missing_ok=True)
    wipe()
    yield
    wipe()


@pytest.fixture(autouse=True)
def _reset_runtime_settings():
    # Saved settings live in a module-level cache (app/runtime_settings.py); the table is cleaned after each test,
    # the cache must be too, or a value saved by one test changes the next.
    from app import runtime_settings
    runtime_settings._cache.clear()
    yield
    runtime_settings._cache.clear()


@pytest.fixture(autouse=True)
def _healthy_server_disk(monkeypatch):
    # The "server disk almost full" check reads the real file system under OPNSENSE_BACKUP_DIR. Without this a test that
    # runs every check (run_notification_checks) saw the disk of whatever machine runs the suite: not at all while the
    # directory did not exist yet (a test file alone), but as an extra open problem once an earlier test had written a
    # backup there, and the machine was fuller than the threshold (build host, dev machine). Tests of the check itself
    # set their own reading with monkeypatch (test_runtime_settings.py).
    from app.services import notification_checks
    monkeypatch.setattr(notification_checks, "server_disk_usage", lambda: (10.0, 10, 100))


@pytest.fixture(autouse=True)
def _reset_p2_readings():
    # 1.44 Phase 2: short per-firewall caches of the Kea HA reading and of the Unbound upstream state (module level, by design); a test must not see
    # the reading of an earlier one.
    from app.services import dns_e8_service, kea_ha_service
    kea_ha_service.reset()
    dns_e8_service.reset()
    yield
    kea_ha_service.reset()
    dns_e8_service.reset()


@pytest.fixture(autouse=True)
def _reset_minute_counters():
    # RV2-2: the per-minute counters (DNS tests, notification tests) are module level by design; a test must not see the calls of an earlier one.
    from app.services import dns_diagnostics
    dns_diagnostics._calls.clear()
    yield
    dns_diagnostics._calls.clear()


@pytest.fixture(autouse=True)
def _reset_network_drift_cache():
    # 1.46 review K9: the comparison a page reads is kept for a short time per cluster (module level, by design); a test must not see the one of an earlier test.
    from app.services import network_drift_cache
    network_drift_cache.clear()
    yield
    network_drift_cache.clear()


@pytest.fixture(autouse=True)
def _reset_login_throttle():
    # The throttle is a module-level singleton (by design — it must survive
    # across requests/sessions in production), so it leaks between tests
    # unless explicitly cleared. Without this, a lockout test running before
    # a login-success test would spuriously 429 it.
    for throttle in (auth_service.throttle, auth_service.account_throttle, auth_service.code_throttle):
        throttle._records.clear()
    yield
    for throttle in (auth_service.throttle, auth_service.account_throttle, auth_service.code_throttle):
        throttle._records.clear()


@pytest_asyncio.fixture
async def client():
    """An authenticated client — logged in as the bootstrap admin before
    the test runs, since AuthMiddleware guards every route now."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        resp = await ac.post(
            "/api/auth/login",
            json={"username": settings.admin_username, "password": settings.admin_password},
        )
        assert resp.status_code == 200, f"test login failed: {resp.text}"
        yield ac


@pytest_asyncio.fixture
async def anon_client():
    """An unauthenticated client, for testing the auth boundary itself."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
def outbound_mode_hybrid(respx_mock):
    import httpx
    respx_mock.get(url__regex=r".*/firewall/source_nat/get$").mock(return_value=httpx.Response(200, json={"filter": {"general": {"snat_mode": {"hybrid": {"selected": 1}}}}}))


@pytest_asyncio.fixture
async def gc_experimental():
    """Guarded Change's experimental change types switched on (governance), for the tests of those types."""
    from app.models.governance import GovernanceSettings
    async with SessionLocal() as db:
        db.add(GovernanceSettings(operators_may_deploy=True, guarded_change_experimental_enabled=True))
        await db.commit()
