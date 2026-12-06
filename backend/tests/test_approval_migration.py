"""Migration 0041 (R18): the approval tables, one settings row (off), the notification flag; the downgrade refuses to throw requests away."""
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import migrate
from tests.test_migrations import _alembic, _head, _schema_diff, _version, scratch  # noqa: F401  (scratch is the fixture)

migrate.load_models()


async def _tables(conn):
    return set((await conn.execute(text("SELECT table_name FROM information_schema.tables WHERE table_name LIKE 'approval_%'"))).scalars().all())


@pytest.mark.asyncio
async def test_0041_creates_the_tables_with_the_duty_off_and_is_idempotent(scratch):
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        assert await _tables(conn) == {"approval_settings", "approval_hosts", "approval_requests", "approval_items"}
        row = (await conn.execute(text("SELECT id, mode, applies_to, allow_self_approval, expiry_hours FROM approval_settings"))).one()
        assert tuple(row) == (1, "off", "everyone", False, 72)
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    # the statements can run again over what exists (pre-Alembic bridge, interrupted run) without touching the row
    async with scratch.begin() as conn:
        await conn.execute(text("UPDATE approval_settings SET mode = 'all'"))
    await _alembic(scratch, "stamp", "0040")
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT mode FROM approval_settings"))).scalar() == "all"
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


@pytest.mark.asyncio
async def test_0041_gives_existing_notification_settings_the_flag_switched_on(scratch):
    await _alembic(scratch, "upgrade", "0040")
    async with scratch.begin() as conn:                                                  # 0033 made the row; a real install has put its values into it
        await conn.execute(text("UPDATE notification_settings SET webhook_url = 'https://hooks.example/x', webhook_enabled = true"))
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        assert tuple((await conn.execute(text("SELECT approval_requests_enabled, webhook_url FROM notification_settings"))).one()) == (True, "https://hooks.example/x")


@pytest.mark.asyncio
async def test_0041_downgrade_removes_everything_when_nothing_is_waiting_and_refuses_otherwise(scratch):
    await _alembic(scratch, "upgrade", "head")
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO approval_requests (id, status, route_key, call_method, call_path, call_query, host_ids, summary, preview, comment, "
            "requested_by_name, requested_at, expires_at, updated_at, result, correlation_id) VALUES "
            "(gen_random_uuid(), 'open', 'rules.deploy', 'POST', '/api/x', '{}', '[]', '{}', '{}', '', 'a', now(), now(), now(), '{}', 'c')"))
    with pytest.raises(DBAPIError, match="Freigabe-Anträge"):
        await _alembic(scratch, "downgrade", "0040")
    async with scratch.connect() as conn:                                              # the refused downgrade changed nothing
        assert len(await _tables(conn)) == 4 and await _version(scratch) == _head()
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM approval_requests"))
    await _alembic(scratch, "downgrade", "0040")
    async with scratch.connect() as conn:
        assert await _tables(conn) == set()
        columns = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'notification_settings'"))).scalars().all())
        assert "approval_requests_enabled" not in columns
    await _alembic(scratch, "upgrade", "head")
    assert await _schema_diff(scratch) == []
