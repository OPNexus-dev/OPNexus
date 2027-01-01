"""Tests für app/migrate.py und die Alembic-Migrationen.

Jeder Test bekommt eine frische Scratch-Datenbank (neben der _test-DB), damit
Zustände wie "frisch", "Altinstallation vor Alembic" und "schon aktuell"
echt nachgestellt werden können, ohne die Test-DB der anderen Tests anzufassen.
"""
import asyncio
import uuid

import pytest
import pytest_asyncio
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from app import migrate
from app.config import settings
from app.database import Base


@pytest.fixture(autouse=True)
def _german_console(monkeypatch):
    # The texts asserted here are the German ones (the console language follows OPNEXUS_LANG, see app/cli_lang.py).
    monkeypatch.setenv("OPNEXUS_LANG", "de")

migrate.load_models()


@pytest_asyncio.fixture
async def scratch(monkeypatch, tmp_path):
    base_url = make_url(settings.database_url)
    name = f"{base_url.database}_migrations"
    admin = create_async_engine(base_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        await conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = base_url.set(database=name)
    engine = create_async_engine(url)
    monkeypatch.setattr(migrate, "engine", engine)
    monkeypatch.setattr(settings, "database_url", url.render_as_string(hide_password=False))
    monkeypatch.setattr(settings, "migration_backup_dir", str(tmp_path / "backups"))
    monkeypatch.setattr(settings, "skip_migration_backup", True)
    yield engine
    await engine.dispose()
    async with admin.connect() as conn:
        await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    await admin.dispose()


def _head() -> str:
    return ScriptDirectory.from_config(migrate._config()).get_current_head()


async def _version(engine) -> str | None:
    async with engine.connect() as conn:
        exists = (await conn.execute(text("SELECT to_regclass('alembic_version') IS NOT NULL"))).scalar_one()
        if not exists:
            return None
        return (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar()


async def _schema_diff(engine) -> list:
    def diff(sync_conn):
        ctx = MigrationContext.configure(
            sync_conn, opts={"compare_type": True, "compare_server_default": True}
        )
        return compare_metadata(ctx, Base.metadata)

    async with engine.connect() as conn:
        return await conn.run_sync(diff)


async def test_fresh_database_gets_full_schema_matching_models(scratch):
    await migrate.run()
    assert await _version(scratch) == _head()
    # Wer ein Modell ändert, ohne eine Migration zu schreiben, scheitert hier.
    assert await _schema_diff(scratch) == []


async def test_audit_trigger_is_created_by_migrations(scratch):
    await migrate.run()
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO audit_events (id, created_at, correlation_id, actor, kind, action, status, details) "
            "VALUES (gen_random_uuid(), now(), 'c', 'a', 'k', 'x', 's', '{}')"
        ))
    with pytest.raises(DBAPIError, match="append-only"):
        async with scratch.begin() as conn:
            await conn.execute(text("DELETE FROM audit_events"))


async def test_second_run_is_a_noop(scratch):
    await migrate.run()
    await migrate.run()
    assert await _version(scratch) == _head()


async def test_legacy_install_is_bridged_and_keeps_data(scratch):
    # Altinstallation: Tabellen von create_all(), aber (wie auf einem echten
    # 1.8.1-System) ohne Server-Defaults/Index aus 0002 und ohne Alembic.
    async with scratch.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.execute(text("ALTER TABLE log_settings ALTER COLUMN max_size_gb DROP DEFAULT"))
        await conn.execute(text("DROP INDEX ix_opnsense_hosts_cluster_name"))
        # Spalte, die nur die eingefrorenen Legacy-Patches nachziehen:
        await conn.execute(text("ALTER TABLE admin_users DROP COLUMN totp_recovery_hashes"))
        await conn.execute(text(
            "INSERT INTO admin_users (id, username, password_hash) "
            "VALUES (gen_random_uuid(), 'legacy-admin', 'x')"
        ))
    assert await _version(scratch) is None
    assert await _schema_diff(scratch) != []  # der Diff-Check erkennt Abweichungen wirklich

    await migrate.run()

    assert await _version(scratch) == _head()
    assert await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        users = (await conn.execute(text("SELECT username, totp_recovery_hashes FROM admin_users"))).all()
    assert [tuple(u) for u in users] == [("legacy-admin", None)]


async def test_database_from_newer_version_is_refused(scratch):
    await migrate.run()
    async with scratch.begin() as conn:
        await conn.execute(text("UPDATE alembic_version SET version_num = '9999'"))
    with pytest.raises(RuntimeError, match="neueren Version"):
        await migrate.run()


async def test_concurrent_starts_migrate_exactly_once(scratch):
    await asyncio.gather(migrate.run(), migrate.run(), migrate.run())
    assert await _version(scratch) == _head()


async def test_legacy_migration_writes_pre_upgrade_backup(scratch, monkeypatch):
    monkeypatch.setattr(settings, "skip_migration_backup", False)
    async with scratch.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await migrate.run()
    from pathlib import Path
    dumps = list(Path(settings.migration_backup_dir).glob("pre-upgrade-legacy-to-*.dump"))
    assert len(dumps) == 1 and dumps[0].stat().st_size > 0


async def test_pre_upgrade_backup_can_be_restored(scratch, monkeypatch):
    """Ein Backup, das sich nicht zurückspielen lässt, ist keins — genau das
    ging mit pg_dump 17 gegen Server 16 schief."""
    import subprocess
    from pathlib import Path

    monkeypatch.setattr(settings, "skip_migration_backup", False)
    async with scratch.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.execute(text(
            "INSERT INTO admin_users (id, username, password_hash) "
            "VALUES (gen_random_uuid(), 'must-survive', 'x')"
        ))
    await migrate.run()
    dump = next(Path(settings.migration_backup_dir).glob("pre-upgrade-*.dump"))

    url = make_url(settings.database_url)
    restore_name = f"{url.database}_restore"
    admin = create_async_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'DROP DATABASE IF EXISTS "{restore_name}" WITH (FORCE)'))
        await conn.execute(text(f'CREATE DATABASE "{restore_name}"'))
    try:
        subprocess.run(
            ["pg_restore", "-h", url.host, "-p", str(url.port or 5432), "-U", url.username,
             "-d", restore_name, "--no-owner", "--exit-on-error", str(dump)],
            check=True, capture_output=True, text=True, env={**__import__("os").environ, "PGPASSWORD": url.password or ""},
        )
        restored = create_async_engine(url.set(database=restore_name))
        async with restored.connect() as conn:
            names = (await conn.execute(text("SELECT username FROM admin_users"))).scalars().all()
        await restored.dispose()
        assert names == ["must-survive"]
    finally:
        async with admin.connect() as conn:
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{restore_name}" WITH (FORCE)'))
        await admin.dispose()


async def test_pg_client_major_mismatch_aborts_before_migration(scratch, monkeypatch):
    monkeypatch.setattr(settings, "skip_migration_backup", False)
    monkeypatch.setattr(migrate, "_pg_dump_major", lambda: 99)
    async with scratch.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    with pytest.raises(RuntimeError, match="nicht zurückspielen"):
        await migrate.run()
    assert await _version(scratch) is None


async def test_failed_backup_aborts_migration(scratch, monkeypatch, tmp_path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    monkeypatch.setattr(settings, "skip_migration_backup", False)
    monkeypatch.setattr(settings, "migration_backup_dir", str(blocker / "sub"))
    async with scratch.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    with pytest.raises(RuntimeError, match="NICHT migriert"):
        await migrate.run()
    assert await _version(scratch) is None


async def test_fresh_database_needs_no_backup(scratch, monkeypatch):
    monkeypatch.setattr(settings, "skip_migration_backup", False)
    await migrate.run()  # würde ohne Backup-Ziel scheitern, wenn eins verlangt würde
    from pathlib import Path
    assert not Path(settings.migration_backup_dir).exists()


async def _alembic(engine, action: str, revision: str) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(lambda sync_conn: migrate._run_alembic(sync_conn, action, revision))


async def test_0020_upgrade_keeps_existing_settings_and_downgrade_is_clean(scratch):
    """1.23 -> 1.24 with a real settings row: the new alert columns get their defaults, the stored webhook
    and flags stay, the channel table appears; a downgrade removes exactly that again and re-upgrading works."""
    await _alembic(scratch, "upgrade", "0019")
    async with scratch.begin() as conn:
        # Every NOT NULL column of the 0019 table gets a value, so the row is what a real 1.23 install has.
        required = (await conn.execute(text(
            "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'notification_settings' "
            "AND is_nullable = 'NO' AND column_default IS NULL"
        ))).all()
        by_type = {"boolean": "true", "integer": "300", "json": "'[]'", "timestamp with time zone": "now()"}
        values = {name: by_type.get(kind, "'x'") for name, kind in required}
        values.update({"id": "1", "webhook_enabled": "true", "webhook_url": "'https://hooks.example/x'"})
        await conn.execute(text(
            f"INSERT INTO notification_settings ({', '.join(values)}) VALUES ({', '.join(values.values())})"
        ))
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        row = (await conn.execute(text(
            "SELECT webhook_enabled, webhook_url, gateway_down_enabled, resource_threshold_enabled, service_down_enabled, "
            "disk_threshold_pct, load_per_cpu_threshold, alert_confirm_samples, resource_confirm_samples, service_watchlist "
            "FROM notification_settings"
        ))).one()
        assert tuple(row) == (True, "https://hooks.example/x", True, False, False, 90, 2.0, 3, 5, None)
        await conn.execute(text(
            "INSERT INTO notification_channels (id, name, channel_type, config, created_at, updated_at) "
            "VALUES (gen_random_uuid(), 'n', 'ntfy', '{\"topic\": \"t\"}', now(), now())"
        ))
        await conn.commit()
    assert await _schema_diff(scratch) == []

    await _alembic(scratch, "downgrade", "0019")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('notification_channels')"))).scalar() is None
        columns = set((await conn.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'notification_settings'"
        ))).scalars().all())
        assert "gateway_down_enabled" not in columns and "service_watchlist" not in columns
        assert (await conn.execute(text("SELECT webhook_url FROM notification_settings"))).scalar() == "https://hooks.example/x"

    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head()
    assert await _schema_diff(scratch) == []


async def test_0025_adds_api_rights_flag_and_gateway_mute_list_and_is_idempotent(scratch):
    """1.28 -> 1.29: an existing settings row gets api_rights_enabled = true and an empty mute list; running the
    statements again (pre-Alembic bridge) changes nothing; a downgrade removes exactly the two columns."""
    await _alembic(scratch, "upgrade", "0024")
    async with scratch.begin() as conn:
        required = (await conn.execute(text(
            "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'notification_settings' "
            "AND is_nullable = 'NO' AND column_default IS NULL"
        ))).all()
        by_type = {"boolean": "true", "integer": "300", "json": "'[]'", "timestamp with time zone": "now()"}
        values = {name: by_type.get(kind, "'x'") for name, kind in required}
        values.update({"id": "1", "webhook_url": "'https://hooks.example/x'"})
        await conn.execute(text(
            f"INSERT INTO notification_settings ({', '.join(values)}) VALUES ({', '.join(values.values())})"
        ))
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        row = (await conn.execute(text(
            "SELECT webhook_url, api_rights_enabled, gateway_alert_muted::text FROM notification_settings"
        ))).one()
        assert tuple(row) == ("https://hooks.example/x", True, "[]")
    assert await _schema_diff(scratch) == []

    await _alembic(scratch, "downgrade", "0024")
    async with scratch.connect() as conn:
        columns = set((await conn.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'notification_settings'"
        ))).scalars().all())
        assert "api_rights_enabled" not in columns and "gateway_alert_muted" not in columns
        assert (await conn.execute(text("SELECT webhook_url FROM notification_settings"))).scalar() == "https://hooks.example/x"

    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "downgrade", "0024")
    await _alembic(scratch, "upgrade", "head")  # IF NOT EXISTS / IF EXISTS: repeatable
    assert await _version(scratch) == _head()
    assert await _schema_diff(scratch) == []


async def test_0026_adds_account_ids_matches_existing_names_and_is_idempotent(scratch):
    """1.28 -> 1.29: existing plans/runs get the id of the account with that name (if it still exists), the others stay
    empty; the statements can run twice (pre-Alembic bridge); a downgrade drops exactly the two columns."""
    await _alembic(scratch, "upgrade", "0025")
    uid = "11111111-1111-1111-1111-111111111111"
    async with scratch.begin() as conn:
        await conn.execute(text("INSERT INTO admin_users (id, username, password_hash) VALUES (:id, 'still-here', 'x')"), {"id": uid})
        await conn.execute(text(
            "INSERT INTO rollout_plans (id, name, description, action, auto_start, gate_checks, compliance_mode, activated_by, "
            "created_by, created_at, updated_at) VALUES "
            "(gen_random_uuid(), 'p1', '', 'update', true, '{}', 'warn', 'still-here', 'x', now(), now()), "
            "(gen_random_uuid(), 'p2', '', 'update', true, '{}', 'warn', 'gone', 'x', now(), now()), "
            "(gen_random_uuid(), 'p3', '', 'update', false, '{}', 'warn', NULL, 'x', now(), now())"))
        await conn.execute(text(
            "INSERT INTO rollout_runs (id, plan_name, plan_snapshot, action, status, current_wave, started_by, trigger, "
            "progress, revision, created_at) VALUES "
            "(gen_random_uuid(), 'p1', '{}', 'update', 'succeeded', 0, 'still-here', 'manual', '{}', 0, now()), "
            "(gen_random_uuid(), 'p2', '{}', 'update', 'succeeded', 0, 'gone', 'manual', '{}', 0, now())"))
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        plans = dict((await conn.execute(text("SELECT name, activated_by_id::text FROM rollout_plans"))).all())
        runs = dict((await conn.execute(text("SELECT started_by, started_by_id::text FROM rollout_runs"))).all())
    assert plans == {"p1": uid, "p2": None, "p3": None} and runs == {"still-here": uid, "gone": None}
    assert await _schema_diff(scratch) == []

    await _alembic(scratch, "downgrade", "0025")
    async with scratch.connect() as conn:
        for table, column in (("rollout_plans", "activated_by_id"), ("rollout_runs", "started_by_id")):
            names = set((await conn.execute(text(
                f"SELECT column_name FROM information_schema.columns WHERE table_name = '{table}'"))).scalars().all())
            assert column not in names
        assert (await conn.execute(text("SELECT count(*) FROM rollout_plans"))).scalar() == 3
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "downgrade", "0025")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head()
    assert await _schema_diff(scratch) == []


async def test_0027_creates_the_rule_history_tables_and_is_idempotent(scratch):
    """1.29 -> 1.30: two new tables, the downgrade drops them; running the upgrade over tables that a pre-Alembic
    bridge (create_all) already made changes nothing."""
    await _alembic(scratch, "upgrade", "0026")
    async with scratch.connect() as conn:
        tables = set((await conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))).scalars().all())
    assert "live_rule_states" not in tables and "rule_change_events" not in tables

    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head()
    assert await _schema_diff(scratch) == []
    host = "11111111-1111-1111-1111-111111111111"
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', true, true, now())"), {"h": host})
        await conn.execute(text(
            "INSERT INTO rule_change_events (id, host_id, rule_uuid, seq, observed_at, kind, origin) "
            "VALUES (gen_random_uuid(), :h, 'r', 1, now(), 'added', 'external')"), {"h": host})
    with pytest.raises(DBAPIError):  # the same change can only be recorded once
        async with scratch.begin() as conn:
            await conn.execute(text(
                "INSERT INTO rule_change_events (id, host_id, rule_uuid, seq, observed_at, kind, origin) "
                "VALUES (gen_random_uuid(), :h, 'r', 1, now(), 'added', 'external')"), {"h": host})
    async with scratch.begin() as conn:  # deleting the host takes its history with it
        await conn.execute(text("DELETE FROM opnsense_hosts"))
        assert (await conn.execute(text("SELECT count(*) FROM rule_change_events"))).scalar() == 0

    await _alembic(scratch, "downgrade", "0026")
    async with scratch.connect() as conn:
        tables = set((await conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))).scalars().all())
    assert "live_rule_states" not in tables and "rule_change_events" not in tables
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")  # second run: nothing to do
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def test_0028_adds_the_event_window_and_is_idempotent(scratch):
    await _alembic(scratch, "upgrade", "0027")
    async with scratch.connect() as conn:
        cols = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'rule_change_events'"))).scalars().all())
    assert "window_start" not in cols
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    await _alembic(scratch, "downgrade", "0027")
    async with scratch.connect() as conn:
        cols = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'rule_change_events'"))).scalars().all())
    assert "window_start" not in cols
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def test_0029_creates_the_rule_cleanup_tables_and_settings_and_is_idempotent(scratch):
    """1.30 -> 1.31: two tables with a partial unique index (one unfinished item per rule and node) and three
    columns on governance_settings; the downgrade removes all of it again."""
    await _alembic(scratch, "upgrade", "0028")
    async with scratch.begin() as conn:
        await conn.execute(text("INSERT INTO governance_settings (id, operators_may_deploy) VALUES (1, true)"))
        tables = set((await conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))).scalars().all())
        cols = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'governance_settings'"))).scalars().all())
    assert "rule_cleanup_operations" not in tables and "rule_cleanup_items" not in tables
    assert "cleanup_max_rules" not in cols

    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:  # the existing settings row got the defaults of the design
        row = (await conn.execute(text(
            "SELECT cleanup_max_rules, cleanup_delete_min_days, cleanup_management_sources, cleanup_management_ports "
            "FROM governance_settings"))).one()
    assert tuple(row) == (10, 7, [], [])

    host, op_id = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', true, true, now())"), {"h": host})
        await conn.execute(text(
            "INSERT INTO rule_cleanup_operations (id, host_id, kind, status, actor, created_at, expires_at, preview_fingerprint, options) "
            "VALUES (:o, :h, 'disable', 'preview', 'admin', now(), now(), 'f', '{}')"), {"o": op_id, "h": host})

    async def item(conn, rule: str, state: str):
        await conn.execute(text(
            "INSERT INTO rule_cleanup_items (id, operation_id, host_id, rule_uuid, seq, state, description, categories) "
            f"VALUES (gen_random_uuid(), :o, :h, '{rule}', 0, '{state}', 'r', '[]')"), {"o": op_id, "h": host})

    async with scratch.begin() as conn:
        await item(conn, "r1", "disabled")
        await item(conn, "r2", "disabled")  # another rule is fine
        await item(conn, "r1", "confirmed")  # finished items do not count
        await item(conn, "r1", "reverted")
    for blocked in ("queued", "unknown", "revert_failed", "deleting"):  # r1 is still open as "disabled"
        with pytest.raises(DBAPIError):
            async with scratch.begin() as conn:
                await item(conn, "r1", blocked)
    async with scratch.begin() as conn:  # on another node the same UUID is a different rule
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES ('33333333-3333-3333-3333-333333333333', 'fw2', 'https://fw2.test', 'k', true, true, now())"))
        await conn.execute(text(
            "INSERT INTO rule_cleanup_items (id, operation_id, host_id, rule_uuid, seq, state, description, categories) "
            "VALUES (gen_random_uuid(), :o, '33333333-3333-3333-3333-333333333333', 'r1', 0, 'disabled', 'r', '[]')"), {"o": op_id})
    async with scratch.begin() as conn:  # the host takes its operations and their items with it
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM rule_cleanup_operations"))).scalar() == 0
        assert (await conn.execute(text("SELECT count(*) FROM rule_cleanup_items"))).scalar() == 0

    await _alembic(scratch, "downgrade", "0028")
    async with scratch.connect() as conn:
        tables = set((await conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))).scalars().all())
        cols = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'governance_settings'"))).scalars().all())
    assert "rule_cleanup_operations" not in tables and "rule_cleanup_items" not in tables
    assert not {"cleanup_max_rules", "cleanup_delete_min_days", "cleanup_management_sources", "cleanup_management_ports"} & cols
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")  # second run: nothing to do
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def test_0030_backfills_config_keys_and_is_idempotent(scratch):
    """1.31 -> 1.32: every rule/NAT table gets a unique, readable key derived from the UUID; the downgrade drops it."""
    await _alembic(scratch, "upgrade", "0029")
    rule_id = "3f2a9c1d-0000-4000-8000-000000000001"
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO firewall_rules (id, description, interface, direction, ipprotocol, protocol, action, "
            "source_net, destination_net, enabled, log, created_at, updated_at) VALUES "
            f"('{rule_id}', 'r', 'lan', 'in', 'inet', 'any', 'pass', 'any', 'any', true, false, now(), now())"))

    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        key = (await conn.execute(text("SELECT config_key FROM firewall_rules"))).scalar_one()
        nullable = (await conn.execute(text(
            "SELECT is_nullable FROM information_schema.columns "
            "WHERE table_name = 'port_forward_rules' AND column_name = 'config_key'"))).scalar_one()
    assert key == "r-3f2a9c1d0000" and nullable == "NO"

    await _alembic(scratch, "downgrade", "0029")
    async with scratch.connect() as conn:
        cols = set((await conn.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'firewall_rules'"))).scalars().all())
    assert "config_key" not in cols
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def test_0031_adds_gate_probes_to_existing_plans_and_is_idempotent(scratch):
    await _alembic(scratch, "upgrade", "0030")
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO rollout_plans (id, name, description, action, auto_start, gate_checks, compliance_mode, created_by, created_at, updated_at) "
            "VALUES (gen_random_uuid(), 'p', '', 'update', false, '{}', 'warn', 'admin', now(), now())"))
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT gate_probes::text FROM rollout_plans"))).scalar_one() == "[]"
    await _alembic(scratch, "downgrade", "0030")
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


# ── 0033: ha_state and the settings rows ─────────────────────────────────────

def _settings_getters():
    from app.models.audit_export import AuditExportSettings
    from app.models.backup_settings import BackupSettings
    from app.models.governance import GovernanceSettings
    from app.models.gui_access import GuiAccessSettings
    from app.models.log_settings import LogSettings
    from app.models.notification import NotificationSettings
    from app.models.oidc import OidcSettings
    from app.models.overlay import OverlaySettings
    from app.models.update_check_settings import UpdateCheckSettings
    from app.routers import governance
    from app.services import (audit_export_service, backup_schedule_service, gui_ticket_service, log_settings_service,
                              notification_settings_service, oidc_service, overlay_service, update_check_service)
    return [
        (GovernanceSettings, governance.get_settings), (AuditExportSettings, audit_export_service.get_settings),
        (BackupSettings, backup_schedule_service.get_settings), (GuiAccessSettings, gui_ticket_service.get_settings),
        (LogSettings, log_settings_service.get_settings), (NotificationSettings, notification_settings_service.get_settings),
        (OidcSettings, oidc_service.get_settings), (OverlaySettings, overlay_service.get_settings),
        (UpdateCheckSettings, update_check_service.get_settings),
    ]


async def _rows(engine, model) -> list[dict]:
    from sqlalchemy.ext.asyncio import async_sessionmaker
    async with async_sessionmaker(engine, expire_on_commit=False)() as db:
        rows = (await db.scalars(__import__("sqlalchemy").select(model).execution_options(populate_existing=True))).all()
        return [{c.key: getattr(r, c.key) for c in model.__table__.columns if c.key != "updated_at"} for r in rows]


async def test_0033_creates_ha_state_and_the_settings_rows_the_code_would_create(scratch):
    from sqlalchemy.ext.asyncio import async_sessionmaker
    await migrate.run()
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT id, epoch, primary_node, promoted_at FROM ha_state"))).one() == (1, 0, None, None)
    from_migration = {}
    for model, getter in _settings_getters():
        rows = await _rows(scratch, model)
        assert len(rows) == 1 and rows[0]["id"] == 1, model.__tablename__
        from_migration[model] = rows[0]
    # Same rows, created the way the code does it when it finds the table empty: the migration must not drift from the
    # model defaults (a new column or a changed default shows up here).
    async with scratch.begin() as conn:
        for model, _ in _settings_getters():
            await conn.execute(model.__table__.delete())
    async with async_sessionmaker(scratch, expire_on_commit=False)() as db:
        for _, getter in _settings_getters():
            await getter(db)
        await db.commit()
    for model, _ in _settings_getters():
        (row,) = await _rows(scratch, model)
        assert row == from_migration[model], model.__tablename__


async def test_0033_keeps_changed_settings_and_is_idempotent(scratch):
    await migrate.run()
    async with scratch.begin() as conn:
        await conn.execute(text("UPDATE notification_settings SET webhook_url = 'https://hooks.example/x'"))
        await conn.execute(text("UPDATE ha_state SET epoch = 7, primary_node = 'b'"))
    await _alembic(scratch, "downgrade", "0032")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('ha_state')"))).scalar() is None
        assert (await conn.execute(text("SELECT webhook_url FROM notification_settings"))).scalar() == "https://hooks.example/x"
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT webhook_url FROM notification_settings"))).scalar() == "https://hooks.example/x"
        assert (await conn.execute(text("SELECT epoch FROM ha_state"))).scalar() == 0  # the table was dropped and made anew
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


class _RecoveryEngine:
    """The scratch database, but ``SELECT pg_is_in_recovery()`` answers true: a streaming replica for migrate.run()."""

    def __init__(self, real):
        self.real = real

    def connect(self):
        real_connect = self.real.connect()

        class Conn:
            async def __aenter__(self_inner):
                self_inner.conn = await real_connect.__aenter__()
                return self_inner

            async def __aexit__(self_inner, *exc):
                return await real_connect.__aexit__(*exc)

            async def execute(self_inner, statement, *args, **kwargs):
                if "pg_is_in_recovery" in str(statement):
                    return await self_inner.conn.execute(text("SELECT true"))
                return await self_inner.conn.execute(statement, *args, **kwargs)

            def __getattr__(self_inner, name):
                return getattr(self_inner.conn, name)

        return Conn()


@pytest.mark.parametrize("revision", ["head", "0031", "9999"])
async def test_a_replica_is_never_migrated_and_an_unknown_revision_is_no_error(scratch, monkeypatch, caplog, revision):
    await migrate.run()
    if revision != "head":
        async with scratch.begin() as conn:
            await conn.execute(text("UPDATE alembic_version SET version_num = :v"), {"v": revision})
    expected = _head() if revision == "head" else revision
    monkeypatch.setattr(migrate, "engine", _RecoveryEngine(scratch))
    called = []
    monkeypatch.setattr(migrate, "_migrate", lambda: called.append(1))
    with caplog.at_level("INFO", logger="app.migrate"):
        await migrate.run()  # must not raise, not even for a revision this code does not know
    assert called == []
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar() == expected
    assert any(m.startswith("Replica") for m in caplog.messages)
    if revision == "9999":
        assert any(r.levelname == "WARNING" for r in caplog.records)


async def test_a_replica_without_any_schema_is_left_alone(scratch, monkeypatch):
    monkeypatch.setattr(migrate, "engine", _RecoveryEngine(scratch))
    await migrate.run()
    assert await _version(scratch) is None


async def test_0034_adds_the_ha_columns_keeps_data_and_is_idempotent(scratch):
    await migrate.run()
    async with scratch.begin() as conn:
        await conn.execute(text("UPDATE ha_state SET epoch = 3, primary_node = 'b'"))
        await conn.execute(text("UPDATE notification_settings SET webhook_url = 'https://hooks.example/x'"))
    await _alembic(scratch, "downgrade", "0033")
    async with scratch.connect() as conn:
        cols = set((await conn.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name IN ('ha_state', 'notification_settings')"))).scalars().all())
        assert not ({"last_sync_at", "standby_seen_at", "ha_alerts_enabled"} & cols)
        assert (await conn.execute(text("SELECT epoch FROM ha_state"))).scalar() == 3  # the downgrade drops columns, not rows
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        row = (await conn.execute(text("SELECT epoch, primary_node, last_sync_at, standby_seen_at FROM ha_state"))).one()
        assert row == (3, "b", None, None)
        flags = (await conn.execute(text("SELECT ha_alerts_enabled, webhook_url FROM notification_settings"))).one()
        assert flags == (True, "https://hooks.example/x")  # existing installations get the alarms switched on
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def _insert_with_required_columns(conn, table: str, **values) -> None:
    """INSERT whose NOT NULL columns without a default get a harmless value, so the row is what a real installation of that version holds."""
    required = (await conn.execute(text(
        "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = :t AND is_nullable = 'NO' AND column_default IS NULL"), {"t": table})).all()
    by_type = {"boolean": "true", "integer": "1", "json": "'[]'", "timestamp with time zone": "now()", "uuid": "gen_random_uuid()"}
    row = {name: by_type.get(kind, "'x'") for name, kind in required}
    row.update({k: (f"'{v}'" if isinstance(v, str) else str(v).lower()) for k, v in values.items()})
    await conn.execute(text(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join(row.values())})"))


async def test_0042_adds_the_rule_lifecycle_table_and_settings_keeps_data_and_is_idempotent(scratch):
    """1.42 -> 1.43 (R22): a table of its own for owner, ticket, review date and expiry (1:1 to the rule, removed with it) and the
    switches in governance_settings (feature off) and notification_settings (alerts on); the downgrade removes exactly that."""
    before = ScriptDirectory.from_config(migrate._config()).get_revision("0042").down_revision
    await _alembic(scratch, "upgrade", before)
    async with scratch.begin() as conn:
        await conn.execute(text("UPDATE governance_settings SET operators_may_deploy = false"))              # the rows exist since 0033
        await conn.execute(text("UPDATE notification_settings SET webhook_url = 'https://hooks.example/x'"))
        await _insert_with_required_columns(conn, "firewall_rules", id="44444444-4444-4444-4444-444444444444", config_key="r-keep", description="keep me")
        assert (await conn.execute(text("SELECT to_regclass('rule_lifecycle')"))).scalar() is None

    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        gov = (await conn.execute(text(
            "SELECT operators_may_deploy, rule_lifecycle_enabled, rule_lifecycle_enabled_at, rule_review_interval_days, rule_review_warn_days, "
            "rule_expiry_warn_days FROM governance_settings"))).one()
        assert tuple(gov) == (False, False, None, 365, 14, 7)                          # the feature is off, what was set stays
        note = (await conn.execute(text("SELECT rule_lifecycle_enabled, webhook_url FROM notification_settings"))).one()
        assert tuple(note) == (True, "https://hooks.example/x")
        assert (await conn.execute(text("SELECT description FROM firewall_rules"))).scalar() == "keep me"

    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO rule_lifecycle (rule_id, owner, review_on, updated_at, updated_by) "
            "VALUES ('44444444-4444-4444-4444-444444444444', 'net-team', current_date, now(), 'admin')"))
        row = (await conn.execute(text("SELECT auto_disable, expiry_state, expiry_attempts, ticket, expires_at, expiry_detail FROM rule_lifecycle"))).one()
        assert tuple(row) == (False, "none", 0, None, None, None)                      # the defaults of the design
    with pytest.raises(DBAPIError):                                                    # 1:1 to an existing rule
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO rule_lifecycle (rule_id, updated_at, updated_by) VALUES (gen_random_uuid(), now(), 'admin')"))
    with pytest.raises(DBAPIError):                                                    # and only one row per rule
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO rule_lifecycle (rule_id, updated_at, updated_by) VALUES ('44444444-4444-4444-4444-444444444444', now(), 'x')"))
    async with scratch.begin() as conn:                                                # the rule takes its lifecycle with it
        await conn.execute(text("DELETE FROM firewall_rules"))
        assert (await conn.execute(text("SELECT count(*) FROM rule_lifecycle"))).scalar() == 0

    await _alembic(scratch, "downgrade", before)
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('rule_lifecycle')"))).scalar() is None
        cols = set((await conn.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name IN ('governance_settings', 'notification_settings')"))).scalars().all())
        assert not {"rule_lifecycle_enabled", "rule_lifecycle_enabled_at", "rule_review_interval_days", "rule_review_warn_days", "rule_expiry_warn_days"} & cols
        assert (await conn.execute(text("SELECT webhook_url FROM notification_settings"))).scalar() == "https://hooks.example/x"   # a downgrade drops columns, not rows
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                                         # second run: nothing to do
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def test_0042_statements_can_run_over_an_existing_schema(scratch):
    """The bridge for installations from before Alembic creates the new table with create_all and then runs the migrations: the
    upgrade of 0042 must accept a schema that already has everything."""
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    await _alembic(scratch, "upgrade", "head")
    revision = ScriptDirectory.from_config(migrate._config()).get_revision("0042")

    def again(sync_conn):
        with Operations.context(MigrationContext.configure(sync_conn)):
            revision.module.upgrade()

    async with scratch.begin() as conn:
        await conn.run_sync(again)
    assert await _schema_diff(scratch) == []


async def test_0043_creates_the_blueprint_tables_and_the_switch_and_is_idempotent(scratch):
    """1.42 -> 1.43 (R20): four tables and one switch on governance_settings. An existing settings row gets the switch off; at most
    one open run per host; a group a blueprint names cannot be dropped; the downgrade removes all of it."""
    await _alembic(scratch, "upgrade", "0042")
    async with scratch.begin() as conn:
        assert (await conn.execute(text("UPDATE governance_settings SET operators_may_deploy = false, require_deploy_comment = true"))).rowcount == 1
        tables = set((await conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))).scalars().all())
    assert not {"blueprints", "blueprint_groups", "blueprint_runs", "blueprint_run_items"} & tables

    await _alembic(scratch, "upgrade", "0043")      # not "head": later revisions have tests of their own
    assert await _version(scratch) == "0043"
    async with scratch.connect() as conn:
        assert tuple((await conn.execute(text("SELECT operators_may_deploy, require_deploy_comment, blueprints_enabled FROM governance_settings"))).one()) == (False, True, False)

    host, group, blueprint, run = (str(uuid.uuid4()) for _ in range(4))
    async with scratch.begin() as conn:
        await conn.execute(text("INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) VALUES (:h, 'fw', 'https://fw.test', 'k', true, true, now())"), {"h": host})
        await conn.execute(text("INSERT INTO device_groups (id, name, description) VALUES (:g, 'g', '')"), {"g": group})
        await conn.execute(text(
            "INSERT INTO blueprints (id, name, description, annotations, options, created_by, created_at, updated_at) "
            "VALUES (:b, 'bp', '', '{}', '{}', 'admin', now(), now())"), {"b": blueprint})
        await conn.execute(text("INSERT INTO blueprint_groups (blueprint_id, group_id) VALUES (:b, :g)"), {"b": blueprint, "g": group})

    async def make_run(conn, status: str, run_id: str):
        await conn.execute(text(
            "INSERT INTO blueprint_runs (id, blueprint_id, blueprint_name, snapshot, host_id, host_name, status, stage, chunk, revision, created_by, created_at) "
            "VALUES (:r, :b, 'bp', '{}', :h, 'fw', :s, 0, 0, 0, 'admin', now())"), {"r": run_id, "b": blueprint, "h": host, "s": status})

    async with scratch.begin() as conn:
        await make_run(conn, "draft", run)
        await make_run(conn, "succeeded", str(uuid.uuid4()))     # a finished run does not hold the host
        await make_run(conn, "cancelled", str(uuid.uuid4()))
    for open_state in ("draft", "ready", "running", "awaiting_confirm", "verifying"):
        with pytest.raises(DBAPIError):
            async with scratch.begin() as conn:
                await make_run(conn, open_state, str(uuid.uuid4()))
    with pytest.raises(DBAPIError):                              # the group is held by the blueprint
        async with scratch.begin() as conn:
            await conn.execute(text("DELETE FROM device_groups WHERE id = :g"), {"g": group})
    async with scratch.begin() as conn:
        await conn.execute(text("INSERT INTO blueprint_run_items (id, run_id, stage, position, kind, object_id, object_label, content_hash, action, status) "
                                "VALUES (gen_random_uuid(), :r, 1, 0, 'alias', gen_random_uuid(), 'a', 'h', 'create', 'queued')"), {"r": run})
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})     # the run stays, without its host
        assert (await conn.execute(text("SELECT count(*) FROM blueprint_runs WHERE host_id IS NULL"))).scalar() == 3
        await conn.execute(text("DELETE FROM blueprints WHERE id = :b"), {"b": blueprint})    # the group list goes with it, the runs stay
        assert (await conn.execute(text("SELECT count(*) FROM blueprint_groups"))).scalar() == 0
        assert (await conn.execute(text("SELECT count(*) FROM blueprint_runs WHERE blueprint_id IS NULL"))).scalar() == 3
        await conn.execute(text("DELETE FROM blueprint_runs WHERE id = :r"), {"r": run})      # the items go with the run
        assert (await conn.execute(text("SELECT count(*) FROM blueprint_run_items"))).scalar() == 0

    await _alembic(scratch, "downgrade", "0042")      # undo 0043 itself (later migrations, e.g. Guarded Change 0044+, go first)
    async with scratch.connect() as conn:
        tables = set((await conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))).scalars().all())
        cols = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'governance_settings'"))).scalars().all())
        assert (await conn.execute(text("SELECT require_deploy_comment FROM governance_settings"))).scalar() is True   # the downgrade drops the column, not the row
    assert not {"blueprints", "blueprint_groups", "blueprint_runs", "blueprint_run_items"} & tables
    assert "blueprints_enabled" not in cols
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def test_0044_creates_the_network_inventory_table_and_is_idempotent(scratch):
    """1.43 -> 1.44 (WP-12a): one cache table, a row per firewall and area; it goes with its firewall; the downgrade drops it again."""
    await _alembic(scratch, "upgrade", "0043")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('network_inventory') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    host = str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text("INSERT INTO network_inventory (host_id, area, data, fetched_at) VALUES (:h, 'dns', '{}', now())"), {"h": host})
        await conn.execute(text("INSERT INTO network_inventory (host_id, area, data, fetched_at, error) VALUES (:h, 'dhcp', '{}', NULL, 'unreachable')"), {"h": host})
    with pytest.raises(DBAPIError):                                    # one row per host and area
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO network_inventory (host_id, area, data, fetched_at) VALUES (:h, 'dns', '{}', now())"), {"h": host})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM network_inventory"))).scalar() == 0     # the cache goes with the firewall

    await _alembic(scratch, "downgrade", "0043")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('network_inventory') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def test_0045_creates_the_network_drift_seen_table_and_is_idempotent(scratch):
    """1.44 Phase 2 (P2-02): the drift state of the cluster comparison; one row per cluster, category and key; the downgrade drops it."""
    await _alembic(scratch, "upgrade", "0044")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('network_drift_seen') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.begin() as conn:
        await conn.execute(text("INSERT INTO network_drift_seen (cluster_name, category, key, status, since) VALUES ('ha1', 'dns_hosts', 'host-a.example.test|A', 'equal', now())"))
        await conn.execute(text("INSERT INTO network_drift_seen (cluster_name, category, key, status, since, all_equal_seen_at) VALUES ('ha1', 'dns_hosts', 'host-b.example.test|A', 'sync_pending', now(), now())"))
    with pytest.raises(DBAPIError):                                    # one row per cluster, category and key
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO network_drift_seen (cluster_name, category, key, status, since) VALUES ('ha1', 'dns_hosts', 'host-a.example.test|A', 'equal', now())"))
    async with scratch.begin() as conn:                                # the same key in another category or cluster is another row
        await conn.execute(text("INSERT INTO network_drift_seen (cluster_name, category, key, status, since) VALUES ('ha1', 'dns_forwards', 'host-a.example.test|A', 'equal', now())"))
        await conn.execute(text("INSERT INTO network_drift_seen (cluster_name, category, key, status, since) VALUES ('ha2', 'dns_hosts', 'host-a.example.test|A', 'equal', now())"))
    with pytest.raises(DBAPIError):                                    # the first time a row was seen is never empty
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO network_drift_seen (cluster_name, category, key, status) VALUES ('ha1', 'dns_hosts', 'x', 'equal')"))

    await _alembic(scratch, "downgrade", "0044")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('network_drift_seen') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('network_inventory') IS NOT NULL"))).scalar() is True     # the step below it stays
    assert await _version(scratch) == "0044"
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0045():
    heads = ScriptDirectory.from_config(migrate._config()).get_heads()
    assert len(heads) == 1
    script = ScriptDirectory.from_config(migrate._config())
    assert script.get_revision("0045").down_revision == "0044"


async def test_0046_creates_the_naming_samples_table_and_is_idempotent(scratch):
    """1.44 Phase 2 (P2-08): the table of the name and address sampler (numbers only); the rows go with their firewall; the downgrade drops it cleanly."""
    await _alembic(scratch, "upgrade", "0045")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('naming_samples') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    host = str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text(
            "INSERT INTO naming_samples (id, host_id, sampled_at, kind, key, size, used) VALUES (:i, :h, now(), 'dhcp_pool', 'kea:198.51.100.0/24', 100, 40)"),
            {"i": str(uuid.uuid4()), "h": host})
        await conn.execute(text(
            "INSERT INTO naming_samples (id, host_id, sampled_at, kind, key, value1, value2) VALUES (:i, :h, now(), 'dns', 'unbound', 9000000000, 1)"),
            {"i": str(uuid.uuid4()), "h": host})                       # a counter beyond 32 bits fits
        await conn.execute(text(
            "INSERT INTO naming_samples (id, host_id, sampled_at, kind, key) VALUES (:i, :h, now(), 'dhcp_pool', 'dnsmasq:lan:::1000-::2000')"),
            {"i": str(uuid.uuid4()), "h": host})                       # a pool that cannot be measured has no numbers
        indexes = (await conn.execute(text("SELECT indexname FROM pg_indexes WHERE tablename = 'naming_samples'"))).scalars().all()
    assert "ix_naming_samples_host_kind_sampled_at" in indexes and "ix_naming_samples_sampled_at" in indexes
    with pytest.raises(DBAPIError):                                    # a sample of a firewall that does not exist
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO naming_samples (id, host_id, sampled_at, kind, key) VALUES (:i, :h, now(), 'dns', 'unbound')"),
                               {"i": str(uuid.uuid4()), "h": str(uuid.uuid4())})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM naming_samples"))).scalar() == 0     # the numbers go with the firewall

    await _alembic(scratch, "downgrade", "0045")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('naming_samples') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('network_drift_seen') IS NOT NULL"))).scalar() is True     # the step below it stays
    assert await _version(scratch) == "0045"
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0046():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0046").down_revision == "0045"


def test_the_migration_chain_has_a_single_head_after_0047():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0047").down_revision == "0046"


async def test_0047_adds_the_alarm_columns_and_the_mutes_table_and_is_idempotent(scratch):
    """1.46 (A5): who acknowledged an alarm and when (plus a note and the "held back" mark) and the table of the time-limited mutes; the
    rows of a mute go with their firewall; the downgrade removes both cleanly and keeps the rest."""
    await _alembic(scratch, "upgrade", "0046")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('notification_mutes') IS NOT NULL"))).scalar() is False
        cols = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'notification_problems'"))).scalars())
        assert not {"acknowledged_by", "acknowledged_at", "ack_note", "suppressed_at"} & cols
    # an alarm that exists before the upgrade stays and starts unacknowledged
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO notification_problems (id, problem_type, dedup_key, status, context, first_detected_at, last_seen_at) "
            "VALUES (:i, 'host_offline', 'k', 'open', '{}', now(), now())"), {"i": str(uuid.uuid4())})
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        row = (await conn.execute(text("SELECT acknowledged_by, acknowledged_at, ack_note, suppressed_at FROM notification_problems"))).one()
        assert tuple(row) == (None, None, None, None)
        indexes = (await conn.execute(text("SELECT indexname FROM pg_indexes WHERE tablename = 'notification_mutes'"))).scalars().all()
    assert "ix_notification_mutes_host_id" in indexes and "ix_notification_mutes_until" in indexes
    host = str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text(
            "INSERT INTO notification_mutes (id, host_id, problem_types, until, created_by, created_at) "
            "VALUES (:i, :h, '[]', now() + interval '1 hour', 'admin', now())"), {"i": str(uuid.uuid4()), "h": host})
    with pytest.raises(DBAPIError):                                    # a mute always has an end
        async with scratch.begin() as conn:
            await conn.execute(text(
                "INSERT INTO notification_mutes (id, host_id, problem_types, created_by, created_at) VALUES (:i, :h, '[]', 'admin', now())"),
                {"i": str(uuid.uuid4()), "h": host})
    with pytest.raises(DBAPIError):                                    # and belongs to a firewall that exists
        async with scratch.begin() as conn:
            await conn.execute(text(
                "INSERT INTO notification_mutes (id, host_id, problem_types, until, created_by, created_at) VALUES (:i, :h, '[]', now(), 'admin', now())"),
                {"i": str(uuid.uuid4()), "h": str(uuid.uuid4())})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM notification_mutes"))).scalar() == 0     # the mutes go with the firewall

    await _alembic(scratch, "downgrade", "0046")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('notification_mutes') IS NOT NULL"))).scalar() is False
        cols = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'notification_problems'"))).scalars())
        assert not {"acknowledged_by", "acknowledged_at", "ack_note", "suppressed_at"} & cols
        assert (await conn.execute(text("SELECT count(*) FROM notification_problems"))).scalar() == 1      # the alarm itself stays
        assert (await conn.execute(text("SELECT to_regclass('naming_samples') IS NOT NULL"))).scalar() is True     # the step below it stays
    assert await _version(scratch) == "0046"
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0048():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0048").down_revision == "0047"


async def test_0048_creates_the_baseline_table_with_one_active_row_per_firewall_and_is_idempotent(scratch):
    """1.47 (A-3): the configuration baseline of a firewall. At most one ACTIVE baseline per firewall (partial unique index), any number of
    ended ones as history; the rows go with their firewall; the downgrade removes the table and keeps the rest."""
    await _alembic(scratch, "upgrade", "0047")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('config_baselines') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        indexes = dict((await conn.execute(text("SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'config_baselines'"))).all())
    assert "ix_config_baselines_host_id" in indexes
    assert "UNIQUE" in indexes["uq_config_baselines_active"] and "WHERE active" in indexes["uq_config_baselines_active"]
    host = str(uuid.uuid4())

    def baseline(active, snapshot):
        return ("INSERT INTO config_baselines (id, host_id, snapshot_id, sha256, approved_by, approved_at, active) "
                f"VALUES (:i, :h, '{snapshot}', '{'0' * 64}', 'admin', now(), {active})")

    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        for active, snapshot in (("true", "1.xml"), ("false", "2.xml"), ("false", "3.xml")):
            await conn.execute(text(baseline(active, snapshot)), {"i": str(uuid.uuid4()), "h": host})
    with pytest.raises(DBAPIError):                                    # a second active one for the same firewall
        async with scratch.begin() as conn:
            await conn.execute(text(baseline("true", "4.xml")), {"i": str(uuid.uuid4()), "h": host})
    with pytest.raises(DBAPIError):                                    # and it belongs to a firewall that exists
        async with scratch.begin() as conn:
            await conn.execute(text(baseline("true", "5.xml")), {"i": str(uuid.uuid4()), "h": str(uuid.uuid4())})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM config_baselines"))).scalar() == 0     # the baselines go with the firewall

    await _alembic(scratch, "downgrade", "0047")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('config_baselines') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('notification_mutes') IS NOT NULL"))).scalar() is True     # the step below it stays
    assert await _version(scratch) == "0047"
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0049():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0049").down_revision == "0048"


async def test_0049_creates_the_npt_tables_cascades_with_rule_and_firewall_and_is_idempotent(scratch):
    """1.47 (B-6): NPTv6 as a central object. Five tables, one deployment row per rule and firewall, rows go with their rule or firewall;
    the downgrade removes the tables and keeps the step below it."""
    await _alembic(scratch, "upgrade", "0048")
    tables = ("npt_rules", "npt_targets", "npt_groups", "npt_deployments", "npt_revisions")
    async with scratch.connect() as conn:
        for table in tables:
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    host, rule = str(uuid.uuid4()), str(uuid.uuid4())

    def deployment(host_id):
        return ("INSERT INTO npt_deployments (id, npt_id, host_id, status, deployed_at) "
                f"VALUES (:i, '{rule}', '{host_id}', 'success', now())")

    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text(
            "INSERT INTO npt_rules (id, config_key, description, interface, source_net, destination_net, trackif, enabled, log, created_at, updated_at) "
            f"VALUES ('{rule}', 'npt-a', 'd', 'wan', '2001:db8:a::/48', '2001:db8:b::/48', '', true, false, now(), now())"))
        await conn.execute(text(f"INSERT INTO npt_targets (npt_id, host_id) VALUES ('{rule}', :h)"), {"h": host})
        await conn.execute(text(deployment(host)), {"i": str(uuid.uuid4())})
        await conn.execute(text("INSERT INTO npt_revisions (id, npt_id, created_at, note, snapshot) "
                                f"VALUES (:i, '{rule}', now(), 'n', '{{}}')"), {"i": str(uuid.uuid4())})
    with pytest.raises(DBAPIError):                                    # one deployment per rule and firewall
        async with scratch.begin() as conn:
            await conn.execute(text(deployment(host)), {"i": str(uuid.uuid4())})
    with pytest.raises(DBAPIError):                                    # the config key is unique
        async with scratch.begin() as conn:
            await conn.execute(text(
                "INSERT INTO npt_rules (id, config_key, description, interface, source_net, destination_net, trackif, enabled, log, created_at, updated_at) "
                f"VALUES (:i, 'npt-a', 'd', 'wan', '2001:db8:c::/48', '', '', true, false, now(), now())"), {"i": str(uuid.uuid4())})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM npt_deployments"))).scalar() == 0     # the deployment goes with its firewall
        assert (await conn.execute(text("SELECT count(*) FROM npt_targets"))).scalar() == 0
        await conn.execute(text(f"DELETE FROM npt_rules WHERE id = '{rule}'"))
        assert (await conn.execute(text("SELECT count(*) FROM npt_revisions"))).scalar() == 0       # the history goes with its rule

    await _alembic(scratch, "downgrade", "0048")
    async with scratch.connect() as conn:
        for table in tables:
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('config_baselines') IS NOT NULL"))).scalar() is True      # the step below it stays
    assert await _version(scratch) == "0048"
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0054():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0054").down_revision == "0050"       # chained behind B-1a


async def test_0054_adds_the_exempt_areas_keeps_the_duty_as_it_was_and_is_idempotent(scratch):
    """1.47 (Q-1): an install that had "all" or "selected" before the update requires an approval for every area after it (the new column is the
    EMPTY list of exempt areas); the downgrade drops the column and keeps the mode."""
    from app.models.approval import ApprovalSettings
    from app.services import approval_policy, approval_registry as registry
    await _alembic(scratch, "upgrade", "0049")
    async with scratch.connect() as conn:
        columns = (await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'approval_settings'"))).scalars().all()
        assert "exempt_areas" not in columns
    host = str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text("UPDATE approval_settings SET mode = 'selected', applies_to = 'non_approvers', allow_self_approval = true, expiry_hours = 5"))
        await conn.execute(text("INSERT INTO approval_hosts (host_id, created_at, created_by) VALUES (:h, now(), 'x')"), {"h": host})
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        row = (await conn.execute(text("SELECT mode, applies_to, allow_self_approval, expiry_hours, exempt_areas FROM approval_settings"))).one()
        assert tuple(row) == ("selected", "non_approvers", True, 5, [])                                  # nothing else moved, nothing is exempt
        assert (await conn.execute(text("SELECT count(*) FROM approval_hosts"))).scalar() == 1
    stored = ApprovalSettings(id=1, mode=row[0], exempt_areas=row[4])
    for area in registry.APPROVAL_AREAS:                                                                  # the same duty as before, in every area
        assert approval_policy.covers_area(stored, area) is True, area
    assert approval_policy.areas_under_duty(stored) == list(registry.APPROVAL_AREAS)

    async with scratch.begin() as conn:
        await conn.execute(text("""UPDATE approval_settings SET exempt_areas = '["system"]'::json"""))
    await _alembic(scratch, "stamp", "0049")                                                              # the statement runs again over what exists, without touching it
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT exempt_areas::text FROM approval_settings"))).scalar() == '["system"]'

    await _alembic(scratch, "downgrade", "0049")
    async with scratch.connect() as conn:
        columns = (await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'approval_settings'"))).scalars().all()
        assert "exempt_areas" not in columns and "mode" in columns
        assert (await conn.execute(text("SELECT mode FROM approval_settings"))).scalar() == "selected"   # the duty stays, every area is under it again
    assert await _version(scratch) == "0049"
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0055():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0055").down_revision == "0054"        # 1.47 B-8; chained behind Q-1 (0054)


async def test_0055_creates_the_firmware_run_logs_table_and_is_idempotent(scratch):
    """1.47 (B-8): the table of the firmware updates OPNexus started (redacted log copy); the rows go with their firewall; the downgrade drops it."""
    await _alembic(scratch, "upgrade", "0054")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('firmware_run_logs') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    host = str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text(
            "INSERT INTO firmware_run_logs (id, host_id, host_name, action, actor, started_at, updated_at, outcome, log_text, log_chars, truncated, redactions, seen_busy) "
            "VALUES (:i, :h, 'fw', 'update', 'alice', now(), now(), 'running', '', 0, false, 0, false)"), {"i": str(uuid.uuid4()), "h": host})
    with pytest.raises(DBAPIError):                                    # a run of a firewall that does not exist
        async with scratch.begin() as conn:
            await conn.execute(text(
                "INSERT INTO firmware_run_logs (id, host_id, host_name, action, actor, started_at, updated_at, outcome, log_text, log_chars, truncated, redactions, seen_busy) "
                "VALUES (:i, :h, 'x', 'update', 'a', now(), now(), 'running', '', 0, false, 0, false)"), {"i": str(uuid.uuid4()), "h": str(uuid.uuid4())})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM firmware_run_logs"))).scalar() == 0     # the log copies go with the firewall

    await _alembic(scratch, "downgrade", "0054")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('firmware_run_logs') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT count(*) FROM information_schema.columns WHERE table_name = 'approval_settings' AND column_name = 'exempt_areas'"))).scalar() == 1     # the step below it stays
    assert await _version(scratch) == "0054"
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0057():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0057").down_revision == "0056"        # 1.47 A-15; chained behind A-4 (0056)


async def test_0057_adds_the_dashboard_layout_column_and_defaults_table_keeps_the_rows_and_is_idempotent(scratch):
    """1.47 (A-15): a nullable layout column on the preferences (nobody has a layout after the update) and one row per default scope; the downgrade removes both
    and keeps the preferences themselves."""
    await _alembic(scratch, "upgrade", "0055")
    uid = str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text("INSERT INTO admin_users (id, username, password_hash) VALUES (:id, 'dash', 'x')"), {"id": uid})
        await conn.execute(text("INSERT INTO user_preferences (user_id, theme, setup_done) VALUES (:id, 'dark', true)"), {"id": uid})
        assert (await conn.execute(text("SELECT to_regclass('dashboard_layout_defaults') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.begin() as conn:
        row = (await conn.execute(text("SELECT theme, setup_done, dashboard_layout IS NULL FROM user_preferences"))).one()
        assert tuple(row) == ("dark", True, True)                                          # nothing moved, nobody has a layout
        await conn.execute(text("""UPDATE user_preferences SET dashboard_layout = '{"v": 1, "tiles": [], "cards": []}'::json"""))
        await conn.execute(text("""INSERT INTO dashboard_layout_defaults (scope, layout, updated_at, updated_by) VALUES ('global', '{"v": 1, "tiles": [], "cards": []}'::json, now(), 'alice')"""))
        with pytest.raises(DBAPIError):                                                    # one row per scope
            async with conn.begin_nested():
                await conn.execute(text("""INSERT INTO dashboard_layout_defaults (scope, layout, updated_at, updated_by) VALUES ('global', '{}'::json, now(), 'bob')"""))
    await _alembic(scratch, "stamp", "0055")                                               # the statements run again over what exists, without touching it
    await _alembic(scratch, "upgrade", "head")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM dashboard_layout_defaults"))).scalar() == 1
        assert (await conn.execute(text("SELECT dashboard_layout IS NOT NULL FROM user_preferences"))).scalar() is True

    await _alembic(scratch, "downgrade", "0055")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('dashboard_layout_defaults') IS NOT NULL"))).scalar() is False
        columns = (await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'user_preferences'"))).scalars().all()
        assert "dashboard_layout" not in columns and "theme" in columns
        assert (await conn.execute(text("SELECT theme FROM user_preferences"))).scalar() == "dark"
        assert (await conn.execute(text("SELECT count(*) FROM information_schema.tables WHERE table_name = 'firmware_run_logs'"))).scalar() == 1     # the step below it stays
    assert await _version(scratch) == "0055"
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0063():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0063").down_revision == "0058"        # 1.47 A-11; the numbers in between belong to other packages and are put in order at the merge


async def test_0063_creates_the_git_export_tables_with_the_export_off_cascades_and_is_idempotent(scratch):
    """1.47 (A-11): one settings row that is OFF with no remote and no credential flag, and one state row per firewall that goes with its firewall; the
    downgrade drops both tables and keeps the step below it."""
    await _alembic(scratch, "upgrade", "0058")
    async with scratch.connect() as conn:
        for table in ("git_export_settings", "git_export_state"):
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS / ON CONFLICT: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    host = str(uuid.uuid4())
    async with scratch.begin() as conn:
        row = (await conn.execute(text("SELECT id, enabled, remote_url, remote_branch, auth_kind, token_set, ssh_key_set, push_pending, last_error FROM git_export_settings"))).one()
        assert tuple(row) == (1, False, None, "main", "none", False, False, False, None)            # off by default, nothing configured
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text("INSERT INTO git_export_state (host_id, last_snapshot_id, last_commit) VALUES (:h, 'x.xml', 'abc')"), {"h": host})
        assert (await conn.execute(text("SELECT commits FROM git_export_state"))).scalar() == 0
        with pytest.raises(DBAPIError):                                                            # one state row per firewall
            async with conn.begin_nested():
                await conn.execute(text("INSERT INTO git_export_state (host_id) VALUES (:h)"), {"h": host})
        await conn.execute(text("UPDATE git_export_settings SET enabled = true"))
    await _alembic(scratch, "stamp", "0058")                                                       # the statements run again over what exists, without touching it
    await _alembic(scratch, "upgrade", "head")
    async with scratch.begin() as conn:
        assert (await conn.execute(text("SELECT enabled FROM git_export_settings"))).scalar() is True
        assert (await conn.execute(text("SELECT count(*) FROM git_export_state"))).scalar() == 1
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM git_export_state"))).scalar() == 0   # goes with its firewall
    await _alembic(scratch, "downgrade", "0058")
    async with scratch.connect() as conn:
        for table in ("git_export_settings", "git_export_state"):
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('dashboard_layout_defaults') IS NOT NULL"))).scalar() is True     # the step below it stays
    assert await _version(scratch) == "0058"
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0050():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0050").down_revision == "0049"


async def test_0050_creates_the_category_tables_cascades_keeps_names_unique_without_case_and_is_idempotent(scratch):
    """1.47 (B-1a): categories as a central object. Five tables, one deployment row per category and firewall, a name is unique also without regard
    to case, rows go with their category or firewall; the downgrade removes the tables and keeps the step below it."""
    await _alembic(scratch, "upgrade", "0049")
    tables = ("firewall_categories", "category_targets", "category_groups", "category_deployments", "category_revisions")
    async with scratch.connect() as conn:
        for table in tables:
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    host, category = str(uuid.uuid4()), str(uuid.uuid4())

    def deployment(host_id):
        return ("INSERT INTO category_deployments (id, category_id, host_id, status, deployed_at) "
                f"VALUES (:i, '{category}', '{host_id}', 'success', now())")

    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text("INSERT INTO firewall_categories (id, name, color, created_at, updated_at) "
                                f"VALUES ('{category}', 'Office', '3366ff', now(), now())"))
        await conn.execute(text(f"INSERT INTO category_targets (category_id, host_id) VALUES ('{category}', :h)"), {"h": host})
        await conn.execute(text(deployment(host)), {"i": str(uuid.uuid4())})
        assert (await conn.execute(text("SELECT created_by_opnexus FROM category_deployments"))).scalar() is False       # default: not created by OPNexus
        await conn.execute(text("INSERT INTO category_revisions (id, category_id, created_at, note, snapshot) "
                                f"VALUES (:i, '{category}', now(), 'n', '{{}}')"), {"i": str(uuid.uuid4())})
    with pytest.raises(DBAPIError):                                    # one deployment per category and firewall
        async with scratch.begin() as conn:
            await conn.execute(text(deployment(host)), {"i": str(uuid.uuid4())})
    with pytest.raises(DBAPIError):                                    # the name is unique, also in another case
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO firewall_categories (id, name, color, created_at, updated_at) "
                                    "VALUES (:i, 'OFFICE', '', now(), now())"), {"i": str(uuid.uuid4())})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM category_deployments"))).scalar() == 0     # the deployment goes with its firewall
        assert (await conn.execute(text("SELECT count(*) FROM category_targets"))).scalar() == 0
        await conn.execute(text(f"DELETE FROM firewall_categories WHERE id = '{category}'"))
        assert (await conn.execute(text("SELECT count(*) FROM category_revisions"))).scalar() == 0       # the history goes with its category

    await _alembic(scratch, "downgrade", "0049")
    async with scratch.connect() as conn:
        for table in tables:
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('npt_rules') IS NOT NULL"))).scalar() is True      # the step below it stays
    assert await _version(scratch) == "0049"
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0056():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0056").down_revision == "0055"        # 1.47 A-4; the merge to release-1.47 numbers it again behind the then current head


async def test_0056_creates_the_baseline_state_table_and_the_alarm_switch_and_is_idempotent(scratch):
    """1.47 (A-4): the result of the nightly baseline comparison per firewall (no values) and the alarm switch (default on, also for the existing row);
    the rows go with their firewall; a vanished baseline row only loosens the link; the downgrade removes both and keeps the rest."""
    await _alembic(scratch, "upgrade", "0055")
    async with scratch.begin() as conn:
        required = (await conn.execute(text(
            "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'notification_settings' AND is_nullable = 'NO' AND column_default IS NULL"))).all()
        by_type = {"boolean": "true", "integer": "300", "json": "'[]'", "timestamp with time zone": "now()"}
        values = {name: by_type.get(kind, "'x'") for name, kind in required}
        values["id"] = "1"
        await conn.execute(text(f"INSERT INTO notification_settings ({', '.join(values)}) VALUES ({', '.join(values.values())}) ON CONFLICT (id) DO NOTHING"))      # a settings row as a 1.46 install has it
        assert (await conn.execute(text("SELECT to_regclass('baseline_drift_state') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT baseline_drift_enabled FROM notification_settings WHERE id = 1"))).scalar() is True
    host, baseline = str(uuid.uuid4()), str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text(
            "INSERT INTO config_baselines (id, host_id, snapshot_id, sha256, approved_by, approved_at, active) VALUES (:b, :h, '1.xml', :s, 'a', now(), true)"),
            {"b": baseline, "h": host, "s": "0" * 64})
        await conn.execute(text(
            "INSERT INTO baseline_drift_state (host_id, baseline_id, state, generation, sections, unknown_count, ruleset_version, updated_at) "
            "VALUES (:h, :b, 'drift', 1, '[]', 0, 1, now())"), {"h": host, "b": baseline})
    with pytest.raises(DBAPIError):                                    # one row per firewall
        async with scratch.begin() as conn:
            await conn.execute(text(
                "INSERT INTO baseline_drift_state (host_id, state, generation, sections, unknown_count, ruleset_version, updated_at) "
                "VALUES (:h, 'clean', 0, '[]', 0, 1, now())"), {"h": host})
    with pytest.raises(DBAPIError):                                    # a firewall that does not exist
        async with scratch.begin() as conn:
            await conn.execute(text(
                "INSERT INTO baseline_drift_state (host_id, state, generation, sections, unknown_count, ruleset_version, updated_at) "
                "VALUES (:h, 'clean', 0, '[]', 0, 1, now())"), {"h": str(uuid.uuid4())})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM config_baselines WHERE id = :b"), {"b": baseline})
        assert (await conn.execute(text("SELECT baseline_id FROM baseline_drift_state WHERE host_id = :h"), {"h": host})).scalar() is None
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM baseline_drift_state"))).scalar() == 0      # the state goes with the firewall

    await _alembic(scratch, "downgrade", "0055")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('baseline_drift_state') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT count(*) FROM information_schema.columns WHERE table_name = 'notification_settings' AND column_name = 'baseline_drift_enabled'"))).scalar() == 0
        assert (await conn.execute(text("SELECT to_regclass('firmware_run_logs') IS NOT NULL"))).scalar() is True        # the step below it stays
    assert await _version(scratch) == "0055"
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0058():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0058").down_revision == "0057"        # 1.47 B-4 (fleet jobs); chained behind A-15 (0057), the number is put in order at the merge


async def test_0058_creates_the_fleet_job_tables_and_is_idempotent(scratch):
    """1.47 (B-4): the tables of the fleet jobs; the items go with their job, a deleted firewall leaves its items by name only; the downgrade drops both."""
    await _alembic(scratch, "upgrade", "0057")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('fleet_jobs') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('fleet_job_items') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    host, job = str(uuid.uuid4()), str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text(
            "INSERT INTO fleet_jobs (id, kind, subject, status, options, acknowledged_risks, fingerprint, current_wave, revision, created_by, created_at) "
            "VALUES (:j, 'plugin_install', '{\"plugin\": \"os-x\"}', 'draft', '{}', '[]', '', 0, 0, 'alice', now())"), {"j": job})
        item = (
            "INSERT INTO fleet_job_items (id, job_id, host_id, host_name, wave, position, action, expected_before, status, result, before, after) "
            "VALUES (:i, :j, :h, 'fw', 0, 0, 'install', '{}', 'queued', '{}', '{}', '{}')")
        await conn.execute(text(item), {"i": str(uuid.uuid4()), "j": job, "h": host})
    with pytest.raises(DBAPIError):                                    # one row per firewall and job
        async with scratch.begin() as conn:
            await conn.execute(text(item), {"i": str(uuid.uuid4()), "j": job, "h": host})
    with pytest.raises(DBAPIError):                                    # a job that does not exist
        async with scratch.begin() as conn:
            await conn.execute(text(item), {"i": str(uuid.uuid4()), "j": str(uuid.uuid4()), "h": host})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        row = (await conn.execute(text("SELECT host_id, host_name FROM fleet_job_items"))).one()
        assert row.host_id is None and row.host_name == "fw"           # the firewall is gone, the history keeps its name
        await conn.execute(text("DELETE FROM fleet_jobs WHERE id = :j"), {"j": job})
        assert (await conn.execute(text("SELECT count(*) FROM fleet_job_items"))).scalar() == 0     # the items go with their job

    await _alembic(scratch, "downgrade", "0057")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('fleet_jobs') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('fleet_job_items') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('firmware_run_logs') IS NOT NULL"))).scalar() is True      # the step below it stays
    assert await _version(scratch) == "0057"
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")
def test_the_migration_chain_has_a_single_head_after_0062():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0062").down_revision == "0063"        # 1.47 A-8; the merge to release-1.47 numbers it again behind the then current head


async def test_0062_creates_the_report_schedule_table_and_the_alarm_switch_and_is_idempotent(scratch):
    """1.47 (A-8): scheduled reports by e-mail (no foreign key on the device group on purpose) and the alarm switch for a report that was not sent (default on, also for the
    existing settings row); the downgrade removes both and keeps the step below it."""
    await _alembic(scratch, "upgrade", "0063")
    async with scratch.begin() as conn:
        required = (await conn.execute(text(
            "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'notification_settings' AND is_nullable = 'NO' AND column_default IS NULL"))).all()
        by_type = {"boolean": "true", "integer": "300", "json": "'[]'", "timestamp with time zone": "now()"}
        values = {name: by_type.get(kind, "'x'") for name, kind in required}
        values["id"] = "1"
        await conn.execute(text(f"INSERT INTO notification_settings ({', '.join(values)}) VALUES ({', '.join(values.values())}) ON CONFLICT (id) DO NOTHING"))
        assert (await conn.execute(text("SELECT to_regclass('report_schedules') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT report_problems_enabled FROM notification_settings WHERE id = 1"))).scalar() is True
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO report_schedules (id, name, kind, cadence, recipients, planned_by, created_at, updated_at, next_run_at) "
            "VALUES (:i, 'weekly', 'changes', 'weekly', '[\"ops@example.com\"]', 'alice', now(), now(), now())"), {"i": str(uuid.uuid4())})
        row = (await conn.execute(text("SELECT hour_utc, language, enabled, group_id, last_status FROM report_schedules"))).one()
        assert tuple(row) == (6, "en", True, None, None)
        await conn.execute(text("DELETE FROM report_schedules"))
    with pytest.raises(DBAPIError):                                    # name, kind, cadence, recipients, planner and the slot are required
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO report_schedules (id, name) VALUES (:i, 'x')"), {"i": str(uuid.uuid4())})

    await _alembic(scratch, "downgrade", "0063")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('report_schedules') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT count(*) FROM information_schema.columns WHERE table_name = 'notification_settings' AND column_name = 'report_problems_enabled'"))).scalar() == 0
        assert (await conn.execute(text("SELECT to_regclass('dashboard_layout_defaults') IS NOT NULL"))).scalar() is True        # the step below it stays
    assert await _version(scratch) == "0063"
def test_the_migration_chain_has_a_single_head_after_0061():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0061").down_revision == "0062"        # 1.47 B-1b; the merge to release-1.47 numbers it again behind the then current head


async def test_0061_adds_the_category_assignments_the_switch_and_keeps_a_used_category_and_is_idempotent(scratch):
    """1.47 (B-1b): two association tables (rows go with the rule or alias, a category that is still assigned cannot be deleted) and the switch
    ``categories_managed`` (default false, also for the rows that exist before); the downgrade removes both and keeps the step below it."""
    await _alembic(scratch, "upgrade", "0062")
    rule, alias, category = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text("INSERT INTO firewall_categories (id, name, color, created_at, updated_at) "
                                f"VALUES ('{category}', 'Office', '3366ff', now(), now())"))
        await conn.execute(text(
            "INSERT INTO firewall_rules (id, config_key, description, interface, direction, ipprotocol, protocol, action, source_net, destination_net, enabled, log, placement, created_at, updated_at) "
            f"VALUES ('{rule}', 'r-aaaaaaaaaaaa', 'old rule', 'lan', 'in', 'inet', 'any', 'pass', 'any', 'any', true, false, 'end', now(), now())"))
        await conn.execute(text(
            "INSERT INTO firewall_aliases (id, name, type, content, description, enabled, created_at, updated_at) "
            f"VALUES ('{alias}', 'OLD', 'host', '', '', true, now(), now())"))
        for table in ("rule_categories", "alias_categories"):
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:                              # what existed before is not managed
        assert (await conn.execute(text(f"SELECT categories_managed FROM firewall_rules WHERE id = '{rule}'"))).scalar() is False
        assert (await conn.execute(text(f"SELECT categories_managed FROM firewall_aliases WHERE id = '{alias}'"))).scalar() is False
    async with scratch.begin() as conn:
        await conn.execute(text(f"INSERT INTO rule_categories (rule_id, category_id) VALUES ('{rule}', '{category}')"))
        await conn.execute(text(f"INSERT INTO alias_categories (alias_id, category_id) VALUES ('{alias}', '{category}')"))
    with pytest.raises(DBAPIError):                                    # one row per object and category
        async with scratch.begin() as conn:
            await conn.execute(text(f"INSERT INTO rule_categories (rule_id, category_id) VALUES ('{rule}', '{category}')"))
    with pytest.raises(DBAPIError):                                    # a category that is still assigned cannot be deleted (RESTRICT)
        async with scratch.begin() as conn:
            await conn.execute(text(f"DELETE FROM firewall_categories WHERE id = '{category}'"))
    async with scratch.begin() as conn:
        await conn.execute(text(f"DELETE FROM firewall_rules WHERE id = '{rule}'"))
        assert (await conn.execute(text("SELECT count(*) FROM rule_categories"))).scalar() == 0          # the rows go with the rule
        await conn.execute(text(f"DELETE FROM firewall_aliases WHERE id = '{alias}'"))
        assert (await conn.execute(text("SELECT count(*) FROM alias_categories"))).scalar() == 0
        await conn.execute(text(f"DELETE FROM firewall_categories WHERE id = '{category}'"))             # now nothing uses it

    await _alembic(scratch, "downgrade", "0062")
    async with scratch.connect() as conn:
        for table in ("rule_categories", "alias_categories"):
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT count(*) FROM information_schema.columns WHERE column_name = 'categories_managed'"))).scalar() == 0
        assert (await conn.execute(text("SELECT to_regclass('baseline_drift_state') IS NOT NULL"))).scalar() is True      # the step below it stays
    assert await _version(scratch) == "0062"
def test_the_migration_chain_has_a_single_head_after_0060():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert len(script.get_heads()) == 1
    assert script.get_revision("0060").down_revision == "0061"        # 1.47 B-3 (IDS/IPS profiles); the merge to release-1.47 numbers it again behind the then current head


async def test_0060_creates_the_ids_profile_tables_and_is_idempotent(scratch):
    """1.47 (B-3): profiles, their targets and groups, ONE deployment per firewall (the unique host_id is over the whole table, not per profile) and the revisions;
    a profile name is unique without regard to case; everything goes with its profile or firewall; the downgrade removes the five tables and keeps the rest."""
    await _alembic(scratch, "upgrade", "0061")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('ids_profiles') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    host, other, one, two = (str(uuid.uuid4()) for _ in range(4))
    async with scratch.begin() as conn:
        for h, name in ((host, "fw"), (other, "fw2")):
            await conn.execute(text(
                "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
                "VALUES (:h, :n, 'https://fw.test', 'k', false, true, now())"), {"h": h, "n": name})
        for pid, name in ((one, "Edge"), (two, "Core")):
            await conn.execute(text("INSERT INTO ids_profiles (id, config_key, name, description, enabled, mode, ips_engine, interfaces, promisc, homenet, mpm_algo, detect_profile, logging, "
                                    "rulesets, schedule, policies, user_rules, overrides, probes, observe_seconds, waves, token_set, created_at, updated_at) "
                                    "VALUES (:p, :k, :n, '', true, 'ids', 'netmap', '[]', false, '[]', '', '', '{}', '[]', '{}', '[]', '[]', '[]', '[]', 180, '[]', false, now(), now())"),
                               {"p": pid, "k": f"ids-{name}", "n": name})
        await conn.execute(text("INSERT INTO ids_profile_deployments (id, profile_id, host_id, status, deployed_at) VALUES (:d, :p, :h, 'success', now())"),
                           {"d": str(uuid.uuid4()), "p": one, "h": host})
    with pytest.raises(DBAPIError):                                    # a firewall follows ONE profile, not one per profile
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO ids_profile_deployments (id, profile_id, host_id, status, deployed_at) VALUES (:d, :p, :h, 'success', now())"),
                               {"d": str(uuid.uuid4()), "p": two, "h": host})
    with pytest.raises(DBAPIError):                                    # names are unique without regard to case
        async with scratch.begin() as conn:
            await conn.execute(text("INSERT INTO ids_profiles (id, config_key, name, description, enabled, mode, ips_engine, interfaces, promisc, homenet, mpm_algo, detect_profile, logging, "
                                    "rulesets, schedule, policies, user_rules, overrides, probes, observe_seconds, waves, token_set, created_at, updated_at) "
                                    "VALUES (:p, :k, 'EDGE', '', true, 'ids', 'netmap', '[]', false, '[]', '', '', '{}', '[]', '{}', '[]', '[]', '[]', '[]', 180, '[]', false, now(), now())"),
                               {"p": str(uuid.uuid4()), "k": "ids-x"})
    async with scratch.begin() as conn:
        await conn.execute(text("INSERT INTO ids_profile_revisions (id, profile_id, created_at, note, snapshot) VALUES (:r, :p, now(), 'n', '{}')"), {"r": str(uuid.uuid4()), "p": one})
        await conn.execute(text("INSERT INTO ids_profile_targets (profile_id, host_id) VALUES (:p, :h)"), {"p": one, "h": other})
        await conn.execute(text("DELETE FROM opnsense_hosts WHERE id = :h"), {"h": host})
        assert (await conn.execute(text("SELECT count(*) FROM ids_profile_deployments"))).scalar() == 0      # the deployment goes with its firewall
        await conn.execute(text("DELETE FROM ids_profiles WHERE id = :p"), {"p": one})
        for table in ("ids_profile_revisions", "ids_profile_targets", "ids_profile_groups"):
            assert (await conn.execute(text(f"SELECT count(*) FROM {table}"))).scalar() == 0                 # and the rest with its profile
    await _alembic(scratch, "downgrade", "0061")
    async with scratch.connect() as conn:
        for table in ("ids_profiles", "ids_profile_targets", "ids_profile_groups", "ids_profile_deployments", "ids_profile_revisions"):
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False, table
        assert (await conn.execute(text("SELECT to_regclass('baseline_drift_state') IS NOT NULL"))).scalar() is True       # the step below it stays
    assert await _version(scratch) == "0061"
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


_FW_ACCOUNT_TABLES = ("fw_account_revisions", "fw_group_revisions", "fw_account_deployments", "fw_group_deployments", "fw_account_groups", "fw_account_device_groups",
                      "fw_account_targets", "fw_group_device_groups", "fw_group_targets", "fw_accounts", "fw_groups")


def test_the_migration_chain_has_a_single_head_after_0059():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert len(script.get_heads()) == 1
    assert script.get_revision("0059").down_revision == "0060"        # 1.47 B-2a; the merge to release-1.47 numbers it again behind the then current head


async def test_0059_creates_the_firewall_account_tables_without_any_secret_column_and_is_idempotent(scratch):
    """1.47 (B-2a): firewall accounts and groups as central objects. No column holds a password, hash, key secret or one-time seed; a group in use cannot be
    deleted; the deployments go with their firewall; the downgrade removes the new tables only."""
    await _alembic(scratch, "upgrade", "0060")
    async with scratch.connect() as conn:
        for table in _FW_ACCOUNT_TABLES:
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        columns = {row[0] for row in (await conn.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = ANY(:t)"), {"t": list(_FW_ACCOUNT_TABLES)})).all()}
    assert columns
    allowed = {"password_state", "password_set_at", "password_set_by"}                  # facts about the secret (who set it, when, in which state), never the secret
    assert not [name for name in columns if name not in allowed and any(word in name for word in ("password", "secret", "hash", "seed", "otp_secret", "api_key", "token"))]
    group, account, host = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO opnsense_hosts (id, name, base_url, api_key, verify_tls, enabled, created_at) "
            "VALUES (:h, 'fw', 'https://fw.test', 'k', false, true, now())"), {"h": host})
        await conn.execute(text(
            "INSERT INTO fw_groups (id, name, description, privileges, source_networks, ensure, needs_review, created_at, updated_at) "
            "VALUES (:g, 'ops', '', '[]', '', 'present', false, now(), now())"), {"g": group})
        await conn.execute(text(
            "INSERT INTO fw_accounts (id, username, full_name, email, comment, disabled, shell, privileges, admin_group, memberships_managed, ssh_keys_managed, ssh_keys, "
            "ensure, needs_review, created_at, updated_at) VALUES (:a, 'kai', '', '', '', false, '', '[]', false, true, false, '[]', 'present', false, now(), now())"), {"a": account})
        await conn.execute(text("INSERT INTO fw_account_groups (account_id, group_id) VALUES (:a, :g)"), {"a": account, "g": group})
    with pytest.raises(DBAPIError):                                    # a group that accounts belong to is not deleted underneath them
        async with scratch.begin() as conn:
            await conn.execute(text("DELETE FROM fw_groups WHERE id = :g"), {"g": group})
    with pytest.raises(DBAPIError):                                    # the name is unique, whatever the case
        async with scratch.begin() as conn:
            await conn.execute(text(
                "INSERT INTO fw_groups (id, name, description, privileges, source_networks, ensure, needs_review, created_at, updated_at) "
                "VALUES (:g, 'OPS', '', '[]', '', 'present', false, now(), now())"), {"g": str(uuid.uuid4())})
    await _alembic(scratch, "downgrade", "0060")
    async with scratch.connect() as conn:
        for table in _FW_ACCOUNT_TABLES:
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('baseline_drift_state') IS NOT NULL"))).scalar() is True        # the step below it stays
    assert await _version(scratch) == "0060"
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


def test_the_migration_chain_has_a_single_head_after_0064():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    assert script.get_revision("0064").down_revision == "0059"        # 1.47 B-2c
    assert script.get_revision("0065").down_revision == "0064"        # 1.47 B-3b
    assert script.get_revision("0066").down_revision == "0065"        # 1.47 U1
    assert script.get_revision("0067").down_revision == "0066"        # 1.48 write epoch


async def test_0064_creates_the_secret_ticket_table_without_any_secret_column_and_is_idempotent(scratch):
    """1.47 (B-2c): the ticket of one secret action of one firewall account. It holds who, what, where and until when, never a password, seed or key; it goes with its
    account and with its owner; the downgrade removes only that table."""
    await _alembic(scratch, "upgrade", "0059")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('fw_secret_tickets') IS NOT NULL"))).scalar() is False
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        columns = {row[0] for row in (await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'fw_secret_tickets'"))).all()}
    assert columns == {"id", "account_id", "action", "host_ids", "owner_id", "approval_id", "created_at", "expires_at", "used_at"}
    account, owner, ticket = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text(
            "INSERT INTO fw_accounts (id, username, full_name, email, comment, disabled, shell, privileges, admin_group, memberships_managed, ssh_keys_managed, ssh_keys, "
            "ensure, needs_review, created_at, updated_at) VALUES (:a, 'kai', '', '', '', false, '', '[]', false, true, false, '[]', 'present', false, now(), now())"), {"a": account})
        await conn.execute(text("INSERT INTO admin_users (id, username, password_hash) VALUES (:o, 'tester-b2c', 'x')"), {"o": owner})
        await conn.execute(text("INSERT INTO fw_secret_tickets (id, account_id, action, host_ids, owner_id, created_at, expires_at) "
                                "VALUES (:t, :a, 'password', '[]', :o, now(), now() + interval '1 hour')"), {"t": ticket, "a": account, "o": owner})
    async with scratch.begin() as conn:
        await conn.execute(text("DELETE FROM fw_accounts WHERE id = :a"), {"a": account})
        assert (await conn.execute(text("SELECT count(*) FROM fw_secret_tickets"))).scalar() == 0        # the ticket goes with its account
        await conn.execute(text("DELETE FROM admin_users WHERE id = :o"), {"o": owner})
    await _alembic(scratch, "downgrade", "0059")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT to_regclass('fw_secret_tickets') IS NOT NULL"))).scalar() is False
        assert (await conn.execute(text("SELECT to_regclass('fw_accounts') IS NOT NULL"))).scalar() is True       # the step below it stays
    assert await _version(scratch) == "0059"
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def test_0065_adds_the_end_reason_of_a_fleet_job_and_is_idempotent(scratch):
    """1.47 (B-3b): a job that is over says WHY (cancelled, reverted, expired); the column is nullable (every old job has none) and the downgrade keeps the jobs."""
    await _alembic(scratch, "upgrade", "0064")
    async with scratch.connect() as conn:
        cols = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'fleet_jobs'"))).scalars())
        assert "end_reason" not in cols
    job = str(uuid.uuid4())
    async with scratch.begin() as conn:
        await conn.execute(text("INSERT INTO fleet_jobs (id, kind, subject, status, options, acknowledged_risks, fingerprint, current_wave, revision, created_by, created_at) "
                                "VALUES (:j, 'setting_rollout', '{}', 'cancelled', '{}', '[]', '', 0, 0, 'x', now())"), {"j": job})
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT end_reason FROM fleet_jobs WHERE id = :j"), {"j": job})).scalar() is None      # an old job has no reason
    await _alembic(scratch, "downgrade", "0064")
    async with scratch.connect() as conn:
        assert (await conn.execute(text("SELECT count(*) FROM fleet_jobs"))).scalar() == 1
        cols = set((await conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'fleet_jobs'"))).scalars())
        assert "end_reason" not in cols
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


async def test_0066_adds_the_drift_marker_to_both_deployment_tables_and_is_idempotent(scratch):
    """1.47 (U1): the hand-made deviation seen at the last reading of a firewall; nullable (every old deployment has none), the downgrade keeps the rows."""
    await _alembic(scratch, "upgrade", "0065")
    async with scratch.connect() as conn:
        for table in ("fw_account_deployments", "fw_group_deployments"):
            cols = set((await conn.execute(text(f"SELECT column_name FROM information_schema.columns WHERE table_name = '{table}'"))).scalars())
            assert "drift_fields" not in cols and "drift_checked_at" not in cols
    await _alembic(scratch, "upgrade", "head")
    await _alembic(scratch, "upgrade", "head")                         # IF NOT EXISTS: repeatable
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        for table in ("fw_account_deployments", "fw_group_deployments"):
            cols = set((await conn.execute(text(f"SELECT column_name FROM information_schema.columns WHERE table_name = '{table}'"))).scalars())
            assert {"drift_fields", "drift_checked_at"} <= cols
    await _alembic(scratch, "downgrade", "0065")
    async with scratch.connect() as conn:
        for table in ("fw_account_deployments", "fw_group_deployments"):
            cols = set((await conn.execute(text(f"SELECT column_name FROM information_schema.columns WHERE table_name = '{table}'"))).scalars())
            assert "drift_fields" not in cols and "drift_checked_at" not in cols
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


# ── 1.48: Guarded Change (0068-0076, chained behind the write epoch) ────────────────────────────────────────────────

_GUARDED_CHANGE_TABLES = ("guarded_change_profiles", "guarded_change_rollouts", "guarded_change_operations", "guarded_change_alerts", "guarded_change_gui_writes")


def test_the_migration_chain_has_a_single_head_after_the_guarded_change_merge():
    script = ScriptDirectory.from_config(migrate._config())
    assert len(script.get_heads()) == 1
    numbers = ["0067", "0068", "0069", "0070", "0071", "0072", "0073", "0074", "0075", "0076", "0077", "0078", "0079", "0080", "0081"]
    for below, above in zip(numbers, numbers[1:]):
        assert script.get_revision(above).down_revision == below, above


async def test_upgrade_from_1_47_adds_guarded_change_switched_off_and_gives_custom_roles_their_rights(scratch):
    """0066 is what a 1.47 installation is on. After the upgrade Guarded Change is there, off, and a custom role keeps exactly what it could do."""
    await _alembic(scratch, "upgrade", "0066")
    async with scratch.begin() as conn:
        for table in _GUARDED_CHANGE_TABLES:
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False, table
        await conn.execute(text("INSERT INTO roles (key, name, description, permissions, created_at, updated_at, updated_by) VALUES "
                                "('net', 'net', '', '[\"policy.read\", \"policy.deploy\"]', now(), now(), '')"))
        if not (await conn.execute(text("SELECT count(*) FROM governance_settings"))).scalar():
            await conn.execute(text("INSERT INTO governance_settings (id, operators_may_deploy, cleanup_max_rules, cleanup_delete_min_days, "
                                    "cleanup_management_sources, cleanup_management_ports) VALUES (1, true, 10, 7, '[]', '[]')"))
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        for table in _GUARDED_CHANGE_TABLES:
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is True, table
        assert (await conn.execute(text("SELECT guarded_change_enabled FROM governance_settings"))).scalars().all() == [False]
        permissions = (await conn.execute(text("SELECT permissions FROM roles WHERE key = 'net'"))).scalar()
    assert permissions == ["policy.read", "policy.deploy", "guarded_change.read", "guarded_change.operate"]
    await _alembic(scratch, "downgrade", "0067")
    async with scratch.connect() as conn:
        for table in _GUARDED_CHANGE_TABLES:
            assert (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar() is False, table
        assert (await conn.execute(text("SELECT permissions FROM roles WHERE key = 'net'"))).scalar() == ["policy.read", "policy.deploy"]
    await _alembic(scratch, "upgrade", "head")
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


# ── Dumps without the two high-volume tables (the nightly backup up to 1.47) ───────
_SKIPPED = ("firewall_log_entries", "host_resource_samples")


async def _drop(engine, *tables: str) -> None:
    async with engine.begin() as conn:
        for table in tables:
            await conn.execute(text(f"DROP TABLE {table}"))


async def _exists(engine, table: str) -> bool:
    async with engine.connect() as conn:
        return (await conn.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL"))).scalar_one()


async def test_missing_skipped_tables_are_created_again_exactly_as_the_migrations_build_them(scratch, caplog):
    await migrate.run()
    await _drop(scratch, *_SKIPPED)
    with caplog.at_level("WARNING", logger="app.migrate"):
        await migrate.run()
    assert await _schema_diff(scratch) == []
    assert "firewall_log_entries, host_resource_samples" in caplog.text
    async with scratch.connect() as conn:
        for table in _SKIPPED:
            assert (await conn.execute(text(f"SELECT count(*) FROM {table}"))).scalar_one() == 0


@pytest.mark.parametrize("table", _SKIPPED)
async def test_only_the_missing_table_is_created_and_a_present_one_keeps_its_rows(scratch, table):
    await migrate.run()
    other = next(t for t in _SKIPPED if t != table)
    async with scratch.begin() as conn:
        await _insert_with_required_columns(conn, "opnsense_hosts", name="fw", base_url="https://fw")
        host_id = (await conn.execute(text("SELECT id FROM opnsense_hosts"))).scalar_one()
        await _insert_with_required_columns(conn, other, host_id=str(host_id))
    await _drop(scratch, table)
    await migrate.run()
    assert await _schema_diff(scratch) == []
    async with scratch.connect() as conn:
        assert (await conn.execute(text(f"SELECT count(*) FROM {other}"))).scalar_one() == 1


async def test_missing_skipped_tables_of_an_older_dump_are_created_before_the_upgrade(scratch):
    await _alembic(scratch, "upgrade", "0066")
    await _drop(scratch, *_SKIPPED)
    await migrate.run()
    assert await _version(scratch) == _head() and await _schema_diff(scratch) == []


@pytest.mark.parametrize("option, survives", [("--exclude-table", False), ("--exclude-table-data", True)])
async def test_a_restored_nightly_dump_ends_up_with_both_tables(scratch, tmp_path, option, survives):
    """The real tools: the old form of the nightly dump loses the tables (the start repairs that), the new form keeps them."""
    import os
    import subprocess

    await migrate.run()
    url = make_url(settings.database_url)
    conn_args = ["-h", url.host, "-p", str(url.port or 5432), "-U", url.username]
    env = {**os.environ, "PGPASSWORD": url.password or ""}
    dump = tmp_path / "nightly.dump"
    subprocess.run(["pg_dump", *conn_args, "-d", url.database, "-F", "c",
                    *[f"{option}={t}" for t in _SKIPPED], "-f", str(dump)], check=True, capture_output=True, env=env)
    await scratch.dispose()
    admin = create_async_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'DROP DATABASE "{url.database}" WITH (FORCE)'))
        await conn.execute(text(f'CREATE DATABASE "{url.database}"'))
    await admin.dispose()
    subprocess.run(["pg_restore", *conn_args, "-d", url.database, "--exit-on-error", str(dump)],
                   check=True, capture_output=True, env=env)
    for table in _SKIPPED:
        assert await _exists(scratch, table) is survives, table
    await migrate.run()
    assert await _schema_diff(scratch) == []
