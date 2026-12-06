"""Blueprints (R20): a blueprint ties device groups and one hierarchy group together, plus the run records for setting up a new firewall from it.

Purely additive: four new tables and one switch in the governance settings (default off, so the web interface stays as it was).

Revision ID: 0043
Revises: 0040
Create Date: 2026-12-05
"""
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None

# A run in one of these states holds its host: at most one such run per host (partial unique index below).
_OPEN = "'draft','ready','running','awaiting_confirm','verifying'"


def upgrade() -> None:
    op.execute("ALTER TABLE governance_settings ADD COLUMN IF NOT EXISTS blueprints_enabled boolean NOT NULL DEFAULT false")
    op.execute("""
        CREATE TABLE IF NOT EXISTS blueprints (
            id uuid PRIMARY KEY,
            name varchar(120) NOT NULL UNIQUE,
            description text NOT NULL,
            hierarchy_group_id uuid REFERENCES policy_hierarchy_groups(id) ON DELETE RESTRICT,
            annotations json NOT NULL,
            options json NOT NULL,
            created_by varchar(150) NOT NULL,
            created_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS blueprint_groups (
            blueprint_id uuid NOT NULL REFERENCES blueprints(id) ON DELETE CASCADE,
            group_id uuid NOT NULL REFERENCES device_groups(id) ON DELETE RESTRICT,
            PRIMARY KEY (blueprint_id, group_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS blueprint_runs (
            id uuid PRIMARY KEY,
            blueprint_id uuid REFERENCES blueprints(id) ON DELETE SET NULL,
            blueprint_name varchar(120) NOT NULL,
            snapshot json NOT NULL,
            host_id uuid REFERENCES opnsense_hosts(id) ON DELETE SET NULL,
            host_name varchar(120) NOT NULL,
            status varchar(20) NOT NULL,
            stage integer NOT NULL,
            chunk integer NOT NULL,
            preview_token varchar(64),
            management_ack json,
            approval json,
            started_by varchar(150),
            started_by_id uuid,
            created_by varchar(150) NOT NULL,
            revision integer NOT NULL,
            detail json,
            created_at timestamptz NOT NULL,
            started_at timestamptz,
            finished_at timestamptz
        )""")
    op.execute(f"CREATE UNIQUE INDEX IF NOT EXISTS uq_blueprint_runs_open_host ON blueprint_runs (host_id) WHERE status IN ({_OPEN})")
    op.execute("""
        CREATE TABLE IF NOT EXISTS blueprint_run_items (
            id uuid PRIMARY KEY,
            run_id uuid NOT NULL REFERENCES blueprint_runs(id) ON DELETE CASCADE,
            stage integer NOT NULL,
            position integer NOT NULL,
            kind varchar(24) NOT NULL,
            object_id uuid NOT NULL,
            object_label varchar(255) NOT NULL,
            content_hash varchar(64) NOT NULL,
            action varchar(16) NOT NULL,
            status varchar(16) NOT NULL,
            reason json,
            chunk integer,
            pushed_at timestamptz,
            finished_at timestamptz
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_blueprint_run_items_run_id ON blueprint_run_items (run_id)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS blueprint_run_items")
    op.execute("DROP TABLE IF EXISTS blueprint_runs")
    op.execute("DROP TABLE IF EXISTS blueprint_groups")
    op.execute("DROP TABLE IF EXISTS blueprints")
    op.execute("ALTER TABLE governance_settings DROP COLUMN IF EXISTS blueprints_enabled")
