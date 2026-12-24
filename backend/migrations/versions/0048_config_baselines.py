"""Configuration baseline: one approved backup per firewall as the reference state (1.47, A-3).

New table ``config_baselines`` (firewall, name of the stored backup, SHA-256 of its content, who approved it and when, a short note, active or
ended, who ended it and when). A partial unique index allows at most one ACTIVE baseline per firewall; ended ones stay as history. The rows go
with their firewall (ON DELETE CASCADE). Purely additive. The downgrade drops the table (the baselines are lost, the backups themselves stay).

Revision ID: 0048
Revises: 0047
Create Date: 2026-12-18
"""
from alembic import op

revision = "0048"
down_revision = "0047"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS config_baselines (
            id uuid NOT NULL PRIMARY KEY,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            snapshot_id varchar(100) NOT NULL,
            sha256 varchar(64) NOT NULL,
            approved_by varchar(150) NOT NULL,
            approved_at timestamptz NOT NULL,
            note varchar(300),
            active boolean NOT NULL,
            deactivated_at timestamptz,
            deactivated_by varchar(150)
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_config_baselines_host_id ON config_baselines (host_id)")
    op.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_config_baselines_active ON config_baselines (host_id) WHERE active")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS config_baselines")
