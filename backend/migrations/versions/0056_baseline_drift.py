"""Nightly comparison of the configuration baseline (1.47, A-4): the state per firewall and the alarm switch.

New table ``baseline_drift_state`` (one row per firewall: which baseline and which backup were compared, when, the state, the level, a generation that
only grows when a NEW deviation shows up, per-area counts and fingerprints). It holds no value, no name and no path with a key: only counts, levels,
fingerprints and at most three generalised paths per area. The rows go with their firewall; the link to the baseline is set to NULL when a baseline
row disappears. New column ``notification_settings.baseline_drift_enabled`` (default on). Purely additive. The downgrade drops the table and the column.

Revision ID: 0056
Revises: 0055
Create Date: 2026-12-19
"""
from alembic import op

revision = "0056"
down_revision = "0055"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS baseline_drift_state (
            host_id uuid NOT NULL PRIMARY KEY REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            baseline_id uuid REFERENCES config_baselines(id) ON DELETE SET NULL,
            compared_snapshot_id varchar(100),
            compared_at timestamptz,
            state varchar(24) NOT NULL,
            code varchar(32),
            severity varchar(8),
            generation integer NOT NULL,
            fingerprint varchar(32),
            section_fps json,
            alerted json,
            sections json NOT NULL,
            unknown_count integer NOT NULL,
            duration_ms integer,
            ruleset_version integer NOT NULL,
            sync_source boolean,
            ha json,
            updated_at timestamptz NOT NULL
        )""")
    op.execute("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS baseline_drift_enabled boolean NOT NULL DEFAULT true")


def downgrade() -> None:
    op.execute("ALTER TABLE notification_settings DROP COLUMN IF EXISTS baseline_drift_enabled")
    op.execute("DROP TABLE IF EXISTS baseline_drift_state")
