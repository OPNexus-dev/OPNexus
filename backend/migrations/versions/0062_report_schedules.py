"""Scheduled reports by e-mail (1.47, A-8): the table of schedules and the alarm switch for a report that was not sent.

New table ``report_schedules`` (kind, cadence, hour in UTC, recipients, language, optional device group without a foreign key, the planning account, the next slot and
the outcome of the last send: codes and counts only). New column ``notification_settings.report_problems_enabled`` (default on, also for the existing row). Purely
additive; nothing is sent until somebody plans a report. The downgrade drops the table and the column.

Revision ID: 0062
Revises: 0063
Create Date: 2026-12-19
"""
from alembic import op

revision = "0062"
down_revision = "0063"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS report_schedules (
            id uuid NOT NULL PRIMARY KEY,
            name varchar(120) NOT NULL,
            kind varchar(24) NOT NULL,
            cadence varchar(8) NOT NULL,
            weekday smallint,
            day_of_month smallint,
            hour_utc smallint NOT NULL DEFAULT 6,
            recipients json NOT NULL,
            language varchar(2) NOT NULL DEFAULT 'en',
            group_id uuid,
            enabled boolean NOT NULL DEFAULT true,
            planned_by varchar(150) NOT NULL,
            created_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL,
            next_run_at timestamptz NOT NULL,
            last_run_at timestamptz,
            last_status varchar(12),
            last_detail json
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_report_schedules_enabled_next ON report_schedules (enabled, next_run_at)")
    op.execute("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS report_problems_enabled boolean NOT NULL DEFAULT true")


def downgrade() -> None:
    op.execute("ALTER TABLE notification_settings DROP COLUMN IF EXISTS report_problems_enabled")
    op.execute("DROP TABLE IF EXISTS report_schedules")
