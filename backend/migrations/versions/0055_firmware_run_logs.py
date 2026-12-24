"""Log of the firmware updates OPNexus started (1.47, B-8).

New table ``firmware_run_logs``: one row per update or major upgrade that OPNexus started on a firewall, with the (redacted, size-limited) copy
of the firmware log. Purely additive; the rows go with their firewall. The downgrade drops the table (the stored logs are lost).

Chained behind 0054 (Q-1).

Revision ID: 0055
Revises: 0054
Create Date: 2026-12-19
"""
from alembic import op

revision = "0055"
down_revision = "0054"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS firmware_run_logs (
            id uuid NOT NULL PRIMARY KEY,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            host_name varchar(120) NOT NULL,
            operation_id uuid,
            action varchar(20) NOT NULL,
            actor varchar(150) NOT NULL,
            started_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL,
            finished_at timestamptz,
            outcome varchar(20) NOT NULL,
            version_before varchar(64),
            log_text text NOT NULL,
            log_chars integer NOT NULL,
            truncated boolean NOT NULL,
            redactions integer NOT NULL,
            seen_busy boolean NOT NULL,
            raw_sha varchar(64),
            unreachable_since timestamptz
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_firmware_run_logs_host_id ON firmware_run_logs (host_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_firmware_run_logs_started_at ON firmware_run_logs (started_at)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_firmware_run_logs_finished_at ON firmware_run_logs (finished_at)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS firmware_run_logs")
