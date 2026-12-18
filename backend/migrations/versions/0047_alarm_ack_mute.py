"""Alarms: acknowledge and mute per firewall (1.46, A5).

Four nullable columns on ``notification_problems`` (who acknowledged and when, an optional note, and when a message was held back) and
the new table ``notification_mutes`` (one time-limited mute of the notifications about one firewall, optionally for some alarm types
only). Purely additive; the rows of a mute go with their firewall. The downgrade drops the table and the columns (the acknowledgements
are lost, the next check cycle starts without them).

Revision ID: 0047
Revises: 0046
Create Date: 2026-12-16
"""
from alembic import op

revision = "0047"
down_revision = "0046"
branch_labels = None
depends_on = None

_COLUMNS = [
    ("acknowledged_by", "varchar(150)"),
    ("acknowledged_at", "timestamptz"),
    ("ack_note", "varchar(500)"),
    ("suppressed_at", "timestamptz"),
]


def upgrade() -> None:
    for name, ddl in _COLUMNS:
        op.execute(f"ALTER TABLE notification_problems ADD COLUMN IF NOT EXISTS {name} {ddl}")
    op.execute("""
        CREATE TABLE IF NOT EXISTS notification_mutes (
            id uuid NOT NULL PRIMARY KEY,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            problem_types json NOT NULL,
            until timestamptz NOT NULL,
            reason varchar(300),
            created_by varchar(150) NOT NULL,
            created_at timestamptz NOT NULL
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_notification_mutes_host_id ON notification_mutes (host_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_notification_mutes_until ON notification_mutes (until)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS notification_mutes")
    for name, _ddl in reversed(_COLUMNS):
        op.execute(f"ALTER TABLE notification_problems DROP COLUMN IF EXISTS {name}")
