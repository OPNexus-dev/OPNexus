"""Network inventory cache (1.44, WP-12a): one table, one row per firewall and area ("dns" in 1.44).

Purely additive; the downgrade drops the table (it only holds a cache that the next refresh fills again).

Revision ID: 0044
Revises: 0043
Create Date: 2026-12-09
"""
from alembic import op

revision = "0044"
down_revision = "0043"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS network_inventory (
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            area varchar(16) NOT NULL,
            data json NOT NULL,
            fetched_at timestamptz,
            error varchar(64),
            PRIMARY KEY (host_id, area)
        )""")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS network_inventory")
