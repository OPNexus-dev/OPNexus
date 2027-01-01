"""GeoIP, URL and URL-table aliases (1.48, N1): the two settings they have besides their content.

Revision ID: 0079
Revises: 0078
Create Date: 2026-12-27
"""
from alembic import op

revision = "0079"
down_revision = "0078"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # IF NOT EXISTS: the bridge for installations from before Alembic runs create_all() with the current models first.
    op.execute("ALTER TABLE firewall_aliases ADD COLUMN IF NOT EXISTS proto VARCHAR(16) NOT NULL DEFAULT ''")
    op.execute("ALTER TABLE firewall_aliases ADD COLUMN IF NOT EXISTS update_days FLOAT")


def downgrade() -> None:
    op.drop_column("firewall_aliases", "update_days")
    op.drop_column("firewall_aliases", "proto")
