"""Four-eyes duty by kind of change (1.47, Q-1): the areas that are NOT under the duty.

One new column on the single row of ``approval_settings``: ``exempt_areas``, a JSON list of area keys (policy, vpn, certificates, network,
accounts, system, plugins, ids). The default is the EMPTY list, which means "every area is under the duty": a system that had "all" or
"selected" before the update requires an approval for exactly the routes it required one for before, and an area a later release adds is
under the duty at once (the list names what is taken OUT, never what is let in). Purely additive; the downgrade drops the column, which
puts every area back under the duty (stricter, never weaker).

Revision ID: 0054
Revises: 0050
Create Date: 2026-12-19
"""
from alembic import op

revision = "0054"
down_revision = "0050"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE approval_settings ADD COLUMN IF NOT EXISTS exempt_areas json NOT NULL DEFAULT '[]'::json")


def downgrade() -> None:
    op.execute("ALTER TABLE approval_settings DROP COLUMN IF EXISTS exempt_areas")
