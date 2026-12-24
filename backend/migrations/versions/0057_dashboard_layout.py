"""Customizable dashboard (1.47, A-15): the own layout of an account and the defaults of the administrators.

New column ``user_preferences.dashboard_layout`` (JSON, NULL = never customized: the account follows the default of its role, the default for
everybody or the factory layout) and the new table ``dashboard_layout_defaults`` (one row per scope, ``global`` or ``role:<key>``; no foreign key,
the built-in roles have no row in ``roles``). Purely additive; nothing changes for an account until somebody saves a layout. The downgrade drops
the column and the table (everybody sees the factory layout again).

Chained behind 0056 (A-4, baseline drift); 0055 (B-8) lies before it.

Revision ID: 0057
Revises: 0056
Create Date: 2026-12-19
"""
from alembic import op

revision = "0057"
down_revision = "0056"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE user_preferences ADD COLUMN IF NOT EXISTS dashboard_layout json")
    op.execute("""
        CREATE TABLE IF NOT EXISTS dashboard_layout_defaults (
            scope varchar(48) NOT NULL PRIMARY KEY,
            layout json NOT NULL,
            updated_at timestamptz NOT NULL,
            updated_by varchar(150) NOT NULL
        )""")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS dashboard_layout_defaults")
    op.execute("ALTER TABLE user_preferences DROP COLUMN IF EXISTS dashboard_layout")
