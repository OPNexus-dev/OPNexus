"""Guarded Change: the switch that decides whether the web interface shows Guarded Change (menu entry, guarded deploy on the
rules page, the line on the host pages). Default off, like the blueprints: without the plugin there is nothing to see.
Running operations, locks and alarms work whatever the switch says.

Revision ID: 0074
Revises: 0073
Create Date: 2026-12-09
"""
import sqlalchemy as sa
from alembic import op

revision = "0074"
down_revision = "0073"
branch_labels = None
depends_on = None


def upgrade() -> None:
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("governance_settings")}
    if "guarded_change_enabled" not in cols:          # a create_all() bridge may have made it already
        op.add_column("governance_settings", sa.Column("guarded_change_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("governance_settings", "guarded_change_enabled")
