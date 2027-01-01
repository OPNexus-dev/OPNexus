"""Guarded Change B5.5: a rollout is "sequential" (one firewall after the other, as before) or "linked" (all firewalls in one
window, confirmed together or rolled back together - e.g. a CARP VIP on both nodes of a cluster).

Revision ID: 0073
Revises: 0072
Create Date: 2026-12-08
"""
import sqlalchemy as sa
from alembic import op

revision = "0073"
down_revision = "0072"
branch_labels = None
depends_on = None


def upgrade() -> None:
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("guarded_change_rollouts")}
    if "mode" not in cols:                       # a create_all() bridge may have made it already
        op.add_column("guarded_change_rollouts", sa.Column("mode", sa.String(16), nullable=False, server_default="sequential"))


def downgrade() -> None:
    op.drop_column("guarded_change_rollouts", "mode")
