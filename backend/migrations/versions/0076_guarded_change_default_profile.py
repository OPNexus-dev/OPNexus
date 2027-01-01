"""Guarded Change: one test profile per firewall can be its default - the one "Deploy guarded" on the rules page uses.
The firewalls that have exactly one profile get it as their default.

Revision ID: 0076
Revises: 0075
Create Date: 2026-12-09
"""
import sqlalchemy as sa
from alembic import op

revision = "0076"
down_revision = "0075"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    cols = {c["name"] for c in sa.inspect(conn).get_columns("guarded_change_profiles")}
    if "is_default" not in cols:          # a create_all() bridge may have made it already
        op.add_column("guarded_change_profiles", sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()))
    conn.execute(sa.text(
        "UPDATE guarded_change_profiles SET is_default = true WHERE host_id IN "
        "(SELECT host_id FROM guarded_change_profiles GROUP BY host_id HAVING count(*) = 1)"))


def downgrade() -> None:
    op.drop_column("guarded_change_profiles", "is_default")
