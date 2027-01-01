"""Guarded Change: the switch for the experimental change types (virtual IPs/CARP, linked rollouts, gateway, VLAN network,
interface address, WireGuard peer). Default off.

Revision ID: 0078
Revises: 0077
"""
import sqlalchemy as sa
from alembic import op

revision = "0078"
down_revision = "0077"
branch_labels = None
depends_on = None


def upgrade() -> None:
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("governance_settings")}
    if "guarded_change_experimental_enabled" not in cols:          # a create_all() bridge may have made it already
        op.add_column("governance_settings", sa.Column("guarded_change_experimental_enabled", sa.Boolean(), nullable=False,
                                                       server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("governance_settings", "guarded_change_experimental_enabled")
