"""The hand-made deviation of a rolled-out firewall account or group (1.47, U1).

``fw_account_deployments`` and ``fw_group_deployments`` get ``drift_fields`` (the names of the fields that somebody changed by hand on the firewall after OPNexus rolled the
object out, as the last reading of the firewall found them) and ``drift_checked_at`` (when that reading was). The list, the rollout tab and the comparison page all
show this one answer. Purely additive and nullable (every existing row has none until the firewall is read again); the downgrade drops the two columns.

Revision ID: 0066
Revises: 0065
Create Date: 2026-12-20
"""
from alembic import op

revision = "0066"
down_revision = "0065"
branch_labels = None
depends_on = None

TABLES = ("fw_account_deployments", "fw_group_deployments")


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS drift_fields json")
        op.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS drift_checked_at timestamp with time zone")


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"ALTER TABLE {table} DROP COLUMN IF EXISTS drift_checked_at")
        op.execute(f"ALTER TABLE {table} DROP COLUMN IF EXISTS drift_fields")
