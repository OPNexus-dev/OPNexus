"""Guarded Change alpha: overdue state and the separation of acknowledgement / verified resolution / unverified release.

Revision ID: 0069
Revises: 0068
Create Date: 2026-12-01
"""
import sqlalchemy as sa
from alembic import op

revision = "0069"
down_revision = "0068"
branch_labels = None
depends_on = None

COLUMNS = [
    ("overdue_since", sa.DateTime(timezone=True)),
    ("resolution", sa.String(24)),
    ("resolved_by", sa.String(150)),
    ("resolved_at", sa.DateTime(timezone=True)),
    ("resolution_note", sa.Text()),
    ("resolution_detail", sa.JSON()),
]


def upgrade() -> None:
    existing = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("guarded_change_operations")}
    for name, type_ in COLUMNS:
        if name not in existing:      # a legacy install bridged by create_all() already has them
            op.add_column("guarded_change_operations", sa.Column(name, type_, nullable=True))


def downgrade() -> None:
    for name, _ in reversed(COLUMNS):
        op.drop_column("guarded_change_operations", name)
