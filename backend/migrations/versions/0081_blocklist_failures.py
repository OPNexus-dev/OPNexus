"""Block list expiry (1.48 review F1): failures per firewall instead of one pause for all.

Revision ID: 0081
Revises: 0080
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0081"
down_revision = "0080"
branch_labels = None
depends_on = None


def _columns() -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("blocklist_settings")}


def upgrade() -> None:
    # The bridge for installations from before Alembic runs create_all() with the current models first: the column may be there.
    columns = _columns()
    if "failures" not in columns:
        op.add_column("blocklist_settings", sa.Column("failures", postgresql.JSONB(), server_default="{}", nullable=False))
    if "retry_after" in columns:
        op.drop_column("blocklist_settings", "retry_after")


def downgrade() -> None:
    op.add_column("blocklist_settings", sa.Column("retry_after", sa.DateTime(timezone=True), nullable=True))
    op.drop_column("blocklist_settings", "failures")
