"""Block list (1.48, N2): its settings row and entries.

Revision ID: 0080
Revises: 0079
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0080"
down_revision = "0079"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The bridge for installations from before Alembic runs create_all() with the current models first: the tables may be there.
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("blocklist_settings"):
        _create_settings()
    if not inspector.has_table("blocklist_entries"):
        _create_entries()


def _create_settings() -> None:
    op.create_table(
        "blocklist_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("alias_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("firewall_aliases.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("rule4_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("firewall_rules.id", ondelete="SET NULL"), nullable=True),
        sa.Column("rule6_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("firewall_rules.id", ondelete="SET NULL"), nullable=True),
        sa.Column("expired", postgresql.JSONB(), server_default="[]", nullable=False),
        sa.Column("retry_after", sa.DateTime(timezone=True), nullable=True),
    )


def _create_entries() -> None:
    op.create_table(
        "blocklist_entries",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("address", sa.String(64), nullable=False, unique=True),
        sa.Column("reason", sa.String(255), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("blocklist_entries")
    op.drop_table("blocklist_settings")
