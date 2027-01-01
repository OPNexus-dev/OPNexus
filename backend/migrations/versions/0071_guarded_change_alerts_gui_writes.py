"""Guarded Change alpha r6: firewall alarms after an operation (sequenced stream, cursor per firewall) and GUI-gateway
writes in flight.

Revision ID: 0071
Revises: 0070
Create Date: 2026-12-01
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0071"
down_revision = "0070"
branch_labels = None
depends_on = None
UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "guarded_change_alerts" not in tables:      # a legacy install bridged by create_all() already has them
        op.create_table(
            "guarded_change_alerts",
            sa.Column("id", UUID, primary_key=True),
            sa.Column("host_id", UUID, sa.ForeignKey("opnsense_hosts.id", ondelete="SET NULL"), nullable=True),
            sa.Column("host_name", sa.String(120), nullable=False, server_default=""),
            sa.Column("fw_alert_id", sa.String(100), nullable=False, unique=True),
            sa.Column("stream", sa.String(32), nullable=True),
            sa.Column("seq", sa.Integer(), nullable=True),
            sa.Column("op_id", UUID, nullable=True),
            sa.Column("alert", sa.String(80), nullable=False),
            sa.Column("detail", sa.JSON(), nullable=False),
            sa.Column("fw_time", sa.Float(), nullable=True),
            sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("phase", sa.String(20), nullable=False),
            sa.Column("op_state_at_receipt", sa.String(24), nullable=True),
            sa.Column("op_outcome_at_receipt", sa.String(16), nullable=True),
            sa.Column("blocks", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("reason", sa.Text(), nullable=False, server_default=""),
            sa.Column("cleared_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("cleared_by", sa.String(150), nullable=True),
            sa.Column("clear_note", sa.Text(), nullable=True),
            sa.Column("clear_detail", sa.JSON(), nullable=True),
            sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("acknowledged_by", sa.String(150), nullable=True),
            sa.Column("ack_note", sa.Text(), nullable=True),
        )
        op.create_index("ix_guarded_change_alerts_host_id", "guarded_change_alerts", ["host_id"])
        op.create_index("ix_guarded_change_alerts_op_id", "guarded_change_alerts", ["op_id"])
        op.create_index("ix_guarded_change_alerts_host_open", "guarded_change_alerts", ["host_id", "blocks", "cleared_at"])
    if "guarded_change_alert_cursors" not in tables:
        op.create_table(
            "guarded_change_alert_cursors",
            sa.Column("host_id", UUID, sa.ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), primary_key=True),
            sa.Column("stream", sa.String(32), nullable=True),
            sa.Column("last_seq", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("last_ok_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_error", sa.Text(), nullable=True),
        )
    if "guarded_change_gui_writes" not in tables:
        op.create_table(
            "guarded_change_gui_writes",
            sa.Column("id", UUID, primary_key=True),
            sa.Column("host_id", UUID, sa.ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), nullable=False),
            sa.Column("gui_session_id", UUID, nullable=False),
            sa.Column("method", sa.String(10), nullable=False),
            sa.Column("path", sa.String(300), nullable=False),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_guarded_change_gui_writes_host_id", "guarded_change_gui_writes", ["host_id"])


def downgrade() -> None:
    op.drop_table("guarded_change_gui_writes")
    op.drop_table("guarded_change_alert_cursors")
    op.drop_table("guarded_change_alerts")
