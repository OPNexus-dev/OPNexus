"""Guarded Change alpha (lab only): profiles, operations (with the per-firewall write lock) and rollouts.

Revision ID: 0068
Revises: 0067
Create Date: 2026-12-01
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0068"
down_revision = "0067"
branch_labels = None
depends_on = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)


def _has(table: str) -> bool:
    # a legacy install bridged by app/migrate.py already got every table from create_all(): only create what is missing
    return sa.inspect(op.get_bind()).has_table(table)


def upgrade() -> None:
    if not _has("guarded_change_profiles"):
        _profiles()
    if not _has("guarded_change_rollouts"):
        _rollouts()
    if not _has("guarded_change_operations"):
        _operations()


def _profiles() -> None:
    op.create_table(
        "guarded_change_profiles",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("host_id", UUID, sa.ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_iface", sa.String(32), nullable=False),
        sa.Column("test_ip", sa.String(45), nullable=False),
        sa.Column("probes", sa.JSON(), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(150), nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("updated_at", TS, nullable=False),
    )
    op.create_index("ix_guarded_change_profiles_host_id", "guarded_change_profiles", ["host_id"])


def _rollouts() -> None:
    op.create_table(
        "guarded_change_rollouts",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("steps", sa.JSON(), nullable=False),
        sa.Column("current", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("stop_reason", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(150), nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("finished_at", TS, nullable=True),
    )


def _operations() -> None:
    op.create_table(
        "guarded_change_operations",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("request_key", sa.String(80), nullable=True, unique=True),
        sa.Column("host_id", UUID, sa.ForeignKey("opnsense_hosts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("host_name", sa.String(120), nullable=False),
        sa.Column("profile_id", UUID, nullable=True),
        sa.Column("profile", sa.JSON(), nullable=False),
        sa.Column("change", sa.JSON(), nullable=False),
        sa.Column("rollout_id", UUID, nullable=True),
        sa.Column("rollout_step", sa.Integer(), nullable=True),
        sa.Column("state", sa.String(24), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=True),
        sa.Column("change_state", sa.String(24), nullable=False),
        sa.Column("intended_outcome", sa.String(16), nullable=True),
        sa.Column("resume_state", sa.String(24), nullable=True),
        sa.Column("holds_lock", sa.Boolean(), nullable=False),
        sa.Column("fw_state", sa.String(24), nullable=True),
        sa.Column("fw_status", sa.JSON(), nullable=True),
        sa.Column("capability", sa.JSON(), nullable=True),
        sa.Column("preflight", sa.JSON(), nullable=True),
        sa.Column("pretest", sa.JSON(), nullable=True),
        sa.Column("posttest", sa.JSON(), nullable=True),
        sa.Column("probe_job", sa.String(16), nullable=True),
        sa.Column("retests", sa.Integer(), nullable=False),
        sa.Column("deadline_at", TS, nullable=True),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("events", sa.JSON(), nullable=False),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("lease_owner", sa.String(64), nullable=True),
        sa.Column("lease_until", TS, nullable=True),
        sa.Column("unreachable_since", TS, nullable=True),
        sa.Column("created_by", sa.String(150), nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("updated_at", TS, nullable=False),
        sa.Column("finished_at", TS, nullable=True),
        sa.Column("acknowledged_by", sa.String(150), nullable=True),
        sa.Column("acknowledged_at", TS, nullable=True),
        sa.Column("ack_note", sa.Text(), nullable=True),
    )
    op.create_index("ix_guarded_change_operations_host_id", "guarded_change_operations", ["host_id"])
    op.create_index("ix_guarded_change_operations_rollout_id", "guarded_change_operations", ["rollout_id"])
    op.create_index("ix_guarded_change_operations_state", "guarded_change_operations", ["state"])
    op.create_index("uq_guarded_change_lock_per_host", "guarded_change_operations", ["host_id"], unique=True,
                    postgresql_where=sa.text("holds_lock"))


def downgrade() -> None:
    op.drop_table("guarded_change_operations")
    op.drop_table("guarded_change_rollouts")
    op.drop_table("guarded_change_profiles")
