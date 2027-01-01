"""Guarded Change alpha r5: optimistic concurrency for operations and keep operations when a firewall is deleted.

* guarded_change_operations.version (review F1/F11): SQLAlchemy version_id_col; a stale commit raises instead of
  silently overwriting a concurrent user action or engine step.
* guarded_change_operations.host_id: ON DELETE SET NULL, nullable (review F3): the audit trail of a deleted firewall stays.

Revision ID: 0070
Revises: 0069
Create Date: 2026-12-01
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0070"
down_revision = "0069"
branch_labels = None
depends_on = None

TABLE = "guarded_change_operations"


def _fk_name(insp):
    for fk in insp.get_foreign_keys(TABLE):
        if fk.get("referred_table") == "opnsense_hosts" and fk.get("constrained_columns") == ["host_id"]:
            return fk.get("name"), (fk.get("options") or {}).get("ondelete")
    return None, None


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    cols = {c["name"]: c for c in insp.get_columns(TABLE)}
    if "version" not in cols:          # a legacy install bridged by create_all() already has it
        op.add_column(TABLE, sa.Column("version", sa.Integer(), nullable=False, server_default="1"))
    if not cols["host_id"]["nullable"]:
        op.alter_column(TABLE, "host_id", existing_type=postgresql.UUID(as_uuid=True), nullable=True)
    name, ondelete = _fk_name(insp)
    if (ondelete or "").upper() != "SET NULL":
        if name:
            op.drop_constraint(name, TABLE, type_="foreignkey")
        op.create_foreign_key("guarded_change_operations_host_id_fkey", TABLE, "opnsense_hosts", ["host_id"], ["id"],
                              ondelete="SET NULL")


def downgrade() -> None:
    name, _ = _fk_name(sa.inspect(op.get_bind()))
    if name:
        op.drop_constraint(name, TABLE, type_="foreignkey")
    op.execute(f"DELETE FROM {TABLE} WHERE host_id IS NULL")
    op.create_foreign_key("guarded_change_operations_host_id_fkey", TABLE, "opnsense_hosts", ["host_id"], ["id"],
                          ondelete="CASCADE")
    op.alter_column(TABLE, "host_id", existing_type=postgresql.UUID(as_uuid=True), nullable=False)
    op.drop_column(TABLE, "version")
