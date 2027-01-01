"""Guarded Change alpha r7 (review R6R-01): an alarm id is unique PER FIREWALL, not globally.

With a global unique key, the alarms of a firewall that was deleted (rows kept with host_id NULL) and added again
were dropped as duplicates when the new host re-read the stream - they never blocked again.

Revision ID: 0072
Revises: 0071
Create Date: 2026-12-06
"""
import sqlalchemy as sa
from alembic import op

revision = "0072"
down_revision = "0071"
branch_labels = None
depends_on = None

TABLE = "guarded_change_alerts"
NEW = "uq_guarded_change_alerts_host_fw_alert"


def _uniques(insp):
    return {tuple(u["column_names"]): u["name"] for u in insp.get_unique_constraints(TABLE)}


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    u = _uniques(insp)
    if ("fw_alert_id",) in u:
        op.drop_constraint(u[("fw_alert_id",)], TABLE, type_="unique")
    for ix in insp.get_indexes(TABLE):              # a create_all() bridge may have made it a unique index instead
        if ix.get("unique") and ix.get("column_names") == ["fw_alert_id"]:
            op.drop_index(ix["name"], table_name=TABLE)
    if ("host_id", "fw_alert_id") not in u:
        op.create_unique_constraint(NEW, TABLE, ["host_id", "fw_alert_id"])


def downgrade() -> None:
    op.drop_constraint(NEW, TABLE, type_="unique")
    op.create_unique_constraint("guarded_change_alerts_fw_alert_id_key", TABLE, ["fw_alert_id"])
