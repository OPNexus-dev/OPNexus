"""Drift state of the HA cluster comparison (1.44 Phase 2, P2-02): when a difference was first seen in its current state, and whether the
row was once the same on every node (Q7-04/S-1, H-1).

Purely additive and small: only rows that are compared in a sync category or currently differ are kept; the check removes every row the
last run did not see again. The downgrade drops the table (the next run builds the state again; until then a delete on the sync source
shows as "missing" for one cycle, as before 1.44 Phase 2).

Revision ID: 0045
Revises: 0044
Create Date: 2026-12-09
"""
from alembic import op

revision = "0045"
down_revision = "0044"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS network_drift_seen (
            cluster_name varchar(128) NOT NULL,
            category varchar(32) NOT NULL,
            key varchar(512) NOT NULL,
            status varchar(16) NOT NULL,
            since timestamptz NOT NULL,
            all_equal_seen_at timestamptz,
            PRIMARY KEY (cluster_name, category, key)
        )""")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS network_drift_seen")
