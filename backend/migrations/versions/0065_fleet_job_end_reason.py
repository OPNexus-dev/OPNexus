"""Why a fleet job ended (1.47, B-3b; found in the live test of the settings roll-outs).

``fleet_jobs.end_reason``: a person who cancelled a job, a wave that a person took back and a wave that nobody confirmed in time all ended as ``cancelled``, so the list
could not tell them apart. The new nullable column says which it was (``cancelled``, ``reverted``, ``expired``; empty for a job that is not over or ended another
way). Purely additive; the downgrade drops the column and keeps the jobs.

Revision ID: 0065
Revises: 0064
Create Date: 2026-12-19
"""
from alembic import op

revision = "0065"
down_revision = "0064"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE fleet_jobs ADD COLUMN IF NOT EXISTS end_reason varchar(24)")


def downgrade() -> None:
    op.execute("ALTER TABLE fleet_jobs DROP COLUMN IF EXISTS end_reason")
