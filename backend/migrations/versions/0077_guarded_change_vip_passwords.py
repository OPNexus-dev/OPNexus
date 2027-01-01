"""Guarded Change (review M5): remove CARP passwords that older builds left in ended operations and rollouts.

Open operations and running rollouts are left alone: they may still have to send the password to a firewall; the engine
removes it from the row when the guard is armed or the operation ends.

Revision ID: 0077
Revises: 0076
"""
import json

import sqlalchemy as sa
from alembic import op

revision = "0077"
down_revision = "0076"
branch_labels = None
depends_on = None


def scrub(change):
    """The change with every CARP password replaced by "<set>" (also inside a change set)."""
    if not isinstance(change, dict):
        return change
    out = dict(change)
    if isinstance(out.get("vip"), dict) and "password" in out["vip"]:
        out["vip"] = {**out["vip"], "password": "<set>"}
    if isinstance(out.get("parts"), list):
        out["parts"] = [scrub(p) for p in out["parts"]]
    return out


def upgrade() -> None:
    conn = op.get_bind()
    for table, column, where, clean in (
            ("guarded_change_operations", "change", "state = 'done'", scrub),
            ("guarded_change_rollouts", "steps", "status <> 'running'",
             lambda steps: [{**s, "change": scrub(s.get("change"))} if isinstance(s, dict) else s for s in steps or []])):
        rows = conn.execute(sa.text(f"SELECT id, {column} FROM {table} WHERE {where} AND CAST({column} AS text) "
                                    "LIKE '%password%'")).fetchall()
        for row_id, value in rows:
            value = json.loads(value) if isinstance(value, str) else value
            conn.execute(sa.text(f"UPDATE {table} SET {column} = CAST(:v AS json) WHERE id = :i"),
                         {"v": json.dumps(clean(value)), "i": row_id})


def downgrade() -> None:
    pass                                   # removed passwords do not come back
