"""Guarded Change gets its own rights: guarded_change.read (read), guarded_change.write (prepare: profiles, previews, checks) and
guarded_change.operate (deploy: run, abort, acknowledge, resolve). Until now its routes asked for policy.read / policy.write /
policy.deploy, so a custom role keeps exactly what it could do: it gets guarded_change.read where it holds policy.read,
guarded_change.write where it holds policy.write and guarded_change.operate where it holds policy.deploy. The built-in roles get
them from the code (their tier). Downgrade takes the three names out again.

Revision ID: 0075
Revises: 0074
Create Date: 2026-12-09
"""
import json

import sqlalchemy as sa
from alembic import op

revision = "0075"
down_revision = "0074"
branch_labels = None
depends_on = None

MAP = {"policy.read": "guarded_change.read", "policy.write": "guarded_change.write", "policy.deploy": "guarded_change.operate"}


def _rows(conn):
    if "roles" not in sa.inspect(conn).get_table_names():
        return []
    return conn.execute(sa.text("SELECT key, permissions FROM roles")).fetchall()


def _set(conn, key, perms):
    conn.execute(sa.text("UPDATE roles SET permissions = :p WHERE key = :k"), {"p": json.dumps(perms), "k": key})


def _load(value):
    return list(value) if isinstance(value, list) else list(json.loads(value or "[]"))


def granted(perms: list) -> list:
    """The role's permissions with the Guarded Change rights its policy rights imply (order kept, nothing twice)."""
    return perms + [MAP[p] for p in perms if p in MAP and MAP[p] not in perms]


def upgrade() -> None:
    conn = op.get_bind()
    for key, value in _rows(conn):
        perms = _load(value)
        new = granted(perms)
        if new != perms:
            _set(conn, key, new)


def downgrade() -> None:
    conn = op.get_bind()
    for key, value in _rows(conn):
        perms = _load(value)
        keep = [p for p in perms if not p.startswith("guarded_change.")]
        if keep != perms:
            _set(conn, key, keep)
