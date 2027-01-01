"""The sequence that says whether anybody else acted between a deploy's first reading and its write (1.48).

``firewall_write_epoch`` advances on every acquisition of the write lock and around every request that may change a firewall
(``app/services/write_lock.py``). A deploy that sees only its own steps does not read its firewalls a second time for the
management-path check. It holds no data; dropping it loses nothing.

Revision ID: 0067
Revises: 0066
Create Date: 2026-12-26
"""
from alembic import op

revision = "0067"
down_revision = "0066"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE SEQUENCE IF NOT EXISTS firewall_write_epoch")


def downgrade() -> None:
    op.execute("DROP SEQUENCE IF EXISTS firewall_write_epoch")
