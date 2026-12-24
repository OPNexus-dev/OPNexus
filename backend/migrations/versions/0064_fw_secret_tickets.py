"""Tickets for the secret actions of firewall accounts under the four-eyes duty (1.47, B-2c).

One new table, ``fw_secret_tickets``: the permission of one person to run one secret action (password, OTP seed, API key) of one account on chosen firewalls, valid for
an hour, used up once. **It holds no secret** (a test goes through the metadata). Purely additive; a ticket goes with its account and with its owner. The downgrade
drops the table (open tickets are lost: the person asks again).

Revision ID: 0064
Revises: 0059
Create Date: 2026-12-19
"""
from alembic import op

revision = "0064"
down_revision = "0059"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS fw_secret_tickets (
            id uuid NOT NULL PRIMARY KEY,
            account_id uuid NOT NULL REFERENCES fw_accounts(id) ON DELETE CASCADE,
            action varchar(16) NOT NULL,
            host_ids json NOT NULL,
            owner_id uuid NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
            approval_id uuid REFERENCES approval_requests(id) ON DELETE SET NULL,
            created_at timestamptz NOT NULL,
            expires_at timestamptz NOT NULL,
            used_at timestamptz
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_fw_secret_tickets_owner_account ON fw_secret_tickets (owner_id, account_id)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS fw_secret_tickets")
