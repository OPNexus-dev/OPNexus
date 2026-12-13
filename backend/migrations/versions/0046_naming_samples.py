"""Name and address sampler (1.44 Phase 2, P2-08): one table of numbers, a row per firewall, kind, key and time.

Purely additive. Only numbers are stored (pool size and use, lease counts, Unbound sums), never a lease. The rows go with their firewall. The
downgrade drops the table (the next sampler round starts a new series).

Revision ID: 0046
Revises: 0045
Create Date: 2026-12-10
"""
from alembic import op

revision = "0046"
down_revision = "0045"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS naming_samples (
            id uuid NOT NULL PRIMARY KEY,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            sampled_at timestamptz NOT NULL,
            kind varchar(16) NOT NULL,
            key varchar(128) NOT NULL,
            size integer,
            used integer,
            value1 bigint,
            value2 bigint
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_naming_samples_host_kind_sampled_at ON naming_samples (host_id, kind, sampled_at)")
    # the alarm, the metrics and the pruning read a time window over all firewalls: they need an index on the time alone
    op.execute("CREATE INDEX IF NOT EXISTS ix_naming_samples_sampled_at ON naming_samples (sampled_at)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS naming_samples")
