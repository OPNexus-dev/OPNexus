"""NPTv6 (IPv6 prefix translation) as a central object (1.47, B-6).

Five new tables, the same shape as the 1:1 NAT rule: ``npt_rules`` (the rule with a stable ``config_key``), ``npt_targets`` and ``npt_groups``
(where it goes), ``npt_deployments`` (the last known result per firewall, one row per rule and firewall) and ``npt_revisions`` (the history of
the draft). Purely additive; the rows of a rule go with the rule, the rows of a firewall with the firewall. The downgrade drops the tables (the
central NPT rules are lost, the rules on the firewalls stay).

Revision ID: 0049
Revises: 0048
Create Date: 2026-12-18
"""
from alembic import op

revision = "0049"
down_revision = "0048"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS npt_rules (
            id uuid NOT NULL PRIMARY KEY,
            config_key varchar(64) NOT NULL UNIQUE,
            description varchar(255) NOT NULL,
            interface varchar(64) NOT NULL,
            source_net varchar(64) NOT NULL,
            destination_net varchar(64) NOT NULL,
            trackif varchar(64) NOT NULL,
            enabled boolean NOT NULL,
            log boolean NOT NULL,
            created_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL,
            policy_hierarchy_group_id uuid REFERENCES policy_hierarchy_groups(id) ON DELETE SET NULL
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS npt_targets (
            npt_id uuid NOT NULL REFERENCES npt_rules(id) ON DELETE CASCADE,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            PRIMARY KEY (npt_id, host_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS npt_groups (
            npt_id uuid NOT NULL REFERENCES npt_rules(id) ON DELETE CASCADE,
            group_id uuid NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
            PRIMARY KEY (npt_id, group_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS npt_deployments (
            id uuid NOT NULL PRIMARY KEY,
            npt_id uuid NOT NULL REFERENCES npt_rules(id) ON DELETE CASCADE,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            status varchar(16) NOT NULL,
            message varchar(500),
            opnsense_npt_uuid varchar(64),
            deployed_at timestamptz NOT NULL,
            revert_deadline timestamptz,
            previous_payload json,
            last_payload json,
            CONSTRAINT uq_npt_host UNIQUE (npt_id, host_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS npt_revisions (
            id uuid NOT NULL PRIMARY KEY,
            npt_id uuid NOT NULL REFERENCES npt_rules(id) ON DELETE CASCADE,
            created_at timestamptz NOT NULL,
            note varchar(255) NOT NULL,
            snapshot json NOT NULL
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_npt_revisions_npt_id ON npt_revisions (npt_id)")


def downgrade() -> None:
    for table in ("npt_revisions", "npt_deployments", "npt_groups", "npt_targets", "npt_rules"):
        op.execute(f"DROP TABLE IF EXISTS {table}")
