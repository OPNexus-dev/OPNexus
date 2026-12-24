"""Firewall categories as a central object (1.47, B-1a).

Five new tables, the same shape as the alias: ``firewall_categories`` (name and colour; the name is unique, also without regard to case, because
two categories that differ only in case would confuse on the firewall), ``category_targets`` and ``category_groups`` (where it goes),
``category_deployments`` (the last known result per firewall, one row per category and firewall, with the firewall's own UUID and whether OPNexus
created it there) and ``category_revisions`` (the history of the draft). Purely additive; the rows of a category go with the category, the rows of a
firewall with the firewall. The downgrade drops the tables (the central categories are lost, the categories on the firewalls stay).

Revision ID: 0050
Revises: 0049
Create Date: 2026-12-19
"""
from alembic import op

revision = "0050"
down_revision = "0049"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS firewall_categories (
            id uuid NOT NULL PRIMARY KEY,
            name varchar(64) NOT NULL UNIQUE,
            color varchar(6) NOT NULL,
            created_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL
        )""")
    op.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_firewall_categories_name_lower ON firewall_categories (lower(name))")
    op.execute("""
        CREATE TABLE IF NOT EXISTS category_targets (
            category_id uuid NOT NULL REFERENCES firewall_categories(id) ON DELETE CASCADE,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            PRIMARY KEY (category_id, host_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS category_groups (
            category_id uuid NOT NULL REFERENCES firewall_categories(id) ON DELETE CASCADE,
            group_id uuid NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
            PRIMARY KEY (category_id, group_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS category_deployments (
            id uuid NOT NULL PRIMARY KEY,
            category_id uuid NOT NULL REFERENCES firewall_categories(id) ON DELETE CASCADE,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            status varchar(16) NOT NULL,
            message varchar(500),
            opnsense_category_uuid varchar(64),
            created_by_opnexus boolean NOT NULL DEFAULT false,
            deployed_at timestamptz NOT NULL,
            revert_deadline timestamptz,
            previous_payload json,
            last_payload json,
            CONSTRAINT uq_category_host UNIQUE (category_id, host_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS category_revisions (
            id uuid NOT NULL PRIMARY KEY,
            category_id uuid NOT NULL REFERENCES firewall_categories(id) ON DELETE CASCADE,
            created_at timestamptz NOT NULL,
            note varchar(255) NOT NULL,
            snapshot json NOT NULL
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_category_revisions_category_id ON category_revisions (category_id)")


def downgrade() -> None:
    for table in ("category_revisions", "category_deployments", "category_groups", "category_targets", "firewall_categories"):
        op.execute(f"DROP TABLE IF EXISTS {table}")
