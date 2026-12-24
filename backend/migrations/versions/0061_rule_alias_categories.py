"""Categories on central rules and aliases (1.47, B-1b).

Two association tables, ``rule_categories`` and ``alias_categories`` (one row per object and category; the rows go with the rule or alias, a category that
is still assigned cannot be deleted: RESTRICT), and the switch ``categories_managed`` on ``firewall_rules`` and ``firewall_aliases`` (default false). While it is
false OPNexus never sends the field ``categories`` to a firewall, so categories set by hand there stay as they are and the payload of every existing rule and
alias does not change. Purely additive; the downgrade drops the tables and the columns (the labels on the firewalls stay).

Revision ID: 0061
Revises: 0062
Create Date: 2026-12-19
"""
from alembic import op

revision = "0061"
down_revision = "0062"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS rule_categories (
            rule_id uuid NOT NULL REFERENCES firewall_rules(id) ON DELETE CASCADE,
            category_id uuid NOT NULL REFERENCES firewall_categories(id) ON DELETE RESTRICT,
            PRIMARY KEY (rule_id, category_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS alias_categories (
            alias_id uuid NOT NULL REFERENCES firewall_aliases(id) ON DELETE CASCADE,
            category_id uuid NOT NULL REFERENCES firewall_categories(id) ON DELETE RESTRICT,
            PRIMARY KEY (alias_id, category_id)
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_rule_categories_category_id ON rule_categories (category_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_alias_categories_category_id ON alias_categories (category_id)")
    op.execute("ALTER TABLE firewall_rules ADD COLUMN IF NOT EXISTS categories_managed boolean NOT NULL DEFAULT false")
    op.execute("ALTER TABLE firewall_aliases ADD COLUMN IF NOT EXISTS categories_managed boolean NOT NULL DEFAULT false")


def downgrade() -> None:
    op.execute("ALTER TABLE firewall_aliases DROP COLUMN IF EXISTS categories_managed")
    op.execute("ALTER TABLE firewall_rules DROP COLUMN IF EXISTS categories_managed")
    op.execute("DROP TABLE IF EXISTS alias_categories")
    op.execute("DROP TABLE IF EXISTS rule_categories")
