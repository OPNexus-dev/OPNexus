"""Regel-Lebenszyklus (R22): Besitzer, Ticket, Prüfdatum und Ablauf je zentraler Regel in einer eigenen Tabelle.

Die Daten gehören weder an die Firewall noch in den Vorschau-Hash oder in Revisionen: deshalb eine eigene Tabelle (1:1 zu
firewall_rules, fällt mit der Regel weg) und keine Spalten an der Regel. Dazu die Schalter in governance_settings (Funktion
aus, Standard) und notification_settings.

Revision ID: 0042
Revises: 0040
Create Date: 2026-12-05
"""
from alembic import op

revision = "0042"
down_revision = "0041"      # follows the approvals migration (R18)
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS rule_lifecycle (
            rule_id uuid PRIMARY KEY REFERENCES firewall_rules(id) ON DELETE CASCADE,
            owner varchar(150),
            ticket varchar(100),
            review_on date,
            reviewed_at timestamptz,
            reviewed_by varchar(150),
            expires_at timestamptz,
            auto_disable boolean NOT NULL DEFAULT false,
            expiry_state varchar(16) NOT NULL DEFAULT 'none',
            expiry_since timestamptz,
            expiry_attempts integer NOT NULL DEFAULT 0,
            expiry_next_try timestamptz,
            expiry_detail json,
            updated_at timestamptz NOT NULL,
            updated_by varchar(150) NOT NULL
        )""")
    op.execute("ALTER TABLE governance_settings ADD COLUMN IF NOT EXISTS rule_lifecycle_enabled boolean NOT NULL DEFAULT false")
    op.execute("ALTER TABLE governance_settings ADD COLUMN IF NOT EXISTS rule_lifecycle_enabled_at timestamptz")
    op.execute("ALTER TABLE governance_settings ADD COLUMN IF NOT EXISTS rule_review_interval_days integer NOT NULL DEFAULT 365")
    op.execute("ALTER TABLE governance_settings ADD COLUMN IF NOT EXISTS rule_review_warn_days integer NOT NULL DEFAULT 14")
    op.execute("ALTER TABLE governance_settings ADD COLUMN IF NOT EXISTS rule_expiry_warn_days integer NOT NULL DEFAULT 7")
    op.execute("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS rule_lifecycle_enabled boolean NOT NULL DEFAULT true")


def downgrade() -> None:
    op.execute("ALTER TABLE notification_settings DROP COLUMN IF EXISTS rule_lifecycle_enabled")
    for column in ("rule_expiry_warn_days", "rule_review_warn_days", "rule_review_interval_days", "rule_lifecycle_enabled_at", "rule_lifecycle_enabled"):
        op.execute(f"ALTER TABLE governance_settings DROP COLUMN IF EXISTS {column}")
    op.execute("DROP TABLE IF EXISTS rule_lifecycle")
