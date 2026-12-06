"""Freigabe-Workflow (Vier-Augen) für Änderungen an Firewalls (R18).

Einstellungen (eine Zeile, Standard aus), Liste der pflichtigen Firewalls, Anträge mit ihren Einträgen und ein Schalter für die
Benachrichtigung. Mit der Standardeinstellung ändert sich im Verhalten von OPNexus nichts.

Revision ID: 0041
Revises: 0040
Create Date: 2026-12-04
"""
from alembic import op

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS approval_settings (
            id integer PRIMARY KEY,
            mode varchar(16) NOT NULL DEFAULT 'off',
            applies_to varchar(16) NOT NULL DEFAULT 'everyone',
            allow_self_approval boolean NOT NULL DEFAULT false,
            expiry_hours integer NOT NULL DEFAULT 72,
            updated_at timestamptz,
            updated_by varchar(150) NOT NULL DEFAULT ''
        )""")
    op.execute("INSERT INTO approval_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
    op.execute("""
        CREATE TABLE IF NOT EXISTS approval_hosts (
            host_id uuid PRIMARY KEY REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            created_at timestamptz NOT NULL,
            created_by varchar(150) NOT NULL DEFAULT ''
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS approval_requests (
            id uuid PRIMARY KEY,
            status varchar(16) NOT NULL,
            route_key varchar(80) NOT NULL,
            call_method varchar(8) NOT NULL,
            call_path varchar(255) NOT NULL,
            call_query json NOT NULL,
            call_body json,
            host_ids json NOT NULL,
            summary json NOT NULL,
            preview json NOT NULL,
            comment text NOT NULL,
            requested_by_id uuid REFERENCES admin_users(id) ON DELETE SET NULL,
            requested_by_name varchar(150) NOT NULL,
            requested_via_token_id uuid,
            requested_at timestamptz NOT NULL,
            expires_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL,
            decided_by_id uuid,
            decided_by_name varchar(150),
            decided_at timestamptz,
            decision_comment text,
            self_approved boolean NOT NULL DEFAULT false,
            close_reason varchar(32),
            nonce_hash varchar(64),
            result json NOT NULL,
            correlation_id varchar(36) NOT NULL
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_approval_requests_status ON approval_requests (status)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS approval_items (
            id uuid PRIMARY KEY,
            request_id uuid NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
            position integer NOT NULL,
            object_kind varchar(32) NOT NULL,
            object_id varchar(64),
            action varchar(16) NOT NULL,
            host_id uuid,
            fingerprint varchar(64) NOT NULL,
            active boolean NOT NULL DEFAULT true
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_approval_items_request ON approval_items (request_id)")
    # One open request per object and action. Empty object or firewall counts as equal (NULLS NOT DISTINCT, PostgreSQL 15+).
    op.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_approval_items_active
        ON approval_items (object_kind, object_id, action, host_id) NULLS NOT DISTINCT WHERE active""")
    op.execute("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS approval_requests_enabled boolean NOT NULL DEFAULT true")


def downgrade() -> None:
    # Anträge gibt es in der Vorversion nicht: wer noch welche hat, verliert sie, also nur ohne Anträge zurück.
    op.execute("""
        DO $$ BEGIN
            IF to_regclass('approval_requests') IS NOT NULL AND EXISTS (SELECT 1 FROM approval_requests) THEN
                RAISE EXCEPTION 'Es gibt noch Freigabe-Anträge: zuerst ablehnen oder zurückziehen und die Anträge löschen';
            END IF;
        END $$""")
    op.execute("ALTER TABLE notification_settings DROP COLUMN IF EXISTS approval_requests_enabled")
    op.execute("DROP TABLE IF EXISTS approval_items")
    op.execute("DROP TABLE IF EXISTS approval_requests")
    op.execute("DROP TABLE IF EXISTS approval_hosts")
    op.execute("DROP TABLE IF EXISTS approval_settings")
