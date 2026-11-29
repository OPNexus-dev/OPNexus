"""Eigene Rollen und die Zuordnung von SSO-Gruppen zu Rollen (R29).

Die drei eingebauten Rollen stehen im Code, nicht hier. `admin_users.role` wird für die Schlüssel eigener Rollen verbreitert.
Die drei bisherigen Gruppenfelder der SSO-Einstellung werden Zuordnungszeilen in der alten Rangfolge (admin, operator, read_only);
die alten Spalten bleiben für eine Version stehen und werden nur noch gelesen, solange es keine Zeilen gibt.

Revision ID: 0040
Revises: 0039
Create Date: 2026-11-29
"""
from alembic import op

revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE admin_users ALTER COLUMN role TYPE varchar(40)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS roles (
            key varchar(40) PRIMARY KEY,
            name varchar(80) NOT NULL UNIQUE,
            description varchar(300) NOT NULL,
            permissions json NOT NULL,
            created_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL,
            updated_by varchar(150) NOT NULL
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS oidc_role_mappings (
            id serial PRIMARY KEY,
            position integer NOT NULL,
            "group" varchar(255) NOT NULL,
            role_key varchar(40) NOT NULL
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_oidc_role_mappings_position ON oidc_role_mappings (position)")
    # The old three fields become rows, most privileged first (the order the old code tried them in). Only once.
    op.execute("""
        INSERT INTO oidc_role_mappings (position, "group", role_key)
        SELECT 1, admin_group, 'admin' FROM oidc_settings WHERE coalesce(trim(admin_group), '') <> ''
          AND NOT EXISTS (SELECT 1 FROM oidc_role_mappings)
        UNION ALL
        SELECT 2, operator_group, 'operator' FROM oidc_settings WHERE coalesce(trim(operator_group), '') <> ''
          AND NOT EXISTS (SELECT 1 FROM oidc_role_mappings)
        UNION ALL
        SELECT 3, read_only_group, 'read_only' FROM oidc_settings WHERE coalesce(trim(read_only_group), '') <> ''
          AND NOT EXISTS (SELECT 1 FROM oidc_role_mappings)""")


def downgrade() -> None:
    # Eigene Rollen gibt es in der Vorversion nicht: wer eine benutzt, bleibt ohne Rolle zurück.
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM admin_users WHERE role NOT IN ('admin', 'operator', 'read_only')) THEN
                RAISE EXCEPTION 'Eigene Rollen sind noch Konten zugeordnet: zuerst die Konten umstellen';
            END IF;
        END $$""")
    op.execute("DROP TABLE IF EXISTS oidc_role_mappings")
    op.execute("DROP TABLE IF EXISTS roles")
    op.execute("ALTER TABLE admin_users ALTER COLUMN role TYPE varchar(20)")
