"""Git export of the backups (1.47, A-11): the one settings row and the state per firewall.

New tables ``git_export_settings`` (one fixed row; the export is OFF by default) and ``git_export_state`` (per firewall: which backup was exported last,
the short id of the last commit, counters, the last error as a short code). They hold no credential and no configuration: the access token, the SSH key
and the salt of the secret marks are files on disk like the other secrets of OPNexus. Purely additive; nothing happens until an administrator switches
the export on. The downgrade drops both tables (the repository on disk stays).

Chained behind 0058 (B-4, fleet jobs); the numbers in between belong to other packages of 1.47 and are put in order when the branches are merged.

Revision ID: 0063
Revises: 0058
Create Date: 2026-12-19
"""
from alembic import op

revision = "0063"
down_revision = "0058"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS git_export_settings (
            id integer NOT NULL PRIMARY KEY,
            enabled boolean NOT NULL DEFAULT false,
            remote_url varchar(300),
            remote_branch varchar(100) NOT NULL DEFAULT 'main',
            auth_kind varchar(12) NOT NULL DEFAULT 'none',
            auth_user varchar(100),
            token_set boolean NOT NULL DEFAULT false,
            ssh_key_set boolean NOT NULL DEFAULT false,
            last_run_at timestamptz,
            last_ok_at timestamptz,
            last_commits integer NOT NULL DEFAULT 0,
            last_error varchar(40),
            push_pending boolean NOT NULL DEFAULT false,
            last_push_at timestamptz,
            last_push_error varchar(40)
        )""")
    op.execute("INSERT INTO git_export_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
    op.execute("""
        CREATE TABLE IF NOT EXISTS git_export_state (
            host_id uuid NOT NULL PRIMARY KEY REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            last_snapshot_id varchar(100),
            last_commit varchar(40),
            last_commit_at timestamptz,
            last_run_at timestamptz,
            last_error varchar(40),
            commits integer NOT NULL DEFAULT 0
        )""")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS git_export_state")
    op.execute("DROP TABLE IF EXISTS git_export_settings")
