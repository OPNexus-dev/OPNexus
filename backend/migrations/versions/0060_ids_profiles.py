"""IDS/IPS profiles as a central object (1.47, B-3a).

Five new tables: ``ids_profiles`` (the whole IDS state of a firewall as one object; the name is unique, also without regard to case), ``ids_profile_targets`` and
``ids_profile_groups`` (where it goes), ``ids_profile_deployments`` (what OPNexus last wrote to a firewall, with the old state for the way back; ``host_id`` is unique
over the whole table because a firewall follows at most one profile) and ``ids_profile_revisions`` (the history of the draft). Purely additive; the rows of a
profile go with the profile, the rows of a firewall with the firewall. The downgrade drops the tables (the central profiles are lost, the IDS settings on the
firewalls stay as they are). The download token of the rule sets is not stored anywhere in these tables.

Revision ID: 0060
Revises: 0061
Create Date: 2026-12-19
"""
from alembic import op

revision = "0060"
down_revision = "0061"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS ids_profiles (
            id uuid NOT NULL PRIMARY KEY,
            config_key varchar(64) NOT NULL UNIQUE,
            name varchar(120) NOT NULL UNIQUE,
            description text NOT NULL,
            enabled boolean NOT NULL,
            mode varchar(4) NOT NULL,
            ips_engine varchar(8) NOT NULL,
            interfaces json NOT NULL,
            promisc boolean NOT NULL,
            homenet json NOT NULL,
            mpm_algo varchar(32) NOT NULL,
            detect_profile varchar(32) NOT NULL,
            logging json NOT NULL,
            rulesets json NOT NULL,
            schedule json NOT NULL,
            policies json NOT NULL,
            user_rules json NOT NULL,
            overrides json NOT NULL,
            probes json NOT NULL,
            observe_seconds integer NOT NULL,
            waves json NOT NULL,
            token_set boolean NOT NULL,
            created_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL
        )""")
    op.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_ids_profiles_name_lower ON ids_profiles (lower(name))")
    op.execute("""
        CREATE TABLE IF NOT EXISTS ids_profile_targets (
            profile_id uuid NOT NULL REFERENCES ids_profiles(id) ON DELETE CASCADE,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            PRIMARY KEY (profile_id, host_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS ids_profile_groups (
            profile_id uuid NOT NULL REFERENCES ids_profiles(id) ON DELETE CASCADE,
            group_id uuid NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
            PRIMARY KEY (profile_id, group_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS ids_profile_deployments (
            id uuid NOT NULL PRIMARY KEY,
            profile_id uuid NOT NULL REFERENCES ids_profiles(id) ON DELETE CASCADE,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            status varchar(16) NOT NULL,
            message varchar(500),
            deployed_at timestamptz NOT NULL,
            revert_deadline timestamptz,
            confirmed_at timestamptz,
            previous_payload json,
            original_payload json,
            last_payload json,
            item_uuids json,
            observe json,
            shape varchar(8),
            CONSTRAINT uq_ids_profile_deployment_host UNIQUE (host_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS ids_profile_revisions (
            id uuid NOT NULL PRIMARY KEY,
            profile_id uuid NOT NULL REFERENCES ids_profiles(id) ON DELETE CASCADE,
            created_at timestamptz NOT NULL,
            note varchar(255) NOT NULL,
            snapshot json NOT NULL
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_ids_profile_revisions_profile_id ON ids_profile_revisions (profile_id)")


def downgrade() -> None:
    for table in ("ids_profile_revisions", "ids_profile_deployments", "ids_profile_groups", "ids_profile_targets", "ids_profiles"):
        op.execute(f"DROP TABLE IF EXISTS {table}")
