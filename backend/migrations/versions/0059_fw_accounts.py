"""Firewall accounts and groups (the users and groups ON the firewalls) as central objects (1.47, B-2a).

Eleven new tables: ``fw_groups`` and ``fw_accounts`` (the central objects, identity = the name), their targets (firewalls and device groups), the membership
``fw_account_groups`` (a group that an account is a member of cannot be deleted: ON DELETE RESTRICT), one deployment row per object and firewall
(``fw_group_deployments``, ``fw_account_deployments``) and the revisions. **No column holds a secret** (no password, hash, OTP seed or API key): the
account deployment keeps only the STATE of the password and of the OTP and who/when. Purely additive; the rows of an object go with the object, the rows of a
firewall with the firewall. The downgrade drops the tables (the central objects are lost, the accounts on the firewalls stay).

Revision ID: 0059
Revises: 0060
Create Date: 2026-12-19
"""
from alembic import op

revision = "0059"
down_revision = "0060"
branch_labels = None
depends_on = None

TABLES = ("fw_account_revisions", "fw_group_revisions", "fw_account_deployments", "fw_group_deployments", "fw_account_groups", "fw_account_device_groups",
          "fw_account_targets", "fw_group_device_groups", "fw_group_targets", "fw_accounts", "fw_groups")


def _targets(owner: str, owner_table: str) -> None:
    op.execute(f"""
        CREATE TABLE IF NOT EXISTS {owner}_targets (
            {owner.replace('fw_', '')}_id uuid NOT NULL REFERENCES {owner_table}(id) ON DELETE CASCADE,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            PRIMARY KEY ({owner.replace('fw_', '')}_id, host_id)
        )""")
    op.execute(f"""
        CREATE TABLE IF NOT EXISTS {owner}_device_groups (
            {owner.replace('fw_', '')}_id uuid NOT NULL REFERENCES {owner_table}(id) ON DELETE CASCADE,
            device_group_id uuid NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
            PRIMARY KEY ({owner.replace('fw_', '')}_id, device_group_id)
        )""")


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS fw_groups (
            id uuid NOT NULL PRIMARY KEY,
            name varchar(32) NOT NULL UNIQUE,
            description varchar(255) NOT NULL,
            privileges json NOT NULL,
            source_networks varchar(1024) NOT NULL,
            ensure varchar(8) NOT NULL,
            needs_review boolean NOT NULL,
            adopted_from_host_id uuid REFERENCES opnsense_hosts(id) ON DELETE SET NULL,
            created_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL
        )""")
    op.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_fw_groups_name_lower ON fw_groups (lower(name))")
    op.execute("""
        CREATE TABLE IF NOT EXISTS fw_accounts (
            id uuid NOT NULL PRIMARY KEY,
            username varchar(32) NOT NULL UNIQUE,
            full_name varchar(255) NOT NULL,
            email varchar(255) NOT NULL,
            comment varchar(1024) NOT NULL,
            disabled boolean NOT NULL,
            expires date,
            shell varchar(64) NOT NULL,
            privileges json NOT NULL,
            admin_group boolean NOT NULL,
            memberships_managed boolean NOT NULL,
            ssh_keys_managed boolean NOT NULL,
            ssh_keys json NOT NULL,
            ensure varchar(8) NOT NULL,
            needs_review boolean NOT NULL,
            adopted_from_host_id uuid REFERENCES opnsense_hosts(id) ON DELETE SET NULL,
            created_at timestamptz NOT NULL,
            updated_at timestamptz NOT NULL
        )""")
    op.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_fw_accounts_username_lower ON fw_accounts (lower(username))")
    _targets("fw_group", "fw_groups")
    _targets("fw_account", "fw_accounts")
    op.execute("""
        CREATE TABLE IF NOT EXISTS fw_account_groups (
            account_id uuid NOT NULL REFERENCES fw_accounts(id) ON DELETE CASCADE,
            group_id uuid NOT NULL REFERENCES fw_groups(id) ON DELETE RESTRICT,
            PRIMARY KEY (account_id, group_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS fw_group_deployments (
            id uuid NOT NULL PRIMARY KEY,
            fw_group_id uuid NOT NULL REFERENCES fw_groups(id) ON DELETE CASCADE,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            status varchar(16) NOT NULL,
            message varchar(500),
            opnsense_fw_group_uuid varchar(64),
            ensure varchar(8) NOT NULL DEFAULT 'present',
            deployed_at timestamptz NOT NULL,
            revert_deadline timestamptz,
            previous_payload json,
            last_payload json,
            guard_before json,
            CONSTRAINT uq_fw_group_host UNIQUE (fw_group_id, host_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS fw_account_deployments (
            id uuid NOT NULL PRIMARY KEY,
            fw_account_id uuid NOT NULL REFERENCES fw_accounts(id) ON DELETE CASCADE,
            host_id uuid NOT NULL REFERENCES opnsense_hosts(id) ON DELETE CASCADE,
            status varchar(16) NOT NULL,
            message varchar(500),
            opnsense_fw_account_uuid varchar(64),
            ensure varchar(8) NOT NULL DEFAULT 'present',
            deployed_at timestamptz NOT NULL,
            revert_deadline timestamptz,
            previous_payload json,
            last_payload json,
            guard_before json,
            password_state varchar(16) NOT NULL DEFAULT 'unknown',
            password_set_at timestamptz,
            password_set_by varchar(150),
            otp_state varchar(16) NOT NULL DEFAULT 'unknown',
            otp_set_at timestamptz,
            CONSTRAINT uq_fw_account_host UNIQUE (fw_account_id, host_id)
        )""")
    op.execute("""
        CREATE TABLE IF NOT EXISTS fw_group_revisions (
            id uuid NOT NULL PRIMARY KEY,
            group_id uuid NOT NULL REFERENCES fw_groups(id) ON DELETE CASCADE,
            created_at timestamptz NOT NULL,
            note varchar(255) NOT NULL,
            snapshot json NOT NULL
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_fw_group_revisions_group_id ON fw_group_revisions (group_id)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS fw_account_revisions (
            id uuid NOT NULL PRIMARY KEY,
            account_id uuid NOT NULL REFERENCES fw_accounts(id) ON DELETE CASCADE,
            created_at timestamptz NOT NULL,
            note varchar(255) NOT NULL,
            snapshot json NOT NULL
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_fw_account_revisions_account_id ON fw_account_revisions (account_id)")


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP TABLE IF EXISTS {table}")
