"""Fleet jobs (1.47, B-4 "install and remove plugins"; shared with the settings roll-out A-13).

Two new tables: ``fleet_jobs`` (one job for a fixed set of firewalls, carried out in waves) and ``fleet_job_items`` (one row per firewall: action,
wave, state, result). Purely additive; the items of a job go with the job, a firewall that is deleted stays in its items by name only
(``host_id`` becomes NULL). The downgrade drops both tables (the history of the jobs is lost, nothing on the firewalls changes).

Chained behind 0057 (A-15) on this branch; the number is put in order when the packages are merged.

Revision ID: 0058
Revises: 0057
Create Date: 2026-12-19
"""
from alembic import op

revision = "0058"
down_revision = "0057"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS fleet_jobs (
            id uuid NOT NULL PRIMARY KEY,
            kind varchar(24) NOT NULL,
            subject json NOT NULL,
            status varchar(20) NOT NULL,
            options json NOT NULL,
            acknowledged_risks json NOT NULL,
            fingerprint varchar(64) NOT NULL,
            current_wave integer NOT NULL,
            revision integer NOT NULL,
            pause_reason varchar(40),
            pause_detail json,
            created_by varchar(150) NOT NULL,
            created_by_id uuid,
            started_by varchar(150),
            started_by_id uuid,
            created_at timestamptz NOT NULL,
            started_at timestamptz,
            finished_at timestamptz,
            step_at timestamptz
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_fleet_jobs_status ON fleet_jobs (status)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS fleet_job_items (
            id uuid NOT NULL PRIMARY KEY,
            job_id uuid NOT NULL REFERENCES fleet_jobs(id) ON DELETE CASCADE,
            host_id uuid REFERENCES opnsense_hosts(id) ON DELETE SET NULL,
            host_name varchar(120) NOT NULL,
            wave integer NOT NULL,
            position integer NOT NULL,
            action varchar(16) NOT NULL,
            target_uuid varchar(64),
            expected_before json NOT NULL,
            status varchar(20) NOT NULL,
            phase varchar(20),
            phase_since timestamptz,
            host_operation_id uuid,
            result json NOT NULL,
            before json NOT NULL,
            after json NOT NULL,
            revert_deadline timestamptz,
            started_at timestamptz,
            finished_at timestamptz,
            CONSTRAINT uq_fleet_job_host UNIQUE (job_id, host_id)
        )""")
    op.execute("CREATE INDEX IF NOT EXISTS ix_fleet_job_items_job_id ON fleet_job_items (job_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_fleet_job_items_status ON fleet_job_items (status)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS fleet_job_items")
    op.execute("DROP TABLE IF EXISTS fleet_jobs")
