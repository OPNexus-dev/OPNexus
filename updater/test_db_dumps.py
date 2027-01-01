"""The database dumps must keep the table definitions of the two high-volume tables (1.48: the nightly `postgres-backup`
used --exclude-table, so a restored database lacked them), and an update must recreate that service when its command
changed, also from the updater, where `up` only names backend, frontend and proxy.
Run: cd updater && python3 -m unittest test_db_dumps"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("OPNEXUS_LANG", "de")
ROOT = Path(__file__).resolve().parent.parent
SCRIPT = Path(__file__).with_name("opnexus").resolve()
TABLES = ("firewall_log_entries", "host_resource_samples")
# --exclude-table / -T drop definition AND rows; only --exclude-table-data is allowed for these dumps.
WHOLE_TABLE = re.compile(r"--exclude-table(?!-data)(?![\w-])|(?<![\w-])-T\s*[\"']?(?:%s)" % "|".join(TABLES))


def dump_sources() -> list[Path]:
    # not the handbooks: they name the old option where they tell owners of a compose file of their own to replace it
    files = [*ROOT.glob("*compose*.y*ml"), ROOT / "updater" / "opnexus",
             *(ROOT / "backend" / "app").rglob("*.py"), *(ROOT / "scripts").rglob("*.sh")]
    return [f for f in files if f.is_file()]


class NoDumpDropsATableDefinition(unittest.TestCase):
    def test_no_file_excludes_whole_tables(self):
        bad = [f"{f.relative_to(ROOT)}:{n}" for f in dump_sources()
               for n, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1)
               if WHOLE_TABLE.search(line) and not line.lstrip().startswith("#")]
        self.assertEqual(bad, [])

    def test_the_guard_sees_the_old_form(self):
        self.assertTrue(WHOLE_TABLE.search("--exclude-table=firewall_log_entries --exclude-table=host_resource_samples \\"))
        self.assertTrue(WHOLE_TABLE.search("pg_dump -T firewall_log_entries -F c"))
        self.assertIsNone(WHOLE_TABLE.search("--exclude-table-data=firewall_log_entries"))

    def test_the_nightly_backup_leaves_out_the_rows_of_both_tables(self):
        compose = (ROOT / "docker-compose.yml").read_text()
        service = compose[compose.index("\n  postgres-backup:"):compose.index("\n  backend:")]
        for table in TABLES:
            self.assertIn(f"--exclude-table-data={table}", service)


FAKE_DOCKER = """#!/bin/sh
echo "$@" >> "$FAKE_LOG"
case "$*" in
  "compose ps --status running --services") printf '%s\\n' $FAKE_RUNNING ;;
  "compose up -d --no-build --no-deps postgres-backup") exit ${FAKE_UP_RC:-0} ;;
esac
"""


class RefreshBackupService(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "bin").mkdir()
        fake = self.tmp / "bin" / "docker"
        fake.write_text(FAKE_DOCKER)
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        (self.tmp / ".env").write_text("")
        self.log = self.tmp / "calls.log"

    def call(self, running: str, **env_extra):
        env = {**os.environ, "PATH": f"{self.tmp / 'bin'}:/usr/bin:/bin", "OPNEXUS_DIR": str(self.tmp),
               "FAKE_LOG": str(self.log), "FAKE_RUNNING": running, "OPNEXUS_UPDATER": "1", **env_extra}
        script = f'source <(sed "/^case \\"\\${{1:-}}\\" in/,\\$d" "{SCRIPT}"); refresh_backup_service; echo done'
        r = subprocess.run(["bash", "-c", script, str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("done", r.stdout)
        return r, self.log.read_text().splitlines()

    def test_a_running_backup_service_is_recreated(self):
        _, calls = self.call("backend postgres postgres-backup")
        self.assertIn("compose up -d --no-build --no-deps postgres-backup", calls)

    def test_a_service_that_does_not_run_is_not_started(self):
        _, calls = self.call("backend postgres")  # HA standby
        self.assertFalse([c for c in calls if c.startswith("compose up")])

    def test_a_failure_is_reported_and_does_not_stop_the_update(self):
        r, _ = self.call("postgres-backup", FAKE_UP_RC="1")
        self.assertIn("docker compose up -d postgres-backup", r.stdout)

    def test_update_and_rollback_call_it_after_a_healthy_backend(self):
        text = SCRIPT.read_text()
        update = text[text.index("\ncmd_update()"):text.index("\nlatest_pre_upgrade_dump()")]
        rollback = text[text.index("\ncmd_rollback()"):text.index("\ncmd_updater()")]
        for body in (update, rollback):
            self.assertGreater(body.index("refresh_backup_service"), body.index("wait_healthy"))


if __name__ == "__main__":
    unittest.main()
