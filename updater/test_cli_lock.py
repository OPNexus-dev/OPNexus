"""The lock that keeps two changes of .env/proxy apart: what may run beside what (`ha promote`, `ha receive`, `ha sync`, `ha switch`), that a
killed command does not leave it behind, and the fallback without flock. Runs the real script (dispatcher included) with the fakes of test_cli_ha.
Run: cd updater && python3 -m unittest test_cli_lock"""
import os
import shutil
import signal
import subprocess
import time
import unittest
from pathlib import Path

from test_cli_ha import ENV_HA, SCRIPT, Harness, _exe

STREAMING = [{"match": ["pg_is_in_recovery"], "out": "f\n"}, {"match": ["pg_stat_replication"], "out": "streaming|0|0\n"}]


class Lock(Harness):
    def cli_env(self, **extra):
        return {**os.environ, "PATH": f"{self.tmp / 'bin'}:/usr/bin:/bin", "OPNEXUS_DIR": str(self.node), "FAKE_LOG": str(self.log),
                "FAKE_RULES": str(self.rules), "FAKE_SSH_RULES": str(self.ssh_rules), "FAKE_VIP_FILE": str(self.tmp / "vip"),
                "PGDATA": str(self.pgdata), "HOME": str(self.home), "TMPDIR": str(self.tmp), "OPNEXUS_HA_CRON": str(self.tmp / "cron"),
                "OPNEXUS_UPDATE_TIMEOUT": "6", "OPNEXUS_HA_PROBE_RETRY_WAIT": "0", "OPNEXUS_PROXY_LOCK_WAIT": "1", "OPNEXUS_LANG": "en",
                "OPNEXUS_SCRIPT": str(SCRIPT), **extra}

    def cli(self, *argv, stdin=None, **extra):
        return subprocess.run(["bash", str(SCRIPT), *argv], env=self.cli_env(**extra), capture_output=True, text=True, timeout=90,
                              input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL)

    def lock_free(self) -> bool:
        (self.node / ".opnexus-proxy").mkdir(exist_ok=True)
        return subprocess.run(["flock", "-n", str(self.node / ".opnexus-proxy" / "lock"), "true"]).returncode == 0

    def hold_lock(self):
        """Another command (a hanging one) holds the lock."""
        (self.node / ".opnexus-proxy").mkdir(exist_ok=True)
        marker = self.tmp / "holding"
        p = subprocess.Popen(["flock", "-o", str(self.node / ".opnexus-proxy" / "lock"), "sh", "-c", f"echo > '{marker}'; exec sleep 80"],
                             start_new_session=True)
        self.addCleanup(self.stop_group, p)
        self.wait_for(marker)

    def stop_group(self, p):   # only the processes this test started
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()

    def wait_for(self, path: Path):
        deadline = time.time() + 20
        while not (path.exists() and path.stat().st_size):
            self.assertLess(time.time(), deadline, f"{path} never appeared\n" + "\n".join(self.calls()))
            time.sleep(0.05)

    def flip_recovery(self):
        """The first pg_is_in_recovery says replica, every later one primary (the database was promoted in between)."""
        counter = self.tmp / "recovery-count"
        script = self.tmp / "bin" / "docker"
        script.write_text(script.read_text().replace("rules = json.load", f'''if "pg_is_in_recovery" in line:
    n = int(open("{counter}").read()) if os.path.exists("{counter}") else 0
    open("{counter}", "w").write(str(n + 1))
    print("t" if n < 1 else "f"); sys.exit(0)
rules = json.load''', 1))

    def standby(self):
        self.env(ENV_HA.format(role="standby", node="b"))
        self.flip_recovery()
        self.set_rules([{"match": ["pg_stat_wal_receiver"], "out": "streaming\n"}, {"match": ["pg_last_xact_replay_timestamp"], "out": "3\n"},
                        {"match": ["pg_promote"], "out": "t\n"}, {"match": ["SELECT epoch FROM ha_state"], "out": "7\n"}],
                       ssh=[{"match": ["ha fence"], "out": "stopped\n"}])

    # -- promote and receive ----------------------------------------------------------------------------------------------------
    def test_promote_warns_and_takes_over_although_another_command_holds_the_lock(self):
        self.standby()
        self.hold_lock()
        r = self.cli("ha", "promote", "--yes")
        self.assertIn("WARNING: another change", r.stdout, r.stderr)
        self.assertTrue(self.called("pg_promote"), r.stderr + r.stdout)
        self.assertEqual(self.env_value("HA_ROLE"), "primary")

    def test_a_hanging_receive_holds_no_lock(self):
        self.standby()
        p = subprocess.Popen(["bash", str(SCRIPT), "ha", "receive", "env"], env=self.cli_env(), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(p.stdin.close)
        self.addCleanup(self.stop_group, p)
        p.stdin.write(b"GUI_GATEWAY_TOKEN=tok\n")
        p.stdin.flush()
        time.sleep(1.5)
        self.assertIsNone(p.poll())
        self.assertTrue(self.lock_free())

    def test_receive_still_does_not_write_while_another_change_runs(self):
        self.standby()
        self.hold_lock()
        before = (self.node / ".env").read_text()
        for verb, payload in (("env", "GUI_GATEWAY_TOKEN=tok\n"), ("env-init", "POSTGRES_USER=u\n"), ("web-cert-clear", None)):
            r = self.cli("ha", "receive", verb, stdin=payload)
            self.assertNotEqual(r.returncode, 0, verb)
            self.assertIn("still running", r.stderr, verb)
        self.assertEqual((self.node / ".env").read_text(), before)

    def test_receive_writes_the_env_when_nothing_else_runs(self):
        self.standby()
        r = self.cli("ha", "receive", "env", stdin="GUI_GATEWAY_TOKEN=tok\nOPNEXUS_SITES=evil\nHA_SYNC_PROFILES=gui\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.env_value("GUI_GATEWAY_TOKEN"), self.env_value("COMPOSE_PROFILES"), self.env_value("OPNEXUS_SITES")),
                         ("tok", "gui", "192.168.1.20"))

    # -- sync -------------------------------------------------------------------------------------------------------------------
    def primary_for_sync(self):
        self.env(ENV_HA.format(role="primary", node="a") + "GUI_GATEWAY_TOKEN=tok\n")
        self.set_rules([{"match": ["pg_is_in_recovery"], "out": "f\n"}, {"match": ["find . -type f"], "out": "a" * 64 + "\n"},
                        {"match": ["cat custom.crt custom.key | sha256sum"], "out": "c" * 64 + "\n"},
                        {"match": ["-C /data/opnexus-web -cf -"], "out": "CERTTAR"}])

    def test_sync_holds_no_lock_while_it_transfers(self):
        self.primary_for_sync()
        real = self.tmp / "bin" / "ssh.real"
        (self.tmp / "bin" / "ssh").rename(real)
        _exe(self.tmp / "bin" / "ssh", "#!/bin/sh\nif flock -n \"$OPNEXUS_DIR/.opnexus-proxy/lock\" true 2>/dev/null; then s=free; else s=held; fi\n"
             f"echo \"lock-$s $*\" >> \"$FAKE_LOG\"\nexec {real} \"$@\"\n")
        (self.node / ".opnexus-proxy").mkdir()
        r = self.cli("ha", "sync")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual([c for c in self.calls() if c.startswith("lock-held")], [])
        for verb in ("ha receive data", "ha receive web-cert " + "c" * 64, "ha receive env"):
            self.assertTrue(any(c.startswith("lock-free") and verb in c for c in self.calls()), verb)
        self.assertIn("<<< CERTTAR", next(c for c in self.calls() if c.startswith("ssh ") and "ha receive web-cert " in c))

    def test_sync_does_not_send_env_or_certificate_while_another_change_runs(self):
        self.primary_for_sync()
        self.hold_lock()
        r = self.cli("ha", "sync")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.called("ha receive env"))
        self.assertFalse(self.called("ha receive web-cert "))
        self.assertFalse((self.node / ".opnexus-ha-sync").exists())

    # -- switch -----------------------------------------------------------------------------------------------------------------
    def test_switch_lets_the_new_primary_sync_back_and_still_refuses_other_changes(self):
        self.env(ENV_HA.format(role="primary", node="a") + "COMPOSE_PROFILES=updater,ha,gui\n")
        (self.node / "docker-compose.ha.yml").write_text("services: {}\n")
        (self.node / ".opnexus-ha" / "agent").mkdir(parents=True, exist_ok=True)
        (self.node / ".opnexus-ha" / "agent" / "cluster.json").write_text("{}")
        _exe(self.tmp / "bin" / "hostname", "#!/bin/sh\necho abc123\n")
        # the partner, while it takes over: stops this node, then sends its first sync here; somebody tries another change meanwhile
        _exe(self.tmp / "bin" / "python", "#!/bin/sh\ncase \"$*\" in *' call promote'*)\n"
             "  bash \"$OPNEXUS_SCRIPT\" ha fence || exit 1\n"
             "  echo GUI_GATEWAY_TOKEN=back | bash \"$OPNEXUS_SCRIPT\" ha receive env || exit 1\n"
             "  bash \"$OPNEXUS_SCRIPT\" cert remove --yes && echo OTHER-CHANGE-RAN >> \"$FAKE_LOG\"\n"
             "  echo SWITCHED >> \"$FAKE_LOG\" ;;\nesac\nexit 0\n")
        self.set_rules(STREAMING)
        r = self.cli("ha", "switch", OPNEXUS_UPDATER="1")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue(self.called("SWITCHED"))
        self.assertEqual(self.env_value("GUI_GATEWAY_TOKEN"), "back")
        self.assertIn("still running", r.stderr)
        self.assertFalse(self.called("OTHER-CHANGE-RAN"))
        self.assertTrue(self.lock_free())

    # -- killed commands --------------------------------------------------------------------------------------------------------
    def test_killing_a_command_frees_the_lock_although_its_child_still_hangs(self):
        self.standby()
        hung = self.tmp / "hung.pid"
        real = self.tmp / "bin" / "docker.real"
        (self.tmp / "bin" / "docker").rename(real)
        _exe(self.tmp / "bin" / "docker", f"#!/bin/sh\ncase \"$*\" in *\"$HANG\"*) echo $$ > '{hung}'; exec sleep 80 ;; esac\nexec {real} \"$@\"\n")
        p = subprocess.Popen(["bash", str(SCRIPT), "ha", "update-standby", "1.34.1"], env=self.cli_env(HANG="compose pull"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(self.stop_group, p)
        self.wait_for(hung)
        self.assertFalse(self.lock_free())
        p.kill()   # only the CLI itself; its child keeps hanging
        p.wait()
        os.kill(int(hung.read_text()), 0)
        time.sleep(1.5)   # the guard looks twice a second
        self.assertTrue(self.lock_free())


    # -- the restart into the target release's CLI ----------------------------------------------------------------------------------
    def restart(self, then: str, *, subshell: bool):
        """What refresh_cli does while the lock is held: exec the newer CLI, at top level (`update`) or inside a subshell (`ha update`)."""
        inner = self.tmp / "restarted.sh"
        functions = 'source <(sed "/^case \\"\\${1:-}\\" in/,\\$d" "$0")'
        inner.write_text(f"{functions}\nproxy_lock 1 && echo again\n")
        run = f'exec bash -c \'source "{inner}"\' "$0"'
        if subshell:
            run = f"( {run} ); {then}"
        (self.node / ".opnexus-proxy").mkdir(exist_ok=True)
        body = f"{functions}; proxy_lock 1; export OPNEXUS_LOCK_INHERITED=$$; {run}"
        return subprocess.run(["bash", "-c", body, str(SCRIPT)], env=self.cli_env(), capture_output=True, text=True, timeout=60)

    def test_the_restarted_cli_does_not_wait_for_itself(self):
        self.env(ENV_HA.format(role="primary", node="a"))
        for subshell in (False, True):
            with self.subTest(subshell=subshell):
                r = self.restart("true", subshell=subshell)
                self.assertIn("again", r.stdout, r.stderr)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_restarted_subshell_leaves_the_parents_lock_in_place(self):
        self.env(ENV_HA.format(role="primary", node="a"))
        probe = ('if command -v flock >/dev/null; then flock -n "$OPNEXUS_DIR/.opnexus-proxy/lock" true || echo HELD; '
                 'else [ -d "$OPNEXUS_DIR/.opnexus-proxy/lock.d" ] && echo HELD; fi')
        r = self.restart(probe, subshell=True)
        self.assertIn("again", r.stdout, r.stderr)
        self.assertIn("HELD", r.stdout, r.stderr)


class WithoutFlock(Lock):
    """macOS and others without flock: a directory holds the lock."""

    def setUp(self):
        super().setUp()
        farm = self.tmp / "farm"
        farm.mkdir()
        for d in ("/usr/bin", "/bin"):
            for tool in os.listdir(d):
                if tool != "flock" and not (farm / tool).exists() and not (farm / tool).is_symlink():
                    (farm / tool).symlink_to(f"{d}/{tool}")
        self.farm = farm
        self.lockd = self.node / ".opnexus-proxy" / "lock.d"
        self.env(ENV_HA.format(role="standby", node="b"))

    def cli_env(self, **extra):
        return {**super().cli_env(**extra), "PATH": f"{self.tmp / 'bin'}:{self.farm}"}

    def after_exec(self, pid: str):
        """What `update` does after refresh_cli: the lock directory is there and the process goes on as `__refreshed` with the same PID."""
        script = f'mkdir -p "{self.lockd}" && echo {pid} > "{self.lockd}/pid" && exec bash "$0" __refreshed ha receive web-cert-clear'
        return subprocess.run(["bash", "-c", script, str(SCRIPT)], env=self.cli_env(), capture_output=True, text=True, timeout=60)

    def test_the_own_lock_from_before_the_restart_is_accepted(self):
        r = self.after_exec("$$")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertFalse(self.lockd.exists())

    def test_somebody_elses_lock_is_respected(self):
        r = self.after_exec("1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("still running", r.stderr)
        self.assertTrue(self.lockd.exists())

    def test_an_abandoned_lock_is_removed_where_stat_has_no_c(self):
        _exe(self.tmp / "bin" / "stat", "#!/bin/sh\n[ \"$1\" = -c ] && exit 1\n[ \"$1\" = -f ] && [ \"$2\" = %m ] && exec /usr/bin/stat -c %Y \"$3\"\nexit 1\n")
        self.lockd.mkdir(parents=True)
        (self.lockd / "pid").write_text("1\n")
        os.utime(self.lockd, (time.time() - 3600, time.time() - 3600))
        r = self.cli("ha", "receive", "web-cert-clear")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertFalse(self.lockd.exists())


# WithoutFlock inherits the helpers, not the flock tests (the restart tests run in both)
for _name in [n for n in vars(Lock) if n.startswith("test_") and "restarted" not in n]:
    setattr(WithoutFlock, _name, None)


if __name__ == "__main__":
    unittest.main()
