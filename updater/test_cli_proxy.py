"""`opnexus proxy status|plan|set|confirm|revert` (addresses, ports and certificate mode of the proxy).
Runs the real shell functions and the real plan core with a fake `docker` that imitates compose (configuration from .env and the shell, like compose
does), the proxy container and its published ports; a fake host python stands in for the checks in the host's network.
Run: cd updater && python3 -m unittest test_cli_proxy"""
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("opnexus").resolve()

FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, sys
state = os.environ["FAKE_STATE"]
args = sys.argv[1:]
open(os.path.join(state, "log"), "a").write("docker " + " ".join(args)[:200].replace("\n", " ") + "\n")

def dotenv():
    out = {}
    for line in open(".env"):
        line = line.rstrip("\n")
        if "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out[k] = v
    return out

def config():
    env = dotenv()
    for k, v in os.environ.items():               # compose: the shell wins over .env
        if k.startswith(("OPNEXUS_", "PROXY_")):
            env[k] = v
    for item in os.environ.get("FAKE_STACK", "").split(";"):   # Portainer/Synology: stack variables win over everything
        if item:
            k, _, v = item.partition("=")
            env[k] = v
    g = lambda k, d: env.get(k) or d
    bind = g("PROXY_BIND_ADDRESS", "0.0.0.0")
    hbind = bind if os.environ.get("FAKE_COMPOSE_OLD") else g("PROXY_HTTP_BIND_ADDRESS", bind)
    ports = [{"target": 443, "published": g("PROXY_HTTPS_PORT", "443"), "protocol": "tcp", "host_ip": bind},
             {"target": 80, "published": g("PROXY_HTTP_PORT", "80"), "protocol": "tcp", "host_ip": hbind}]
    return {"services": {"proxy": {"image": "reg/opnexus-proxy:1", "environment": {
        "OPNEXUS_SITES": g("OPNEXUS_SITES", "localhost"), "OPNEXUS_DEFAULT_SNI": g("OPNEXUS_DEFAULT_SNI", "localhost"),
        "OPNEXUS_WEB_CERT": g("OPNEXUS_WEB_CERT", "auto")}, "ports": ports}}}

def running():
    try:
        return json.load(open(os.path.join(state, "running.json")))
    except OSError:
        return config()

rest = args[1:] if args[:1] == ["compose"] else args
if args[:1] == ["compose"]:
    if rest[:1] == [os.environ.get("FAKE_HANG")]:   # a compose call that never returns
        open(os.path.join(state, "hung"), "w").write(str(os.getpid()))
        import time; time.sleep(80); sys.exit(1)
    if rest[:1] == ["config"]:
        print(json.dumps(config())); sys.exit(0)
    if rest[:1] == ["ps"]:
        print("cid123"); sys.exit(0)
    if rest[:1] == ["up"]:
        cfg = config()
        ports = [p["published"] for p in cfg["services"]["proxy"]["ports"]]
        if os.environ.get("FAKE_UP_FAIL_PORT") in ports:
            print("Error: port is already allocated", file=sys.stderr); sys.exit(1)
        json.dump(cfg, open(os.path.join(state, "running.json"), "w"))
        sys.exit(0)
    if rest[:1] == ["exec"]:
        if "s_client" in " ".join(rest) and "for n in" in " ".join(rest):   # H3 probe inside the proxy
            names = rest[rest.index("sh") + 4:] if False else rest[rest.index("-c") + 3:]
            open(os.path.join(state, "probed"), "a").write(" ".join(names) + "\n")
            bad = os.environ.get("FAKE_H3_FAIL")
            sites = running()["services"]["proxy"]["environment"]["OPNEXUS_SITES"]
            if bad and bad in sites:
                print("http " + bad); sys.exit(1)
            sys.exit(0)
        print("sha256 Fingerprint=AA"); print("subject=CN=x"); print("issuer=CN=ca"); print("notAfter=Jan  1 00:00:00 2030 GMT")
        print("X509v3 Subject Alternative Name:"); print("    IP Address:10.0.0.5"); sys.exit(0)
    sys.exit(0)
if args[:1] == ["inspect"]:
    fmt = args[args.index("-f") + 1]
    if "State.Status" in fmt:
        restarts = 3 if os.environ.get("FAKE_CRASH_SITE", "\0") in running()["services"]["proxy"]["environment"]["OPNEXUS_SITES"] else 0
        print("running %d 2020-01-01T00:00:00.000000001Z" % restarts); sys.exit(0)
    out = {}
    for p in running()["services"]["proxy"]["ports"]:
        out["%d/tcp" % p["target"]] = [{"HostIp": p["host_ip"], "HostPort": p["published"]}]
    print(json.dumps(out)); sys.exit(0)
if args[:1] == ["ps"]:
    print(os.environ.get("FAKE_OTHER_PORTS", "")); sys.exit(0)
if args[:1] == ["info"]:
    print("[name=rootless]" if os.environ.get("FAKE_ROOTLESS") else "[name=seccomp]"); sys.exit(0)
if args[:1] == ["run"]:
    if "validate" in args and os.environ.get("FAKE_CADDY_FAIL"):
        sys.exit(1)
    sys.exit(0)
sys.exit(0)
'''

# Stands in for python in the host's network: the bind test (`ip port ...`) and the reachability test (six arguments).
FAKE_HOSTPY = r'''#!/usr/bin/env python3
import os, sys
args = sys.argv[4:]            # -I -c SCRIPT args...
script = sys.argv[3]
if "getheader" in script:
    open(os.path.join(os.environ["FAKE_STATE"], "h4"), "a").write(" ".join(args) + "\n")
    if os.environ.get("FAKE_H4_FAIL_PORT") == args[1]:
        sys.exit("https 502")
    sys.exit(0)
for ip, port in zip(args[::2], args[1::2]):
    if port in os.environ.get("FAKE_BUSY", "").split():
        print("busy", ip, port)
    if ip == os.environ.get("FAKE_NOADDR"):
        print("noaddr", ip, port)
'''

FAKE_IP = "#!/bin/sh\necho '1: lo    inet 127.0.0.1/8 scope host lo'\necho '2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0'\necho '3: docker0    inet 198.51.100.1/24 scope global docker0'\n"

# awk that fails like on a full disk while rewriting .env (FAKE_AWK=fail: half the output and an error; short: half the output, no error).
FAKE_AWK = r'''#!/bin/sh
if [ -n "${ENV_NEW_VALUE+x}" ] && [ -n "$FAKE_AWK" ]; then
  echo "OPNEXUS_IMAGE_REPO=reg/opnexus"
  [ "$FAKE_AWK" = short ] && exit 0
  echo "awk: write error: No space left on device" >&2; exit 2
fi
exec /usr/bin/awk "$@"
'''

ENV = ("OPNEXUS_IMAGE_REPO=reg/opnexus\nPOSTGRES_PASSWORD=x\nOPNEXUS_SITES=10.0.0.5, opnexus.lan\nOPNEXUS_DEFAULT_SNI=10.0.0.5\n"
       "PROXY_HTTPS_PORT=8443\nPROXY_HTTP_PORT=8080\n")


class ProxyCli(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.dir, self.state, self.bin = self.tmp / "inst", self.tmp / "state", self.tmp / "bin"
        for d in (self.dir, self.state, self.bin):
            d.mkdir()
        for name, text in (("docker", FAKE_DOCKER), ("hostpy", FAKE_HOSTPY), ("ip", FAKE_IP), ("awk", FAKE_AWK)):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        (self.dir / "docker-compose.yml").write_text("services: {}\n")
        (self.dir / ".env").write_text(ENV)
        (self.dir / ".env").chmod(0o600)
        self.addCleanup(self._no_watchers)

    def _no_watchers(self):   # a watchdog ends by itself once nothing is pending; make sure of it
        (self.dir / ".opnexus-proxy" / "pending").unlink(missing_ok=True)

    def run_cli(self, *argv, env=None, stdin=""):
        e = {k: v for k, v in os.environ.items() if not k.startswith(("OPNEXUS_", "PROXY_", "FAKE_"))}
        e.update(PATH=f"{self.bin}:{os.environ['PATH']}", OPNEXUS_DIR=str(self.dir), FAKE_STATE=str(self.state),
                 OPNEXUS_PROXY_HOST_PYTHON=str(self.bin / "hostpy"), OPNEXUS_PROXY_STABLE="0", OPNEXUS_PROXY_PROBE_WAIT="1",
                 OPNEXUS_PROXY_POLL="0.2", OPNEXUS_PROXY_MIN_WINDOW="1", OPNEXUS_PROXY_LOCK_WAIT="10", OPNEXUS_LANG="en", **(env or {}))
        return subprocess.run([str(SCRIPT), *argv], capture_output=True, text=True, input=stdin, env=e, cwd=self.tmp, timeout=90)

    def env_text(self):
        return (self.dir / ".env").read_text()

    def value(self, key):
        for line in self.env_text().splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1]
        return None

    def pending(self):
        p = self.dir / ".opnexus-proxy" / "pending"
        return dict(line.split("=", 1) for line in p.read_text().splitlines()) if p.exists() else None

    def last(self):
        return dict(line.split("=", 1) for line in (self.dir / ".opnexus-proxy" / "last").read_text().splitlines())

    def plan(self, *opts, env=None):
        r = self.run_cli("proxy", "plan", *opts, "--json", env=env)
        return r.returncode, json.loads(r.stdout)

    def codes(self, *opts, env=None):
        code, data = self.plan(*opts, env=env)
        self.assertEqual(code, 4, data)
        return [e["code"] for e in data["errors"]]

    # --- validation -----------------------------------------------------------------------------------------------------
    def test_valid_addresses_are_normalised(self):
        code, data = self.plan("--sites", "10.0.0.5,,OPNexus.LAN , [FD00::0001], xn--bcher-kva.example")
        self.assertEqual(code, 2, data)
        self.assertEqual(data["target"]["OPNEXUS_SITES"], "10.0.0.5, opnexus.lan, [fd00::1], xn--bcher-kva.example")

    def test_bad_addresses_are_refused(self):
        bad = ["::1", "10.0.0.5:8443", "https://x", "*.lan", "x\n}", "{$HOME}", "a b", "bücher.lan", "Kelvin\u212a.lan", "a" * 254,
               "10.0.0.256", "010.0.0.1", "0.0.0.0", "x;rm -rf /", "$(id)", "`id`", "a\\b", "-a.lan", "a-.lan", "a..lan", "x.123", "[::1%eth0]", "[::g]",
               "x #", '"q"', "x/y"]
        for entry in bad:
            with self.subTest(entry=entry):
                codes = self.codes("--sites", entry)
                self.assertTrue(set(codes) & {"invalid_address", "invalid_value"}, codes)
        self.assertEqual(self.env_text(), ENV)

    def test_newline_injection_in_any_option_is_refused(self):
        for opts in (("--add-site", "a.lan\n"), ("--default-sni", "10.0.0.5\nX=1"), ("--https-port", "9000\n"), ("--bind", "10.0.0.5\n"),
                     ("--cert-mode", "auto\n"), ("--http-redirect", "off\n"), ("--remove-site", "a\n")):
            with self.subTest(opts=opts):
                self.assertIn("invalid_value", self.codes(*opts))

    def test_lists_ports_and_mode_limits(self):
        self.assertIn("too_many_addresses", self.codes("--sites", ",".join(f"h{i}.lan" for i in range(21)) + ",10.0.0.5"))
        self.assertIn("default_not_listed", self.codes("--remove-site", "10.0.0.5"))
        self.assertIn("default_not_listed", self.codes("--default-sni", "other.lan"))
        self.assertIn("no_address", self.codes("--remove-site", "10.0.0.5", "--remove-site", "opnexus.lan"))
        for value in ("0", "65536", "08", "-1", "80a", "1.5"):
            self.assertIn("invalid_port", self.codes("--https-port", value))
        self.assertIn("ports_equal", self.codes("--https-port", "8080"))
        self.assertIn("invalid_cert_mode", self.codes("--cert-mode", "custom"))
        self.assertIn("invalid_bind", self.codes("--bind", "::1"))
        self.assertIn("invalid_redirect", self.codes("--http-redirect", "maybe"))

    def test_an_older_spelling_that_is_already_there_may_stay(self):
        (self.dir / ".env").write_text(ENV.replace("10.0.0.5, opnexus.lan", "10.0.0.5, https://Old.lan"))
        code, data = self.plan("--add-site", "new.lan")
        self.assertEqual(code, 2, data)
        self.assertEqual(data["target"]["OPNEXUS_SITES"], "10.0.0.5, https://Old.lan, new.lan")

    def test_gui_and_ha_gate_ports_are_taken(self):
        (self.dir / ".env").write_text(ENV + "GUI_PORTS=9441-9444\nCOMPOSE_PROFILES=ha\n")
        self.assertIn("port_is_gui_slot", self.codes("--https-port", "9442"))
        self.assertIn("port_is_ha_gate", self.codes("--http-port", "8445"))

    def test_no_change(self):
        r = self.run_cli("proxy", "plan", "--https-port", "8443", "--add-site", "opnexus.lan")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self.run_cli("proxy", "set", "--https-port", "8443")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIsNone(self.pending())

    def test_classes(self):
        for opts, klass in ((("--add-site", "b.lan"), "A"), (("--cert-mode", "internal"), "A"), (("--default-sni", "opnexus.lan"), "A"),
                            (("--remove-site", "opnexus.lan"), "B"), (("--https-port", "9000"), "B"), (("--bind", "10.0.0.5"), "B"),
                            (("--http-redirect", "off"), "B"), (("--cert-mode", "internal", "--default-sni", "opnexus.lan"), "B")):
            with self.subTest(opts=opts):
                self.assertEqual(self.plan(*opts)[1]["class"], klass)

    def test_values_the_server_sets_are_read_only(self):
        self.assertIn("set_by_server", self.codes("--https-port", "9000", env={"FAKE_STACK": "PROXY_HTTPS_PORT=8443x"}))
        self.assertIn("set_by_server", self.codes("--add-site", "b.lan", env={"FAKE_STACK": "OPNEXUS_SITES=stack.lan"}))

    def test_ha_pair_only_the_certificate_mode_at_the_primary(self):
        (self.dir / ".env").write_text(ENV + "HA_ROLE=primary\n")
        self.assertIn("ha_active", self.codes("--https-port", "9000"))
        self.assertIn("ha_active", self.codes("--remove-site", "opnexus.lan"))
        self.assertEqual(self.plan("--cert-mode", "internal")[0], 2)
        (self.dir / ".env").write_text(ENV + "HA_ROLE=standby\n")
        self.assertIn("ha_standby", self.codes("--cert-mode", "internal"))

    # --- preflight ------------------------------------------------------------------------------------------------------
    def refused(self, code, *opts, env=None):
        r = self.run_cli("proxy", "set", *opts, "--yes", env=env)
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)
        self.assertIsNone(self.pending())
        self.assertIn(code, r.stdout + r.stderr)

    def test_preflight_refuses_before_anything_is_written(self):
        self.refused("already used by another container", "--https-port", "443", env={"FAKE_OTHER_PORTS": "abc|0.0.0.0:443->443/tcp, :::443->443/tcp"})
        self.refused("already used by another container", "--https-port", "9442", env={"FAKE_OTHER_PORTS": "abc|0.0.0.0:9441-9444->9441-9444/tcp"})
        self.refused("already in use", "--https-port", "9000", env={"FAKE_BUSY": "9000"})
        self.refused("not configured", "--bind", "10.9.9.9", env={"FAKE_NOADDR": "10.9.9.9"})
        self.refused("Caddy rejects", "--add-site", "b.lan", env={"FAKE_CADDY_FAIL": "1"})
        self.refused("does not pass", "--http-redirect", "off", env={"FAKE_COMPOSE_OLD": "1"})
        limit = self.tmp / "unpriv"
        limit.write_text("1024\n")
        self.refused("Rootless Docker cannot use port 444", "--https-port", "444", env={"FAKE_ROOTLESS": "1", "OPNEXUS_UNPRIV_PORT_FILE": str(limit)})

    def test_the_plan_reports_a_system_refusal_as_json(self):
        code, data = self.plan("--https-port", "9000", env={"FAKE_BUSY": "9000"})
        self.assertEqual(code, 4)
        self.assertEqual((data["ok"], data["errors"][0]["code"]), (False, "port_in_use"))

    def test_stale_plan(self):
        plan_id = self.plan("--https-port", "9000")[1]["plan_id"]
        with (self.dir / ".env").open("a") as f:
            f.write("GUI_PORTS=9441-9442\n")
        r = self.run_cli("proxy", "set", "--https-port", "9000", "--plan-id", plan_id, "--detach")
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "8443")

    # --- apply, confirm, revert -----------------------------------------------------------------------------------------
    def test_adding_an_address_is_done_at_once(self):
        r = self.run_cli("proxy", "set", "--add-site", "b.lan")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.value("OPNEXUS_SITES"), "10.0.0.5, opnexus.lan, b.lan")
        self.assertIsNone(self.pending())
        self.assertEqual(self.last()["outcome"], "done")
        self.assertIn("10.0.0.5 opnexus.lan b.lan", (self.state / "probed").read_text().replace("auto ", ""))

    def test_port_change_waits_and_is_confirmed_from_the_new_address_only(self):
        r = self.run_cli("proxy", "set", "--https-port", "9000", "--detach", "--change-id", "0123456789abcdef")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        p = self.pending()
        self.assertEqual((p["phase"], p["id"], p["class"], p["source"]), ("pending_confirm", "0123456789abcdef", "B", "cli"))
        self.assertIn("10.0.0.5:9000", p["hosts"])
        for host in ("10.0.0.5:8443", "evil.lan:9000", "10.0.0.5", "10.0.0.5:9000 x"):
            self.assertEqual(self.run_cli("proxy", "confirm", "--host", host).returncode, 5, host)
        self.assertEqual(self.run_cli("proxy", "confirm", "--host", "10.0.0.5:9000", "--check").returncode, 0)
        self.assertIsNotNone(self.pending())
        r = self.run_cli("proxy", "confirm", "--host", "OPNexus.lan:9000")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIsNone(self.pending())
        self.assertEqual((self.value("PROXY_HTTPS_PORT"), self.last()["outcome"]), ("9000", "confirmed"))

    def test_default_port_hosts_match_without_a_port(self):
        (self.dir / ".env").write_text(ENV.replace("PROXY_HTTPS_PORT=8443\n", "PROXY_HTTPS_PORT=9443\n"))
        self.assertEqual(self.run_cli("proxy", "set", "--https-port", "443", "--detach").returncode, 0)
        self.assertEqual(self.run_cli("proxy", "confirm", "--host", "opnexus.lan").returncode, 0)

    def test_removing_an_address_serves_old_and_new_until_confirmed(self):
        r = self.run_cli("proxy", "set", "--sites", "10.0.0.5, new.lan", "--detach")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.value("OPNEXUS_SITES"), "10.0.0.5, new.lan, opnexus.lan")
        self.assertEqual(self.run_cli("proxy", "confirm", "--host", "opnexus.lan:8443").returncode, 5)
        r = self.run_cli("proxy", "confirm", "--host", "new.lan:8443")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.value("OPNEXUS_SITES"), "10.0.0.5, new.lan")

    def test_revert_restores_the_env_byte_for_byte(self):
        self.assertEqual(self.run_cli("proxy", "set", "--https-port", "9000", "--bind", "10.0.0.5", "--http-redirect", "off", "--detach").returncode, 0)
        self.assertEqual(self.value("PROXY_HTTP_BIND_ADDRESS"), "127.0.0.1")
        r = self.run_cli("proxy", "revert")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)
        self.assertEqual((self.last()["outcome"], self.last()["reason"]), ("reverted", "manual"))

    def test_revert_after_a_confirmation_undoes_the_last_change(self):
        self.assertEqual(self.run_cli("proxy", "set", "--https-port", "9000", "--yes").returncode, 0)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "9000")
        r = self.run_cli("proxy", "revert", stdin="n\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "9000")
        r = self.run_cli("proxy", "revert", "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)
        self.assertIn("nothing to revert", self.run_cli("proxy", "revert", "--yes").stdout)

    def test_pending_only_revert_never_touches_a_finished_change(self):
        self.assertEqual(self.run_cli("proxy", "set", "--https-port", "9000", "--yes").returncode, 0)
        self.assertEqual(self.run_cli("proxy", "revert", "--pending-only").returncode, 4)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "9000")

    def test_a_port_that_fails_at_up_is_reverted(self):
        r = self.run_cli("proxy", "set", "--https-port", "9000", "--yes", env={"FAKE_UP_FAIL_PORT": "9000"})
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)
        self.assertEqual((self.last()["outcome"], self.last()["reason"]), ("reverted", "probe_failed"))

    def test_a_crash_looping_proxy_is_reverted(self):
        r = self.run_cli("proxy", "set", "--add-site", "crash.lan", env={"FAKE_CRASH_SITE": "crash.lan"})
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)

    def test_an_address_that_does_not_answer_is_reverted(self):
        r = self.run_cli("proxy", "set", "--add-site", "dead.lan", env={"FAKE_H3_FAIL": "dead.lan"})
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)

    def test_not_reachable_from_the_host_is_reverted(self):
        r = self.run_cli("proxy", "set", "--https-port", "9000", "--yes", env={"FAKE_H4_FAIL_PORT": "9000"})
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)

    def test_rootless_skips_the_host_check_and_says_so(self):
        r = self.run_cli("proxy", "set", "--https-port", "9000", "--yes", env={"FAKE_ROOTLESS": "1", "FAKE_H4_FAIL_PORT": "9000"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("skipped", r.stdout)

    def test_a_failed_revert_is_reported_and_releases_the_lock(self):
        r = self.run_cli("proxy", "set", "--https-port", "9000", "--yes", env={"FAKE_UP_FAIL_PORT": "9000", "FAKE_H3_FAIL": "lan"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)
        self.assertEqual(self.last()["outcome"], "revert_failed")
        self.assertIsNone(self.pending())

    def test_console_question_keep_and_no(self):
        r = self.run_cli("proxy", "set", "--https-port", "9000", stdin="y\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "9000")
        r = self.run_cli("proxy", "set", "--https-port", "9001", stdin="n\n")
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "9000")
        r = self.run_cli("proxy", "set", "--https-port", "9002", stdin="")   # no terminal, no answer: never kept
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "9000")

    def test_an_expired_change_is_reverted(self):
        self.assertEqual(self.run_cli("proxy", "set", "--https-port", "9000", "--detach", "--confirm-window", "1",
                                      env={"OPNEXUS_UPDATER": ""}).returncode, 0)
        deadline = time.time() + 30
        while self.pending() and time.time() < deadline:   # the watchdog of the console does it on its own
            time.sleep(0.3)
        self.assertIsNone(self.pending())
        self.assertEqual((self.env_text(), self.last()["reason"]), (ENV, "timeout"))

    def test_expire_and_confirm_after_the_deadline(self):
        self.assertEqual(self.run_cli("proxy", "set", "--https-port", "9000", "--detach", "--confirm-window", "600").returncode, 0)
        self.assertEqual(self.run_cli("proxy", "expire").returncode, 0)
        self.assertIsNotNone(self.pending())
        p = self.dir / ".opnexus-proxy" / "pending"
        p.write_text("\n".join("deadline=1" if line.startswith("deadline=") else line for line in p.read_text().splitlines()) + "\n")
        r = self.run_cli("proxy", "confirm", "--host", "10.0.0.5:9000")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.env_text(), ENV)

    def test_everything_else_waits_while_a_change_is_open(self):
        self.assertEqual(self.run_cli("proxy", "set", "--https-port", "9000", "--detach").returncode, 0)
        for argv in (("update", "9.9.9"), ("rollback",), ("cert", "remove", "--yes"), ("ha", "sync"), ("updater", "disable"),
                     ("restore", "x.opxfull"), ("proxy", "set", "--add-site", "b.lan")):
            with self.subTest(argv=argv):
                r = self.run_cli(*argv)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("waiting for confirmation", r.stdout + r.stderr)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "9000")

    # --- a full disk --------------------------------------------------------------------------------------------------------------
    def test_a_failing_env_write_never_truncates_the_file(self):
        for mode in ("fail", "short"):
            with self.subTest(mode=mode):
                r = self.run_cli("proxy", "set", "--add-site", "new.lan", env={"FAKE_AWK": mode})
                self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.env_text(), ENV)
                self.assertNotEqual(self.last()["outcome"], "reverted")
                self.assertEqual([p.name for p in self.dir.glob(".env.*")], [])

    def test_a_failed_restore_is_not_recorded_as_reverted_and_can_be_repeated(self):
        r = self.run_cli("proxy", "set", "--https-port", "9443", "--detach")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        changed = self.env_text()
        r = self.run_cli("proxy", "revert", env={"FAKE_AWK": "fail"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), changed)
        self.assertEqual(self.last()["outcome"], "revert_failed")
        self.assertNotIn("Reverted:", r.stdout)
        r = self.run_cli("proxy", "revert", "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)

    def test_a_failed_final_write_is_not_recorded_as_confirmed(self):
        r = self.run_cli("proxy", "set", "--remove-site", "opnexus.lan", "--detach")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        both = self.env_text()
        r = self.run_cli("proxy", "confirm", env={"FAKE_AWK": "short"})
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(self.env_text(), both)
        self.assertEqual(self.last()["outcome"], "revert_failed")

    # --- killed, interrupted, overdue ------------------------------------------------------------------------------------------------
    def test_killing_proxy_set_frees_the_lock_although_a_child_still_hangs(self):
        for call in ("config", "up"):   # inside a substitution/pipeline and as a plain call
            with self.subTest(call=call):
                (self.state / "hung").unlink(missing_ok=True)
                env = {k: v for k, v in os.environ.items() if not k.startswith(("OPNEXUS_", "PROXY_", "FAKE_"))}
                env.update(PATH=f"{self.bin}:{os.environ['PATH']}", OPNEXUS_DIR=str(self.dir), FAKE_STATE=str(self.state), OPNEXUS_LANG="en",
                           OPNEXUS_PROXY_HOST_PYTHON=str(self.bin / "hostpy"), OPNEXUS_PROXY_POLL="0.2", FAKE_HANG=call)
                p = subprocess.Popen([str(SCRIPT), "proxy", "set", "--add-site", "new.lan"], env=env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                deadline = time.time() + 20
                while not (self.state / "hung").exists() or not (self.state / "hung").read_text():
                    self.assertLess(time.time(), deadline)
                    time.sleep(0.05)
                child = int((self.state / "hung").read_text())
                try:
                    p.kill()
                    p.wait()
                    os.kill(child, 0)
                    self._no_watchers()
                    time.sleep(1)
                    lock = self.dir / ".opnexus-proxy" / "lock"
                    self.assertEqual(subprocess.run(["flock", "-n", str(lock), "true"]).returncode, 0)
                finally:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)   # only what this test started
                    except ProcessLookupError:
                        pass
                    (self.dir / ".env").write_text(ENV)

    def overdue(self):
        r = self.run_cli("proxy", "set", "--https-port", "9443", "--detach")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        p = self.dir / ".opnexus-proxy" / "pending"
        p.write_text(re.sub(r"(?m)^deadline=.*$", "deadline=1", p.read_text()))

    def test_an_overdue_change_is_reverted_before_other_commands(self):
        self.overdue()   # nobody watches: console change, the host rebooted, no updater
        r = self.run_cli("rollback")
        self.assertIsNone(self.pending(), r.stdout + r.stderr)
        self.assertEqual(self.env_text(), ENV)
        self.assertEqual((self.last()["outcome"], self.last()["reason"]), ("reverted", "timeout"))
        self.assertNotIn("waiting for confirmation", r.stderr)

    def test_a_change_that_still_has_time_is_not_reverted_by_other_commands(self):
        r = self.run_cli("proxy", "set", "--https-port", "9443", "--detach")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self.run_cli("rollback")
        self.assertEqual(r.returncode, 1)
        self.assertIn("waiting for confirmation", r.stderr)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "9443")

    def test_the_confirm_check_after_the_deadline_only_reads(self):
        self.overdue()
        env_before, log_before = self.env_text(), (self.state / "log").read_text()
        r = self.run_cli("proxy", "confirm", "--host", "10.0.0.5:9443", "--check")
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertIn("run out", r.stderr)
        self.assertEqual(self.env_text(), env_before)
        self.assertIsNotNone(self.pending())
        self.assertEqual((self.state / "log").read_text(), log_before)

    def body(self, text):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("OPNEXUS_", "PROXY_", "FAKE_"))}
        env.update(PATH=f"{self.bin}:{os.environ['PATH']}", OPNEXUS_DIR=str(self.dir), FAKE_STATE=str(self.state), OPNEXUS_LANG="en",
                   OPNEXUS_PROXY_HOST_PYTHON=str(self.bin / "hostpy"), OPNEXUS_PROXY_STABLE="0", OPNEXUS_PROXY_PROBE_WAIT="1",
                   OPNEXUS_PROXY_POLL="0.2", OPNEXUS_PROXY_MIN_WINDOW="1")
        script = f'source <(sed "/^case \\"\\${{1:-}}\\" in/,\\$d" "{SCRIPT}"); {text}'
        return subprocess.run(["bash", "-c", script, str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)

    def test_ctrl_c_right_after_the_confirmation_reverts_nothing(self):
        # the signal arrives when the confirmation has just been recorded
        r = self.body('say() { echo "${2:-$1}"; case "${2:-}" in Confirmed:*) kill -INT $$ ;; esac; }; cmd_proxy set --https-port 9443 --yes')
        self.assertIn("already finished", r.stdout, r.stderr)
        self.assertNotIn("Restoring", r.stdout)
        self.assertEqual(self.value("PROXY_HTTPS_PORT"), "9443")
        self.assertIsNone(self.pending())
        self.assertEqual(self.last()["outcome"], "confirmed")

    def test_status_json(self):
        r = self.run_cli("proxy", "status", "--json")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["sites"], ["10.0.0.5", "opnexus.lan"])
        self.assertEqual((data["https_port"], data["http_redirect"], data["host_addresses"]), (8443, True, ["10.0.0.5"]))
        self.assertEqual(data["fixed_by_server"], [])

    def test_env_without_a_final_newline_stays_intact(self):
        (self.dir / ".env").write_text(ENV.rstrip("\n"))
        self.assertEqual(self.run_cli("proxy", "set", "--http-redirect", "off", "--yes").returncode, 0)
        self.assertIn("PROXY_HTTP_PORT=8080\nPROXY_HTTP_BIND_ADDRESS=127.0.0.1\n", self.env_text())

    def test_usage_and_unknown_option(self):
        self.assertIn("opnexus proxy set", self.run_cli("help").stdout)
        self.assertNotEqual(self.run_cli("proxy", "set", "--nope", "1").returncode, 0)


class HostProbe(unittest.TestCase):
    """The real host probe (H4) against a real TLS and HTTP server: the fake python of the tests above cannot see what it expects."""

    def probe(self, status, location=None):
        import http.server
        import ssl
        import sys
        import threading
        code = re.search(r"\nPROXY_PY_HOST='\n(.*?)\n'\n", (Path(__file__).parent / "opnexus").read_text(), re.S).group(1)
        with tempfile.TemporaryDirectory() as tmp:
            key, crt = f"{tmp}/k", f"{tmp}/c"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", key, "-out", crt], check=True, capture_output=True)
            servers = []
            for tls in (True, False):
                class Handler(http.server.BaseHTTPRequestHandler):
                    secure = tls

                    def do_GET(self):
                        if self.secure:
                            self.send_response(200)
                        else:
                            self.send_response(status)
                            self.send_header("Location", location or f"https://127.0.0.1:{servers[0].server_port}/")
                        self.send_header("Content-Length", "0")
                        self.end_headers()

                    def log_message(self, *a):
                        pass

                server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
                if tls:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(crt, key)
                    server.socket = context.wrap_socket(server.socket, server_side=True)
                servers.append(server)
                threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                return subprocess.run([sys.executable, "-I", "-c", code, "127.0.0.1", str(servers[0].server_port), "127.0.0.1", "127.0.0.1",
                                       "127.0.0.1", str(servers[1].server_port)], capture_output=True, text=True, timeout=60)
            finally:
                for server in servers:
                    server.shutdown()
                    server.server_close()

    def test_accepts_the_redirect_the_proxy_sends(self):
        for status in (301, 308):   # Caddy's "redir ... permanent" is 301
            result = self.probe(status)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuses_no_redirect_and_a_wrong_target(self):
        self.assertNotEqual(self.probe(200).returncode, 0)
        self.assertNotEqual(self.probe(301, "https://127.0.0.1:1/").returncode, 0)


if __name__ == "__main__":
    unittest.main()
