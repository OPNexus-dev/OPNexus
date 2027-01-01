"""`opnexus init` and `opnexus address` (1.48): first setup and the address OPNexus is reached by.
Runs the real shell functions with a fake `docker` that prints a compose configuration built from .env, the way `docker compose config` does.
Run: cd updater && python3 -m unittest test_cli_address"""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("opnexus").resolve()
EXAMPLE = SCRIPT.parent.parent / ".env.example"

FAKE_DOCKER = r'''#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
state = os.environ["FAKE_STATE"]
open(os.path.join(state, "log"), "a").write(" ".join(args).replace("\n", " ")[:200] + "\n")

def dotenv():
    out = {}
    if os.path.exists(".env"):
        for line in open(".env"):
            if "=" in line and not line.startswith("#"):
                k, _, v = line.rstrip("\n").partition("=")
                out[k] = v
    return out

def value(key, default):
    return os.environ.get(key) or dotenv().get(key) or default

def port(host, target, published):
    return ["      - mode: ingress", "        host_ip: %s" % host, "        target: %s" % target, '        published: "%s"' % published, "        protocol: tcp"]

def config():
    bind = value("BIND_ADDRESS", "127.0.0.1")
    out = ["name: opnexus", "services:", "  backend:", "    image: reg.example/opnexus-backend:1", "    ports:"]
    out += port(bind, 8000, 8100) + ["    volumes:", "      - type: volume"]
    out += ["  frontend:", "    image: reg.example/opnexus-frontend:1", "    ports:"] + port(bind, 3000, 3100)
    if not os.environ.get("FAKE_NO_PROXY"):
        out += ["  proxy:", "    image: reg.example/opnexus-proxy:1", "    ports:"] + port("0.0.0.0", 443, 443)
    out += ["volumes:", "  postgres_data:", "    name: opnexus_postgres_data"]
    return "\n".join(out)

if args[:2] == ["compose", "version"] or args[:1] == ["info"]:
    sys.exit(0)
if args[:2] == ["volume", "ls"]:
    if os.environ.get("FAKE_VOLUME"):
        print("opnexus_postgres_data")
    sys.exit(0)
if args[:1] != ["compose"]:
    sys.exit(0)
rest = args[1:]
if rest[:1] == ["config"]:
    if "-q" not in rest:
        print(config())
    sys.exit(0)
if rest[:1] == ["ps"]:
    if "--status" in rest:
        print("backend")
    elif "-q" in rest:
        if os.environ.get("FAKE_RUNNING"):
            print("cid1")
    elif "{{.Health}}" in rest:
        print("healthy")
    sys.exit(0)
if rest[:1] == ["up"]:
    sys.exit(1 if os.environ.get("FAKE_UP_FAIL") else 0)
if rest[:1] == ["exec"]:
    line = " ".join(rest)
    if "psql" in line:
        print(os.environ.get("FAKE_LOGINS", "0"))
    elif "root.crt" in line:
        print("-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----")
    elif "reset_password" in line:
        print("New password for admin: s3cret-test")
    sys.exit(0)
sys.exit(0)
'''


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "bin").mkdir()
        fake = self.tmp / "bin" / "docker"
        fake.write_text(FAKE_DOCKER)
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        (self.tmp / "docker-compose.yml").write_text("name: opnexus\nservices: {}\n")
        shutil.copy(EXAMPLE, self.tmp / ".env.example")

    def run_cli(self, *args, env=None):
        base = {k: v for k, v in os.environ.items() if not k.startswith(("OPNEXUS_", "PROXY_", "POSTGRES_", "COMPOSE_"))
                and k not in ("BIND_ADDRESS", "FRONTEND_ORIGIN", "COOKIE_SECURE", "TRUST_PROXY_HEADERS", "ADMIN_PASSWORD")}
        base.update({"PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}", "OPNEXUS_DIR": str(self.tmp), "OPNEXUS_LANG": "en", "FAKE_STATE": str(self.tmp)})
        base.update(env or {})
        return subprocess.run(["bash", str(SCRIPT), *args], env=base, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)

    def env(self):
        out = {}
        for line in (self.tmp / ".env").read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                key, _, val = line.partition("=")
                out[key] = val
        return out

    def calls(self):
        log = self.tmp / "log"
        return log.read_text().splitlines() if log.exists() else []

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout


class Init(Base):
    def test_a_fresh_folder_gets_a_private_env_a_password_and_the_address(self):
        out = self.ok(self.run_cli("init", "10.0.0.5"))
        env = self.env()
        self.assertEqual(stat.S_IMODE((self.tmp / ".env").stat().st_mode), 0o600)
        self.assertRegex(env["POSTGRES_PASSWORD"], r"^[0-9a-f]{48}$")
        self.assertEqual(env["OPNEXUS_SITES"], "10.0.0.5, localhost")
        self.assertEqual(env["OPNEXUS_DEFAULT_SNI"], "10.0.0.5")
        self.assertEqual(env["FRONTEND_ORIGIN"], "https://10.0.0.5")
        self.assertEqual((env["COOKIE_SECURE"], env["TRUST_PROXY_HEADERS"]), ("true", "true"))
        self.assertIn("https://10.0.0.5", out)
        self.assertIn("s3cret-test", out)
        self.assertNotIn(env["POSTGRES_PASSWORD"], out)
        self.assertTrue(any(c.startswith("compose up -d") for c in self.calls()))
        # SHA-256 of the DER bytes "abc", written like openssl does
        self.assertIn("BA:78:16:BF:8F:01:CF:EA", out)

    def test_a_second_run_keeps_password_and_address(self):
        self.ok(self.run_cli("init", "10.0.0.5"))
        first = self.env()
        out = self.ok(self.run_cli("init", env={"FAKE_LOGINS": "1", "FAKE_VOLUME": "1"}))
        self.assertEqual(self.env(), first)
        self.assertNotIn("s3cret-test", out)
        self.assertIn("Password unchanged", out)

    def test_without_terminal_and_address_it_stays_local(self):
        out = self.ok(self.run_cli("init"))
        env = self.env()
        self.assertEqual(env["OPNEXUS_SITES"], "localhost")
        self.assertEqual((env["COOKIE_SECURE"], env["TRUST_PROXY_HEADERS"]), ("false", "false"))
        self.assertIn("opnexus address", out)

    def test_an_old_database_without_env_stops_before_anything_is_written(self):
        r = self.run_cli("init", "10.0.0.5", env={"FAKE_VOLUME": "1"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("earlier installation", r.stderr)
        self.assertFalse((self.tmp / ".env").exists())
        self.assertFalse(any(c.startswith("compose up") for c in self.calls()))

    def test_an_invalid_address_stops_before_anything_is_written(self):
        for bad in ("10.0.0.5:8443", "a b/c", "0.0.0.0", "300.1.1.1", "https://x/y", "-x", "x;rm -rf"):
            r = self.run_cli("init", bad)
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertFalse((self.tmp / ".env").exists(), bad)

    def test_no_start_only_writes(self):
        self.ok(self.run_cli("init", "--no-start", "opnexus.lan"))
        self.assertEqual(self.env()["OPNEXUS_SITES"], "opnexus.lan, localhost")
        self.assertFalse(any(c.startswith("compose up") for c in self.calls()))


class Address(Base):
    def setUp(self):
        super().setUp()
        self.ok(self.run_cli("init", "--no-start", "10.0.0.5"))

    def test_without_an_env_it_points_to_init(self):
        (self.tmp / ".env").unlink()
        r = self.run_cli("address", "10.0.0.5")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("opnexus init", r.stderr)

    def test_without_argument_it_only_shows(self):
        before = (self.tmp / ".env").read_text()
        self.assertIn("10.0.0.5", self.ok(self.run_cli("address")))
        self.assertEqual((self.tmp / ".env").read_text(), before)

    def test_removing_an_address_needs_yes_without_terminal(self):
        r = self.run_cli("address", "10.0.0.9")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("10.0.0.5", r.stderr)
        self.assertEqual(self.env()["OPNEXUS_SITES"], "10.0.0.5, localhost")
        self.ok(self.run_cli("address", "10.0.0.9", "--yes"))
        self.assertEqual(self.env()["OPNEXUS_SITES"], "10.0.0.9, localhost")

    def test_several_addresses_ipv6_scheme_and_https_port(self):
        with (self.tmp / ".env").open("a") as handle:
            handle.write("PROXY_HTTPS_PORT=8443\n")
        self.ok(self.run_cli("address", "https://10.0.0.5/", "OPNexus.Lan,[fd00::1]"))
        env = self.env()
        self.assertEqual(env["OPNEXUS_SITES"], "10.0.0.5, opnexus.lan, [fd00::1], localhost")
        self.assertEqual(env["FRONTEND_ORIGIN"], "https://10.0.0.5:8443,https://opnexus.lan:8443,https://[fd00::1]:8443")

    def test_an_ipv6_first_address_has_no_brackets_as_default_name(self):
        self.ok(self.run_cli("address", "fd00::1", "--yes"))
        self.assertEqual(self.env()["OPNEXUS_DEFAULT_SNI"], "fd00::1")

    def test_foreign_origins_stay_and_old_ones_go(self):
        text = (self.tmp / ".env").read_text().replace("FRONTEND_ORIGIN=https://10.0.0.5", "FRONTEND_ORIGIN=https://10.0.0.5, https://tool.example")
        (self.tmp / ".env").write_text(text)
        self.ok(self.run_cli("address", "10.0.0.9", "--yes"))
        self.assertEqual(self.env()["FRONTEND_ORIGIN"], "https://10.0.0.9,https://tool.example")

    def test_published_backend_port_keeps_trust_proxy_headers_off(self):
        with (self.tmp / ".env").open("a") as handle:
            handle.write("BIND_ADDRESS=0.0.0.0\n")
        out = self.ok(self.run_cli("address", "10.0.0.5"))
        self.assertEqual(self.env()["TRUST_PROXY_HEADERS"], "false")
        self.assertIn("TRUST_PROXY_HEADERS stays off", out)

    def test_without_the_bundled_proxy_trust_proxy_headers_stays_off(self):
        self.ok(self.run_cli("address", "10.0.0.5", env={"FAKE_NO_PROXY": "1"}))
        self.assertEqual(self.env()["TRUST_PROXY_HEADERS"], "false")

    def test_localhost_goes_back_to_the_defaults(self):
        self.ok(self.run_cli("address", "localhost", "--yes"))
        env = self.env()
        self.assertEqual((env["OPNEXUS_SITES"], env["FRONTEND_ORIGIN"], env["COOKIE_SECURE"], env["TRUST_PROXY_HEADERS"]),
                         ("localhost", "", "false", "false"))

    def test_an_ha_node_is_refused(self):
        with (self.tmp / ".env").open("a") as handle:
            handle.write("HA_ROLE=primary\n")
        r = self.run_cli("address", "10.0.0.9", "--yes")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("proxy set", r.stderr)

    def test_a_failed_start_restores_the_env(self):
        before = (self.tmp / ".env").read_text()
        r = self.run_cli("address", "10.0.0.9", "--yes", env={"FAKE_RUNNING": "1", "FAKE_UP_FAIL": "1"})
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.tmp / ".env").read_text(), before)
        self.assertEqual(stat.S_IMODE((self.tmp / ".env").stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in self.tmp.glob(".env*")), [".env", ".env.example"])


if __name__ == "__main__":
    unittest.main()
