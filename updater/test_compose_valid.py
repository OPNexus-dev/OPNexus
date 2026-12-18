"""The shipped docker-compose.yml must be readable by Docker Compose (1.46.1: a ': ' inside an unquoted error message of three
mandatory variables made the whole file invalid YAML, so every new install failed). Skipped where `docker compose` is missing.
Run: cd updater && python3 -m unittest test_compose_valid"""
import os
import shutil
import subprocess
import unittest
from pathlib import Path

COMPOSE = Path(__file__).resolve().parent.parent / "docker-compose.yml"


def compose_available() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0


@unittest.skipUnless(compose_available(), "docker compose is not installed")
class ComposeFileIsValid(unittest.TestCase):
    def run_config(self, *extra: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "POSTGRES_PASSWORD": "x" * 16}
        return subprocess.run(["docker", "compose", "-f", str(COMPOSE), *extra, "config", "-q"], capture_output=True, text=True, env=env)

    def test_default_profile(self):
        r = self.run_config()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_ha_profile(self):
        r = self.run_config("--profile", "ha")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_missing_password_is_refused_with_the_message(self):
        env = {k: v for k, v in os.environ.items() if k != "POSTGRES_PASSWORD"}
        r = subprocess.run(["docker", "compose", "-f", str(COMPOSE), "config", "-q"], capture_output=True, text=True, env=env, cwd="/")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("POSTGRES_PASSWORD", r.stderr)


if __name__ == "__main__":
    unittest.main()
