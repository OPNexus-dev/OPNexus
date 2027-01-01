"""Updater endpoints for addresses and ports of the proxy (/proxy/status|pending|plan|apply|confirm|revert), the deadline timer and the recovery
after a restart. The real `opnexus` script is replaced by a fake that records its arguments and imitates the state files.
Run: cd updater && python3 -m unittest test_server_proxy"""
import json
import os
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import server

os.environ.setdefault("OPNEXUS_LANG", "de")

FAKE = r"""#!/bin/sh
echo "$*" >> "$FAKE_CALLS"
P="$OPNEXUS_DIR/.opnexus-proxy/pending"
case "$1 $2" in
  "status --porcelain") echo "running_version=1.48.0" ;;
  "proxy status") echo '{"sites":["10.0.0.5"],"https_port":443}' ;;
  "proxy plan") echo '{"ok":true,"errors":[],"changed":["PROXY_HTTPS_PORT"],"class":"B","plan_id":"x"}'; exit "${FAKE_PLAN_EXIT:-2}" ;;
  "proxy set") sleep "${FAKE_SLEEP:-0.1}"; [ "${FAKE_EXIT:-0}" = 0 ] || echo "Error: port taken"; exit "${FAKE_EXIT:-0}" ;;
  "proxy confirm") case "$*" in *--check*) exit "${FAKE_CHECK_EXIT:-0}" ;; *) rm -f "$P" ;; esac ;;
  "proxy revert"|"proxy expire") rm -f "$P" ;;
  "cert check") echo '{}' ;;
esac
"""
PLAN_ID = "a" * 64


class ProxyEndpoints(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        for d in ("state", "project", "project/.opnexus-proxy"):
            (root / d).mkdir()
        self.project = root / "project"
        (self.project / ".env").write_text("OPNEXUS_IMAGE_REPO=reg.test/opnexus\n")
        script = root / "opnexus"
        script.write_text(FAKE)
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        self.calls = root / "calls"
        os.environ["FAKE_CALLS"] = str(self.calls)
        for k in ("FAKE_EXIT", "FAKE_SLEEP", "FAKE_PLAN_EXIT", "FAKE_CHECK_EXIT"):
            os.environ.pop(k, None)
        state = root / "state"
        server.STATE_DIR = state
        for attr, name in (("TOKEN_FILE", "token"), ("JOB_FILE", "job.json"), ("LOG_FILE", "job.log"), ("PHASE_FILE", "job.phases"),
                           ("HA_JOB_FILE", "ha-job.json"), ("HA_LOG_FILE", "ha-job.log"), ("CERT_JOB_FILE", "cert-job.json"),
                           ("CERT_LOG_FILE", "cert-job.log"), ("PROXY_JOB_FILE", "proxy-job.json"), ("PROXY_LOG_FILE", "proxy-job.log"),
                           ("HA_TIMER_LOG", "ha-timer.log")):
            setattr(server, attr, state / name)
        server.PROJECT_DIR = self.project
        server.SCRIPT = str(script)
        server.PROXY_START_DELAY = 0
        server._status_cache.update(at=0.0, value=None)
        self.token = server.load_token()
        server.Handler.token = self.token
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.wait_idle()
        self.tmp.cleanup()

    def wait_idle(self):
        deadline = time.time() + 5
        while server._lock.locked() and time.time() < deadline:
            time.sleep(0.02)

    def call(self, method, path, body=None, token="__default__", raw=None):
        token = self.token if token == "__default__" else token
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})}
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=20) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())

    def called(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def pending(self, **fields):
        values = {"id": "0123456789abcdef", "phase": "pending_confirm", "class": "B", "source": "web", "deadline": str(int(time.time()) + 300),
                  "hosts": "10.0.0.5:9000", "backup.PROXY_HTTPS_PORT": "443", "target.PROXY_HTTPS_PORT": "9000", **fields}
        (self.project / ".opnexus-proxy" / "pending").write_text("".join(f"{k}={v}\n" for k, v in values.items()))

    def test_without_token_nothing(self):
        for method, path in (("GET", "/proxy/status"), ("GET", "/proxy/pending"), ("POST", "/proxy/plan"), ("POST", "/proxy/apply"),
                             ("POST", "/proxy/confirm"), ("POST", "/proxy/revert")):
            self.assertEqual(self.call(method, path, {} if method == "POST" else None, token=None)[0], 401, path)
        self.assertEqual(self.called(), [])

    def test_plan_builds_fixed_arguments(self):
        status, data = self.call("POST", "/proxy/plan", {"sites": ["10.0.0.5", "[fd00::1]"], "default_sni": "10.0.0.5", "cert_mode": "internal",
                                                          "https_port": 9000, "http_port": 9080, "bind": "0.0.0.0", "http_redirect": False})
        self.assertEqual((status, data["plan"]["class"]), (200, "B"), data)
        self.assertEqual(self.called()[-1], "proxy plan --sites 10.0.0.5,[fd00::1] --default-sni 10.0.0.5 --cert-mode internal --bind 0.0.0.0 "
                                             "--https-port 9000 --http-port 9080 --http-redirect off --json")

    def test_bad_bodies_never_reach_the_script(self):
        bad = [{}, {"sites": "a.lan"}, {"sites": []}, {"sites": ["a,b"]}, {"sites": ["a b"]}, {"sites": ["--yes"]}, {"sites": ["a\n"]},
               {"sites": ["{$X}"]}, {"sites": ["a"] * 41}, {"default_sni": "a\nb"}, {"default_sni": "-x"}, {"cert_mode": "custom"},
               {"https_port": "443"}, {"https_port": True}, {"https_port": 0}, {"https_port": 65536}, {"https_port": 1.5},
               {"bind": "::"}, {"bind": "1.2.3.4\n"}, {"http_redirect": "off"}, {"https_port": 9000, "command": "x"}]
        for body in bad:
            with self.subTest(body=body):
                self.assertEqual(self.call("POST", "/proxy/plan", body)[0], 400)
        self.assertEqual(self.call("POST", "/proxy/plan", raw=b"x" * 5000)[0], 413)
        self.assertEqual(self.call("POST", "/proxy/plan", raw=b"[1]")[0], 400)
        self.assertEqual(self.call("POST", "/proxy/apply", {"https_port": 9000})[0], 400)
        self.assertEqual(self.call("POST", "/proxy/apply", {"https_port": 9000, "plan_id": "x"})[0], 400)
        self.assertEqual(self.called(), [])

    def test_apply_runs_detached_with_the_plan_and_job_id(self):
        status, data = self.call("POST", "/proxy/apply", {"https_port": 9000, "plan_id": PLAN_ID})
        self.assertEqual(status, 202, data)
        job_id = data["job"]["id"]
        self.wait_idle()
        self.assertEqual(self.called()[-1], f"proxy set --https-port 9000 --detach --plan-id {PLAN_ID} --change-id {job_id} --confirm-window 300")
        self.assertEqual(server.read_proxy_job()["state"], "succeeded")

    def test_a_failed_apply_keeps_the_reason(self):
        os.environ["FAKE_EXIT"] = "3"
        self.assertEqual(self.call("POST", "/proxy/apply", {"https_port": 9000, "plan_id": PLAN_ID})[0], 202)
        self.wait_idle()
        job = server.read_proxy_job()
        self.assertEqual((job["state"], job["error"]), ("rolled_back", "port taken"))

    def test_an_open_change_blocks_everything_else(self):
        self.pending()
        self.assertEqual(self.call("POST", "/proxy/apply", {"https_port": 9000, "plan_id": PLAN_ID})[1]["error"], "proxy_pending")
        self.assertEqual(self.call("POST", "/update", {"version": "1.49.0"})[1]["error"], "proxy_pending")
        self.assertEqual(self.call("POST", "/rollback", {})[1]["error"], "proxy_pending")
        self.assertEqual(self.call("POST", "/cert/remove", {})[1]["error"], "proxy_pending")
        with self.assertRaises(server.Reject) as caught:
            server.start_ha_job("sync", ["ha", "sync"])
        self.assertEqual(caught.exception.code, "proxy_pending")
        self.assertFalse(server._lock.locked())

    def test_standby_and_local_builds_are_refused(self):
        (self.project / ".env").write_text("OPNEXUS_IMAGE_REPO=reg.test/opnexus\nHA_ROLE=standby\n")
        self.assertEqual(self.call("POST", "/proxy/apply", {"https_port": 9000, "plan_id": PLAN_ID})[1]["error"], "ha_standby")
        (self.project / ".env").write_text("")
        self.assertEqual(self.call("POST", "/proxy/apply", {"https_port": 9000, "plan_id": PLAN_ID})[1]["error"], "not_release_mode")

    def test_another_job_means_busy(self):
        server._lock.acquire()
        try:
            self.assertEqual(self.call("POST", "/proxy/apply", {"https_port": 9000, "plan_id": PLAN_ID})[1]["error"], "busy")
        finally:
            server._lock.release()

    def test_confirm_checks_the_address_first(self):
        self.assertEqual(self.call("POST", "/proxy/confirm", {"host": "10.0.0.5:9000"})[1]["error"], "nothing_pending")
        self.pending()
        os.environ["FAKE_CHECK_EXIT"] = "5"
        self.assertEqual(self.call("POST", "/proxy/confirm", {"host": "old.lan"})[1]["error"], "wrong_address")
        os.environ["FAKE_CHECK_EXIT"] = "0"
        self.assertEqual(self.call("POST", "/proxy/confirm", {"host": "a b"})[0], 400)
        status, data = self.call("POST", "/proxy/confirm", {"host": "10.0.0.5:9000"})
        self.assertEqual((status, data["job"]["id"]), (202, "0123456789abcdef"), data)
        self.wait_idle()
        self.assertIn("proxy confirm --host 10.0.0.5:9000", self.called())

    def test_manual_revert_only_touches_an_open_change(self):
        self.assertEqual(self.call("POST", "/proxy/revert", {})[1]["error"], "nothing_pending")
        self.pending()
        self.assertEqual(self.call("POST", "/proxy/revert", {})[0], 202)
        self.wait_idle()
        self.assertEqual(self.called()[-1], "proxy revert --pending-only")

    def test_pending_view_is_read_from_the_files(self):
        self.pending()
        status, data = self.call("GET", "/proxy/pending")
        self.assertEqual(status, 200)
        self.assertEqual(data["pending"]["changes"], [{"key": "PROXY_HTTPS_PORT", "old": "443", "new": "9000"}])
        self.assertEqual(data["pending"]["hosts"], ["10.0.0.5:9000"])
        self.assertEqual(self.called(), [])

    def test_status(self):
        status, data = self.call("GET", "/proxy/status")
        self.assertEqual((status, data["status"]["https_port"]), (200, 443), data)

    def test_the_timer_reverts_after_the_deadline_without_a_browser(self):
        self.pending()
        self.assertFalse(server.proxy_timer_step())
        self.pending(deadline="1")
        self.assertTrue(server.proxy_timer_step())
        self.wait_idle()
        self.assertEqual(self.called()[-1], "proxy expire")
        self.assertFalse(server.proxy_pending())

    def test_restart_reverts_a_half_done_web_change_only(self):
        for phase in ("applying", "probing", "finalizing", "reverting"):
            self.pending(phase=phase)
            self.assertTrue(server.proxy_recover(), phase)
            self.wait_idle()
            self.assertEqual(self.called()[-1], "proxy revert --pending-only --reason updater_restart")
        self.pending()
        self.assertFalse(server.proxy_recover())   # waits for the confirmation; the deadline goes on
        self.pending(phase="probing", source="cli")
        self.assertFalse(server.proxy_recover())
        self.pending(deadline="1")
        self.assertTrue(server.proxy_timer_step())

    def test_ha_timers_stand_still(self):
        self.pending()
        (self.project / ".env").write_text("OPNEXUS_IMAGE_REPO=x\nHA_ROLE=primary\n")
        self.assertEqual(server.ha_timers_step(time.monotonic()), [])
        self.assertEqual(self.called(), [])


if __name__ == "__main__":
    unittest.main()
