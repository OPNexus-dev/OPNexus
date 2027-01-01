"""0.1.46: the retention of the probe job files must never take the files of a write in progress for a job."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import gc_common as C  # noqa: E402
import gc_probe  # noqa: E402


@pytest.fixture
def jobs(tmp_path, monkeypatch):
    d = tmp_path / "jobs"
    (d / "abc123abc123").mkdir(parents=True)
    (d / "abc123abc123" / "lan.pcap").write_text("x")
    (d / "abc123abc123.state.json").write_text('{"state": "running", "pid": %d}' % os.getpid())
    monkeypatch.setattr(gc_probe, "JOBS", str(d))
    monkeypatch.setattr(C, "log", lambda *a, **k: None)
    return d


def test_a_temp_file_of_a_write_in_progress_does_not_remove_the_jobs_directory(jobs):
    tmp = jobs / ".abc123abc123.result.json.q1w2e3.tmp"
    tmp.write_text("{}")
    gc_probe.prune_jobs()
    assert tmp.exists() and (jobs / "abc123abc123" / "lan.pcap").exists() and (jobs / "abc123abc123.state.json").exists()


def test_a_temp_file_left_by_a_crash_goes_after_ten_minutes(jobs):
    tmp = jobs / ".abc123abc123.result.json.old.tmp"
    tmp.write_text("{}")
    os.utime(tmp, (C.now() - 700, C.now() - 700))
    gc_probe.prune_jobs()
    assert not tmp.exists() and (jobs / "abc123abc123" / "lan.pcap").exists()
