"""The log ingest stops adding rows while the disk is nearly full (services/disk_guard.py), and says so in the log settings."""
from collections import namedtuple

import pytest

from app.services import disk_guard

Usage = namedtuple("Usage", "total used free")
GIB = 1024 ** 3


@pytest.fixture(autouse=True)
def _reset_guard():
    disk_guard._paused = False
    yield
    disk_guard._paused = False


def _disk(monkeypatch, *, total_gib: float, free_gib: float):
    monkeypatch.setattr(disk_guard.shutil, "disk_usage", lambda path: Usage(int(total_gib * GIB), int((total_gib - free_gib) * GIB), int(free_gib * GIB)))


def test_enough_room_does_not_pause(monkeypatch):
    _disk(monkeypatch, total_gib=50, free_gib=10)
    assert disk_guard.evaluate() is False


def test_pauses_below_five_percent(monkeypatch):
    _disk(monkeypatch, total_gib=500, free_gib=20)    # 4 %
    assert disk_guard.evaluate() is True and disk_guard.is_paused()


def test_pauses_below_one_gib_even_on_a_small_disk(monkeypatch):
    _disk(monkeypatch, total_gib=10, free_gib=0.5)
    assert disk_guard.evaluate() is True


def test_resumes_only_with_hysteresis(monkeypatch):
    _disk(monkeypatch, total_gib=50, free_gib=1.0)    # 2 %
    assert disk_guard.evaluate() is True
    _disk(monkeypatch, total_gib=50, free_gib=3.0)    # 6 %: above the pause line, below the resume line
    assert disk_guard.evaluate() is True
    _disk(monkeypatch, total_gib=50, free_gib=5.0)    # 10 %
    assert disk_guard.evaluate() is False


def test_unreadable_disk_changes_nothing(monkeypatch):
    def broken(path):
        raise OSError("no such path")
    monkeypatch.setattr(disk_guard.shutil, "disk_usage", broken)
    assert disk_guard.free_space() is None and disk_guard.evaluate() is False
    disk_guard._paused = True
    assert disk_guard.evaluate() is True     # keeps its state: no data is no reason to flip


@pytest.mark.asyncio
async def test_log_settings_report_the_disk(client, monkeypatch):
    _disk(monkeypatch, total_gib=50, free_gib=2)
    disk_guard.evaluate()
    body = (await client.get("/api/logs/settings")).json()
    assert body["disk_total_bytes"] == 50 * GIB and body["disk_free_bytes"] == 2 * GIB
    assert body["ingest_paused"] is True
    _disk(monkeypatch, total_gib=50, free_gib=20)
    disk_guard.evaluate()
    assert (await client.get("/api/logs/settings")).json()["ingest_paused"] is False
