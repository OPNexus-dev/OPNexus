"""Free-space guard for the firewall-log ingest.

The size cap of the log table (LogSettings.max_size_gb) knows nothing about the disk it lives on: a cap of 10 GB is fine on a
500 GB disk and fatal on a 50 GB one that is also used by other things. Postgres does not survive a full disk (it PANICs at the
next checkpoint and the whole application is down, 2026-12-16). So while the disk is nearly full, the ingest stops adding rows;
it resumes by itself once there is room again (hysteresis, so it does not flip every cycle). Pruning keeps running.

The path is the file system the backend container sees as "/" (Docker's overlay reports the host file system underneath), which is
where the Postgres volume lives in the standard compose setup. If the free space cannot be read, nothing is paused.
"""
import logging
import shutil

from app.config import settings

logger = logging.getLogger(__name__)

GIB = 1024 ** 3
PAUSE_BELOW_PCT = 5.0
PAUSE_BELOW_BYTES = 1 * GIB
RESUME_ABOVE_PCT = 8.0
RESUME_ABOVE_BYTES = 2 * GIB

_paused = False


def free_space() -> tuple[int, int] | None:
    """(free bytes, total bytes) of the monitored file system, or None if it cannot be read."""
    try:
        usage = shutil.disk_usage(settings.disk_guard_path)
    except OSError:
        return None
    return (usage.free, usage.total) if usage.total > 0 else None


def evaluate() -> bool:
    """Reads the free space and returns whether the ingest must stay paused. Logs the change of state."""
    global _paused
    space = free_space()
    if space is None:
        return _paused
    free, total = space
    pct = free * 100 / total
    if not _paused and (pct < PAUSE_BELOW_PCT or free < PAUSE_BELOW_BYTES):
        _paused = True
        logger.error("Disk almost full (%.1f%% free, %.1f GB): firewall log ingest is paused until there is room again", pct, free / GIB)
    elif _paused and pct >= RESUME_ABOVE_PCT and free >= RESUME_ABOVE_BYTES:
        _paused = False
        logger.warning("Disk has room again (%.1f%% free): firewall log ingest resumes", pct)
    return _paused


def is_paused() -> bool:
    return _paused
